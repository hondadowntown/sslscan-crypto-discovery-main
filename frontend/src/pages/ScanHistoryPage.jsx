import React from 'react';
import { sevBadge } from '../utils/uiHelpers.js';

export default function ScanHistoryPage({
  scans,
  historySearch,
  setHistorySearch,
  historyStatusFilter,
  setHistoryStatusFilter,
  historyPage,
  setHistoryPage,
  historyPageSize,
  setHistoryPageSize,
  rescanningId,
  deletingId,
  inspectScan,
  handleRescan,
  loadScanIntoForm,
  handleDeleteScan,
}) {
  const totalCount = scans.length;
  const completedCount = scans.filter((s) => s.status === 'Completed' || s.status === 'Completed with Warnings').length;
  const activeCount = scans.filter((s) => ['Request Created', 'Request Sent', 'Queued', 'Running', 'Assessing'].includes(s.status)).length;
  const failedCount = scans.filter((s) => s.status === 'Failed').length;

  const q = historySearch.trim().toLowerCase();
  const filteredScans = scans.filter((s) => {
    if (historyStatusFilter === 'ACTIVE' && !['Request Created', 'Request Sent', 'Queued', 'Running', 'Assessing'].includes(s.status)) return false;
    if (historyStatusFilter === 'COMPLETED' && !['Completed', 'Completed with Warnings'].includes(s.status)) return false;
    if (historyStatusFilter === 'FAILED' && s.status !== 'Failed') return false;
    if (!q) return true;
    const meta = s.asset_metadata || {};
    return [s.id, s.host, String(s.port), s.status, s.worker_id, meta.asset_id, meta.asset_name]
      .filter(Boolean)
      .some((v) => String(v).toLowerCase().includes(q));
  });

  const totalFiltered = filteredScans.length;
  const totalPages = Math.max(1, Math.ceil(totalFiltered / historyPageSize));
  const safePage = Math.min(historyPage, totalPages);
  const startIdx = (safePage - 1) * historyPageSize;
  const pagedScans = filteredScans.slice(startIdx, startIdx + historyPageSize);

  return (
    <>
      <div className="history-stats">
        <button
          type="button"
          className={`history-stat ${historyStatusFilter === 'ALL' ? 'active' : ''}`}
          onClick={() => { setHistoryStatusFilter('ALL'); setHistoryPage(1); }}
        >
          <span>Total Scans</span>
          <strong>{totalCount}</strong>
        </button>
        <button
          type="button"
          className={`history-stat ${historyStatusFilter === 'COMPLETED' ? 'active' : ''}`}
          onClick={() => { setHistoryStatusFilter('COMPLETED'); setHistoryPage(1); }}
        >
          <span>Completed</span>
          <strong className="low">{completedCount}</strong>
        </button>
        <button
          type="button"
          className={`history-stat ${historyStatusFilter === 'ACTIVE' ? 'active' : ''}`}
          onClick={() => { setHistoryStatusFilter('ACTIVE'); setHistoryPage(1); }}
        >
          <span>In Progress (Created / Sent)</span>
          <strong className="high">{activeCount}</strong>
        </button>
        <button
          type="button"
          className={`history-stat ${historyStatusFilter === 'FAILED' ? 'active' : ''}`}
          onClick={() => { setHistoryStatusFilter('FAILED'); setHistoryPage(1); }}
        >
          <span>Failed</span>
          <strong className="critical">{failedCount}</strong>
        </button>
      </div>

      <section className="card">
        <div className="history-toolbar">
          <input
            type="search"
            className="history-search"
            placeholder="Search by Scan ID, Host, IP, Asset Name, or Worker..."
            value={historySearch}
            onChange={(e) => { setHistorySearch(e.target.value); setHistoryPage(1); }}
          />
          <div className="pill-group">
            {[
              ['ALL', 'All'],
              ['ACTIVE', 'In Progress'],
              ['COMPLETED', 'Completed'],
              ['FAILED', 'Failed'],
            ].map(([val, label]) => (
              <button
                key={val}
                type="button"
                className={`pill-btn ${historyStatusFilter === val ? 'active' : ''}`}
                onClick={() => { setHistoryStatusFilter(val); setHistoryPage(1); }}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="table">
          <table>
            <thead>
              <tr>
                <th>Scan ID &amp; Time</th>
                <th>Asset / Target</th>
                <th>Status</th>
                <th>Worker</th>
                <th>Duration</th>
                <th>Details</th>
                <th>Actions</th>
              </tr>
            </thead>
            <tbody>
              {pagedScans.length === 0 ? (
                <tr>
                  <td colSpan={7} className="muted" style={{ textAlign: 'center', padding: 18 }}>
                    No scans match your current filter.
                  </td>
                </tr>
              ) : (
                pagedScans.map((s) => {
                  const meta = s.asset_metadata || {};
                  return (
                    <tr key={s.id}>
                      <td>
                        <code>{s.id}</code>
                        <small style={{ display: 'block' }}>
                          {s.created_at ? new Date(s.created_at).toLocaleString() : '-'}
                        </small>
                      </td>
                      <td className="target-cell">
                        <strong>{meta.asset_name || (s.port > 0 ? `${s.host}:${s.port}` : s.host)}</strong>
                        <small>
                          {s.port > 0 ? `${s.host}:${s.port}` : s.host}
                          {meta.asset_id ? ` · ${meta.asset_id}` : ''}
                          {meta.environment ? ` · ${meta.environment}` : ''}
                        </small>
                      </td>
                      <td><span className={sevBadge(s.status)}>{s.status}</span></td>
                      <td>{s.worker_id || '-'}</td>
                      <td>{s.duration_seconds != null ? `${s.duration_seconds}s` : '-'}</td>
                      <td style={{ maxWidth: 260 }}>{s.message}</td>
                      <td>
                        <div className="inline">
                          <button type="button" onClick={() => inspectScan(s.id)}>Inspect</button>
                          <button
                            type="button"
                            className="primary"
                            disabled={rescanningId === s.id}
                            onClick={() => handleRescan(s.id)}
                            title="Queue this exact scan & asset metadata again"
                          >
                            {rescanningId === s.id ? 'Sending…' : 'Re-send'}
                          </button>
                          <button
                            type="button"
                            onClick={() => loadScanIntoForm(s)}
                            title="Open fields in New Scan form to edit before sending"
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            className="danger-btn"
                            disabled={deletingId === s.id}
                            onClick={() => handleDeleteScan(s.id)}
                          >
                            {deletingId === s.id ? 'Deleting…' : 'Delete'}
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>

        <div className="pagination-bar">
          <div className="inline">
            <span className="muted">
              Showing {totalFiltered === 0 ? 0 : startIdx + 1}–{Math.min(startIdx + historyPageSize, totalFiltered)} of {totalFiltered}
            </span>
            <select
              aria-label="Rows per page"
              value={historyPageSize}
              onChange={(e) => { setHistoryPageSize(Number(e.target.value)); setHistoryPage(1); }}
            >
              <option value={10}>10 / page</option>
              <option value={25}>25 / page</option>
              <option value={50}>50 / page</option>
            </select>
          </div>
          <div className="pagination-controls">
            <button
              type="button"
              disabled={safePage <= 1}
              onClick={() => setHistoryPage(safePage - 1)}
            >
              Previous
            </button>
            {Array.from({ length: totalPages }, (_, i) => i + 1).map((p) => (
              <button
                key={p}
                type="button"
                className={p === safePage ? 'active' : ''}
                onClick={() => setHistoryPage(p)}
              >
                {p}
              </button>
            ))}
            <button
              type="button"
              disabled={safePage >= totalPages}
              onClick={() => setHistoryPage(safePage + 1)}
            >
              Next
            </button>
          </div>
        </div>
      </section>
    </>
  );
}
