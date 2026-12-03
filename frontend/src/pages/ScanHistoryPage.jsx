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
  const successRate = totalCount > 0 ? Math.round((completedCount / totalCount) * 100) : 0;

  const q = historySearch.trim().toLowerCase();
  const filteredScans = scans.filter((s) => {
    if (historyStatusFilter === 'ACTIVE' && !['Request Created', 'Request Sent', 'Queued', 'Running', 'Assessing'].includes(s.status)) return false;
    if (historyStatusFilter === 'COMPLETED' && !['Completed', 'Completed with Warnings'].includes(s.status)) return false;
    if (historyStatusFilter === 'FAILED' && s.status !== 'Failed') return false;
    if (!q) return true;
    const meta = s.asset_metadata || {};
    return [s.id, s.host, String(s.port), s.status, s.worker_id, meta.asset_id, meta.asset_name, meta.application_name]
      .filter(Boolean)
      .some((v) => String(v).toLowerCase().includes(q));
  });

  const totalFiltered = filteredScans.length;
  const totalPages = Math.max(1, Math.ceil(totalFiltered / historyPageSize));
  const safePage = Math.min(historyPage, totalPages);
  const startIdx = (safePage - 1) * historyPageSize;
  const pagedScans = filteredScans.slice(startIdx, startIdx + historyPageSize);

  return (
    <div className="eng-shell">
      {/* Executive Hero Banner */}
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              02 DISCOVER · SCAN EXECUTION LEDGER
            </span>
            <h2>Scan History &amp; Evidence Trail</h2>
            <p>
              Track every dispatched cryptographic discovery job, inspect full TLS/PQC telemetry
              and CycloneDX CBOM evidence, or re-run scans in one click.
            </p>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{totalCount} Total Runs</span>
              <span className="diw-hero-pill diw-hero-pill-live">{successRate}% Success Rate</span>
              {activeCount > 0 && (
                <span className="diw-hero-pill">{activeCount} Active</span>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Interactive KPI Filter Cards */}
      <div className="hist-kpi-grid">
        <button
          type="button"
          className={`hist-kpi-card ${historyStatusFilter === 'ALL' ? 'active' : ''}`}
          onClick={() => { setHistoryStatusFilter('ALL'); setHistoryPage(1); }}
        >
          <span className="hist-kpi-label">Total Scans</span>
          <strong className="hist-kpi-val">{totalCount}</strong>
          <small>All historical runs</small>
        </button>
        <button
          type="button"
          className={`hist-kpi-card hist-kpi-ok ${historyStatusFilter === 'COMPLETED' ? 'active' : ''}`}
          onClick={() => { setHistoryStatusFilter('COMPLETED'); setHistoryPage(1); }}
        >
          <span className="hist-kpi-label">Completed</span>
          <strong className="hist-kpi-val">{completedCount}</strong>
          <small>Evidence captured</small>
        </button>
        <button
          type="button"
          className={`hist-kpi-card hist-kpi-active ${historyStatusFilter === 'ACTIVE' ? 'active' : ''}`}
          onClick={() => { setHistoryStatusFilter('ACTIVE'); setHistoryPage(1); }}
        >
          <span className="hist-kpi-label">In Progress</span>
          <strong className="hist-kpi-val">{activeCount}</strong>
          <small>Queued / Running</small>
        </button>
        <button
          type="button"
          className={`hist-kpi-card hist-kpi-fail ${historyStatusFilter === 'FAILED' ? 'active' : ''}`}
          onClick={() => { setHistoryStatusFilter('FAILED'); setHistoryPage(1); }}
        >
          <span className="hist-kpi-label">Failed</span>
          <strong className="hist-kpi-val">{failedCount}</strong>
          <small>Requires attention</small>
        </button>
      </div>

      {/* Main Scan History Table Panel */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <div className="eng-panel-title">
            <span className="eng-badge-num">01</span>
            <div>
              <h3>Dispatched Scan Jobs</h3>
              <p>Click Inspect to open the 20-point Cryptographic Summary, Quantum Analysis, and Raw Evidence drawer.</p>
            </div>
          </div>
          <span className="eng-count-pill">{totalFiltered} Result{totalFiltered === 1 ? '' : 's'}</span>
        </div>

        <div className="diw-toolbar">
          <input
            type="search"
            className="diw-search"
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
                <th>Scan ID &amp; Timestamp</th>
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
                  <td colSpan={7} className="muted" style={{ textAlign: 'center', padding: 28 }}>
                    No scans match your current filter.
                  </td>
                </tr>
              ) : (
                pagedScans.map((s) => {
                  const meta = s.asset_metadata || {};
                  return (
                    <tr key={s.id} className="hist-row">
                      <td>
                        <code className="hist-id-chip">{s.id}</code>
                        <small className="muted" style={{ display: 'block', marginTop: 3 }}>
                          {s.created_at ? new Date(s.created_at).toLocaleString() : '—'}
                        </small>
                      </td>
                      <td className="target-cell">
                        <strong>{meta.asset_name || (s.port > 0 ? `${s.host}:${s.port}` : s.host)}</strong>
                        <small>
                          <code>{s.port > 0 ? `${s.host}:${s.port}` : s.host}</code>
                          {meta.environment ? ` · ${meta.environment}` : ''}
                          {meta.asset_id ? ` · ${meta.asset_id}` : ''}
                        </small>
                      </td>
                      <td><span className={sevBadge(s.status)}>{s.status}</span></td>
                      <td>
                        {s.worker_id ? (
                          <span className="hist-worker-chip">{s.worker_id}</span>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                      <td>
                        {s.duration_seconds != null ? (
                          <span className="hist-dur-chip">{s.duration_seconds}s</span>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                      <td style={{ maxWidth: 260, fontSize: 12.5, color: '#475569' }}>{s.message || '—'}</td>
                      <td>
                        <div className="hist-actions">
                          <button type="button" className="hist-btn-inspect" onClick={() => inspectScan(s.id)}>
                            Inspect &#8599;
                          </button>
                          <button
                            type="button"
                            className="hist-btn-del"
                            disabled={deletingId === s.id}
                            onClick={() => handleDeleteScan(s.id)}
                          >
                            {deletingId === s.id ? '…' : 'Delete'}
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
            <span className="muted" style={{ fontSize: 13 }}>
              Showing {totalFiltered === 0 ? 0 : startIdx + 1}–{Math.min(startIdx + historyPageSize, totalFiltered)} of {totalFiltered}
            </span>
            <select
              aria-label="Rows per page"
              value={historyPageSize}
              onChange={(e) => { setHistoryPageSize(Number(e.target.value)); setHistoryPage(1); }}
              style={{ minHeight: 32, fontSize: 12.5, borderRadius: 7 }}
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
    </div>
  );
}
