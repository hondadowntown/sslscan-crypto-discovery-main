import React, { useMemo, useState } from 'react';
import { sevBadge } from '../utils/uiHelpers.js';
import TablePagination, { usePagination } from '../components/TablePagination.jsx';
import ScanPicker from '../components/ScanPicker.jsx';
import { groupByScanId } from '../utils/scanScope.js';
import { STATE_LABEL, buildRiskRows } from '../utils/riskRows.js';

export default function RiskRegisterPage({ risks = [], updateTreatment, enterpriseData, assets = [], scans = [], inspectScan }) {
  const [sevFilter, setSevFilter] = useState('ALL');
  const [typeFilter, setTypeFilter] = useState('ALL');
  const [stateFilter, setStateFilter] = useState('ALL');
  const [scanFilter, setScanFilter] = useState('ALL');
  const [showStale, setShowStale] = useState(false);
  const [search, setSearch] = useState('');
  const [expandedId, setExpandedId] = useState(null);

  const scansById = useMemo(() => new Map(scans.map((s) => [s.id, s])), [scans]);

  const { rows, staleCount } = useMemo(
    () => buildRiskRows({ risks, enterpriseData, assets, showStale }),
    [risks, enterpriseData, assets, showStale]
  );

  const scanGroups = useMemo(() => {
    const counts = new Map();
    for (const r of rows) for (const id of r.scanIds.length ? r.scanIds : ['NONE']) counts.set(id, (counts.get(id) || 0) + 1);
    return groupByScanId([...counts.keys()].map((id) => ({ scanId: id })), scansById).map((g) => ({ ...g, count: counts.get(g.id) }));
  }, [rows, scansById]);

  const scoped = useMemo(
    () => (scanFilter === 'ALL' ? rows : rows.filter((r) => (r.scanIds.length ? r.scanIds : ['NONE']).includes(scanFilter))),
    [rows, scanFilter]
  );

  const kpis = useMemo(() => {
    const open = scoped.filter((r) => r.stateClass !== 'resolved');
    const hostsOf = (list) => new Set(list.map((r) => r.asset_id)).size;
    return {
      total: scoped.length,
      open: open.length,
      critical: open.filter((r) => r.sev.toLowerCase() === 'critical').length,
      quantumHosts: hostsOf(open.filter((r) => r.issue === 'kex')),
      certs: open.filter((r) => r.type === 'Certificate').length,
      resolved: scoped.filter((r) => r.stateClass === 'resolved').length,
      inProgress: scoped.filter((r) => r.stateClass === 'progress').length,
      hosts: hostsOf(open),
    };
  }, [scoped]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return scoped.filter((r) => {
      if (sevFilter !== 'ALL' && r.sev.toLowerCase() !== sevFilter.toLowerCase()) return false;
      if (typeFilter !== 'ALL' && r.type !== typeFilter) return false;
      if (stateFilter !== 'ALL' && r.stateClass !== stateFilter) return false;
      if (q) {
        const hay = [r.asset_id, r.app, r.label, r.detail, r.where.join(' '), r.type, r.sev, r.rules.join(' '), r.scanIds.join(' ')].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [scoped, sevFilter, typeFilter, stateFilter, search]);

  const paged = usePagination(filtered, 10);
  const types = [...new Set(rows.map((r) => r.type))].sort();

  const setState = (r, state) => {
    updateTreatment(r.ids, state);
  };

  const exportCsv = () => {
    const header = ['Asset', 'Application', 'Issue', 'Detail', 'Where', 'Type', 'Severity', 'State', 'Found by scan', 'Fix', 'Rules', 'First seen', 'Last seen'];
    const lines = [
      header.join(','),
      ...filtered.map((r) =>
        [r.asset_id, r.app, r.label, r.detail, r.where.join(' '), r.type, r.sev, STATE_LABEL[r.stateClass], r.scanIds.join(' '), r.fix, r.rules.join(' '), r.firstSeen || '', r.lastSeen || '']
          .map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'zeno-risk-register.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const ScanLinks = ({ ids }) => (
    <div className="cbom-scan-cell">
      {ids.length ? (
        ids.slice(0, 2).map((id) =>
          scansById.get(id) ? (
            <button key={id} type="button" className="cbom-scan-link" onClick={(e) => { e.stopPropagation(); inspectScan?.(id); }}>{id}</button>
          ) : (
            <span key={id} className="cbom-scan-id-gone" title="This scan was deleted">{id}</span>
          )
        )
      ) : (
        <span className="muted">—</span>
      )}
      {ids.length > 2 && <small>+{ids.length - 2} more</small>}
    </div>
  );

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 DIAGNOSE · RISK REGISTER
            </span>
            <h2>Quantum Risk Register</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill cbom-pill-warn">{kpis.open} Open</span>
              <span className="diw-hero-pill">{kpis.inProgress} In Progress</span>
              <span className="diw-hero-pill diw-hero-pill-live">{kpis.resolved} Resolved</span>
            </div>
            <div className="ov-hero-btns">
              <button type="button" className="diw-hero-cta" onClick={exportCsv}>Export CSV</button>
            </div>
          </div>
        </div>
      </section>

      <ScanPicker groups={scanGroups} value={scanFilter} onChange={setScanFilter} unit="risk" inspectScan={inspectScan}>
        {staleCount > 0 && (
          <label className="cbom-group-toggle" title="Risks an earlier scan found that the latest scan no longer reports">
            <input type="checkbox" checked={showStale} onChange={(e) => setShowStale(e.target.checked)} />
            Show {staleCount} no longer seen
          </label>
        )}
      </ScanPicker>

      <section className="ov-kpi-grid" aria-label="Risk register metrics">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Open Risks</span><span className="ov-kpi-tag">Register</span></div>
          <strong className="ov-kpi-val">{kpis.open}</strong>
          <small className="ov-kpi-sub">On {kpis.hosts} asset{kpis.hosts === 1 ? '' : 's'}</small>
        </div>
        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Critical</span><span className="ov-kpi-tag">Fix first</span></div>
          <strong className="ov-kpi-val">{kpis.critical}</strong>
          <small className="ov-kpi-sub">Open risks rated critical</small>
        </div>
        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top"><span className="ov-kpi-label">No Quantum-Safe Key Exchange</span><span className="ov-kpi-tag">HNDL</span></div>
          <strong className="ov-kpi-val">{kpis.quantumHosts}</strong>
          <small className="ov-kpi-sub">Assets whose traffic can be recorded now and decrypted later</small>
        </div>
        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Certificate Issues</span><span className="ov-kpi-tag">X.509</span></div>
          <strong className="ov-kpi-val">{kpis.certs}</strong>
          <small className="ov-kpi-sub">Expired, self-signed or short keys</small>
        </div>
        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Resolved</span><span className="ov-kpi-tag">Treatment</span></div>
          <strong className="ov-kpi-val">{kpis.resolved}</strong>
          <small className="ov-kpi-sub">{kpis.inProgress} in progress</small>
        </div>
      </section>

      <section className="cbom-filter-panel">
        <div className="cbom-cat-tabs" role="tablist" aria-label="Filter by severity">
          {['ALL', 'Critical', 'High', 'Medium', 'Low'].map((sev) => (
            <button
              key={sev}
              type="button"
              role="tab"
              aria-selected={sevFilter === sev}
              className={`cbom-cat-tab ${sevFilter === sev ? 'active' : ''}`}
              onClick={() => setSevFilter(sev)}
            >
              <span>{sev === 'ALL' ? 'All Severities' : sev}</span>
            </button>
          ))}
        </div>
        <div className="cbom-filter-controls">
          <input
            type="search"
            className="diw-search cbom-search"
            placeholder="Search asset, issue, endpoint, scan..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} aria-label="Filter by type">
            <option value="ALL">All Types</option>
            {types.map((t) => <option key={t} value={t}>{t}</option>)}
          </select>
          <select value={stateFilter} onChange={(e) => setStateFilter(e.target.value)} aria-label="Filter by state">
            <option value="ALL">All States</option>
            <option value="open">Open</option>
            <option value="progress">In Progress</option>
            <option value="resolved">Resolved</option>
          </select>
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Risks</h3>
            <p>One row per problem on each asset, most severe first. Click a row for why it matters and how to fix it.</p>
          </div>
          <span className="eng-count-pill">{filtered.length} of {scoped.length}</span>
        </div>

        {filtered.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No risks match the current filters</strong>
            <p>Clear the filters or run a scan.</p>
          </div>
        ) : (
          <>
            <div className="table cbom-table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Asset</th>
                    <th>Issue</th>
                    <th>Type</th>
                    <th>Severity</th>
                    {scanFilter === 'ALL' && <th>Found by scan</th>}
                    <th>State</th>
                    <th>Treatment</th>
                  </tr>
                </thead>
                <tbody>
                  {paged.pageItems.map((r) => {
                    const isOpen = expandedId === r.id;
                    return (
                      <React.Fragment key={r.id}>
                        <tr className={`cbom-row ${isOpen ? 'is-open' : ''}`} onClick={() => setExpandedId(isOpen ? null : r.id)}>
                          <td>
                            <div className="cbom-asset-cell">
                              <strong className="ov-cell-strong">{r.asset_id}</strong>
                              <div className="cbom-asset-meta">
                                {r.isRange && <span className="cbom-app-tag">Subnet</span>}
                                {r.app && <span className="cbom-app-tag">{r.app}</span>}
                                {!r.observed && <span className="rr-override-tag">No longer seen</span>}
                              </div>
                            </div>
                          </td>
                          <td>
                            <div className="cbom-asset-cell" style={{ maxWidth: 360, whiteSpace: 'normal' }}>
                              <strong className="ov-cell-strong">{r.label}</strong>
                              {(r.detail || r.where.length > 0) && (
                                <small className="cbom-algo-sub">
                                  {[r.detail, r.where.length ? `on ${r.where.join(', ')}` : ''].filter(Boolean).join(' · ')}
                                </small>
                              )}
                            </div>
                          </td>
                          <td>
                            <span className={`ov-chan-chip ${r.type === 'Quantum' ? 'quantum' : 'classical'}`}>{r.type}</span>
                          </td>
                          <td>
                            <span className={sevBadge(r.sev)}>{r.sev}</span>
                            {r.override && <div><span className="rr-override-tag">Override</span></div>}
                          </td>
                          {scanFilter === 'ALL' && <td><ScanLinks ids={r.scanIds} /></td>}
                          <td><span className={`rr-state-pill state-${r.stateClass}`}>{STATE_LABEL[r.stateClass]}</span></td>
                          <td onClick={(e) => e.stopPropagation()}>
                            <div className="cbom-actions">
                              {r.stateClass === 'open' && (
                                <button type="button" className="cbom-act-btn" onClick={() => setState(r, 'In Progress')}>In Progress</button>
                              )}
                              {r.stateClass !== 'resolved' ? (
                                <button type="button" className="cbom-act-btn primary" onClick={() => setState(r, 'Resolved')}>Resolve</button>
                              ) : (
                                <button type="button" className="cbom-act-btn" onClick={() => setState(r, 'Open')}>Reopen</button>
                              )}
                            </div>
                          </td>
                        </tr>

                        {isOpen && (
                          <tr className="cbom-detail-tr">
                            <td colSpan={scanFilter === 'ALL' ? 7 : 6}>
                              <div className="cbom-detail-box">
                                <div className="cbom-detail-grid">
                                  <div className="cbom-detail-card">
                                    <h4>Why it matters &amp; fix</h4>
                                    <dl className="cbom-dl">
                                      {r.why && <div><dt>Why</dt><dd>{r.why}</dd></div>}
                                      {r.fix && <div><dt>Fix</dt><dd>{r.fix}</dd></div>}
                                      {r.sources.length > 0 && (
                                        <div><dt>Reference</dt><dd>{r.sources.map((s) => `${s.authority} ${s.document}`).join('; ')}</dd></div>
                                      )}
                                    </dl>
                                  </div>
                                  <div className="cbom-detail-card">
                                    <h4>Tracking</h4>
                                    <dl className="cbom-dl">
                                      <div><dt>First seen</dt><dd>{String(r.firstSeen || '—').replace('T', ' ').slice(0, 16)}</dd></div>
                                      <div><dt>Last seen</dt><dd>{String(r.lastSeen || '—').replace('T', ' ').slice(0, 16)}</dd></div>
                                      {r.treatment && (
                                        <div><dt>Updated</dt><dd>{`${r.treatment.actor || 'System'} · ${String(r.treatment.updated_at || '').replace('T', ' ').slice(0, 16)}`}</dd></div>
                                      )}
                                      {r.treatment?.notes && <div><dt>Notes</dt><dd>{r.treatment.notes}</dd></div>}
                                      {r.override && <div><dt>Override</dt><dd>{r.override.justification} (until {r.override.expires_at})</dd></div>}
                                      <div><dt>Rules</dt><dd><code>{r.rules.join(', ')}</code></dd></div>
                                    </dl>
                                  </div>
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <TablePagination
              page={paged.page}
              totalPages={paged.totalPages}
              total={paged.total}
              pageSize={paged.pageSize}
              onPageChange={paged.setPage}
              onPageSizeChange={paged.setPageSize}
            />
          </>
        )}
      </section>
    </div>
  );
}
