import React, { useMemo, useState } from 'react';
import { sevBadge } from '../utils/uiHelpers.js';
import TablePagination, { usePagination } from '../components/TablePagination.jsx';

function inferChannel(r) {
  const ch = String(r.payload?.channel || r.channel || '').trim();
  if (ch) return ch;
  const hay = `${r.rule_id || ''} ${r.component || ''} ${r.payload?.title || ''}`.toLowerCase();
  if (hay.includes('quantum') || hay.includes('pqc') || hay.includes('hndl') || hay.includes('ml-kem') || hay.includes('kyber')) {
    return 'Quantum';
  }
  return 'Classical';
}

function stateTone(state) {
  const s = String(state || 'Open').toLowerCase();
  if (s.includes('resolv') || s.includes('mitigat') || s.includes('closed')) return 'resolved';
  if (s.includes('progress') || s.includes('remediat')) return 'progress';
  return 'open';
}

export default function RiskRegisterPage({ risks = [], updateTreatment }) {
  const [sevFilter, setSevFilter] = useState('ALL');
  const [channelFilter, setChannelFilter] = useState('ALL');
  const [stateFilter, setStateFilter] = useState('ALL');
  const [search, setSearch] = useState('');
  const [expandedId, setExpandedId] = useState(null);

  const enriched = useMemo(
    () =>
      (risks || []).map((r) => {
        const channel = inferChannel(r);
        const eff = r.effective_severity || r.automated_severity || 'Unknown';
        const auto = r.automated_severity || 'Unknown';
        const state = r.state || 'Open';
        return {
          ...r,
          channel,
          isQuantum: channel.toLowerCase().includes('quantum'),
          effSev: eff,
          autoSev: auto,
          stateLabel: state,
          stateClass: stateTone(state),
          title: r.payload?.title || r.payload?.summary || r.component || r.rule_id,
          description: r.payload?.description || r.payload?.message || '',
          remediation: r.payload?.remediation || r.payload?.recommendation || '',
        };
      }),
    [risks]
  );

  const kpis = useMemo(() => {
    const total = enriched.length;
    const critical = enriched.filter((r) => r.effSev.toLowerCase() === 'critical').length;
    const high = enriched.filter((r) => r.effSev.toLowerCase() === 'high').length;
    const quantum = enriched.filter((r) => r.isQuantum).length;
    const resolved = enriched.filter((r) => r.stateClass === 'resolved').length;
    const inProgress = enriched.filter((r) => r.stateClass === 'progress').length;
    const open = total - resolved - inProgress;
    return { total, critical, high, quantum, resolved, inProgress, open };
  }, [enriched]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return enriched.filter((r) => {
      if (sevFilter !== 'ALL' && r.effSev.toLowerCase() !== sevFilter.toLowerCase()) return false;
      if (channelFilter === 'QUANTUM' && !r.isQuantum) return false;
      if (channelFilter === 'CLASSICAL' && r.isQuantum) return false;
      if (stateFilter !== 'ALL' && r.stateClass !== stateFilter) return false;
      if (q) {
        const hay = [
          r.asset_id, r.rule_id, r.component, r.title, r.description,
          r.channel, r.effSev, r.autoSev, r.stateLabel,
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [enriched, sevFilter, channelFilter, stateFilter, search]);

  const paged = usePagination(filtered, 10);

  const exportCsv = () => {
    const header = ['ID', 'Asset', 'Rule', 'Component', 'Channel', 'Automated Severity', 'Effective Severity', 'State', 'First Seen', 'Last Seen'];
    const lines = [
      header.join(','),
      ...filtered.map((r) =>
        [r.id, r.asset_id, r.rule_id, r.component, r.channel, r.autoSev, r.effSev, r.stateLabel, r.first_seen || '', r.last_seen || '']
          .map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'zeno-quantum-risk-register.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="eng-shell">
      {/* Executive Hero Banner */}
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 DIAGNOSE · QUANTUM &amp; CRYPTOGRAPHIC RISK REGISTER
            </span>
            <h2>Quantum Risk Register &amp; Treatment</h2>

          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{kpis.total} Total Risks</span>
              <span className="diw-hero-pill cbom-pill-warn">{kpis.open} Open</span>
              <span className="diw-hero-pill">{kpis.inProgress} In Progress</span>
              <span className="diw-hero-pill diw-hero-pill-live">{kpis.resolved} Resolved</span>
            </div>
            <div className="ov-hero-btns">
              <button type="button" className="diw-hero-cta" onClick={exportCsv}>
                Export Register CSV
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <section className="ov-kpi-grid" aria-label="Risk register metrics">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Total Findings</span>
            <span className="ov-kpi-tag">Register</span>
          </div>
          <strong className="ov-kpi-val">{kpis.total}</strong>
          <small className="ov-kpi-sub">Active &amp; tracked risk records</small>
        </div>

        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Critical</span>
            <span className="ov-kpi-tag">P0</span>
          </div>
          <strong className="ov-kpi-val">{kpis.critical}</strong>
          <small className="ov-kpi-sub">Immediate remediation priority</small>
        </div>

        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">High</span>
            <span className="ov-kpi-tag">P1</span>
          </div>
          <strong className="ov-kpi-val">{kpis.high}</strong>
          <small className="ov-kpi-sub">Elevated cryptographic risk</small>
        </div>

        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Quantum / HNDL</span>
            <span className="ov-kpi-tag">PQC</span>
          </div>
          <strong className="ov-kpi-val">{kpis.quantum}</strong>
          <small className="ov-kpi-sub">Post-quantum migration risks</small>
        </div>

        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Resolved</span>
            <span className="ov-kpi-tag">Treatment</span>
          </div>
          <strong className="ov-kpi-val">{kpis.resolved}</strong>
          <small className="ov-kpi-sub">{kpis.inProgress} currently in progress</small>
        </div>
      </section>

      {/* Filters & Search */}
      <section className="cbom-filter-panel">
        <div className="cbom-cat-tabs" role="tablist" aria-label="Filter by effective severity">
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
            placeholder="Search asset, rule ID, component, channel, or description..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select value={channelFilter} onChange={(e) => setChannelFilter(e.target.value)} aria-label="Filter by channel">
            <option value="ALL">All Channels</option>
            <option value="QUANTUM">Quantum / PQC</option>
            <option value="CLASSICAL">Classical TLS</option>
          </select>
          <select value={stateFilter} onChange={(e) => setStateFilter(e.target.value)} aria-label="Filter by state">
            <option value="ALL">All States</option>
            <option value="open">Open</option>
            <option value="progress">In Progress</option>
            <option value="resolved">Resolved</option>
          </select>
        </div>
      </section>

      {/* Main Risk Register Table */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Active Risk Findings &amp; Remediation Controls</h3>
            <p>Click any risk row to inspect evidence details, remediation guidance, and treatment history.</p>
          </div>
          <span className="eng-count-pill">{filtered.length} of {enriched.length} shown</span>
        </div>

        {filtered.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No risk findings match your current filters</strong>
            <p>Clear filters or run a discovery scan to populate the Quantum Risk Register.</p>
          </div>
        ) : (
          <>
          <div className="table cbom-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Asset &amp; Rule</th>
                  <th>Component &amp; Channel</th>
                  <th>Automated</th>
                  <th>Effective</th>
                  <th>State</th>
                  <th>Treatment</th>
                </tr>
              </thead>
              <tbody>
                {paged.pageItems.map((r) => {
                  const isOpen = expandedId === r.id;
                  return (
                    <React.Fragment key={r.id}>
                      <tr
                        className={`cbom-row ${isOpen ? 'is-open' : ''}`}
                        onClick={() => setExpandedId(isOpen ? null : r.id)}
                      >
                        <td>
                          <div className="cbom-asset-cell">
                            <strong className="ov-cell-strong">{r.asset_id}</strong>
                            <div className="cbom-asset-meta">
                              <code className="hist-id-chip">{r.rule_id}</code>
                              {r.severity_override && (
                                <span className="rr-override-tag">Override Active</span>
                              )}
                            </div>
                          </div>
                        </td>
                        <td>
                          <div className="cbom-asset-cell">
                            <span className="ov-cell-muted">{r.component}</span>
                            <div>
                              <span className={`ov-chan-chip ${r.isQuantum ? 'quantum' : 'classical'}`}>
                                {r.channel}
                              </span>
                            </div>
                          </div>
                        </td>
                        <td><span className={sevBadge(r.autoSev)}>{r.autoSev}</span></td>
                        <td><span className={sevBadge(r.effSev)}>{r.effSev}</span></td>
                        <td>
                          <span className={`rr-state-pill state-${r.stateClass}`}>
                            {r.stateLabel}
                          </span>
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <div className="cbom-actions">
                            {r.stateClass !== 'progress' && (
                              <button
                                type="button"
                                className="cbom-act-btn"
                                onClick={() => updateTreatment(r.id, 'In Progress')}
                              >
                                In Progress
                              </button>
                            )}
                            {r.stateClass !== 'resolved' ? (
                              <button
                                type="button"
                                className="cbom-act-btn primary"
                                onClick={() => updateTreatment(r.id, 'Resolved')}
                              >
                                Resolve
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="cbom-act-btn"
                                onClick={() => updateTreatment(r.id, 'Open')}
                              >
                                Reopen
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>

                      {isOpen && (
                        <tr className="cbom-detail-tr">
                          <td colSpan={6}>
                            <div className="cbom-detail-box">
                              <div className="cbom-detail-grid">
                                <div className="cbom-detail-card">
                                  <h4>Finding Evidence &amp; Guidance</h4>
                                  <dl className="cbom-dl">
                                    <div><dt>Risk ID</dt><dd><code>{r.id}</code></dd></div>
                                    <div><dt>Title</dt><dd>{r.title}</dd></div>
                                    {r.description && <div><dt>Details</dt><dd>{r.description}</dd></div>}
                                    {r.remediation && <div><dt>Remediation</dt><dd>{r.remediation}</dd></div>}
                                    <div><dt>First Observed</dt><dd>{r.first_seen || '—'}</dd></div>
                                    <div><dt>Last Observed</dt><dd>{r.last_seen || '—'}</dd></div>
                                  </dl>
                                </div>

                                <div className="cbom-detail-card">
                                  <h4>Treatment &amp; Override Audit</h4>
                                  <dl className="cbom-dl">
                                    <div><dt>Current State</dt><dd>{r.stateLabel}</dd></div>
                                    <div><dt>Updated By</dt><dd>{r.treatment?.actor || 'System'}</dd></div>
                                    <div><dt>Last Updated</dt><dd>{r.treatment?.updated_at || '—'}</dd></div>
                                    {r.treatment?.owner && <div><dt>Owner</dt><dd>{r.treatment.owner}</dd></div>}
                                    {r.treatment?.notes && <div><dt>Notes</dt><dd>{r.treatment.notes}</dd></div>}
                                    {r.severity_override && (
                                      <>
                                        <div><dt>Override Justification</dt><dd>{r.severity_override.justification}</dd></div>
                                        <div><dt>Override Expires</dt><dd>{r.severity_override.expires_at}</dd></div>
                                      </>
                                    )}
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
