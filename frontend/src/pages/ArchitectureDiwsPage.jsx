import React, { useMemo, useState } from 'react';
import { sevBadge } from '../utils/uiHelpers.js';
import EngagementSteps from '../components/EngagementSteps.jsx';
import { POSTURE, buildScopeView, fmtDate } from '../utils/scopeView.js';

function PostureBar({ counts, total }) {
  if (!total) return <div className="arx-bar arx-bar-empty" />;
  return (
    <div className="arx-bar" title={`${counts.pqc} PQC hybrid · ${counts.classical} classical · ${counts.notls} no TLS`}>
      {['pqc', 'classical', 'notls'].map((k) =>
        counts[k] > 0 ? <span key={k} className={POSTURE[k].cls} style={{ flex: counts[k] }} /> : null,
      )}
    </div>
  );
}

export default function ArchitectureDiwsPage({
  savedScopes,
  assets,
  scans,
  activeScopeId,
  setActiveScopeId,
  inspectScan,
  navigate,
}) {
  const [filter, setFilter] = useState('all');
  const [query, setQuery] = useState('');

  const views = useMemo(
    () => (savedScopes || []).map((s) => buildScopeView(s, scans, assets)),
    [savedScopes, scans, assets],
  );
  const view = views.find((v) => v.scope.id === activeScopeId) || views[0] || null;

  const bar = (
    <div className="esx-bar">
      <EngagementSteps active={2} navigate={navigate} />
      <div className="esx-bar-right">
        <span className="esx-summary">Next stage: 02 Discover</span>
        <button type="button" className="esx-btn-primary" onClick={() => navigate('start', 'disc-run')}>Run scan →</button>
      </div>
    </div>
  );

  if (!view) {
    return (
      <div className="esx">
        {bar}
        <div className="esx-card arx-empty-page">
          <h3>No scopes yet</h3>
          <p>Create a scope in Engagement &amp; Scope. Its architecture appears here, and fills in after the scan.</p>
          <button type="button" className="esx-btn-primary" onClick={() => navigate('new', 'define-scope')}>Go to Engagement &amp; Scope →</button>
        </div>
      </div>
    );
  }

  const { scope, zones, hosts, types, counts, latestScan } = view;
  const q = query.trim().toLowerCase();
  const rows = hosts.filter((h) => {
    if (filter !== 'all' && h.posture !== filter) return false;
    if (!q) return true;
    return [h.host, h.name, h.type, h.ports.join(','), h.protocols.join(','), h.groups.join(',')]
      .some((v) => String(v).toLowerCase().includes(q));
  });

  return (
    <div className="esx">
      {bar}

      <div className="arx-grid">
        {/* All scopes */}
        <section className="esx-card">
          <div className="esx-head">
            <h3>Scopes</h3>
            <span className="esx-num">{views.length}</span>
            <button type="button" className="arx-link esx-head-action" onClick={() => navigate('new', 'define-scope')}>+ New</button>
          </div>
          <ul className="arx-scopes">
            {views.map((v) => {
              const total = v.hosts.length;
              const scanned = Boolean(v.latestScan);
              return (
                <li key={v.scope.id}>
                  <button
                    type="button"
                    className={`arx-scope ${v.scope.id === scope.id ? 'is-on' : ''}`}
                    onClick={() => setActiveScopeId(v.scope.id)}
                  >
                    <div className="arx-scope-top">
                      <strong>{v.scope.application_name}</strong>
                      <span className={scanned ? 'arx-tag arx-tag-ok' : 'arx-tag'}>{scanned ? 'Scanned' : 'Not scanned'}</span>
                    </div>
                    <div className="arx-scope-meta">
                      {v.scope.environment} · {v.scope.deployment_model} · {v.items.length} target{v.items.length === 1 ? '' : 's'}
                    </div>
                    <PostureBar counts={v.counts} total={total} />
                    <div className="arx-scope-nums">
                      {scanned ? (
                        <>
                          <span>{total} host{total === 1 ? '' : 's'}</span>
                          <span className="arx-c-pqc">{v.counts.pqc} PQC</span>
                          <span className="arx-c-classical">{v.counts.classical} classical</span>
                          <span className="arx-c-notls">{v.counts.notls} no TLS</span>
                        </>
                      ) : (
                        <span>Run a scan to see services</span>
                      )}
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        </section>

        <div className="arx-right">
          {/* Architecture diagram of the selected scope */}
          <section className="esx-card arx-map-card">
            <div className="esx-head arx-map-head">
              <h3>{scope.application_name}</h3>
              <span className={sevBadge(view.criticality)}>{view.criticality}</span>
              <span className="arx-chip">Data: {view.classification}</span>
              <span className="arx-chip">Data lifetime: {view.lifetime}</span>
              <span className="arx-head-note">
                {latestScan
                  ? <>Last scan <button type="button" className="arx-link" onClick={() => inspectScan(latestScan.id)}>{latestScan.id}</button> · {fmtDate(latestScan.created_at)}</>
                  : 'Not scanned yet'}
              </span>
            </div>

            <div className="arx-map">
              <div className="arx-col">
                <span className="arx-col-title">Application</span>
                <div className="arx-node arx-node-app">
                  <strong>{scope.application_name}</strong>
                  <span>{scope.environment}</span>
                  <span>{scope.deployment_model}</span>
                </div>
              </div>

              <div className="arx-arrow" aria-hidden="true" />

              <div className="arx-col">
                <span className="arx-col-title">Hosting &amp; targets</span>
                <div className="arx-col-body">
                  {zones.map((z, i) => (
                    <div className="arx-zone" key={`${z.hosting}-${i}`}>
                      <div className="arx-zone-head">
                        <strong>{z.hosting}</strong>
                        {z.location && <span>{z.location}</span>}
                      </div>
                      {z.targets.map((t, j) => (
                        <div className="arx-node" key={`${t.address}-${j}`}>
                          <code>{t.address}</code>
                          <span>{t.type}{t.name && t.name !== t.address ? ` · ${t.name}` : ''}</span>
                          <span className={t.scan ? 'arx-c-ok' : 'arx-c-muted'}>
                            {t.scan ? t.scan.status : 'Not scanned'}
                          </span>
                        </div>
                      ))}
                    </div>
                  ))}
                </div>
              </div>

              <div className="arx-arrow" aria-hidden="true" />

              <div className="arx-col arx-col-wide">
                <span className="arx-col-title">Discovered services ({hosts.length} host{hosts.length === 1 ? '' : 's'})</span>
                <div className="arx-col-body">
                  {types.length === 0 ? (
                    <div className="arx-node arx-node-empty">
                      {latestScan ? 'The scan found no hosts with open services.' : 'Run the scan to discover services behind these targets.'}
                    </div>
                  ) : (
                    types.map((g) => (
                      <button
                        type="button"
                        key={g.type}
                        className={`arx-type ${q === g.type.toLowerCase() ? 'is-on' : ''}`}
                        onClick={() => { setFilter('all'); setQuery(q === g.type.toLowerCase() ? '' : g.type); }}
                        title="Show these hosts in the table below"
                      >
                        <div className="arx-type-top">
                          <strong>{g.type}</strong>
                          <span>{g.total}</span>
                        </div>
                        <PostureBar counts={g} total={g.total} />
                      </button>
                    ))
                  )}
                </div>
              </div>
            </div>

            <div className="arx-legend">
              {Object.entries(POSTURE).map(([k, p]) => (
                <span key={k}><i className={p.cls} />{p.label}</span>
              ))}
              <span className="arx-legend-note">Colour = key exchange the host accepted in its latest scan.</span>
            </div>
          </section>

          {/* Data-in-transit flows */}
          <section className="esx-card arx-flows-card">
            <div className="esx-head">
              <h3>Data-in-transit flows</h3>
              <span className="esx-num">{rows.length} of {hosts.length}</span>
              <div className="arx-tools esx-head-action">
                <input
                  type="search"
                  className="arx-search"
                  placeholder="Search host, type, port…"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
                {[
                  { id: 'all', label: 'All' },
                  { id: 'pqc', label: `PQC hybrid ${counts.pqc}` },
                  { id: 'classical', label: `Classical ${counts.classical}` },
                  { id: 'notls', label: `No TLS ${counts.notls}` },
                ].map((f) => (
                  <button
                    key={f.id}
                    type="button"
                    className={`esx-chip ${filter === f.id ? 'is-on' : ''}`}
                    onClick={() => setFilter(f.id)}
                  >
                    {f.label}
                  </button>
                ))}
              </div>
            </div>
            <div className="arx-table">
              <table>
                <thead>
                  <tr>
                    <th>Flow</th>
                    <th>Host</th>
                    <th>Type</th>
                    <th>Ports</th>
                    <th>Protocols</th>
                    <th>Key exchange</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {rows.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="arx-empty">
                        {hosts.length === 0
                          ? (latestScan ? 'No services found in the last scan.' : 'No flows yet. Run the scan for this scope.')
                          : 'No hosts match this filter.'}
                      </td>
                    </tr>
                  ) : (
                    rows.map((h) => (
                      <tr key={h.host}>
                        <td className="arx-flow">{scope.application_name} → {h.name || h.host}</td>
                        <td><code>{h.host}</code></td>
                        <td>{h.type}</td>
                        <td>{h.ports.join(', ') || '—'}</td>
                        <td>{h.protocols.join(', ') || '—'}</td>
                        <td>
                          <span className={`arx-pill ${POSTURE[h.posture].cls}`}>
                            {h.posture === 'pqc' ? h.groups[0] : POSTURE[h.posture].label}
                          </span>
                        </td>
                        <td>
                          <button type="button" className="arx-link" onClick={() => inspectScan(h.scanId)}>Inspect</button>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
