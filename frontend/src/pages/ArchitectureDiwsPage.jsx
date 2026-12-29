import React, { useMemo, useState } from 'react';
import { sevBadge } from '../utils/uiHelpers.js';
import EngagementSteps from '../components/EngagementSteps.jsx';
import { POSTURE, fmtDate } from '../utils/scopeView.js';
import { EVIDENCE, SCOPE_STATE, buildArchitectureView } from '../utils/architectureView.js';
import { scanStatusLabel } from '../utils/scanStatus.js';
import { buildArchitectureDiagram } from '../utils/architectureDiagram.js';
import ArchitectureDiagram from '../components/ArchitectureDiagram.jsx';

// Which right-hand view is open: the architecture diagram or the map with the flows table.
const MODE_KEY = 'arx_view_mode';
const readMode = () => { try { return sessionStorage.getItem(MODE_KEY) === 'map' ? 'map' : 'diagram'; } catch { return 'diagram'; } };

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

const plural = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

// One line on why the map shows what it shows. Null when the latest scan is the only source.
function evidenceSummary(view) {
  const { state, latestScan, latestDone, hosts, evidenceCounts: ev, scope } = view;
  const id = latestScan?.id;
  const when = fmtDate(latestScan?.created_at);
  const fromOthers = ev.other > 0
    ? `${plural(ev.other, 'host')} in this scope's targets ${ev.other === 1 ? 'was' : 'were'} last scanned by another scope's scan; their evidence is from that scan.`
    : '';
  if (state === 'running') {
    return { tone: 'info', text: `Scan ${id} is ${scanStatusLabel(latestScan.status).toLowerCase()}. ${hosts.length ? 'The map shows earlier evidence until it finishes.' : 'Services appear when it finishes.'}` };
  }
  if (state === 'failed' || state === 'stopped') {
    const msg = String(latestScan.message || '').trim();
    const why = msg ? `: ${msg}${/[.!?]$/.test(msg) ? '' : '.'}` : '.';
    const word = state === 'failed' ? 'failed' : 'was stopped';
    return { tone: 'bad', text: `The latest scan ${id} ${word} on ${when}${why} ${hosts.length ? 'Hosts below come from earlier evidence.' : 'No earlier evidence for this scope.'}` };
  }
  if (state === 'empty') {
    return { tone: 'warn', text: `Scan ${id} completed on ${when} and found no hosts with open services in these targets.` };
  }
  if (state === 'unknown') {
    const started = scope.last_started_at ? ` was started on ${fmtDate(scope.last_started_at)}, but its scan` : "'s scans";
    const evid = ev.unlisted ? ` ${plural(ev.unlisted, 'host')} below come${ev.unlisted === 1 ? 's' : ''} from that scan.` : '';
    return { tone: 'warn', text: `This scope${started} is not among the newest scans loaded.${evid}`, history: true };
  }
  if (state === 'none') {
    return ev.other ? { tone: 'info', text: `Not scanned yet. ${fromOthers}` } : null;
  }
  const notes = [];
  if (latestDone && latestDone.id !== id) notes.push(`Hosts come from ${latestDone.id}, the latest finished scan.`);
  if (ev.earlier) notes.push(`${plural(ev.earlier, 'host')} ${ev.earlier === 1 ? 'was' : 'were'} not found again by ${latestDone?.id || 'the latest scan'}; shown from an earlier scan.`);
  if (fromOthers) notes.push(fromOthers);
  if (ev.unlisted) notes.push(`${plural(ev.unlisted, 'host')} come${ev.unlisted === 1 ? 's' : ''} from a scan of this scope that is not loaded.`);
  return notes.length ? { tone: 'info', text: notes.join(' '), history: ev.unlisted > 0 && view.scansTruncated } : null;
}

function emptyServicesText(view) {
  const { state, latestScan } = view;
  if (state === 'running') return `Scan ${latestScan.id} is running. Services appear when it finishes.`;
  if (state === 'failed' || state === 'stopped') return `The latest scan ${state === 'failed' ? 'failed' : 'was stopped'}. Run it again to discover services.`;
  if (state === 'empty') return 'The scan found no hosts with open services.';
  if (state === 'unknown') return 'This scope\'s scan is not loaded. Open Scan History to load older scans.';
  return 'Run the scan to discover services behind these targets.';
}

export default function ArchitectureDiwsPage({
  savedScopes,
  assets,
  scans,
  hasOlderScans = false,
  scopesLoad = 'ok',
  activeScopeId,
  setActiveScopeId,
  inspectScan,
  navigate,
}) {
  const [filter, setFilter] = useState('all');
  const [query, setQuery] = useState('');
  const [mode, setModeState] = useState(readMode);
  const setMode = (m) => { setModeState(m); try { sessionStorage.setItem(MODE_KEY, m); } catch { /* private mode */ } };

  const views = useMemo(
    () => (savedScopes || []).map((s) => buildArchitectureView(s, scans, assets, { scansTruncated: hasOlderScans })),
    [savedScopes, scans, assets, hasOlderScans],
  );
  const view = views.find((v) => v.scope.id === activeScopeId) || views[0] || null;
  const diagram = useMemo(() => (view ? buildArchitectureDiagram(view, assets) : null), [view, assets]);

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
    const loading = scopesLoad === 'loading';
    const failed = scopesLoad === 'error';
    return (
      <div className="esx esx-define arx-page">
        {bar}
        <div className="esx-card arx-empty-page" role={failed ? 'alert' : 'status'}>
          {loading ? (
            <p>Loading scopes…</p>
          ) : failed ? (
            <>
              <h3>Scopes could not be loaded</h3>
              <p>The server did not return the saved scopes. Reload the page to try again.</p>
            </>
          ) : (
            <>
              <h3>No scopes yet</h3>
              <p>Create a scope in Engagement &amp; Scope. Its architecture appears here, and fills in after the scan.</p>
              <button type="button" className="esx-btn-primary" onClick={() => navigate('new', 'define-scope')}>Go to Engagement &amp; Scope →</button>
            </>
          )}
        </div>
      </div>
    );
  }

  const { scope, zones, hosts, types, counts, latestScan, state, evidenceCounts } = view;
  const q = query.trim().toLowerCase();
  const rows = hosts.filter((h) => {
    if (filter !== 'all' && h.posture !== filter) return false;
    if (!q) return true;
    return [h.host, h.name, h.type, h.ports.join(','), h.protocols.join(','), h.groups.join(',')]
      .some((v) => String(v).toLowerCase().includes(q));
  });
  const summary = evidenceSummary(view);
  const usedEvidence = Object.keys(EVIDENCE).filter((k) => evidenceCounts[k] > 0);

  return (
    <div className="esx esx-define arx-page">
      {bar}

      <div className="arx-grid">
        {/* All scopes */}
        <section className="esx-card" aria-labelledby="arx-scopes-title">
          <div className="esx-head">
            <h3 id="arx-scopes-title">Scopes</h3>
            <span className="esx-num">{views.length}</span>
            <button type="button" className="arx-link esx-head-action" onClick={() => navigate('new', 'define-scope')}>+ New</button>
          </div>
          <ul className="arx-scopes">
            {views.map((v) => {
              const total = v.hosts.length;
              const st = SCOPE_STATE[v.state];
              const ev = v.evidenceCounts;
              return (
                <li key={v.scope.id}>
                  <button
                    type="button"
                    className={`arx-scope ${v.scope.id === scope.id ? 'is-on' : ''}`}
                    aria-current={v.scope.id === scope.id ? 'true' : undefined}
                    onClick={() => setActiveScopeId(v.scope.id)}
                  >
                    <div className="arx-scope-top">
                      <strong>{v.scope.application_name}</strong>
                      <span className={st.cls}>{st.label}</span>
                    </div>
                    <div className="arx-scope-meta">
                      {v.scope.environment} · {v.scope.deployment_model} · {plural(v.items.length, 'target')}
                    </div>
                    <PostureBar counts={v.counts} total={total} />
                    <div className="arx-scope-nums">
                      {total > 0 ? (
                        <>
                          <span>{plural(total, 'host')}</span>
                          <span className="arx-c-pqc">{v.counts.pqc} PQC</span>
                          <span className="arx-c-classical">{v.counts.classical} classical</span>
                          <span className="arx-c-notls">{v.counts.notls} no TLS</span>
                          {total - ev.latest > 0 && <span className="arx-c-ev">{total - ev.latest} not from latest scan</span>}
                        </>
                      ) : (
                        <span>
                          {v.state === 'none' ? 'Run a scan to see services'
                            : v.state === 'empty' ? 'Scan found no open services'
                              : v.state === 'running' ? 'Results when the scan finishes'
                                : v.state === 'unknown' ? 'Scan is older than the loaded list'
                                  : 'No evidence yet'}
                        </span>
                      )}
                    </div>
                  </button>
                </li>
              );
            })}
          </ul>
        </section>

        <div className="arx-right">
          <div className="arx-viewswitch" role="group" aria-label="Architecture view">
            {[['diagram', 'Diagram'], ['map', 'Map & flows']].map(([id, label]) => (
              <button key={id} type="button" className={`esx-chip ${mode === id ? 'is-on' : ''}`} aria-pressed={mode === id} onClick={() => setMode(id)}>{label}</button>
            ))}
          </div>

          {mode === 'diagram' ? (
          <section className="esx-card arx-diagram-card" aria-labelledby="arx-dg-title">
            <div className="esx-head arx-map-head">
              <h3 id="arx-dg-title">{scope.application_name}: discovered architecture</h3>
              <span className={sevBadge(view.criticality)}>{view.criticality}</span>
              <span className="arx-chip">Data: {view.classification}</span>
              <span className="arx-head-note">
                {latestScan ? (
                  <>
                    Latest scan <button type="button" className="arx-link" onClick={() => inspectScan(latestScan.id)}>{latestScan.id}</button>
                    {' · '}<span className={SCOPE_STATE[state].cls}>{scanStatusLabel(latestScan.status)}</span>
                  </>
                ) : state === 'unknown' ? 'Scan not in the loaded list' : 'Not scanned yet'}
              </span>
            </div>
            {summary && (
              <div className={`arx-status arx-status-${summary.tone}`} role="status">
                <span>{summary.text}</span>
                {summary.history && (
                  <button type="button" className="arx-link" onClick={() => navigate('history', 'disc-history')}>Open Scan History →</button>
                )}
              </div>
            )}
            <div className="arx-diagram-scroll" tabIndex={0} role="region" aria-labelledby="arx-dg-title">
              <ArchitectureDiagram
                model={diagram}
                appName={scope.application_name}
                environment={scope.environment}
                deployment={scope.deployment_model}
                onInspect={inspectScan}
                onType={(t) => { setFilter('all'); setQuery(t); setMode('map'); }}
              />
            </div>
            <div className="arx-legend">
              <span className="arx-legend-title">Key exchange</span>
              {Object.entries(POSTURE).map(([k, p]) => (
                <span key={k}><i className={p.cls} />{p.label}</span>
              ))}
              <span className="arx-legend-title">Port</span>
              <span><i className="adg-s-tls" />TLS</span>
              <span><i className="adg-s-ssh" />SSH</span>
              <span><i className="adg-s-redir" />HTTP → HTTPS</span>
              <span><i className="adg-s-http" />Plain HTTP</span>
              <span><i className="adg-s-failed" />Handshake failed</span>
              <span><i className="adg-s-open" />Not identified</span>
            </div>
          </section>
          ) : (
          <>
          {/* Architecture diagram of the selected scope */}
          <section className="esx-card arx-map-card" aria-labelledby="arx-map-title">
            <div className="esx-head arx-map-head">
              <h3 id="arx-map-title">{scope.application_name}</h3>
              <span className={sevBadge(view.criticality)}>{view.criticality}</span>
              <span className="arx-chip">Data: {view.classification}</span>
              <span className="arx-chip">Data lifetime: {view.lifetime}</span>
              <span className="arx-head-note">
                {latestScan ? (
                  <>
                    Latest scan <button type="button" className="arx-link" onClick={() => inspectScan(latestScan.id)}>{latestScan.id}</button>
                    {' · '}<span className={SCOPE_STATE[state].cls}>{scanStatusLabel(latestScan.status)}</span>
                    {' · '}{fmtDate(latestScan.created_at)}
                  </>
                ) : state === 'unknown' ? 'Scan not in the loaded list' : 'Not scanned yet'}
              </span>
            </div>

            {summary && (
              <div className={`arx-status arx-status-${summary.tone}`} role="status">
                <span>{summary.text}</span>
                {summary.history && (
                  <button type="button" className="arx-link" onClick={() => navigate('history', 'disc-history')}>Open Scan History →</button>
                )}
              </div>
            )}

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
                            {t.scan
                              ? `${scanStatusLabel(t.scan.status)} · ${t.scan.id}`
                              : state === 'unknown' ? 'Scan not loaded' : 'Not scanned'}
                          </span>
                        </div>
                      ))}
                    </div>
                  ))}
                </div>
              </div>

              <div className="arx-arrow" aria-hidden="true" />

              <div className="arx-col arx-col-wide">
                <span className="arx-col-title">Discovered services ({plural(hosts.length, 'host')})</span>
                <div className="arx-col-body">
                  {types.length === 0 ? (
                    <div className="arx-node arx-node-empty">{emptyServicesText(view)}</div>
                  ) : (
                    types.map((g) => (
                      <button
                        type="button"
                        key={g.type}
                        className={`arx-type ${q === g.type.toLowerCase() ? 'is-on' : ''}`}
                        aria-pressed={q === g.type.toLowerCase()}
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
              <span className="arx-legend-title">Key exchange</span>
              {Object.entries(POSTURE).map(([k, p]) => (
                <span key={k}><i className={p.cls} />{p.label}</span>
              ))}
              {usedEvidence.length > 0 && (
                <>
                  <span className="arx-legend-title">Evidence</span>
                  {usedEvidence.map((k) => (
                    <span key={k} title={EVIDENCE[k].label}><i className={`arx-ev-dot ${EVIDENCE[k].cls}`} />{EVIDENCE[k].short}</span>
                  ))}
                </>
              )}
              <span className="arx-legend-note">Colour = key exchange the host accepted in the scan named in its Evidence column.</span>
            </div>
          </section>

          {/* Data-in-transit flows */}
          <section className="esx-card arx-flows-card" aria-labelledby="arx-flows-title">
            <div className="esx-head">
              <h3 id="arx-flows-title">Data-in-transit flows</h3>
              <span className="esx-num">{rows.length} of {hosts.length}</span>
              <div className="arx-tools esx-head-action">
                <label className="arx-sr" htmlFor="arx-search">Search flows</label>
                <input
                  id="arx-search"
                  type="search"
                  className="arx-search"
                  placeholder="Search host, type, port…"
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                />
                <div className="arx-chips" role="group" aria-label="Filter by key exchange">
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
                      aria-pressed={filter === f.id}
                      onClick={() => setFilter(f.id)}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
              </div>
            </div>
            <div className="arx-table" tabIndex={0} role="region" aria-labelledby="arx-flows-title">
              <table>
                <thead>
                  <tr>
                    <th scope="col">Flow</th>
                    <th scope="col">Host</th>
                    <th scope="col">Type</th>
                    <th scope="col">Ports</th>
                    <th scope="col">Protocols</th>
                    <th scope="col">Key exchange</th>
                    <th scope="col">Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.length === 0 ? (
                    <tr>
                      <td colSpan={7} className="arx-empty">
                        {hosts.length === 0 ? emptyServicesText(view) : 'No hosts match this filter.'}
                      </td>
                    </tr>
                  ) : (
                    rows.map((h) => {
                      const ev = EVIDENCE[h.evidence.kind];
                      const other = h.evidence.kind === 'other' && h.evidence.app ? ` (${h.evidence.app})` : '';
                      return (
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
                          <td className="arx-ev-cell">
                            <div className="arx-ev-top">
                              <span className={`arx-ev ${ev.cls}`} title={`${ev.label}${other}`}>{ev.short}</span>
                              <button
                                type="button"
                                className="arx-link"
                                aria-label={`Inspect scan ${h.scanId} for ${h.host}`}
                                onClick={() => inspectScan(h.scanId)}
                              >
                                Inspect
                              </button>
                            </div>
                            <small>{h.evidence.scanId}{other}{h.evidence.at ? ` · ${fmtDate(h.evidence.at)}` : ''}</small>
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>
          </section>
          </>
          )}
        </div>
      </div>
    </div>
  );
}
