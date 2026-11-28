import React, { useEffect, useState } from 'react';
import { apiFetch, apiUrl, getAdminToken, setAdminToken } from './api.js';

const NAV_DISCOVERY = [
  { id: 'new', label: 'New Scan' },
  { id: 'history', label: 'Scan History' },
  { id: 'assets', label: 'Cryptographic Inventory' },
  { id: 'analytics', label: 'Scan Analytics' },
  { id: 'setup', label: 'Scanner Setup' },
  { id: 'logs', label: 'Audit Logs' },
];

const NAV_RISK = [
  { id: 'register', label: 'Risk Register' },
  { id: 'readiness', label: 'Quantum Readiness' },
  { id: 'treatment', label: 'Risk Treatment' },
];

const ALL_TABS = [{ id: 'overview', label: 'Overview', group: 'Dashboard' },
  ...NAV_DISCOVERY.map((t) => ({ ...t, group: 'Discovery' })),
  ...NAV_RISK.map((t) => ({ ...t, group: 'Risk Management' })),
];

function bandForCell(impact, likelihood) {
  const score = impact * likelihood;
  if (score >= 16) return 'critical';
  if (score >= 10) return 'high';
  if (score >= 5) return 'medium';
  return 'low';
}

const DEFAULT_HEATMAP = [5, 4, 3, 2, 1].map((impact) => ({
  impact,
  cells: [1, 2, 3, 4, 5].map((likelihood) => ({
    likelihood,
    count: 0,
    band: bandForCell(impact, likelihood),
  })),
}));

function sevBadge(sev = 'Unknown') {
  const s = sev.toLowerCase();
  if (s === 'critical') return 'badge critical';
  if (s === 'high') return 'badge high';
  if (s === 'medium') return 'badge medium';
  if (s === 'low') return 'badge low';
  return 'badge unknown';
}

export default function App() {
  const [tab, setTab] = useState('overview');
  const [assetFilter, setAssetFilter] = useState('');
  const [sevMode, setSevMode] = useState('effective');
  const [message, setMessage] = useState(null);
  const [showAccountDrawer, setShowAccountDrawer] = useState(false);
  const [adminTokenInput, setAdminTokenInput] = useState(getAdminToken());

  const [overview, setOverview] = useState(null);
  const [scans, setScans] = useState([]);
  const [selectedScan, setSelectedScan] = useState(null);
  const [assets, setAssets] = useState([]);
  const [risks, setRisks] = useState([]);
  const [workers, setWorkers] = useState([]);
  const [analytics, setAnalytics] = useState(null);
  const [audit, setAudit] = useState([]);

  const [scanForm, setScanForm] = useState({
    host: '',
    port: 443,
    timeout: 10,
    certificate: true,
    groups: true,
    signatures: true,
    authorized: false,
  });

  async function loadAll() {
    try {
      const qAsset = assetFilter ? `asset_id=${encodeURIComponent(assetFilter)}` : '';
      const ovQuery = [qAsset, `mode=${sevMode}`].filter(Boolean).join('&');
      const [ov, sc, as, rk, wk, an, au] = await Promise.all([
        apiFetch(`/api/risk/overview?${ovQuery}`).catch(() => null),
        apiFetch('/api/scans').catch(() => []),
        apiFetch('/api/assets').catch(() => []),
        apiFetch(`/api/risk/register${qAsset ? `?${qAsset}` : ''}`).catch(() => []),
        apiFetch('/api/workers').catch(() => []),
        apiFetch('/api/analytics/overview').catch(() => null),
        apiFetch('/api/audit').catch(() => []),
      ]);
      setOverview(ov);
      setScans(sc);
      setAssets(as);
      setRisks(rk);
      setWorkers(wk);
      setAnalytics(an);
      setAudit(au);
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  useEffect(() => {
    loadAll();
    const timer = setInterval(loadAll, 5000);
    return () => clearInterval(timer);
  }, [assetFilter, sevMode]);

  async function handleStartScan(e) {
    e.preventDefault();
    setMessage(null);
    try {
      const created = await apiFetch('/api/scans', {
        method: 'POST',
        body: JSON.stringify(scanForm),
      });
      setMessage({
        type: 'ok',
        text: `Scan ${created.id} queued for ${created.host}:${created.port}. Remote Python worker will pick it up.`,
      });
      setScanForm((f) => ({ ...f, host: '', authorized: false }));
      await loadAll();
      setTab('history');
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  async function inspectScan(id) {
    try {
      const detail = await apiFetch(`/api/scans/${id}`);
      setSelectedScan(detail);
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  async function updateTreatment(riskId, state) {
    try {
      await apiFetch('/api/risk/treatment', {
        method: 'POST',
        body: JSON.stringify({ risk_id: riskId, state }),
      });
      setMessage({ type: 'ok', text: `Updated risk ${riskId} state to ${state}.` });
      await loadAll();
    } catch (err) {
      setMessage({ type: 'error', text: err.message });
    }
  }

  const currentTab = ALL_TABS.find((t) => t.id === tab) || ALL_TABS[0];
  const maxExposure = Math.max(
    1,
    ...Object.values(overview?.exposure || {}).flatMap((v) => [v.classical || 0, v.quantum || 0])
  );

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand" onClick={() => setTab('overview')}>
          <b aria-hidden="true">S</b>
          <span>
            SSLScan
            <small>Cryptographic asset discovery</small>
          </span>
        </div>

        <nav aria-label="Dashboard">
          <button
            aria-current={tab === 'overview' ? 'page' : undefined}
            onClick={() => setTab('overview')}
          >
            Overview
          </button>
        </nav>

        <p className="nav-label">Discovery</p>
        <nav aria-label="Discovery">
          {NAV_DISCOVERY.map((item) => (
            <button
              key={item.id}
              aria-current={tab === item.id ? 'page' : undefined}
              onClick={() => setTab(item.id)}
            >
              {item.label}
            </button>
          ))}
        </nav>

        <p className="nav-label">Risk Management</p>
        <nav aria-label="Risk management">
          {NAV_RISK.map((item) => (
            <button
              key={item.id}
              aria-current={tab === item.id ? 'page' : undefined}
              onClick={() => setTab(item.id)}
            >
              {item.label}
            </button>
          ))}
        </nav>
      </aside>

      <main>
        <div className="top">
          <p className="eyebrow">{currentTab.group}</p>
          <div className="top-actions">
            <button onClick={() => setShowAccountDrawer(true)}>Risk settings</button>
            <button onClick={() => setShowAccountDrawer(true)}>Risk account</button>
          </div>
        </div>

        <header>
          <div>
            <h1>{currentTab.label}</h1>
            <p className="muted">
              {tab === 'overview'
                ? 'Scan activity, cryptographic exposure and priority actions.'
                : 'Managed by Node.js + MySQL API and Remote Python Workers.'}
            </p>
          </div>
          {tab === 'overview' && (
            <div className="inline">
              <button className="primary" onClick={() => setTab('new')}>New scan</button>
              <a className="button" href={apiUrl('/api/reports/export')}>Export report</a>
            </div>
          )}
        </header>

        {message && (
          <div id="message" className={message.type === 'error' ? 'error' : ''}>
            {message.text}
          </div>
        )}

        <section className="toolbar" aria-label="Assessment scope">
          <label htmlFor="asset-select">Asset</label>
          <select
            id="asset-select"
            value={assetFilter}
            onChange={(e) => setAssetFilter(e.target.value)}
          >
            <option value="">All assets</option>
            {assets.map((a) => (
              <option key={a.id} value={a.id}>{a.id}</option>
            ))}
          </select>
          <button onClick={loadAll}>Refresh</button>
          <span id="assessment-status">
            {overview?.assessed_assets
              ? `${overview.assessed_assets} asset(s) assessed · ${overview.scans?.total_scans || 0} total scan(s)`
              : 'No completed assessment · No assets scanned'}
          </span>
        </section>

        {tab === 'overview' && (
          <>
            <div className="cards">
              <div className="metric">
                <span>Assessed assets</span>
                <strong>{overview?.assessed_assets ?? 0}</strong>
              </div>
              <div className="metric">
                <span>Critical findings</span>
                <strong>{overview?.critical_findings ?? 0}</strong>
              </div>
              <div className="metric">
                <span>High findings</span>
                <strong>{overview?.high_findings ?? 0}</strong>
              </div>
              <div className="metric">
                <span>Quantum-vulnerable assets</span>
                <strong>{overview?.quantum_vulnerable_assets ?? 0}</strong>
              </div>
              <div className="metric">
                <span>Quantum readiness</span>
                <strong>{overview?.quantum_readiness ?? 'Unavailable'}</strong>
              </div>
            </div>

            <div className="toolbar" style={{ marginTop: 0 }}>
              <label htmlFor="sev-mode">Severity shown in counts</label>
              <select
                id="sev-mode"
                value={sevMode}
                onChange={(e) => setSevMode(e.target.value)}
              >
                <option value="effective">Effective severity</option>
                <option value="automated">Automated severity</option>
              </select>
              <span className="muted">
                {overview?.total_findings ?? 0} findings · {overview?.open_classical_findings ?? 0} open classical findings · {overview?.active_overrides ?? 0} active overrides
              </span>
            </div>

            <div className="grid">
              <section className="card">
                <h2>Risk heatmap</h2>
                <p className="muted">Open findings by calculated impact and residual likelihood.</p>
                <table className="heat">
                  <thead>
                    <tr>
                      <th>Impact</th>
                      <th>1</th>
                      <th>2</th>
                      <th>3</th>
                      <th>4</th>
                      <th>5</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(overview?.heatmap || DEFAULT_HEATMAP).map((row) => (
                      <tr key={row.impact}>
                        <th>{row.impact}</th>
                        {row.cells.map((cell) => (
                          <td key={cell.likelihood}>
                            <button
                              className={cell.band}
                              onClick={() => setTab('register')}
                              title={`Impact ${row.impact}, Likelihood ${cell.likelihood}: ${cell.count} finding(s)`}
                            >
                              {cell.count}
                            </button>
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
                <details style={{ marginTop: 8 }}>
                  <summary>Complete scoring matrix</summary>
                  <p className="muted">
                    Risk score = Impact × Residual Likelihood (1–4 Low, 5–9 Medium, 10–15 High, 16–25 Critical).
                  </p>
                </details>
              </section>

              <section className="card">
                <h2>Classical and quantum exposure</h2>
                <table className="exposure">
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Classical</th>
                      <th>Quantum</th>
                    </tr>
                  </thead>
                  <tbody>
                    {['Critical', 'High', 'Medium', 'Low', 'Unknown'].map((sev) => {
                      const row = overview?.exposure?.[sev] || { classical: 0, quantum: 0 };
                      return (
                        <tr key={sev}>
                          <td><span className={sevBadge(sev)}>{sev}</span></td>
                          <td className="classical">
                            <div className="bar-wrap">
                              <meter min={0} max={maxExposure} value={row.classical} />
                              <b>{row.classical}</b>
                            </div>
                          </td>
                          <td className="quantum">
                            <div className="bar-wrap">
                              <meter min={0} max={maxExposure} value={row.quantum} />
                              <b>{row.quantum}</b>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
                <details style={{ marginTop: 8 }}>
                  <summary>Severity totals</summary>
                  <p className="muted">
                    Total open findings: {overview?.total_findings ?? 0} ({overview?.open_classical_findings ?? 0} classical, {(overview?.total_findings ?? 0) - (overview?.open_classical_findings ?? 0)} quantum).
                  </p>
                </details>
              </section>
            </div>

            <section className="card">
              <h2>Priority findings</h2>
              {(overview?.priority_findings || []).length === 0 ? (
                <p className="muted">Successful scans populate this view.</p>
              ) : (
                <div className="table priority-table">
                  <table>
                    <thead>
                      <tr>
                        <th>Asset</th>
                        <th>Rule</th>
                        <th>Component</th>
                        <th>Channel</th>
                        <th>Severity</th>
                      </tr>
                    </thead>
                    <tbody>
                      {overview.priority_findings.map((f) => (
                        <tr key={f.id}>
                          <td>{f.asset_id}</td>
                          <td>{f.rule_id}</td>
                          <td>{f.component}</td>
                          <td>{f.channel}</td>
                          <td><span className={sevBadge(f.severity)}>{f.severity}</span></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>

            <section className="card">
              <h2>Supporting assessment information</h2>
              <details>
                <summary>Trends, HNDL and treatment progress</summary>
                <p className="muted">
                  Remote Python workers evaluate TLS handshakes via <code>risk_engine.py</code> and store time-series assessments in MySQL.
                </p>
              </details>
            </section>

            <section className="card">
              <div className="section-head">
                <h2>Recent scans</h2>
                <button className="button" onClick={() => setTab('history')}>View all</button>
              </div>
              <div className="table">
                <table>
                  <thead>
                    <tr>
                      <th>ID</th>
                      <th>Target</th>
                      <th>Status</th>
                      <th>Worker</th>
                      <th>Duration</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(overview?.recent_scans || []).map((s) => (
                      <tr key={s.id}>
                        <td><code>{s.id}</code></td>
                        <td>{s.host}:{s.port}</td>
                        <td>{s.status}</td>
                        <td>{s.worker_id || '-'}</td>
                        <td>{s.duration_seconds != null ? `${s.duration_seconds}s` : '-'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </>
        )}

        {tab === 'new' && (
          <section className="card">
            <form className="form" onSubmit={handleStartScan}>
              <label>
                Target host or URL
                <input
                  type="text"
                  required
                  placeholder="example.com or 127.0.0.1:8445"
                  value={scanForm.host}
                  onChange={(e) => setScanForm({ ...scanForm, host: e.target.value })}
                />
              </label>
              <label>
                Port
                <input
                  type="number"
                  min={1}
                  max={65535}
                  value={scanForm.port}
                  onChange={(e) => setScanForm({ ...scanForm, port: Number(e.target.value) })}
                />
              </label>
              <label>
                Timeout (seconds)
                <input
                  type="number"
                  min={2}
                  max={60}
                  value={scanForm.timeout}
                  onChange={(e) => setScanForm({ ...scanForm, timeout: Number(e.target.value) })}
                />
              </label>
              <label className="scan-check wide">
                <input
                  type="checkbox"
                  checked={scanForm.certificate}
                  onChange={(e) => setScanForm({ ...scanForm, certificate: e.target.checked })}
                />
                Include certificate chain metadata
              </label>
              <label className="scan-check wide">
                <input
                  type="checkbox"
                  checked={scanForm.groups}
                  onChange={(e) => setScanForm({ ...scanForm, groups: e.target.checked })}
                />
                Enumerate all key-exchange groups (PQC / hybrid)
              </label>
              <label className="scan-check wide">
                <input
                  type="checkbox"
                  checked={scanForm.signatures}
                  onChange={(e) => setScanForm({ ...scanForm, signatures: e.target.checked })}
                />
                Show signature algorithms
              </label>
              <label className="scan-check wide">
                <input
                  type="checkbox"
                  checked={scanForm.authorized}
                  onChange={(e) => setScanForm({ ...scanForm, authorized: e.target.checked })}
                />
                I confirm I am authorized to scan this target
              </label>
              <div className="wide">
                <button type="submit" className="primary">Start scan</button>
              </div>
            </form>
          </section>
        )}

        {tab === 'history' && (
          <section className="card">
            <div className="table">
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Target</th>
                    <th>Status</th>
                    <th>Worker</th>
                    <th>Duration</th>
                    <th>Message</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {scans.map((s) => (
                    <tr key={s.id}>
                      <td><code>{s.id}</code></td>
                      <td>{s.host}:{s.port}</td>
                      <td>{s.status}</td>
                      <td>{s.worker_id || '-'}</td>
                      <td>{s.duration_seconds != null ? `${s.duration_seconds}s` : '-'}</td>
                      <td>{s.message}</td>
                      <td><button onClick={() => inspectScan(s.id)}>Inspect</button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {selectedScan && (
              <div className="callout" style={{ marginTop: 14 }}>
                <div className="section-head">
                  <h3>Scan {selectedScan.id} ({selectedScan.host}:{selectedScan.port})</h3>
                  <button onClick={() => setSelectedScan(null)}>Close</button>
                </div>
                {selectedScan.result ? (
                  <>
                    <p><strong>Protocols:</strong> {selectedScan.result.protocols?.filter((p) => p.enabled).map((p) => `${p.type} ${p.version}`).join(', ') || 'None'}</p>
                    <p><strong>Hybrid / PQC groups:</strong> {selectedScan.result.hybrid_groups?.join(', ') || 'None'}</p>
                    <p><strong>Ciphers:</strong> {selectedScan.result.ciphers?.length ?? 0} · <strong>Certificates:</strong> {selectedScan.result.certificates?.length ?? 0}</p>
                  </>
                ) : (
                  <p className="muted">No parsed result available.</p>
                )}
              </div>
            )}
          </section>
        )}

        {tab === 'assets' && (
          <section className="card">
            <div className="table">
              <table>
                <thead>
                  <tr>
                    <th>Asset</th>
                    <th>Latest Scan</th>
                    <th>First Observed</th>
                    <th>Last Observed</th>
                  </tr>
                </thead>
                <tbody>
                  {assets.map((a) => (
                    <tr key={a.id}>
                      <td>{a.id}</td>
                      <td><code>{a.latest_scan_id || '-'}</code></td>
                      <td>{a.first_observed}</td>
                      <td>{a.last_observed}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === 'analytics' && (
          <section className="card">
            <h2>Protocol & PQC Adoption</h2>
            <p><strong>Total assets:</strong> {analytics?.total_assets ?? 0} · <strong>Hybrid/PQC ready:</strong> {analytics?.hybrid_ready_assets ?? 0}</p>
            <div className="table">
              <table>
                <thead>
                  <tr><th>Protocol</th><th>Enabled Assets</th></tr>
                </thead>
                <tbody>
                  {Object.entries(analytics?.protocol_counts || {}).map(([proto, count]) => (
                    <tr key={proto}><td>{proto}</td><td>{count}</td></tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === 'setup' && (
          <section className="card">
            <h2>Remote Python Workers</h2>
            <p className="muted">Run <code>python worker/worker.py --api-url http://&lt;NODE_IP&gt;:8000 --token &lt;WORKER_TOKEN&gt;</code> on remote scanner machines.</p>
            <div className="table">
              <table>
                <thead>
                  <tr>
                    <th>Worker ID</th>
                    <th>Hostname</th>
                    <th>Docker</th>
                    <th>SSLScan Version</th>
                    <th>Last Seen</th>
                  </tr>
                </thead>
                <tbody>
                  {workers.map((w) => (
                    <tr key={w.id}>
                      <td><code>{w.id}</code></td>
                      <td>{w.hostname}</td>
                      <td>{w.docker_available ? 'Available' : 'Unavailable'}</td>
                      <td>{w.scanner_version || '-'}</td>
                      <td>{w.last_seen}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === 'logs' && (
          <section className="card">
            <div className="table">
              <table>
                <thead>
                  <tr>
                    <th>Time</th>
                    <th>Actor</th>
                    <th>Action</th>
                    <th>Subject</th>
                    <th>Details</th>
                  </tr>
                </thead>
                <tbody>
                  {audit.map((a) => (
                    <tr key={a.id}>
                      <td>{a.created_at}</td>
                      <td>{a.actor}</td>
                      <td>{a.action}</td>
                      <td><code>{a.subject}</code></td>
                      <td>{a.details}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {(tab === 'register' || tab === 'treatment') && (
          <section className="card">
            <div className="table register-table">
              <table>
                <thead>
                  <tr>
                    <th>Asset</th>
                    <th>Rule</th>
                    <th>Component</th>
                    <th>Automated</th>
                    <th>Effective</th>
                    <th>State</th>
                    <th>Treatment</th>
                  </tr>
                </thead>
                <tbody>
                  {risks.map((r) => (
                    <tr key={r.id}>
                      <td>{r.asset_id}</td>
                      <td>{r.rule_id}</td>
                      <td>{r.component}</td>
                      <td><span className={sevBadge(r.automated_severity)}>{r.automated_severity}</span></td>
                      <td><span className={sevBadge(r.effective_severity)}>{r.effective_severity}</span></td>
                      <td>{r.state}</td>
                      <td className="inline">
                        <button onClick={() => updateTreatment(r.id, 'In Progress')}>In Progress</button>
                        <button onClick={() => updateTreatment(r.id, 'Resolved')}>Resolve</button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        {tab === 'readiness' && (
          <section className="card">
            <h2>Quantum Readiness</h2>
            <p><strong>Overall status:</strong> {overview?.quantum_readiness ?? 'Unavailable'}</p>
            <p className="muted">
              Assets negotiating hybrid/post-quantum key-exchange groups (e.g. ML-KEM / Kyber) are marked ready.
            </p>
          </section>
        )}
      </main>

      {showAccountDrawer && (
        <div className="drawer-backdrop" onClick={() => setShowAccountDrawer(false)}>
          <div className="drawer" onClick={(e) => e.stopPropagation()}>
            <div className="dialog-top">
              <h2>Risk Account & Settings</h2>
              <button onClick={() => setShowAccountDrawer(false)}>Close</button>
            </div>
            <p className="muted">
              Enter the Admin Bearer token configured in <code>backend/.env</code> (<code>ADMIN_TOKEN</code>) to authorize risk treatments and overrides.
            </p>
            <div className="form">
              <label className="wide">
                Admin Bearer Token
                <input
                  type="password"
                  value={adminTokenInput}
                  onChange={(e) => setAdminTokenInput(e.target.value)}
                />
              </label>
              <div className="inline wide">
                <button
                  className="primary"
                  onClick={() => {
                    setAdminToken(adminTokenInput.trim());
                    setShowAccountDrawer(false);
                    setMessage({ type: 'ok', text: 'Admin token saved.' });
                  }}
                >
                  Sign in / Save
                </button>
                <button
                  onClick={() => {
                    setAdminToken('');
                    setAdminTokenInput('');
                    setShowAccountDrawer(false);
                  }}
                >
                  Sign out
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
