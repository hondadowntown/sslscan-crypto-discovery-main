import React from 'react';
import { DEFAULT_HEATMAP, sevBadge } from '../utils/uiHelpers.js';

export default function OverviewPage({ overview, sevMode, setSevMode, maxExposure, navigate }) {
  return (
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
                        onClick={() => navigate('register')}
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
          <button className="button" onClick={() => navigate('history')}>View all</button>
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
                  <td>{s.port > 0 ? `${s.host}:${s.port}` : s.host}</td>
                  <td><span className={sevBadge(s.status)}>{s.status}</span></td>
                  <td>{s.worker_id || '-'}</td>
                  <td>{s.duration_seconds != null ? `${s.duration_seconds}s` : '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </>
  );
}
