import React, { useState } from 'react';
import { buildQuantumAssessment } from './quantumAssessment.js';

function DonutChart({ vulnerable, resistant, hybrid, unknown, vulnPercent }) {
  const total = Math.max(1, vulnerable + resistant + hybrid + unknown);
  const r = 42;
  const c = 2 * Math.PI * r;
  const segs = [
    { val: vulnerable, color: '#dc2626' },
    { val: resistant, color: '#16a34a' },
    { val: hybrid, color: '#2563eb' },
    { val: unknown, color: '#94a3b8' },
  ];
  let offset = 0;

  return (
    <svg width="120" height="120" viewBox="0 0 110 110" aria-label={`${vulnPercent}% Quantum Vulnerable`}>
      <circle cx="55" cy="55" r={r} fill="none" stroke="#e6edf5" strokeWidth="14" />
      {segs.map((s, idx) => {
        if (!s.val) return null;
        const len = (s.val / total) * c;
        const el = (
          <circle
            key={idx}
            cx="55"
            cy="55"
            r={r}
            fill="none"
            stroke={s.color}
            strokeWidth="14"
            strokeDasharray={`${len} ${c - len}`}
            strokeDashoffset={-offset}
            transform="rotate(-90 55 55)"
          />
        );
        offset += len;
        return el;
      })}
      <text x="55" y="53" textAnchor="middle" fontSize="18" fontWeight="700" fill="#11243a">
        {vulnPercent}%
      </text>
      <text x="55" y="68" textAnchor="middle" fontSize="10" fill="#455c74">
        Vulnerable
      </text>
    </svg>
  );
}

export default function QuantumReadinessView({
  records = [],
  appName = 'All Scanned Applications',
  environment = 'Production',
  reference = 'PQC-ASMT-001',
}) {
  const [subTab, setSubTab] = useState('overview');
  const data = buildQuantumAssessment(records);

  return (
    <section className="scope-card">
      <div className="scope-header">
        <div className="scope-title-wrap">
          <div className="scope-icon" aria-hidden="true">&#128737;</div>
          <div>
            <h2 style={{ marginBottom: 2 }}>Quantum Readiness Assessment</h2>
            <p className="muted" style={{ marginBottom: 0 }}>Cryptographic Discovery &amp; PQC Migration</p>
          </div>
        </div>
        <span className="scope-pill">Live Scan Data</span>
      </div>

      <div className="kv-grid" style={{ marginBottom: 14 }}>
        <div className="kv-item">
          <span>Application / System</span>
          <strong>{appName}</strong>
        </div>
        <div className="kv-item">
          <span>Environment</span>
          <strong>{environment}</strong>
        </div>
        <div className="kv-item">
          <span>Assessment reference</span>
          <strong>{reference}</strong>
        </div>
        <div className="kv-item">
          <span>Assessment baseline</span>
          <strong>NIST PQC / NCA NCS</strong>
        </div>
      </div>

      <div className="qr-kpi-grid">
        <div className="qr-kpi">
          <span>Infrastructure assets</span>
          <strong>{data.infrastructureAssets}</strong>
        </div>
        <div className="qr-kpi">
          <span>Crypto implementations</span>
          <strong>{data.cryptoImplementations}</strong>
        </div>
        <div className="qr-kpi">
          <span>Quantum vulnerable</span>
          <strong className="critical">{data.quantumVulnerable}</strong>
        </div>
        <div className="qr-kpi">
          <span>Resistant primitives</span>
          <strong className="low">{data.resistantPrimitives}</strong>
        </div>
        <div className="qr-kpi">
          <span>Hybrid PQC detected</span>
          <strong style={{ color: '#2563eb' }}>{data.hybridPqcDetected}</strong>
        </div>
        <div className="qr-kpi">
          <span>Not verified</span>
          <strong className="unknown">{data.notVerified}</strong>
        </div>
      </div>

      <div className="qr-subtabs" role="tablist">
        {[
          ['overview', 'Overview'],
          ['inventory', 'Inventory (CBOM)'],
          ['exposure', 'Exposure'],
          ['migration', 'Migration'],
        ].map(([id, label]) => (
          <button
            key={id}
            type="button"
            className={subTab === id ? 'active' : ''}
            onClick={() => setSubTab(id)}
          >
            {label}
          </button>
        ))}
      </div>

      {subTab === 'overview' && (
        <>
          <div className="card">
            <h3>Quantum vulnerability distribution</h3>
            <div className="qr-donut-wrap">
              <DonutChart
                vulnerable={data.quantumVulnerable}
                resistant={data.resistantPrimitives}
                hybrid={data.hybridPqcDetected}
                unknown={data.unknownCount}
                vulnPercent={data.vulnPercent}
              />
              <div className="qr-legend">
                <div className="qr-legend-row">
                  <span><i className="qr-dot" style={{ background: '#dc2626' }} />Quantum vulnerable</span>
                  <b>{data.quantumVulnerable}</b>
                </div>
                <div className="qr-legend-row">
                  <span><i className="qr-dot" style={{ background: '#16a34a' }} />Resistant primitives*</span>
                  <b>{data.resistantPrimitives}</b>
                </div>
                <div className="qr-legend-row">
                  <span><i className="qr-dot" style={{ background: '#2563eb' }} />Hybrid PQC</span>
                  <b>{data.hybridPqcDetected}</b>
                </div>
                <div className="qr-legend-row">
                  <span><i className="qr-dot" style={{ background: '#94a3b8' }} />Unknown / Unverified</span>
                  <b>{data.unknownCount}</b>
                </div>
              </div>
            </div>
            <p className="muted" style={{ fontSize: 12, marginTop: 10 }}>
              *Algorithm-level resistance does not establish end-to-end quantum readiness.
            </p>
          </div>

          <div className="card">
            <h3>Readiness assessment by domain</h3>
            {data.domains.map((d) => (
              <div className="qr-domain-row" key={d.name}>
                <div className="qr-domain-head">
                  <span>{d.name}</span>
                  <b>{d.score}%</b>
                </div>
                <div className="qr-bar-track">
                  <div className={`qr-bar-fill ${d.tone}`} style={{ width: `${d.score}%` }} />
                </div>
              </div>
            ))}
          </div>
        </>
      )}

      {subTab === 'inventory' && (
        <div className="card">
          <h3>Cryptographic Bill of Materials (CBOM)</h3>
          <div className="table">
            <table>
              <thead>
                <tr>
                  <th>CBOM ID</th>
                  <th>Application / System</th>
                  <th>Environment</th>
                  <th>Infrastructure Asset</th>
                  <th>IP / FQDN</th>
                  <th>Port</th>
                  <th>Algorithms</th>
                  <th>Key Length</th>
                  <th>Protocol &amp; Version</th>
                </tr>
              </thead>
              <tbody>
                {data.cbomRows.length === 0 ? (
                  <tr>
                    <td colSpan={9} className="muted" style={{ textAlign: 'center', padding: 16 }}>
                      Complete a scan to generate Cryptographic Bill of Materials (CBOM) entries.
                    </td>
                  </tr>
                ) : (
                  data.cbomRows.map((row) => (
                    <tr key={`${row.cbom_id}-${row.port}`}>
                      <td><code>{row.cbom_id}</code></td>
                      <td>{row.application}</td>
                      <td>{row.environment}</td>
                      <td>{row.asset}</td>
                      <td>{row.ip_fqdn}</td>
                      <td>{row.port}</td>
                      <td>{row.algorithms}</td>
                      <td>{row.key_length}</td>
                      <td>{row.protocol}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {subTab === 'exposure' && (
        <div className="card">
          <h3>Discovered Algorithms &amp; Quantum Assessment</h3>
          <div className="table">
            <table>
              <thead>
                <tr>
                  <th>Discovered algorithm</th>
                  <th>Quantum assessment</th>
                  <th>Recommended target</th>
                  <th>Assets</th>
                </tr>
              </thead>
              <tbody>
                {data.exposures.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="muted" style={{ textAlign: 'center', padding: 16 }}>
                      No algorithms discovered yet. Run a scan to populate exposure data.
                    </td>
                  </tr>
                ) : (
                  data.exposures.map((ex) => (
                    <tr key={ex.label}>
                      <td><strong>{ex.label}</strong></td>
                      <td><span className={`badge ${ex.tone}`}>{ex.assessment}</span></td>
                      <td>{ex.target}</td>
                      <td>{ex.assetCount} ({ex.assetsList})</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {subTab === 'migration' && (
        <div className="card">
          <h3>PQC Migration Priorities (NIST FIPS 203 / 204 / 205)</h3>
          <div className="table">
            <table>
              <thead>
                <tr>
                  <th>Priority</th>
                  <th>Scope</th>
                  <th>Target Standard</th>
                  <th>Recommended Action</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><span className="badge critical">P1</span></td>
                  <td>Key Exchange (ECDHE / X25519 / DHE)</td>
                  <td>FIPS 203 (ML-KEM)</td>
                  <td>Enable hybrid X25519MLKEM768 on TLS 1.3 gateways and load balancers.</td>
                </tr>
                <tr>
                  <td><span className="badge high">P2</span></td>
                  <td>Digital Signatures (RSA-2048 / ECDSA)</td>
                  <td>FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)</td>
                  <td>Inventory PKI/CA chains and plan vendor firmware upgrades for PQC certs.</td>
                </tr>
                <tr>
                  <td><span className="badge medium">P3</span></td>
                  <td>Symmetric &amp; Hashing (AES-128 / SHA-1)</td>
                  <td>AES-256 / SHA-256+</td>
                  <td>Eliminate SHA-1/MD5 and prefer AES-256-GCM / ChaCha20-Poly1305.</td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
