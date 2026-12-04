import React, { useState } from 'react';
import { buildQuantumAssessment } from './quantumAssessment.js';
import TablePagination, { usePagination } from './components/TablePagination.jsx';

function DonutChart({ vulnerable, resistant, hybrid, unknown, vulnPercent }) {
  const total = Math.max(1, vulnerable + resistant + hybrid + unknown);
  const r = 46;
  const c = 2 * Math.PI * r;
  const segs = [
    { val: vulnerable, color: '#dc2626' },
    { val: resistant, color: '#059669' },
    { val: hybrid, color: '#7c3aed' },
    { val: unknown, color: '#94a3b8' },
  ];
  let offset = 0;

  return (
    <svg width="144" height="144" viewBox="0 0 120 120" aria-label={`${vulnPercent}% Quantum Vulnerable`}>
      <circle cx="60" cy="60" r={r} fill="none" stroke="#e2e8f0" strokeWidth="14" />
      {segs.map((s, idx) => {
        if (!s.val) return null;
        const len = (s.val / total) * c;
        const el = (
          <circle
            key={idx}
            cx="60"
            cy="60"
            r={r}
            fill="none"
            stroke={s.color}
            strokeWidth="14"
            strokeDasharray={`${len} ${c - len}`}
            strokeDashoffset={-offset}
            transform="rotate(-90 60 60)"
          />
        );
        offset += len;
        return el;
      })}
      <text x="60" y="57" textAnchor="middle" fontSize="20" fontWeight="800" fill="#0b1f3a">
        {vulnPercent}%
      </text>
      <text x="60" y="73" textAnchor="middle" fontSize="10.5" fontWeight="600" fill="#64748b">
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
  const cbomPaged = usePagination(data.cbomRows, 10);
  const expPaged = usePagination(data.exposures, 10);

  return (
    <div className="eng-shell">
      {/* Executive Hero Banner */}
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 DIAGNOSE · NIST PQC / NCA NCS QUANTUM READINESS
            </span>
            <h2>Quantum Readiness Assessment</h2>

          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{appName}</span>
              <span className="diw-hero-pill">{environment}</span>
              <span className="diw-hero-pill">{reference}</span>
              <span className="diw-hero-pill diw-hero-pill-live">NIST PQC / NCA NCS</span>
            </div>
          </div>
        </div>
      </section>

      {/* 6 Executive KPI Cards */}
      <section className="qr-kpi-exec-grid" aria-label="PQC readiness summary">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Infra Assets</span>
            <span className="ov-kpi-tag">Scope</span>
          </div>
          <strong className="ov-kpi-val">{data.infrastructureAssets}</strong>
          <small className="ov-kpi-sub">Assessed systems &amp; hosts</small>
        </div>

        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Crypto Impl.</span>
            <span className="ov-kpi-tag">CBOM</span>
          </div>
          <strong className="ov-kpi-val">{data.cryptoImplementations}</strong>
          <small className="ov-kpi-sub">Active primitives observed</small>
        </div>

        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Quantum Vuln.</span>
            <span className="ov-kpi-tag">Shor</span>
          </div>
          <strong className="ov-kpi-val">{data.quantumVulnerable}</strong>
          <small className="ov-kpi-sub">RSA / ECDHE / DHE primitives</small>
        </div>

        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Resistant*</span>
            <span className="ov-kpi-tag">Grover</span>
          </div>
          <strong className="ov-kpi-val">{data.resistantPrimitives}</strong>
          <small className="ov-kpi-sub">AES-256 / SHA-384+ primitives</small>
        </div>

        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Hybrid PQC</span>
            <span className="ov-kpi-tag">ML-KEM</span>
          </div>
          <strong className="ov-kpi-val">{data.hybridPqcDetected}</strong>
          <small className="ov-kpi-sub">Hybrid key exchange observed</small>
        </div>

        <div className="ov-kpi-card ov-kpi-readiness ov-readiness-neutral">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Not Verified</span>
            <span className="ov-kpi-tag">Gap</span>
          </div>
          <strong className="ov-kpi-val">{data.notVerified}</strong>
          <small className="ov-kpi-sub">Pending or non-TLS hosts</small>
        </div>
      </section>

      {/* Segmented Navigation Bar */}
      <section className="ov-control-bar">
        <div className="ov-seg-toggle" role="tablist" aria-label="PQC readiness sections">
          {[
            ['overview', 'Overview'],
            ['inventory', `Inventory (${data.cbomRows.length})`],
            ['exposure', `Exposure (${data.exposures.length})`],
            ['migration', 'Migration Roadmap'],
          ].map(([id, label]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={subTab === id}
              className={`ov-seg-btn ${subTab === id ? 'active' : ''}`}
              onClick={() => setSubTab(id)}
            >
              {label}
            </button>
          ))}
        </div>
        <span className="ov-stat-pill">
          Baseline: <strong>NIST FIPS 203 / 204 / 205</strong>
        </span>
      </section>

      {/* SUB-TAB 1: Overview */}
      {subTab === 'overview' && (
        <div className="ov-analytics-grid">
          <section className="eng-panel">
            <div className="eng-panel-head">
              <span className="eng-badge-num">01</span>
              <div className="ov-panel-title-wrap">
                <h3>Quantum Vulnerability Distribution</h3>
                <p>Breakdown of discovered cryptographic primitives by post-quantum resilience.</p>
              </div>
              <span className="eng-count-pill">{data.vulnPercent}% Vulnerable</span>
            </div>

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
                  <span><i className="qr-dot" style={{ background: '#059669' }} />Resistant primitives*</span>
                  <b>{data.resistantPrimitives}</b>
                </div>
                <div className="qr-legend-row">
                  <span><i className="qr-dot" style={{ background: '#7c3aed' }} />Hybrid PQC observed</span>
                  <b>{data.hybridPqcDetected}</b>
                </div>
                <div className="qr-legend-row">
                  <span><i className="qr-dot" style={{ background: '#94a3b8' }} />Unknown / Unverified</span>
                  <b>{data.unknownCount}</b>
                </div>
              </div>
            </div>

            <div className="ov-panel-foot">
              <span>*Algorithm-level resistance (e.g. AES-256) does not establish end-to-end quantum readiness without PQC key exchange and signatures.</span>
            </div>
          </section>

          <section className="eng-panel">
            <div className="eng-panel-head">
              <span className="eng-badge-num">02</span>
              <div className="ov-panel-title-wrap">
                <h3>Readiness Assessment by Domain</h3>
                <p>Cryptographic agility and PQC transition scores across security domains.</p>
              </div>
              <span className="eng-count-pill">{data.domains.length} Domains</span>
            </div>

            <div className="inv-algo-list">
              {data.domains.map((d) => (
                <div className="inv-algo-row" key={d.name}>
                  <div className="inv-algo-top">
                    <strong className="ov-cell-strong">{d.name}</strong>
                    <span className="inv-algo-count"><strong>{d.score}%</strong></span>
                  </div>
                  <div className="qr-bar-track">
                    <div className={`qr-bar-fill ${d.tone}`} style={{ width: `${d.score}%` }} />
                  </div>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {/* SUB-TAB 2: Inventory (CBOM) */}
      {subTab === 'inventory' && (
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">01</span>
            <div className="ov-panel-title-wrap">
              <h3>Cryptographic Bill of Materials (CBOM)</h3>
              <p>Assessed infrastructure endpoints, active algorithms, key lengths, and TLS versions.</p>
            </div>
            <span className="eng-count-pill">{data.cbomRows.length} entries</span>
          </div>

          {data.cbomRows.length === 0 ? (
            <div className="ov-empty-state">
              <strong>No CBOM entries recorded yet</strong>
              <p>Complete a discovery scan to populate Cryptographic Bill of Materials rows.</p>
            </div>
          ) : (
            <>
            <div className="table cbom-table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>CBOM ID</th>
                    <th>Application &amp; Env</th>
                    <th>Asset &amp; Endpoint</th>
                    <th>Algorithms</th>
                    <th>Key Length</th>
                    <th>Protocol</th>
                  </tr>
                </thead>
                <tbody>
                  {cbomPaged.pageItems.map((row) => (
                    <tr key={`${row.cbom_id}-${row.port}`}>
                      <td><code className="hist-id-chip">{row.cbom_id}</code></td>
                      <td>
                        <div className="cbom-asset-cell">
                          <span className="cbom-app-tag">{row.application}</span>
                          <small className="cbom-algo-sub">{row.environment}</small>
                        </div>
                      </td>
                      <td>
                        <div className="cbom-asset-cell">
                          <strong className="ov-cell-strong">{row.asset}</strong>
                          <div className="cbom-asset-meta">
                            <span>{row.ip_fqdn}</span>
                            <code className="diw-port-tag">:{row.port}</code>
                          </div>
                        </div>
                      </td>
                      <td><code className="cbom-algo-main">{row.algorithms}</code></td>
                      <td className="ov-cell-muted">{row.key_length}</td>
                      <td><span className="cbom-proto-chip standard">{row.protocol}</span></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <TablePagination
              page={cbomPaged.page}
              totalPages={cbomPaged.totalPages}
              total={cbomPaged.total}
              pageSize={cbomPaged.pageSize}
              onPageChange={cbomPaged.setPage}
              onPageSizeChange={cbomPaged.setPageSize}
            />
            </>
          )}
        </section>
      )}

      {/* SUB-TAB 3: Exposure */}
      {subTab === 'exposure' && (
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">01</span>
            <div className="ov-panel-title-wrap">
              <h3>Discovered Algorithms &amp; Quantum Exposure</h3>
              <p>Each observed cryptographic algorithm mapped to its NIST PQC replacement target.</p>
            </div>
            <span className="eng-count-pill">{data.exposures.length} algorithms</span>
          </div>

          {data.exposures.length === 0 ? (
            <div className="ov-empty-state">
              <strong>No algorithm exposure data yet</strong>
              <p>Run a scan to populate quantum exposure assessments.</p>
            </div>
          ) : (
            <>
            <div className="table cbom-table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Discovered Algorithm</th>
                    <th>Quantum Assessment</th>
                    <th>Recommended PQC Target</th>
                    <th>Affected Assets</th>
                  </tr>
                </thead>
                <tbody>
                  {expPaged.pageItems.map((ex) => (
                    <tr key={ex.label}>
                      <td><strong className="ov-cell-strong">{ex.label}</strong></td>
                      <td><span className={`badge ${ex.tone}`}>{ex.assessment}</span></td>
                      <td><code className="cbom-algo-main">{ex.target}</code></td>
                      <td className="ov-cell-muted">
                        <strong>{ex.assetCount}</strong> ({ex.assetsList})
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <TablePagination
              page={expPaged.page}
              totalPages={expPaged.totalPages}
              total={expPaged.total}
              pageSize={expPaged.pageSize}
              onPageChange={expPaged.setPage}
              onPageSizeChange={expPaged.setPageSize}
            />
            </>
          )}
        </section>
      )}

      {/* SUB-TAB 4: Migration Roadmap */}
      {subTab === 'migration' && (
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">01</span>
            <div className="ov-panel-title-wrap">
              <h3>PQC Migration Priorities (NIST FIPS 203 / 204 / 205)</h3>
              <p>Phased transition plan to eliminate Harvest-Now-Decrypt-Later exposure and legacy primitives.</p>
            </div>
            <span className="eng-count-pill">3 Phases</span>
          </div>

          <div className="table cbom-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Priority</th>
                  <th>Cryptographic Scope</th>
                  <th>Target Standard</th>
                  <th>Recommended Engineering Action</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td><span className="badge critical">P1 · Immediate</span></td>
                  <td><strong className="ov-cell-strong">Key Exchange (ECDHE / X25519 / DHE)</strong></td>
                  <td><code className="hist-id-chip">FIPS 203 (ML-KEM)</code></td>
                  <td className="ov-cell-muted">Enable hybrid X25519MLKEM768 on TLS 1.3 gateways, reverse proxies, and load balancers to mitigate HNDL risk.</td>
                </tr>
                <tr>
                  <td><span className="badge high">P2 · Near-Term</span></td>
                  <td><strong className="ov-cell-strong">Digital Signatures (RSA-1024/2048 / ECDSA)</strong></td>
                  <td><code className="hist-id-chip">FIPS 204 (ML-DSA) / FIPS 205 (SLH-DSA)</code></td>
                  <td className="ov-cell-muted">Immediately replace 1024-bit RSA and MD5/SHA-1 certificates; inventory PKI/CA chains for PQC-ready certificate upgrades.</td>
                </tr>
                <tr>
                  <td><span className="badge medium">P3 · Hygiene</span></td>
                  <td><strong className="ov-cell-strong">Symmetric &amp; Hashing (AES-128 / 3DES / RC4 / SHA-1)</strong></td>
                  <td><code className="hist-id-chip">AES-256-GCM / SHA-256+</code></td>
                  <td className="ov-cell-muted">Disable SSLv3, TLS 1.0/1.1, RC4, DES, and 3DES; enforce TLS 1.2/1.3 with AEAD 256-bit ciphers.</td>
                </tr>
              </tbody>
            </table>
          </div>
        </section>
      )}
    </div>
  );
}
