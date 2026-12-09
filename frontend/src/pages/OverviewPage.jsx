import React from 'react';
import { DEFAULT_HEATMAP, sevBadge } from '../utils/uiHelpers.js';
import TablePagination, { usePagination } from '../components/TablePagination.jsx';

function readinessTone(val) {
  const s = String(val || '').toLowerCase().trim();
  const pctMatch = s.match(/^(\d+)\s*%/);
  if (pctMatch) {
    const p = Number(pctMatch[1]);
    if (p >= 80) return 'good';
    if (p >= 40) return 'warn';
    return 'bad';
  }
  const frac = s.match(/^(\d+)\s*\/\s*(\d+)/);
  if (frac) {
    const num = Number(frac[1]);
    const den = Number(frac[2]);
    if (den === 0) return 'neutral';
    const ratio = num / den;
    if (ratio >= 0.8) return 'good';
    if (ratio >= 0.4) return 'warn';
    return 'bad';
  }
  if (s.includes('suppressed') || s.includes('unavailable')) return 'neutral';
  if (s.includes('ready') || s.includes('high') || s.includes('strong') || s.includes('good')) return 'good';
  if (s.includes('partial') || s.includes('moderate') || s.includes('progress')) return 'warn';
  if (s.includes('low') || s.includes('at risk') || s.includes('critical') || s.includes('vulnerable')) return 'bad';
  return 'neutral';
}

export default function OverviewPage({ overview, enterpriseDashboard, scans = [], sevMode, setSevMode, maxExposure, navigate }) {
  const kpis = enterpriseDashboard?.kpis || null;
  const entReadiness = enterpriseDashboard?.readiness || null;
  const entAssets = Array.isArray(enterpriseDashboard?.assets) ? enterpriseDashboard.assets : [];

  const discoveredAssets = kpis?.discovered_assets?.value ?? overview?.assessed_assets ?? 0;
  const assessedAssets = kpis?.assessed_assets?.value ?? overview?.assessed_assets ?? 0;
  const discoveryCoveragePct = kpis?.discovery_coverage_pct?.value ?? null;
  const totalServices = kpis?.total_services?.value ?? 0;
  const totalCertificates = kpis?.certificates?.value ?? 0;
  const expiredCertificates = kpis?.expired_certificates?.value ?? 0;
  const pqcCapableServices = kpis?.pqc_capable_services?.value ?? 0;
  const vulnerableImpls = kpis?.vulnerable_implementations?.value ?? 0;

  const criticalFindings = overview?.critical_findings ?? 0;
  const highFindings = overview?.high_findings ?? 0;
  const entQuantumVulnAssets = entAssets.filter(
    (a) => a.quantum_exposure === 'Quantum Vulnerable' || a.hndl_exposed
  ).length;
  const quantumVulnAssets = entAssets.length > 0
    ? entQuantumVulnAssets
    : (overview?.quantum_vulnerable_assets ?? 0);

  let quantumReadiness = overview?.quantum_readiness ?? 'Unavailable';
  let readinessSubtitle = 'NIST PQC migration maturity';
  if (entReadiness) {
    if (entReadiness.overall_score != null && !entReadiness.overall_suppressed) {
      quantumReadiness = `${entReadiness.overall_score}%`;
      readinessSubtitle = `${kpis?.validated_readiness_assets?.value ?? 0}/${assessedAssets} verified PQC/Hybrid ready`;
    } else if (entReadiness.overall_suppressed) {
      quantumReadiness = assessedAssets > 0 ? 'Suppressed' : 'No Evidence';
      readinessSubtitle = entReadiness.suppression_reasons?.[0] || 'Minimum evidence gate not yet met';
    }
  }

  const totalFindings = overview?.total_findings ?? 0;
  const openClassical = overview?.open_classical_findings ?? 0;
  const openQuantum = Math.max(0, totalFindings - openClassical);
  const activeOverrides = overview?.active_overrides ?? 0;
  const priorityFindings = overview?.priority_findings || [];
  const recentScans = (overview?.recent_scans && overview.recent_scans.length > 0)
    ? overview.recent_scans
    : scans;
  const findingsPaged = usePagination(priorityFindings, 5);
  const scansPaged = usePagination(recentScans, 5);
  const heatmapRows = overview?.heatmap || DEFAULT_HEATMAP;
  const safeMax = Math.max(1, Number(maxExposure) || 1);
  const rTone = readinessTone(quantumReadiness);

  return (
    <div className="eng-shell">
      {/* Executive Hero Banner */}
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              EXECUTIVE POSTURE · CRYPTOGRAPHIC &amp; QUANTUM OVERVIEW
            </span>
            <h2>Cryptographic Risk &amp; Quantum Readiness</h2>

          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{totalServices} Services</span>
              <span className="diw-hero-pill">{totalCertificates} Certificates{expiredCertificates > 0 ? ` (${expiredCertificates} Expired)` : ''}</span>
              <span className="diw-hero-pill">{pqcCapableServices} PQC/Hybrid</span>
              <span className="diw-hero-pill">{totalFindings} Findings ({openClassical} Classical · {openQuantum} Quantum)</span>
              {activeOverrides > 0 && (
                <span className="diw-hero-pill diw-hero-pill-live">{activeOverrides} Active Overrides</span>
              )}
            </div>

          </div>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <section className="ov-kpi-grid" aria-label="Key posture metrics">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Assessed Assets</span>
            <span className="ov-kpi-tag">Inventory</span>
          </div>
          <strong className="ov-kpi-val">{assessedAssets}</strong>
          <small className="ov-kpi-sub">
            {discoveryCoveragePct != null && discoveredAssets > 0
              ? `${assessedAssets} of ${discoveredAssets} discovered (${discoveryCoveragePct}% coverage)`
              : 'Active endpoints & hosts evaluated'}
          </small>
        </div>

        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Critical Findings</span>
            <span className="ov-kpi-tag">P0 Action</span>
          </div>
          <strong className="ov-kpi-val">{criticalFindings}</strong>
          <small className="ov-kpi-sub">Immediate remediation required</small>
        </div>

        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">High Findings</span>
            <span className="ov-kpi-tag">P1 Priority</span>
          </div>
          <strong className="ov-kpi-val">{highFindings}</strong>
          <small className="ov-kpi-sub">Elevated cryptographic risk</small>
        </div>

        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Quantum-Vulnerable</span>
            <span className="ov-kpi-tag">HNDL</span>
          </div>
          <strong className="ov-kpi-val">{quantumVulnAssets}</strong>
          <small className="ov-kpi-sub">
            {vulnerableImpls > 0
              ? `${vulnerableImpls} vulnerable crypto implementation(s)`
              : 'Assets lacking PQC key exchange'}
          </small>
        </div>

        <div className={`ov-kpi-card ov-kpi-readiness ov-readiness-${rTone}`}>
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Quantum Readiness</span>
            <span className="ov-kpi-tag">Posture</span>
          </div>
          <strong className="ov-kpi-val ov-kpi-val-text">{quantumReadiness}</strong>
          <small className="ov-kpi-sub">{readinessSubtitle}</small>
        </div>
      </section>

      {/* Severity Mode & Live Telemetry Strip */}
      <section className="ov-control-bar">
        <div className="ov-control-left">
          <span className="ov-control-label">Severity Calculation Mode</span>
          <div className="ov-seg-toggle" role="group" aria-label="Severity shown in counts">
            <button
              type="button"
              className={`ov-seg-btn ${sevMode === 'effective' ? 'active' : ''}`}
              onClick={() => setSevMode('effective')}
            >
              Effective severity
            </button>
            <button
              type="button"
              className={`ov-seg-btn ${sevMode === 'automated' ? 'active' : ''}`}
              onClick={() => setSevMode('automated')}
            >
              Automated severity
            </button>
          </div>
        </div>
        <div className="ov-control-stats">
          <span className="ov-stat-pill">
            <strong>{totalFindings}</strong> findings
          </span>
          <span className="ov-stat-pill">
            <strong>{openClassical}</strong> open classical
          </span>
          <span className="ov-stat-pill">
            <strong>{openQuantum}</strong> open quantum
          </span>
          <span className="ov-stat-pill">
            <strong>{activeOverrides}</strong> active overrides
          </span>
        </div>
      </section>

      {/* Primary Analytics: Risk Heatmap + Classical vs Quantum Exposure */}
      <div className="ov-analytics-grid">
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">01</span>
            <div className="ov-panel-title-wrap">
              <h3>Risk Heatmap</h3>
              <p>Open findings plotted by calculated impact (1–5) and residual likelihood (1–5).</p>
            </div>
            <span className="eng-count-pill">5×5 Matrix</span>
          </div>

          <div className="ov-heat-legend">
            <span className="ov-leg-item"><i className="ov-leg-dot band-low" />Low (1–4)</span>
            <span className="ov-leg-item"><i className="ov-leg-dot band-medium" />Medium (5–9)</span>
            <span className="ov-leg-item"><i className="ov-leg-dot band-high" />High (10–15)</span>
            <span className="ov-leg-item"><i className="ov-leg-dot band-critical" />Critical (16–25)</span>
          </div>

          <div className="ov-heat-wrap">
            <table className="ov-heat-table">
              <thead>
                <tr>
                  <th className="ov-heat-corner">Impact \ Likelihood</th>
                  <th>1</th>
                  <th>2</th>
                  <th>3</th>
                  <th>4</th>
                  <th>5</th>
                </tr>
              </thead>
              <tbody>
                {heatmapRows.map((row) => (
                  <tr key={row.impact}>
                    <th className="ov-heat-row-hdr">L{row.impact}</th>
                    {row.cells.map((cell) => (
                      <td key={cell.likelihood}>
                        <button
                          type="button"
                          className={`ov-heat-cell ${cell.band} ${cell.count === 0 ? 'is-zero' : ''}`}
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
          </div>

          <div className="ov-panel-foot">
            <span>Score = Impact × Residual Likelihood. Click any cell to inspect matching findings in the Risk Register.</span>
          </div>
        </section>

        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">02</span>
            <div className="ov-panel-title-wrap">
              <h3>Classical vs. Quantum Exposure</h3>
              <p>Severity breakdown comparing immediate classical TLS risk and post-quantum exposure.</p>
            </div>
            <span className="eng-count-pill">{totalFindings} Open</span>
          </div>

          <div className="ov-exp-legend">
            <span className="ov-leg-item"><i className="ov-leg-bar classical" />Classical TLS</span>
            <span className="ov-leg-item"><i className="ov-leg-bar quantum" />Quantum / PQC</span>
          </div>

          <div className="ov-exp-list">
            {['Critical', 'High', 'Medium', 'Low', 'Unknown'].map((sev) => {
              const row = overview?.exposure?.[sev] || { classical: 0, quantum: 0 };
              const cPct = Math.min(100, Math.round(((row.classical || 0) / safeMax) * 100));
              const qPct = Math.min(100, Math.round(((row.quantum || 0) / safeMax) * 100));
              return (
                <div className="ov-exp-row" key={sev}>
                  <div className="ov-exp-sev">
                    <span className={sevBadge(sev)}>{sev}</span>
                  </div>
                  <div className="ov-exp-bars">
                    <div className="ov-bar-line">
                      <span className="ov-bar-lbl">Classical</span>
                      <div className="ov-bar-track">
                        <div className="ov-bar-fill ov-bar-fill-classical" style={{ width: `${cPct}%` }} />
                      </div>
                      <strong className="ov-bar-num">{row.classical}</strong>
                    </div>
                    <div className="ov-bar-line">
                      <span className="ov-bar-lbl">Quantum</span>
                      <div className="ov-bar-track">
                        <div className="ov-bar-fill ov-bar-fill-quantum" style={{ width: `${qPct}%` }} />
                      </div>
                      <strong className="ov-bar-num">{row.quantum}</strong>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          <div className="ov-panel-foot ov-exp-summary">
            <span>Total Open: <strong>{totalFindings}</strong></span>
            <span>Classical: <strong>{openClassical}</strong></span>
            <span>Quantum: <strong>{openQuantum}</strong></span>
          </div>
        </section>
      </div>

      {/* Operational Tables: Priority Findings + Recent Scans */}
      <div className="ov-ops-grid">
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">03</span>
            <div className="ov-panel-title-wrap">
              <h3>Priority Findings</h3>
              <p>Highest-severity cryptographic weaknesses requiring immediate attention.</p>
            </div>
            <button
              type="button"
              className="button ov-panel-btn"
              onClick={() => navigate('register')}
            >
              Open Register →
            </button>
          </div>

          {priorityFindings.length === 0 ? (
            <div className="ov-empty-state">
              <strong>No priority findings recorded yet</strong>
              <p>Run a discovery scan against your scoped targets to populate prioritized findings.</p>
              <button type="button" className="button primary" onClick={() => navigate('start')}>
                Go to Start Scans
              </button>
            </div>
          ) : (
            <>
            <div className="table ov-table-wrap">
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
                  {findingsPaged.pageItems.map((f) => {
                    const isQ = String(f.channel || '').toLowerCase().includes('quantum');
                    return (
                      <tr key={f.id}>
                        <td><strong className="ov-cell-strong">{f.asset_id}</strong></td>
                        <td><code className="hist-id-chip">{f.rule_id}</code></td>
                        <td className="ov-cell-muted">{f.component}</td>
                        <td>
                          <span className={`ov-chan-chip ${isQ ? 'quantum' : 'classical'}`}>
                            {f.channel}
                          </span>
                        </td>
                        <td><span className={sevBadge(f.severity)}>{f.severity}</span></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <TablePagination
              page={findingsPaged.page}
              totalPages={findingsPaged.totalPages}
              total={findingsPaged.total}
              pageSize={findingsPaged.pageSize}
              onPageChange={findingsPaged.setPage}
              onPageSizeChange={findingsPaged.setPageSize}
              pageSizeOptions={[5, 10, 20]}
            />
            </>
          )}
        </section>

        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">04</span>
            <div className="ov-panel-title-wrap">
              <h3>Recent Scans</h3>
              <p>Latest remote collector executions and job completion telemetry.</p>
            </div>
            <button
              type="button"
              className="button ov-panel-btn"
              onClick={() => navigate('history')}
            >
              View All Scans →
            </button>
          </div>

          {recentScans.length === 0 ? (
            <div className="ov-empty-state">
              <strong>No recent scan executions</strong>
              <p>Once a remote worker processes a scan job, its status and duration will appear here.</p>
              <button type="button" className="button" onClick={() => navigate('setup')}>
                Check Collector Setup
              </button>
            </div>
          ) : (
            <>
            <div className="table ov-table-wrap">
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
                  {scansPaged.pageItems.map((s) => (
                    <tr key={s.id}>
                      <td><code className="hist-id-chip">{s.id}</code></td>
                      <td>
                        <strong className="ov-cell-strong">
                          {s.port > 0 ? `${s.host}:${s.port}` : s.host}
                        </strong>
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
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <TablePagination
              page={scansPaged.page}
              totalPages={scansPaged.totalPages}
              total={scansPaged.total}
              pageSize={scansPaged.pageSize}
              onPageChange={scansPaged.setPage}
              onPageSizeChange={scansPaged.setPageSize}
              pageSizeOptions={[5, 10, 20]}
            />
            </>
          )}
        </section>
      </div>

      {/* Supporting Assessment Methodology Strip */}
      <section className="ov-method-strip">
        <details>
          <summary>
            <span className="ov-method-title">Supporting Assessment Information</span>
            <span className="ov-method-sub">Trends, HNDL scoring &amp; remediation workflow</span>
          </summary>
          <p className="ov-method-body">
            Independent customer-deployed Scanner Workers execute the 7-engine discovery pipeline
            (Infrastructure, Network Crypto, PQC, Authenticated, Cloud, Software, Key Management)
            and push CycloneDX 1.7 CBOM + canonical evidence to the SaaS control plane
            (<code>{enterpriseDashboard?.methodology?.version || 'Zeno-QRM-v2.0'}</code>). Overall readiness scores
            remain suppressed until minimum evidence gates are met, and manual severity overrides are
            tracked under Effective Severity mode without altering raw automated evidence.
          </p>
        </details>
      </section>
    </div>
  );
}
