import React, { useMemo } from 'react';
import { apiDownload } from '../api.js';
import { sevBadge } from '../utils/uiHelpers.js';
import TablePagination, { usePagination } from '../components/TablePagination.jsx';

function countFlatHosts(assets) {
  const ips = new Set();
  const tlsIps = new Set();
  for (const a of assets || []) {
    const latest = a.latest || null;
    const sub = latest?.discovered_hosts || [];
    if (sub.length > 0) {
      for (const h of sub) {
        const ip = h.host || h.ip || a.id;
        ips.add(ip);
        const cs = h.crypto_summary || {};
        if (cs.encryption_enabled === 'Yes' || (h.certificates || []).length > 0) {
          tlsIps.add(ip);
        }
      }
    } else {
      ips.add(a.id);
      const cs = latest?.crypto_summary || {};
      if (cs.encryption_enabled === 'Yes' || (latest?.certificates || []).length > 0) {
        tlsIps.add(a.id);
      }
    }
  }
  return { totalHosts: ips.size, tlsHosts: tlsIps.size, nonTlsHosts: Math.max(0, ips.size - tlsIps.size) };
}

export default function ProgressReportingPage({
  assets = [],
  savedScopes = [],
  scans = [],
  risks = [],
  workers = [],
  setMessage,
  inspectScan,
}) {
  const { totalHosts, tlsHosts, nonTlsHosts } = useMemo(() => countFlatHosts(assets), [assets]);

  const completedScans = useMemo(
    () => (scans || []).filter((s) => /completed/i.test(String(s.status || ''))),
    [scans]
  );
  const scansPaged = usePagination(completedScans, 10);

  const onlineWorkers = useMemo(
    () =>
      (workers || []).filter((w) =>
        typeof w.connected === 'boolean'
          ? w.connected
          : String(w.status || '').toLowerCase() === 'online'
      ).length,
    [workers]
  );

  const riskStats = useMemo(() => {
    const total = risks.length;
    const resolved = risks.filter((r) => /resolv|mitigat|closed/i.test(String(r.state || ''))).length;
    const inProgress = risks.filter((r) => /progress|remediat/i.test(String(r.state || ''))).length;
    const open = total - resolved - inProgress;
    const critical = risks.filter((r) => String(r.effective_severity || r.automated_severity || '').toLowerCase() === 'critical').length;
    const high = risks.filter((r) => String(r.effective_severity || r.automated_severity || '').toLowerCase() === 'high').length;
    const closurePct = total > 0 ? Math.round((resolved / total) * 100) : 0;
    return { total, resolved, inProgress, open, critical, high, closurePct };
  }, [risks]);

  const stages = useMemo(() => {
    const s1 = savedScopes.length > 0 ? 100 : 0;
    const s2 = completedScans.length > 0 ? 100 : onlineWorkers > 0 ? 50 : 0;
    const s3 = totalHosts > 0 ? 100 : 0;
    const s4 = totalHosts > 0 ? (riskStats.inProgress + riskStats.resolved > 0 ? 85 : 60) : 0;
    const s5 = riskStats.total > 0 ? riskStats.closurePct : (completedScans.length > 0 ? 25 : 0);
    return [
      { code: '01 Define', label: 'Engagement Scope & Business Priorities', pct: s1, detail: `${savedScopes.length} engagement scope(s) defined` },
      { code: '02 Discover', label: 'Collector Setup, Scans & CBOM Library', pct: s2, detail: `${completedScans.length} completed scan(s) · ${totalHosts} hosts` },
      { code: '03 Diagnose', label: 'PQC Readiness & Quantum Risk Register', pct: s3, detail: `${riskStats.total} risk finding(s) classified` },
      { code: '04 Design', label: 'Target Requirements, Roadmap & Validation', pct: s4, detail: 'NIST FIPS 203/204/205 controls mapped' },
      { code: '05 Drive', label: 'Remediation Execution & Continuous Refresh', pct: s5, detail: `${riskStats.resolved} resolved · ${riskStats.inProgress} in progress` },
    ];
  }, [savedScopes.length, completedScans.length, onlineWorkers, totalHosts, riskStats]);

  const overallPct = Math.round(stages.reduce((sum, s) => sum + s.pct, 0) / stages.length);

  const downloadExecutiveSummary = () => {
    const nowUtc = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
    const lines = [
      '========================================================================',
      'ZENO QUANTUM CLARITY — EXECUTIVE PROGRESS & CRYPTOGRAPHIC SUMMARY',
      '========================================================================',
      `Generated (UTC)       : ${nowUtc}`,
      `Overall Program Score : ${overallPct}%`,
      `Scopes Defined        : ${savedScopes.length} scopes`,
      `Completed Scans       : ${completedScans.length} scans`,
      `Live Hosts Observed   : ${totalHosts} hosts (${tlsHosts} TLS hosts, ${nonTlsHosts} non-TLS hosts)`,
      `Collectors Online     : ${onlineWorkers} worker(s)`,
      '',
      '------------------------------------------------------------------------',
      'RISK & REMEDIATION SUMMARY (RECONCILED)',
      '------------------------------------------------------------------------',
      `Total Risk Findings   : ${riskStats.total} findings`,
      `Critical / High       : ${riskStats.critical} critical, ${riskStats.high} high`,
      `Open / In Progress    : ${riskStats.open} open, ${riskStats.inProgress} in progress`,
      `Resolved              : ${riskStats.resolved} resolved (${riskStats.closurePct}% closure rate)`,
      '',
      '------------------------------------------------------------------------',
      '5-STAGE LIFECYCLE PROGRESS',
      '------------------------------------------------------------------------',
      ...stages.map((s) => `- ${s.code} (${s.pct}%): ${s.label} — ${s.detail}`),
      '========================================================================',
      '',
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zeno-executive-report-${nowUtc.slice(0, 10)}.txt`;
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
              05 DRIVE · EXECUTIVE PROGRESS &amp; AUDIT REPORTING
            </span>
            <h2>Progress &amp; Reporting</h2>
            <p>
              Board-ready cryptographic posture metrics, 5-stage Zeno program progress, and one-click
              audit exports for CycloneDX 1.7/1.6 CBOMs, risk registers, and executive summaries.
            </p>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill diw-hero-pill-live">{overallPct}% Program Progress</span>
              <span className="diw-hero-pill">{totalHosts} Hosts</span>
              <span className="diw-hero-pill">{completedScans.length} Scans</span>
              <span className="diw-hero-pill">{riskStats.closurePct}% Risks Closed</span>
            </div>
            <div className="ov-hero-btns">
              <button type="button" className="diw-hero-cta" onClick={downloadExecutiveSummary}>
                Download Executive Report (.txt)
              </button>
              <button
                type="button"
                className="ov-hero-btn-ghost"
                onClick={() =>
                  apiDownload('/api/reports/export', 'sslscan-risk-report.json').catch((err) =>
                    setMessage?.({ type: 'error', text: err.message })
                  )
                }
              >
                Export Risk JSON
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <section className="ov-kpi-grid" aria-label="Progress and reporting metrics">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Lifecycle Score</span>
            <span className="ov-kpi-tag">5 Stages</span>
          </div>
          <strong className="ov-kpi-val">{overallPct}%</strong>
          <small className="ov-kpi-sub">Define → Discover → Diagnose → Design → Drive</small>
        </div>

        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Hosts Covered</span>
            <span className="ov-kpi-tag">Estate</span>
          </div>
          <strong className="ov-kpi-val">{totalHosts}</strong>
          <small className="ov-kpi-sub">{tlsHosts} TLS · {nonTlsHosts} non-TLS hosts</small>
        </div>

        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Open Risks</span>
            <span className="ov-kpi-tag">Exposure</span>
          </div>
          <strong className="ov-kpi-val">{riskStats.open}</strong>
          <small className="ov-kpi-sub">{riskStats.critical} critical · {riskStats.high} high</small>
        </div>

        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Resolved Risks</span>
            <span className="ov-kpi-tag">Closure</span>
          </div>
          <strong className="ov-kpi-val">{riskStats.resolved}</strong>
          <small className="ov-kpi-sub">{riskStats.closurePct}% remediation closure rate</small>
        </div>

        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Audit Bundles</span>
            <span className="ov-kpi-tag">CBOM 1.7</span>
          </div>
          <strong className="ov-kpi-val">{completedScans.length}</strong>
          <small className="ov-kpi-sub">Completed verifiable scan runs</small>
        </div>
      </section>

      {/* 2-Column Executive Grid */}
      <div className="ov-analytics-grid">
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">01</span>
            <div className="ov-panel-title-wrap">
              <h3>5-Stage Lifecycle Progress</h3>
              <p>Live program maturity calculated from scopes, collector runs, inventory, and risk closure.</p>
            </div>
            <span className="eng-count-pill">{overallPct}% Overall</span>
          </div>

          <div className="inv-algo-list">
            {stages.map((s) => (
              <div className="inv-algo-row" key={s.code}>
                <div className="inv-algo-top">
                  <div className="inv-algo-name-wrap">
                    <span className="cbom-app-tag">{s.code}</span>
                    <strong className="ov-cell-strong">{s.label}</strong>
                  </div>
                  <span className="inv-algo-count"><strong>{s.pct}%</strong></span>
                </div>
                <div className="ov-bar-track">
                  <div className="ov-bar-fill ov-bar-fill-classical" style={{ width: `${Math.max(3, s.pct)}%` }} />
                </div>
                <small className="cbom-algo-sub">{s.detail}</small>
              </div>
            ))}
          </div>
        </section>

        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">02</span>
            <div className="ov-panel-title-wrap">
              <h3>Audit &amp; Board Export Pack</h3>
              <p>Download machine-readable CycloneDX CBOMs, risk registers, and executive summaries.</p>
            </div>
            <span className="eng-count-pill">4 Formats</span>
          </div>

          <div className="cov-key-grid">
            <div className="cov-key-box" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
              <div>
                <span>CycloneDX 1.7 Schema Validated</span>
                <strong>Consolidated CBOM 1.7 (JSON)</strong>
              </div>
              <button
                type="button"
                className="cbom-act-btn primary"
                onClick={() =>
                  apiDownload('/api/cbom?version=1.7&download=1', 'zeno-cbom-1.7.json').catch((err) =>
                    setMessage?.({ type: 'error', text: err.message })
                  )
                }
              >
                Download
              </button>
            </div>

            <div className="cov-key-box" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
              <div>
                <span>Legacy Compatibility Export</span>
                <strong>Consolidated CBOM 1.6 (JSON)</strong>
              </div>
              <button
                type="button"
                className="cbom-act-btn"
                onClick={() =>
                  apiDownload('/api/cbom?version=1.6&download=1', 'zeno-cbom-1.6.json').catch((err) =>
                    setMessage?.({ type: 'error', text: err.message })
                  )
                }
              >
                Download
              </button>
            </div>

            <div className="cov-key-box" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
              <div>
                <span>Governance &amp; Compliance</span>
                <strong>Quantum Risk Register Report (JSON)</strong>
              </div>
              <button
                type="button"
                className="cbom-act-btn"
                onClick={() =>
                  apiDownload('/api/reports/export', 'sslscan-risk-report.json').catch((err) =>
                    setMessage?.({ type: 'error', text: err.message })
                  )
                }
              >
                Download
              </button>
            </div>

            <div className="cov-key-box" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
              <div>
                <span>Leadership Brief</span>
                <strong>Executive Progress Summary (.txt)</strong>
              </div>
              <button type="button" className="cbom-act-btn primary" onClick={downloadExecutiveSummary}>
                Download
              </button>
            </div>
          </div>
        </section>
      </div>

      {/* Panel 03: Per-Scan Audit Export Ledger */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">03</span>
          <div className="ov-panel-title-wrap">
            <h3>Completed Scan Audit Bundles</h3>
            <p>Download per-scan CycloneDX 1.7 CBOMs or inspect full evidence for any completed run.</p>
          </div>
          <span className="eng-count-pill">{completedScans.length} completed</span>
        </div>

        {completedScans.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No completed scan bundles available</strong>
            <p>Run a discovery scan to generate exportable CBOM and evidence reports.</p>
          </div>
        ) : (
          <>
          <div className="table cbom-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Scan ID</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Worker</th>
                  <th>Duration</th>
                  <th>Audit Exports</th>
                </tr>
              </thead>
              <tbody>
                {scansPaged.pageItems.map((s) => (
                  <tr key={s.id}>
                    <td><code className="hist-id-chip">{s.id}</code></td>
                    <td><strong className="ov-cell-strong">{s.port > 0 ? `${s.host}:${s.port}` : s.host}</strong></td>
                    <td><span className={sevBadge(s.status)}>{s.status}</span></td>
                    <td>{s.worker_id ? <span className="hist-worker-chip">{s.worker_id}</span> : <span className="muted">—</span>}</td>
                    <td>{s.duration_seconds != null ? <span className="hist-dur-chip">{s.duration_seconds}s</span> : <span className="muted">—</span>}</td>
                    <td>
                      <div className="cbom-actions">
                        <button
                          type="button"
                          className="cbom-act-btn"
                          onClick={() =>
                            apiDownload(`/api/scans/${s.id}/cbom?version=1.7&download=1`, `cbom-${s.id}-1.7.json`).catch((err) =>
                              setMessage?.({ type: 'error', text: err.message })
                            )
                          }
                        >
                          CBOM 1.7
                        </button>
                        {inspectScan && (
                          <button type="button" className="cbom-act-btn primary" onClick={() => inspectScan(s.id)}>
                            Inspect ↗
                          </button>
                        )}
                      </div>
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
          />
          </>
        )}
      </section>
    </div>
  );
}
