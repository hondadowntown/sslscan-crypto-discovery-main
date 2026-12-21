import React, { useMemo, useState } from 'react';
import { apiDownload } from '../api.js';
import ScanPicker from '../components/ScanPicker.jsx';
import { groupByScanId, scanTarget, shortWhen } from '../utils/scanScope.js';
import { REQUIREMENTS, evaluate, statusOf } from '../utils/targetRequirements.js';
import { buildRiskRows } from '../utils/riskRows.js';

/*
 * One summary per scan, built from the same results as the other pages: endpoints, encryption,
 * post-quantum readiness, requirement checks and open risks. Downloads give the evidence behind it.
 */
function summarize(services, certs, keyReuse, actions) {
  const res = evaluate(services, certs, keyReuse);
  const st = REQUIREMENTS.map((r) => statusOf(res, r.id)[0]);
  const open = actions.filter((a) => a.stateClass !== 'resolved');
  return {
    endpoints: res.endpoints,
    encrypted: res.encrypted,
    pqc: res.encrypted - res.fails.pqc.length,
    applicable: st.filter((s) => s !== 'na').length,
    passed: st.filter((s) => s === 'ok').length,
    gaps: REQUIREMENTS.filter((r, i) => st[i] === 'bad').map((r) => r.title),
    open: open.length,
    critical: open.filter((a) => a.sev.toLowerCase() === 'critical').length,
    resolved: actions.length - open.length,
    actions: actions.length,
  };
}

export default function ProgressReportingPage({ enterpriseData, risks = [], assets = [], scans = [], setMessage, inspectScan }) {
  const [scanFilter, setScanFilter] = useState('ALL');

  const scansById = useMemo(() => new Map(scans.map((s) => [s.id, s])), [scans]);
  const services = enterpriseData?.services || [];
  const certs = enterpriseData?.certificates?.items || [];
  const keyReuse = enterpriseData?.certificates?.spki_key_reuse || [];

  const actions = useMemo(
    () => buildRiskRows({ risks, enterpriseData, assets }).rows.map((r) => ({ ...r, scanKeys: r.scanIds.length ? r.scanIds : ['NONE'] })),
    [risks, enterpriseData, assets]
  );

  const perScan = useMemo(() => {
    const by = new Map();
    for (const s of services) {
      if (!(s.port > 0)) continue;
      const id = s.scan_id || 'NONE';
      if (!by.has(id)) by.set(id, []);
      by.get(id).push(s);
    }
    const ids = new Set([...by.keys(), ...actions.flatMap((a) => a.scanKeys)]);
    return groupByScanId([...ids].map((id) => ({ scanId: id })), scansById).map((g) => {
      const sum = summarize(by.get(g.id) || [], certs, keyReuse, actions.filter((a) => a.scanKeys.includes(g.id)));
      return { ...g, count: sum.endpoints, sum };
    });
  }, [services, actions, certs, keyReuse, scansById]);

  const all = useMemo(() => summarize(services, certs, keyReuse, actions), [services, certs, keyReuse, actions]);
  const selected = scanFilter === 'ALL' ? null : perScan.find((g) => g.id === scanFilter) || null;
  const sum = selected ? selected.sum : all;

  const fail = (err) => setMessage?.({ type: 'error', text: err.message });
  const download = (path, name) => apiDownload(path, name).catch(fail);

  const pickScan = (id) => {
    setScanFilter(id);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const downloadSummary = () => {
    const now = new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
    const line = (k, v) => `${k.padEnd(26)}: ${v}`;
    const rows = selected ? [selected] : perScan;
    const text = [
      'ZENO QUANTUM CLARITY - SCAN RESULTS SUMMARY',
      '='.repeat(72),
      line('Generated (UTC)', now),
      line('Scope', selected ? `${selected.id} (${selected.scan ? scanTarget(selected.scan) : 'deleted scan'})` : `All scans (${perScan.length})`),
      '',
      line('Endpoints checked', sum.endpoints),
      line('Encrypted (TLS / SSH)', sum.encrypted),
      line('Post-quantum ready', `${sum.pqc} of ${sum.encrypted}`),
      line('Requirements passed', `${sum.passed} of ${sum.applicable}`),
      line('Requirement gaps', sum.gaps.join('; ') || 'None'),
      line('Open risks', `${sum.open} (${sum.critical} critical)`),
      line('Resolved risks', `${sum.resolved} of ${sum.actions}`),
      '',
      'RESULTS BY SCAN',
      '-'.repeat(72),
      ...rows.map((g) =>
        [
          `${g.id}${g.scan ? ` · ${scanTarget(g.scan)} · ${shortWhen(g.scan.completed_at || g.scan.created_at)}` : ' · deleted'}`,
          `  endpoints ${g.sum.endpoints}, encrypted ${g.sum.encrypted}, PQ-ready ${g.sum.pqc}, ` +
            `requirements ${g.sum.passed}/${g.sum.applicable}, open risks ${g.sum.open} (${g.sum.critical} critical)`,
        ].join('\n')
      ),
      '',
    ].join('\n');
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zeno-summary-${selected ? selected.id : 'all-scans'}-${now.slice(0, 10)}.txt`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const ScanLink = ({ g }) =>
    g.scan ? (
      <button type="button" className="cbom-scan-link" onClick={() => inspectScan?.(g.id)}>{g.id}</button>
    ) : (
      <span className="cbom-scan-id-gone" title={g.id === 'NONE' ? 'Not linked to a scan' : 'This scan was deleted'}>{g.id === 'NONE' ? 'No scan' : g.id}</span>
    );

  const pct = (a, b) => (b ? Math.round((a / b) * 100) : 0);

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              05 DRIVE · PROGRESS &amp; REPORTING
            </span>
            <h2>Progress &amp; Reporting</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{sum.endpoints} Endpoints</span>
              <span className="diw-hero-pill diw-hero-pill-live">{sum.passed}/{sum.applicable} Requirements</span>
              <span className="diw-hero-pill cbom-pill-warn">{sum.open} Open Risks</span>
            </div>
            <div className="ov-hero-btns">
              <button type="button" className="diw-hero-cta" onClick={downloadSummary}>Download Summary (.txt)</button>
              {selected?.scan ? (
                <button type="button" className="ov-hero-btn-ghost" onClick={() => download(`/api/scans/${selected.id}/cbom?version=1.7&download=1`, `cbom-${selected.id}-1.7.json`)}>
                  Scan CBOM 1.7
                </button>
              ) : (
                <button type="button" className="ov-hero-btn-ghost" onClick={() => download('/api/cbom?version=1.7&download=1', 'zeno-cbom-1.7.json')}>
                  CBOM 1.7 (all)
                </button>
              )}
            </div>
          </div>
        </div>
      </section>

      <ScanPicker groups={perScan} value={scanFilter} onChange={pickScan} unit="endpoint" inspectScan={inspectScan} />

      <section className="ov-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }} aria-label="Results summary">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Encrypted Endpoints</span><span className="ov-kpi-tag">TLS / SSH</span></div>
          <strong className="ov-kpi-val">{sum.encrypted} <small className="qr-kpi-of">/ {sum.endpoints}</small></strong>
          <small className="ov-kpi-sub">{sum.endpoints - sum.encrypted} plain or not checked</small>
        </div>
        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Post-Quantum Ready</span><span className="ov-kpi-tag">FIPS 203</span></div>
          <strong className="ov-kpi-val">{sum.pqc} <small className="qr-kpi-of">/ {sum.encrypted}</small></strong>
          <small className="ov-kpi-sub">{pct(sum.pqc, sum.encrypted)}% use hybrid ML-KEM</small>
        </div>
        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Requirements Passed</span><span className="ov-kpi-tag">Target</span></div>
          <strong className="ov-kpi-val">{sum.passed} <small className="qr-kpi-of">/ {sum.applicable}</small></strong>
          <small className="ov-kpi-sub">{sum.gaps.length} with gaps</small>
        </div>
        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Open Risks</span><span className="ov-kpi-tag">Register</span></div>
          <strong className="ov-kpi-val">{sum.open}</strong>
          <small className="ov-kpi-sub">{sum.critical} critical · {sum.resolved} resolved</small>
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Results by scan</h3>
            <p>The headline numbers of every scan. Download a scan's CBOM or open it for the full evidence.</p>
          </div>
          <span className="eng-count-pill">{perScan.length} scans</span>
        </div>
        <div className="table cbom-table-wrap">
          <table>
            <thead>
              <tr>
                <th>Scan</th>
                <th>Endpoints</th>
                <th>Encrypted</th>
                <th>PQ-ready</th>
                <th>Requirements passed</th>
                <th>Open risks</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {perScan.map((g) => {
                const s = g.sum;
                const active = g.id === scanFilter;
                const p = pct(s.passed, s.applicable);
                return (
                  <tr key={g.id} className={active ? 'qr-res-active' : undefined}>
                    <td>
                      <div className="cbom-scan-cell">
                        <ScanLink g={g} />
                        <small>{g.scan ? `${scanTarget(g.scan)} · ${shortWhen(g.scan.completed_at || g.scan.created_at)}` : g.id === 'NONE' ? 'Findings not linked to a scan' : 'Deleted; results kept'}</small>
                      </div>
                    </td>
                    <td>{s.endpoints}</td>
                    <td>{s.encrypted}</td>
                    <td>{s.encrypted ? <span className={s.pqc ? 'cbom-clean-tag' : 'cbom-weak-badge'}>{s.pqc} / {s.encrypted}</span> : <span className="muted">—</span>}</td>
                    <td>
                      {s.applicable ? (
                        <div className="qr-res-meter" title={s.gaps.length ? `Gaps: ${s.gaps.join(', ')}` : 'All applicable requirements pass'}>
                          <div className="qr-res-track"><div className={`qr-res-fill ${p === 100 ? 'qr-res-good' : p >= 50 ? 'qr-res-warn' : 'qr-res-bad'}`} style={{ width: `${p}%` }} /></div>
                          <span>{s.passed} / {s.applicable}</span>
                        </div>
                      ) : (
                        <span className="muted">—</span>
                      )}
                    </td>
                    <td>{s.open ? <span className="cbom-weak-badge">{s.open}{s.critical ? ` · ${s.critical} critical` : ''}</span> : <span className="cbom-clean-tag">0</span>}</td>
                    <td>
                      <div className="cbom-actions">
                        {g.scan && (
                          <button type="button" className="cbom-act-btn" onClick={() => download(`/api/scans/${g.id}/cbom?version=1.7&download=1`, `cbom-${g.id}-1.7.json`)}>
                            CBOM
                          </button>
                        )}
                        <button type="button" className="cbom-act-btn" onClick={() => pickScan(active ? 'ALL' : g.id)}>
                          {active ? 'Show all' : 'Show'}
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">02</span>
          <div className="ov-panel-title-wrap">
            <h3>Reports</h3>
            <p>Downloads for sharing and audit.</p>
          </div>
        </div>
        <div className="cov-key-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))' }}>
          {[
            { kicker: selected ? `Scope: ${selected.id}` : 'Scope: all scans', title: 'Results summary (.txt)', run: downloadSummary, primary: true },
            { kicker: 'CycloneDX 1.7', title: 'CBOM, all scans (JSON)', run: () => download('/api/cbom?version=1.7&download=1', 'zeno-cbom-1.7.json') },
            { kicker: 'Risk Register', title: 'Risk report (JSON)', run: () => download('/api/reports/export', 'sslscan-risk-report.json') },
          ].map((r) => (
            <div key={r.title} className="cov-key-box" style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10 }}>
              <div>
                <span>{r.kicker}</span>
                <strong>{r.title}</strong>
              </div>
              <button type="button" className={`cbom-act-btn ${r.primary ? 'primary' : ''}`} onClick={r.run}>Download</button>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
