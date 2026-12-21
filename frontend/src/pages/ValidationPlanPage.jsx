import React, { useMemo, useState } from 'react';
import ScanPicker from '../components/ScanPicker.jsx';
import { groupByScanId, scanTarget, shortWhen } from '../utils/scanScope.js';
import { DOMAINS, REQUIREMENTS, evaluate, statusOf } from '../utils/targetRequirements.js';

/*
 * Validation re-checks the Target Requirements on the scanned endpoints. Each check says how it is
 * verified and gives a command to confirm a fix by hand before the verification re-scan.
 */
const VERIFY = {
  proto: {
    tool: 'sslscan',
    pass: 'SSLv3, TLSv1.0 and TLSv1.1 all show "disabled".',
    cmd: (ep) => `sslscan --no-colour ${ep}`,
  },
  tls13: {
    tool: 'openssl',
    pass: 'The handshake completes with "Protocol: TLSv1.3".',
    cmd: (ep) => `openssl s_client -connect ${ep} -tls1_3 </dev/null`,
  },
  plain: {
    tool: 'curl',
    pass: 'A 301 / 308 redirect to https://, or the connection is refused.',
    cmd: (ep) => `curl -sI http://${ep}/`,
  },
  cipher: {
    tool: 'openssl',
    pass: 'The handshake fails ("no cipher match" / "handshake failure").',
    cmd: (ep) => `openssl s_client -connect ${ep} -tls1_2 -cipher 'RC4:DES:3DES:NULL:EXPORT' </dev/null`,
  },
  key: {
    tool: 'openssl',
    pass: '"Public-Key: (2048 bit)" or more, or an EC key of 256 bits or more.',
    cmd: (ep) => `openssl s_client -connect ${ep} </dev/null | openssl x509 -noout -text | grep Public-Key`,
  },
  sig: {
    tool: 'openssl',
    pass: '"Signature Algorithm" is sha256 / sha384 / sha512 (not md5 or sha1).',
    cmd: (ep) => `openssl s_client -connect ${ep} </dev/null | openssl x509 -noout -text | grep 'Signature Algorithm'`,
  },
  valid: {
    tool: 'openssl',
    pass: '"Certificate will not expire" and a notBefore date in the current era.',
    cmd: (ep) => `openssl s_client -connect ${ep} </dev/null | openssl x509 -noout -dates -checkend 0`,
  },
  unique: {
    tool: 'openssl',
    pass: 'Each endpoint prints a different key fingerprint.',
    cmd: (ep) => `openssl s_client -connect ${ep} </dev/null | openssl x509 -noout -pubkey | sha256sum`,
  },
  pqc: {
    tool: 'openssl 3.5+',
    pass: '"Negotiated TLS1.3 group: X25519MLKEM768". For SSH: mlkem768x25519-sha256 in the offered kex.',
    cmd: (ep) => `openssl s_client -connect ${ep} -groups X25519MLKEM768 </dev/null | grep -i 'group'`,
  },
};

const LABEL = { ok: 'Passed', bad: 'Failed', warn: 'Not yet', na: 'Not applicable' };
const TONE = { ok: 'hybrid', bad: 'notls', warn: 'conventional', na: 'unassessed' };

function summarize(res) {
  const checks = REQUIREMENTS.map((r) => {
    const [st] = statusOf(res, r.id);
    return { ...r, ...VERIFY[r.id], st, failing: res.fails[r.id], checked: res.checked[r.id] };
  });
  const applicable = checks.filter((c) => c.st !== 'na');
  return {
    checks,
    applicable: applicable.length,
    passed: applicable.filter((c) => c.st === 'ok').length,
    failed: applicable.filter((c) => c.st === 'bad').length,
    pending: applicable.filter((c) => c.st === 'warn').length,
    endpoints: res.endpoints,
    gapEndpoints: res.gapEndpoints,
  };
}

export default function ValidationPlanPage({ enterpriseData, scans = [], inspectScan, navigate }) {
  const [scanFilter, setScanFilter] = useState('ALL');
  const [domainFilter, setDomainFilter] = useState('ALL');
  const [expandedId, setExpandedId] = useState(null);

  const scansById = useMemo(() => new Map(scans.map((s) => [s.id, s])), [scans]);
  const services = enterpriseData?.services || [];
  const certs = enterpriseData?.certificates?.items || [];
  const keyReuse = enterpriseData?.certificates?.spki_key_reuse || [];

  const perScan = useMemo(() => {
    const by = new Map();
    for (const s of services) {
      if (!(s.port > 0)) continue;
      const id = s.scan_id || 'NONE';
      if (!by.has(id)) by.set(id, []);
      by.get(id).push(s);
    }
    return groupByScanId([...by.keys()].map((id) => ({ scanId: id })), scansById).map((g) => {
      const sum = summarize(evaluate(by.get(g.id), certs, keyReuse));
      return { ...g, count: sum.endpoints, sum };
    });
  }, [services, certs, keyReuse, scansById]);

  const all = useMemo(() => summarize(evaluate(services, certs, keyReuse)), [services, certs, keyReuse]);
  const selected = scanFilter === 'ALL' ? null : perScan.find((g) => g.id === scanFilter) || null;
  const sum = selected ? selected.sum : all;
  const filtered = domainFilter === 'ALL' ? sum.checks : sum.checks.filter((c) => c.domain === domainFilter);

  // When the results being shown were last verified by a scan.
  const lastScan = selected
    ? selected.scan
    : perScan.map((g) => g.scan).filter(Boolean).sort((a, b) => String(b.completed_at || '').localeCompare(String(a.completed_at || '')))[0];
  const lastWhen = lastScan?.completed_at || lastScan?.created_at;
  const ageDays = lastWhen ? Math.max(0, Math.floor((Date.now() - Date.parse(lastWhen)) / 86400000)) : null;

  const pickScan = (id) => {
    setScanFilter(id);
    setExpandedId(null);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const exportCsv = () => {
    const header = ['Scan', 'Check', 'Domain', 'Result', 'Failing', 'Checked', 'Verify with', 'Pass when', 'Failing endpoints'];
    const rows = filtered.map((c) => [
      selected ? selected.id : 'All scans', c.title, c.domain, LABEL[c.st], c.failing.length, c.checked,
      c.cmd('<host>:<port>'), c.pass, c.failing.join(' '),
    ]);
    const lines = [header, ...rows].map((r) => r.map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`).join(','));
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'zeno-validation-plan.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const ScanLink = ({ g }) =>
    g.scan ? (
      <button type="button" className="cbom-scan-link" onClick={() => inspectScan?.(g.id)}>{g.id}</button>
    ) : (
      <span className="cbom-scan-id-gone" title="This scan was deleted">{g.id}</span>
    );

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              04 DESIGN · VALIDATION PLAN
            </span>
            <h2>Validation Plan</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill diw-hero-pill-live">{sum.passed} Passed</span>
              {sum.failed > 0 && <span className="diw-hero-pill cbom-pill-warn">{sum.failed} Failed</span>}
              <span className="diw-hero-pill">{sum.endpoints} Endpoints Checked</span>
            </div>
            <div className="ov-hero-btns">
              {navigate && (
                <button type="button" className="diw-hero-cta" onClick={() => navigate('start', 'disc-run')}>
                  Run Verification Scan →
                </button>
              )}
              <button type="button" className="ov-hero-btn-ghost" onClick={exportCsv}>Export CSV</button>
            </div>
          </div>
        </div>
      </section>

      <ScanPicker groups={perScan} value={scanFilter} onChange={pickScan} unit="endpoint" inspectScan={inspectScan} />

      <section className="ov-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }} aria-label="Validation summary">
        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Checks Passed</span><span className="ov-kpi-tag">Verified</span></div>
          <strong className="ov-kpi-val">{sum.passed} <small className="qr-kpi-of">/ {sum.applicable}</small></strong>
          <small className="ov-kpi-sub">Every checked endpoint passes</small>
        </div>
        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Checks Failed</span><span className="ov-kpi-tag">Blocked</span></div>
          <strong className="ov-kpi-val">{sum.failed}</strong>
          <small className="ov-kpi-sub">{sum.pending ? `+ ${sum.pending} post-quantum not yet in place` : 'Fix, then re-scan to verify'}</small>
        </div>
        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Endpoints To Re-verify</span><span className="ov-kpi-tag">Re-scan</span></div>
          <strong className="ov-kpi-val">{sum.gapEndpoints} <small className="qr-kpi-of">/ {sum.endpoints}</small></strong>
          <small className="ov-kpi-sub">Fail at least one check</small>
        </div>
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Last Verified</span><span className="ov-kpi-tag">Scan</span></div>
          <strong className="ov-kpi-val">{ageDays === null ? '—' : ageDays === 0 ? 'Today' : `${ageDays}d ago`}</strong>
          <small className="ov-kpi-sub">{lastScan ? `${lastScan.id} · ${shortWhen(lastWhen)}` : 'Scan deleted; results kept'}</small>
        </div>
      </section>

      <section className="cbom-filter-panel">
        <div className="cbom-cat-tabs" role="tablist" aria-label="Filter checks by domain">
          {['ALL', ...DOMAINS].map((dom) => (
            <button
              key={dom}
              type="button"
              role="tab"
              aria-selected={domainFilter === dom}
              className={`cbom-cat-tab ${domainFilter === dom ? 'active' : ''}`}
              onClick={() => setDomainFilter(dom)}
            >
              <span>{dom === 'ALL' ? 'All Checks' : dom}</span>
            </button>
          ))}
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Verification checks{selected ? ` · ${selected.id}` : ''}</h3>
            <p>Click a check to see how to verify a fix and which endpoints still fail it.</p>
          </div>
          <span className="eng-count-pill">{filtered.length} checks</span>
        </div>

        <div className="table cbom-table-wrap">
          <table>
            <thead>
              <tr>
                <th>Check</th>
                <th>Domain</th>
                <th>Verified with</th>
                <th>Result</th>
                <th>Endpoints failing</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((c) => {
                const isOpen = expandedId === c.id;
                const sample = c.failing[0] || '<host>:<port>';
                return (
                  <React.Fragment key={c.id}>
                    <tr className={`cbom-row ${isOpen ? 'is-open' : ''}`} onClick={() => setExpandedId(isOpen ? null : c.id)}>
                      <td>
                        <div className="cbom-asset-cell" style={{ whiteSpace: 'normal', maxWidth: 440 }}>
                          <strong className="ov-cell-strong">{c.title}</strong>
                          <small className="cbom-algo-sub">{c.target}</small>
                        </div>
                      </td>
                      <td><span className="cbom-app-tag">{c.domain}</span></td>
                      <td className="ov-cell-muted">{c.tool}</td>
                      <td><span className={`cbom-assess-pill tone-${TONE[c.st]}`}>{LABEL[c.st]}</span></td>
                      <td>
                        {!c.checked ? (
                          <span className="muted">—</span>
                        ) : c.failing.length === 0 ? (
                          <span className="cbom-clean-tag">0 of {c.checked}</span>
                        ) : (
                          <span className="cbom-weak-badge">{c.failing.length} of {c.checked} ▾</span>
                        )}
                      </td>
                    </tr>

                    {isOpen && (
                      <tr className="cbom-detail-tr">
                        <td colSpan={5}>
                          <div className="cbom-detail-box">
                            <div className="cbom-detail-grid">
                              <div className="cbom-detail-card">
                                <h4>Verify a fix</h4>
                                <pre className="val-cmd">{c.cmd(sample)}</pre>
                                <p className="cov-info-body"><strong>Passes when:</strong> {c.pass}</p>
                                <p className="cov-info-body">Then run a verification scan on the same target to update this page.</p>
                              </div>
                              <div className="cbom-detail-card">
                                <h4>Still failing ({c.failing.length})</h4>
                                {c.failing.length === 0 ? (
                                  <span className="cbom-clean-tag">{c.checked ? 'Every checked endpoint passes.' : 'Nothing to check in this scope.'}</span>
                                ) : (
                                  <div className="cbom-ports-row">
                                    {c.failing.map((ep) => <code key={ep} className="hist-id-chip">{ep}</code>)}
                                  </div>
                                )}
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
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">02</span>
          <div className="ov-panel-title-wrap">
            <h3>Results by scan</h3>
            <p>Checks passed in each scan. A scan is verified when every applicable check passes.</p>
          </div>
          <span className="eng-count-pill">{perScan.length} scans</span>
        </div>
        <div className="table cbom-table-wrap">
          <table>
            <thead>
              <tr>
                <th>Scan</th>
                <th>Endpoints</th>
                <th>Checks passed</th>
                <th>Failed checks</th>
                <th>Endpoints to re-verify</th>
                <th>Result</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {perScan.map((g) => {
                const s = g.sum;
                const active = g.id === scanFilter;
                const pct = s.applicable ? Math.round((s.passed / s.applicable) * 100) : 0;
                const tone = !s.applicable ? 'unassessed' : s.failed ? 'notls' : s.pending ? 'conventional' : 'hybrid';
                const label = !s.applicable ? 'Nothing to check' : s.failed ? 'Not verified' : s.pending ? 'Classical OK, PQC pending' : 'Verified';
                const failedNames = s.checks.filter((c) => c.st === 'bad').map((c) => c.title);
                return (
                  <tr key={g.id} className={active ? 'qr-res-active' : undefined}>
                    <td>
                      <div className="cbom-scan-cell">
                        <ScanLink g={g} />
                        <small>{g.scan ? `${scanTarget(g.scan)} · ${shortWhen(g.scan.completed_at || g.scan.created_at)}` : 'Deleted; results kept'}</small>
                      </div>
                    </td>
                    <td>{s.endpoints}</td>
                    <td>
                      <div className="qr-res-meter" title={`${s.passed} of ${s.applicable} applicable checks pass`}>
                        <div className="qr-res-track"><div className={`qr-res-fill ${pct === 100 ? 'qr-res-good' : pct >= 50 ? 'qr-res-warn' : 'qr-res-bad'}`} style={{ width: `${pct}%` }} /></div>
                        <span>{s.passed} / {s.applicable}</span>
                      </div>
                    </td>
                    <td style={{ whiteSpace: 'normal', minWidth: 200, maxWidth: 300 }}>
                      {failedNames.length ? <small className="qr-res-bad-text">{failedNames.join(', ')}</small> : <span className="cbom-clean-tag">None</span>}
                    </td>
                    <td>{s.gapEndpoints}</td>
                    <td><span className={`cbom-assess-pill tone-${tone}`}>{label}</span></td>
                    <td>
                      <button type="button" className="cbom-act-btn" onClick={() => pickScan(active ? 'ALL' : g.id)}>
                        {active ? 'Show all' : 'Show'}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
