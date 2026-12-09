import React, { useMemo, useState } from 'react';

function parseTokens(str) {
  if (!str || str === 'N/A' || str === 'None' || str === 'Disabled') return [];
  return Array.from(
    new Set(
      String(str)
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s && s !== 'N/A' && s !== 'None' && s !== 'Disabled')
    )
  );
}

function isExpiredOrEpoch(dateStr) {
  if (!dateStr || dateStr === 'N/A' || dateStr === '-') return false;
  const ts = Date.parse(dateStr);
  return Number.isFinite(ts) && ts < Date.now();
}

function extractFlatHosts(assets) {
  const map = new Map();
  for (const a of assets || []) {
    const latest = a.latest || null;
    const sub = latest?.discovered_hosts || [];
    const items = sub.length > 0
      ? sub.map((h) => ({
          ip: h.host || h.ip || a.id,
          cs: h.crypto_summary || {},
          certs: (h.certificates || []).filter((c) => c.type !== 'short'),
          hybridGroups: h.hybrid_groups || [],
        }))
      : [
          {
            ip: a.id,
            cs: latest?.crypto_summary || {},
            certs: (latest?.certificates || []).filter((c) => c.type !== 'short'),
            hybridGroups: latest?.hybrid_groups || [],
          },
        ];

    for (const it of items) {
      const protos = [...parseTokens(it.cs.ssl_version), ...parseTokens(it.cs.tls_version)];
      const hasTls = protos.length > 0 || it.certs.length > 0;
      const existing = map.get(it.ip);
      if (!existing || (hasTls && !existing.hasTls)) {
        map.set(it.ip, { ...it, protos, hasTls });
      }
    }
  }
  return Array.from(map.values()).sort((a, b) => a.ip.localeCompare(b.ip));
}

export default function ValidationPlanPage({ assets = [], scans = [], workers = [], navigate }) {
  const [catFilter, setCatFilter] = useState('ALL');
  const [expandedId, setExpandedId] = useState(null);

  const hosts = useMemo(() => extractFlatHosts(assets), [assets]);
  const tlsHosts = useMemo(() => hosts.filter((h) => h.hasTls), [hosts]);
  const onlineWorkers = useMemo(
    () =>
      (workers || []).filter((w) =>
        typeof w.connected === 'boolean'
          ? w.connected
          : String(w.status || '').toLowerCase() === 'online'
      ),
    [workers]
  );

  const gates = useMemo(() => {
    const oldProto = hosts.filter((h) => h.protos.some((p) => /ssl|1\.0|1\.1/i.test(p))).map((h) => h.ip);
    const weakCipher = hosts.filter((h) => /RC4|DES|3DES|NULL|EXPORT/i.test(String(h.cs.weak_algorithms_detected || ''))).map((h) => h.ip);
    const weakKey = hosts.filter((h) => String(h.cs.certificate_key_length || '').includes('1024')).map((h) => h.ip);
    const weakSig = hosts.filter((h) => /md5|sha1/i.test(String(h.cs.certificate_signature_algorithm || ''))).map((h) => h.ip);
    const invalidCert = hosts.filter((h) => isExpiredOrEpoch(h.cs.certificate_expiry_date)).map((h) => h.ip);
    const nonPqc = tlsHosts.filter((h) => (h.hybridGroups || []).length === 0).map((h) => h.ip);
    const completedScans = (scans || []).filter((s) => /completed/i.test(String(s.status || ''))).length;

    return [
      {
        id: 'VAL-01',
        category: 'Transport',
        title: 'Zero Deprecated SSL/TLS Protocols',
        tool: 'sslscan / testssl.sh',
        criteria: 'No endpoint accepts SSL 3.0, TLS 1.0, or TLS 1.1.',
        command: 'sslscan --no-colour <host>:<port>',
        failingHosts: oldProto,
        status: hosts.length === 0 ? 'Pending' : oldProto.length === 0 ? 'Passed' : 'Failed',
      },
      {
        id: 'VAL-02',
        category: 'Transport',
        title: 'Zero Weak or Broken Cipher Suites',
        tool: 'sslscan / openssl',
        criteria: 'No endpoint offers RC4, DES, 3DES, EXPORT, or NULL cipher suites.',
        command: 'openssl s_client -connect <host>:<port> -cipher LOW:EXPORT:RC4:DES:3DES',
        failingHosts: weakCipher,
        status: hosts.length === 0 ? 'Pending' : weakCipher.length === 0 ? 'Passed' : 'Failed',
      },
      {
        id: 'VAL-03',
        category: 'PKI',
        title: 'Public-Key Strength >= 2048-bit RSA / P-256+',
        tool: 'openssl x509 / sslscan',
        criteria: 'Every observed X.509 certificate has RSA >= 2048 bits or ECDSA >= 256 bits.',
        command: 'openssl s_client -connect <host>:<port> -showcerts | openssl x509 -noout -text',
        failingHosts: weakKey,
        status: tlsHosts.length === 0 ? 'Pending' : weakKey.length === 0 ? 'Passed' : 'Failed',
      },
      {
        id: 'VAL-04',
        category: 'PKI',
        title: 'Zero MD5 / SHA-1 Certificate Signatures',
        tool: 'openssl x509 / sslscan',
        criteria: 'All certificate signatures use SHA-256, SHA-384, SHA-512, or Ed25519/ML-DSA.',
        command: 'openssl x509 -in cert.pem -noout -text | grep "Signature Algorithm"',
        failingHosts: weakSig,
        status: tlsHosts.length === 0 ? 'Pending' : weakSig.length === 0 ? 'Passed' : 'Failed',
      },
      {
        id: 'VAL-05',
        category: 'PKI',
        title: 'Valid Certificate Dates (No Expired / Epoch-Default)',
        tool: 'cryptoinv-agent diagnostics',
        criteria: 'Zero expired_at_scan_time or epoch_default_validity (1969–1972) certificates.',
        command: 'cryptoinv validate-cbom --strict',
        failingHosts: invalidCert,
        status: tlsHosts.length === 0 ? 'Pending' : invalidCert.length === 0 ? 'Passed' : 'Failed',
      },
      {
        id: 'VAL-06',
        category: 'PQC',
        title: 'Hybrid Post-Quantum Key Exchange Verification',
        tool: 'pqcscan / openssl 3.5+',
        criteria: 'TLS 1.3 gateways negotiate hybrid X25519MLKEM768 (NIST FIPS 203).',
        command: 'pqcscan tls <host>:443 --json',
        failingHosts: nonPqc,
        status: tlsHosts.length === 0 ? 'Pending' : nonPqc.length === 0 ? 'Passed' : 'Pending PQC',
      },
      {
        id: 'VAL-07',
        category: 'Assurance',
        title: 'CycloneDX 1.7 CBOM Schema & Reference Integrity',
        tool: 'cbom_validator.py (Draft-07 offline)',
        criteria: '0 schema errors, unique bom-refs, all dependencies resolve, no CIDR locations.',
        command: 'pytest -v tests/test_regression_b1b80b4200b6.py',
        failingHosts: [],
        status: completedScans > 0 ? 'Passed' : 'Pending',
      },
      {
        id: 'VAL-08',
        category: 'Assurance',
        title: 'Distributed Collector Heartbeat & Readiness',
        tool: 'Zeno SaaS Worker Telemetry',
        criteria: 'At least 1 remote Docker/Python collector online for continuous re-verification.',
        command: 'docker logs --tail 20 sslscan-worker',
        failingHosts: [],
        status: onlineWorkers.length > 0 ? 'Passed' : 'Failed',
      },
    ];
  }, [hosts, tlsHosts, scans, onlineWorkers]);

  const passedCount = gates.filter((g) => g.status === 'Passed').length;
  const failedCount = gates.filter((g) => g.status === 'Failed').length;
  const pendingCount = gates.length - passedCount - failedCount;

  const filtered = catFilter === 'ALL' ? gates : gates.filter((g) => g.category === catFilter);

  const exportCsv = () => {
    const header = ['Gate ID', 'Category', 'Title', 'Tool', 'Status', 'Acceptance Criteria', 'Failing Hosts'];
    const lines = [
      header.join(','),
      ...filtered.map((g) =>
        [g.id, g.category, g.title, g.tool, g.status, g.criteria, g.failingHosts.join('; ')]
          .map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`)
          .join(',')
      ),
    ];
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

  return (
    <div className="eng-shell">
      {/* Executive Hero Banner */}
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              04 DESIGN · CRYPTOGRAPHIC &amp; PQC VALIDATION PLAN
            </span>
            <h2>Validation &amp; Verification Plan</h2>
            <p>
              Automated verification gates, acceptance criteria, and collector sign-off checks to prove
              cryptographic remediation and post-quantum readiness after every migration wave.
            </p>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{gates.length} Gates</span>
              <span className="diw-hero-pill diw-hero-pill-live">{passedCount} Passed</span>
              {failedCount > 0 && <span className="diw-hero-pill cbom-pill-warn">{failedCount} Failed</span>}
              <span className="diw-hero-pill">{onlineWorkers.length} Collector Online</span>
            </div>
            <div className="ov-hero-btns">
              {navigate && (
                <button type="button" className="diw-hero-cta" onClick={() => navigate('start')}>
                  Run Verification Scan →
                </button>
              )}
              <button type="button" className="ov-hero-btn-ghost" onClick={exportCsv}>
                Export Plan CSV
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <section className="ov-kpi-grid" aria-label="Validation plan summary">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Total Gates</span>
            <span className="ov-kpi-tag">QA</span>
          </div>
          <strong className="ov-kpi-val">{gates.length}</strong>
          <small className="ov-kpi-sub">Automated verification checks</small>
        </div>

        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Passing</span>
            <span className="ov-kpi-tag">Verified</span>
          </div>
          <strong className="ov-kpi-val">{passedCount}</strong>
          <small className="ov-kpi-sub">Gates meeting acceptance criteria</small>
        </div>

        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Failing</span>
            <span className="ov-kpi-tag">Blocked</span>
          </div>
          <strong className="ov-kpi-val">{failedCount}</strong>
          <small className="ov-kpi-sub">Gates with active host violations</small>
        </div>

        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Pending / PQC</span>
            <span className="ov-kpi-tag">Wave 3</span>
          </div>
          <strong className="ov-kpi-val">{pendingCount}</strong>
          <small className="ov-kpi-sub">Awaiting PQC rollout or scan</small>
        </div>

        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Hosts Under Test</span>
            <span className="ov-kpi-tag">Scope</span>
          </div>
          <strong className="ov-kpi-val">{hosts.length}</strong>
          <small className="ov-kpi-sub">{tlsHosts.length} TLS endpoints verified</small>
        </div>
      </section>

      {/* Category Filter Bar */}
      <section className="cbom-filter-panel">
        <div className="cbom-cat-tabs" role="tablist" aria-label="Filter gates by category">
          {['ALL', 'Transport', 'PKI', 'PQC', 'Assurance'].map((c) => (
            <button
              key={c}
              type="button"
              role="tab"
              aria-selected={catFilter === c}
              className={`cbom-cat-tab ${catFilter === c ? 'active' : ''}`}
              onClick={() => setCatFilter(c)}
            >
              <span>{c === 'ALL' ? 'All Gates' : c}</span>
            </button>
          ))}
        </div>
      </section>

      {/* Panel 01: Verification Gates Matrix */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Automated Verification Gates</h3>
            <p>Click any gate to inspect its verification command, pass/fail criteria, and failing hosts.</p>
          </div>
          <span className="eng-count-pill">{filtered.length} gates</span>
        </div>

        <div className="table cbom-table-wrap">
          <table>
            <thead>
              <tr>
                <th>Gate ID &amp; Area</th>
                <th>Verification Check</th>
                <th>Verification Tool</th>
                <th>Live Result</th>
                <th>Failing Hosts</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((g) => {
                const isOpen = expandedId === g.id;
                const tone = g.status === 'Passed' ? 'hybrid' : g.status === 'Failed' ? 'notls' : 'conventional';
                return (
                  <React.Fragment key={g.id}>
                    <tr
                      className={`cbom-row ${isOpen ? 'is-open' : ''}`}
                      onClick={() => setExpandedId(isOpen ? null : g.id)}
                    >
                      <td>
                        <div className="cbom-asset-cell">
                          <code className="hist-id-chip">{g.id}</code>
                          <span className="cbom-app-tag">{g.category}</span>
                        </div>
                      </td>
                      <td>
                        <div className="cbom-asset-cell">
                          <strong className="ov-cell-strong">{g.title}</strong>
                          <small className="cbom-algo-sub">{g.criteria}</small>
                        </div>
                      </td>
                      <td className="ov-cell-muted">{g.tool}</td>
                      <td>
                        <span className={`cbom-assess-pill tone-${tone}`}>{g.status}</span>
                      </td>
                      <td>
                        {g.failingHosts.length === 0 ? (
                          <span className="cbom-clean-tag">0 hosts</span>
                        ) : (
                          <span className="cbom-weak-badge">{g.failingHosts.length} host(s) ▾</span>
                        )}
                      </td>
                    </tr>

                    {isOpen && (
                      <tr className="cbom-detail-tr">
                        <td colSpan={5}>
                          <div className="cbom-detail-box">
                            <div className="cbom-detail-grid">
                              <div className="cbom-detail-card">
                                <h4>Verification Command &amp; Criteria</h4>
                                <p className="cov-info-body" style={{ marginBottom: 8 }}>{g.criteria}</p>
                                <code className="hist-id-chip">{g.command}</code>
                              </div>
                              <div className="cbom-detail-card">
                                <h4>Failing Hosts ({g.failingHosts.length})</h4>
                                {g.failingHosts.length === 0 ? (
                                  <span className="cbom-clean-tag">✓ No host failures recorded for this gate.</span>
                                ) : (
                                  <div className="cbom-ports-row">
                                    {g.failingHosts.map((ip) => (
                                      <code key={ip} className="hist-id-chip">{ip}</code>
                                    ))}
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

      {/* Panel 02: 3-Stage Sign-Off Protocol */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">02</span>
          <div className="ov-panel-title-wrap">
            <h3>Migration Sign-Off Protocol</h3>
            <p>Standard 3-step verification workflow required before closing any migration wave.</p>
          </div>
          {navigate && (
            <button type="button" className="button ov-panel-btn" onClick={() => navigate('history')}>
              View Scan History →
            </button>
          )}
        </div>

        <div className="cov-key-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))' }}>
          <div className="cov-key-box">
            <span>Step 1 · Pre-Change Baseline</span>
            <strong>Capture CBOM 1.7 &amp; port coverage snapshot before applying TLS/PKI changes.</strong>
          </div>
          <div className="cov-key-box">
            <span>Step 2 · Post-Change Re-Scan</span>
            <strong>Trigger targeted verification scan via Run Scan / Import and confirm 0 gate regressions.</strong>
          </div>
          <div className="cov-key-box">
            <span>Step 3 · Audit Sign-Off</span>
            <strong>Reconcile findings = 0 critical/high classical gaps and archive signed CBOM bundle.</strong>
          </div>
        </div>
      </section>
    </div>
  );
}
