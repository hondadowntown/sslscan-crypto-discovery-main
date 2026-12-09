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
        openPorts: (h.open_ports || []).map((p) => Number(typeof p === 'object' ? p.port : p)),
        cs: h.crypto_summary || {},
        certs: (h.certificates || []).filter((c) => c.type !== 'short'),
        hybridGroups: h.hybrid_groups || [],
      }))
      : [
        {
          ip: a.id,
          openPorts: latest?.discovered_open_ports || (a.port > 0 ? [a.port] : []),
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

function evaluateRequirements(assets) {
  const hosts = extractFlatHosts(assets);
  const tlsHosts = hosts.filter((h) => h.hasTls);

  const deprecatedProtoHosts = hosts
    .filter((h) => h.protos.some((p) => /ssl|1\.0|1\.1/i.test(p)))
    .map((h) => h.ip);

  const plaintextHosts = hosts
    .filter((h) => !h.hasTls && h.openPorts.some((p) => [80, 8080].includes(p)))
    .map((h) => h.ip);

  const weakCipherHosts = hosts
    .filter((h) => /RC4|DES|3DES|NULL|EXPORT/i.test(String(h.cs.weak_algorithms_detected || '')))
    .map((h) => h.ip);

  const weakKeyHosts = hosts
    .filter((h) => String(h.cs.certificate_key_length || '').includes('1024'))
    .map((h) => h.ip);

  const weakSigHosts = hosts
    .filter((h) => /md5|sha1/i.test(String(h.cs.certificate_signature_algorithm || '')))
    .map((h) => h.ip);

  const invalidCertHosts = hosts
    .filter((h) => isExpiredOrEpoch(h.cs.certificate_expiry_date))
    .map((h) => h.ip);

  // Detect shared certs (same subject + issuer + expiry across >1 host)
  const certUse = new Map();
  for (const h of hosts) {
    for (const c of h.certs) {
      const key = `${c.subject || ''}|${c.not_valid_before || ''}|${c.not_valid_after || ''}`;
      if (!certUse.has(key)) certUse.set(key, new Set());
      certUse.get(key).add(h.ip);
    }
  }
  const sharedCertHosts = Array.from(
    new Set(
      Array.from(certUse.values())
        .filter((s) => s.size > 1)
        .flatMap((s) => Array.from(s))
    )
  ).sort();

  const nonPqcTlsHosts = tlsHosts
    .filter((h) => (h.hybridGroups || []).length === 0)
    .map((h) => h.ip);

  const hasHosts = hosts.length > 0;
  const hasTlsHosts = tlsHosts.length > 0;

  const requirements = [
    {
      id: 'REQ-TLS-01',
      domain: 'Transport',
      standard: 'NIST SP 800-52r2',
      title: 'Eliminate Deprecated SSL/TLS Protocols',
      target: 'TLS 1.2 minimum; TLS 1.3 preferred (zero SSLv3, TLS 1.0, TLS 1.1)',
      priority: 'Critical',
      impacted: deprecatedProtoHosts,
      status: !hasTlsHosts ? 'Not Assessed' : deprecatedProtoHosts.length === 0 ? 'Compliant' : 'Gap Detected',
      action: 'Disable SSL 3.0, TLS 1.0, and TLS 1.1 on all routers, embedded appliances, and web gateways.',
    },
    {
      id: 'REQ-TLS-02',
      domain: 'Transport',
      standard: 'NIST SP 800-52r2',
      title: 'Enforce Encryption in Transit on Web Services',
      target: 'HTTPS / TLS enabled on all HTTP endpoints (redirect port 80 -> 443)',
      priority: 'High',
      impacted: plaintextHosts,
      status: !hasHosts ? 'Not Assessed' : plaintextHosts.length === 0 ? 'Compliant' : 'Gap Detected',
      action: 'Provision TLS certificates on plaintext HTTP hosts or decommission unused port 80 listeners.',
    },
    {
      id: 'REQ-CIP-01',
      domain: 'Ciphers',
      standard: 'NIST SP 800-52r2',
      title: 'AEAD-Only Modern Cipher Suites',
      target: 'AES-256-GCM / AES-128-GCM / ChaCha20-Poly1305 (zero RC4, DES, 3DES, NULL)',
      priority: 'Critical',
      impacted: weakCipherHosts,
      status: !hasTlsHosts ? 'Not Assessed' : weakCipherHosts.length === 0 ? 'Compliant' : 'Gap Detected',
      action: 'Remove RC4, DES, 3DES (Sweet32), and MD5-MAC cipher suites from server TLS configurations.',
    },
    {
      id: 'REQ-PKI-01',
      domain: 'Certificates',
      standard: 'NIST SP 800-57 Part 1',
      title: 'Minimum Public-Key Strength (RSA >= 2048-bit / ECDSA P-256+)',
      target: 'RSA-2048/3072 or ECDSA P-256/P-384 (zero 1024-bit RSA keys)',
      priority: 'Critical',
      impacted: weakKeyHosts,
      status: !hasTlsHosts ? 'Not Assessed' : weakKeyHosts.length === 0 ? 'Compliant' : 'Gap Detected',
      action: 'Re-key all 1024-bit RSA endpoints with >= 2048-bit RSA or ECDSA P-256+ certificates.',
    },
    {
      id: 'REQ-PKI-02',
      domain: 'Certificates',
      standard: 'NIST SP 800-131Ar2',
      title: 'Strong Certificate Signature Hashing (SHA-256+)',
      target: 'sha256WithRSAEncryption / ecdsa-with-SHA256+ (zero MD5 / SHA-1)',
      priority: 'Critical',
      impacted: weakSigHosts,
      status: !hasTlsHosts ? 'Not Assessed' : weakSigHosts.length === 0 ? 'Compliant' : 'Gap Detected',
      action: 'Replace MD5/SHA-1 signed certificates and upgrade legacy root/intermediate CAs.',
    },
    {
      id: 'REQ-PKI-03',
      domain: 'Certificates',
      standard: 'RFC 5280',
      title: 'Valid Certificate Lifecycle & Accurate Device Clocks',
      target: 'Active certificates within valid window (zero expired or 1969–1972 epoch-default dates)',
      priority: 'High',
      impacted: invalidCertHosts,
      status: !hasTlsHosts ? 'Not Assessed' : invalidCertHosts.length === 0 ? 'Compliant' : 'Gap Detected',
      action: 'Synchronize NTP clocks on embedded devices and renew expired or epoch-default certificates.',
    },
    {
      id: 'REQ-PKI-04',
      domain: 'Certificates',
      standard: 'PKI Hygiene Baseline',
      title: 'Unique Per-Endpoint Certificate Identity',
      target: '1 unique keypair/certificate per endpoint (no shared device certificates)',
      priority: 'Medium',
      impacted: sharedCertHosts,
      status: !hasTlsHosts ? 'Not Assessed' : sharedCertHosts.length === 0 ? 'Compliant' : 'Gap Detected',
      action: 'Issue unique device certificates per endpoint to prevent lateral compromise from shared private keys.',
    },
    {
      id: 'REQ-PQC-01',
      domain: 'Post-Quantum',
      standard: 'NIST FIPS 203 (ML-KEM)',
      title: 'Hybrid Post-Quantum Key Exchange Readiness',
      target: 'TLS 1.3 with hybrid X25519MLKEM768 key exchange on high-sensitivity gateways',
      priority: 'High',
      impacted: nonPqcTlsHosts,
      status: tlsHosts.length === 0 ? 'Not Assessed' : nonPqcTlsHosts.length === 0 ? 'Compliant' : 'Transition Required',
      action: 'Upgrade TLS terminators to OpenSSL 3.5+ / BoringSSL / PQC-enabled load balancers supporting ML-KEM hybrid groups.',
    },
  ];

  const allImpacted = new Set(requirements.flatMap((r) => r.impacted));
  return { hosts, requirements, impactedHostCount: allImpacted.size };
}

export default function TargetRequirementsPage({ assets = [] }) {
  const [domainFilter, setDomainFilter] = useState('ALL');
  const [expandedId, setExpandedId] = useState(null);

  const { hosts, requirements, impactedHostCount } = useMemo(() => evaluateRequirements(assets), [assets]);

  const passingCount = requirements.filter((r) => r.status === 'Compliant').length;
  const failingCount = requirements.filter((r) => r.status === 'Gap Detected').length;
  const transitionCount = requirements.filter((r) => r.status === 'Transition Required').length;

  const filtered = domainFilter === 'ALL'
    ? requirements
    : requirements.filter((r) => r.domain === domainFilter);

  const exportCsv = () => {
    const header = ['Requirement ID', 'Domain', 'Standard', 'Requirement', 'Target State', 'Priority', 'Status', 'Impacted Count', 'Impacted Hosts'];
    const lines = [
      header.join(','),
      ...filtered.map((r) =>
        [r.id, r.domain, r.standard, r.title, r.target, r.priority, r.status, r.impacted.length, r.impacted.join('; ')]
          .map((v) => `"${String(v).replace(/"/g, '""')}"`)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'zeno-target-cryptographic-requirements.csv';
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
              04 DESIGN · CRYPTOGRAPHIC TARGET ARCHITECTURE &amp; REQUIREMENTS
            </span>
            <h2>Target Cryptographic Requirements</h2>

          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{requirements.length} Target Controls</span>
              <span className="diw-hero-pill diw-hero-pill-live">{passingCount} Compliant</span>
              {failingCount > 0 && (
                <span className="diw-hero-pill cbom-pill-warn">{failingCount} Gaps</span>
              )}
              <span className="diw-hero-pill">{hosts.length} Hosts Checked</span>
            </div>
            <div className="ov-hero-btns">
              <button type="button" className="diw-hero-cta" onClick={exportCsv}>
                Export Policy Matrix CSV
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <section className="ov-kpi-grid" aria-label="Target requirement metrics">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Target Controls</span>
            <span className="ov-kpi-tag">Baseline</span>
          </div>
          <strong className="ov-kpi-val">{requirements.length}</strong>
          <small className="ov-kpi-sub">NIST + NCA cryptographic policies</small>
        </div>

        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Compliant</span>
            <span className="ov-kpi-tag">Pass</span>
          </div>
          <strong className="ov-kpi-val">{passingCount}</strong>
          <small className="ov-kpi-sub">Zero violating endpoints</small>
        </div>

        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Gaps Detected</span>
            <span className="ov-kpi-tag">Action</span>
          </div>
          <strong className="ov-kpi-val">{failingCount}</strong>
          <small className="ov-kpi-sub">Immediate classical / PKI gaps</small>
        </div>

        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">PQC Transition</span>
            <span className="ov-kpi-tag">FIPS 203</span>
          </div>
          <strong className="ov-kpi-val">{transitionCount}</strong>
          <small className="ov-kpi-sub">Post-quantum target controls</small>
        </div>

        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Impacted Hosts</span>
            <span className="ov-kpi-tag">Remediation</span>
          </div>
          <strong className="ov-kpi-val">{impactedHostCount}</strong>
          <small className="ov-kpi-sub">Unique hosts with 1+ policy gap</small>
        </div>
      </section>

      {/* Domain Filter Bar */}
      <section className="cbom-filter-panel">
        <div className="cbom-cat-tabs" role="tablist" aria-label="Filter requirements by domain">
          {['ALL', 'Transport', 'Ciphers', 'Certificates', 'Post-Quantum'].map((dom) => (
            <button
              key={dom}
              type="button"
              role="tab"
              aria-selected={domainFilter === dom}
              className={`cbom-cat-tab ${domainFilter === dom ? 'active' : ''}`}
              onClick={() => setDomainFilter(dom)}
            >
              <span>{dom === 'ALL' ? 'All Domains' : dom}</span>
            </button>
          ))}
        </div>
      </section>

      {/* Policy Evaluation Matrix */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Target Cryptographic Policy Matrix</h3>
            <p>Click any control to view recommended remediation steps and exact impacted hosts.</p>
          </div>
          <span className="eng-count-pill">{filtered.length} controls</span>
        </div>

        <div className="table cbom-table-wrap">
          <table>
            <thead>
              <tr>
                <th>Control &amp; Standard</th>
                <th>Target Requirement</th>
                <th>Priority</th>
                <th>Live Status</th>
                <th>Impacted Hosts</th>
              </tr>
            </thead>
            <tbody>
              {filtered.map((req) => {
                const isOpen = expandedId === req.id;
                const statusTone =
                  req.status === 'Compliant'
                    ? 'hybrid'
                    : req.status === 'Transition Required'
                      ? 'conventional'
                      : req.status === 'Not Assessed'
                        ? 'unassessed'
                        : 'notls';
                return (
                  <React.Fragment key={req.id}>
                    <tr
                      className={`cbom-row ${isOpen ? 'is-open' : ''}`}
                      onClick={() => setExpandedId(isOpen ? null : req.id)}
                    >
                      <td>
                        <div className="cbom-asset-cell">
                          <code className="hist-id-chip">{req.id}</code>
                          <div className="cbom-asset-meta">
                            <span className="cbom-app-tag">{req.domain}</span>
                            <span>{req.standard}</span>
                          </div>
                        </div>
                      </td>
                      <td>
                        <div className="cbom-asset-cell">
                          <strong className="ov-cell-strong">{req.title}</strong>
                          <small className="cbom-algo-sub">{req.target}</small>
                        </div>
                      </td>
                      <td>
                        <span className={`badge ${req.priority.toLowerCase()}`}>{req.priority}</span>
                      </td>
                      <td>
                        <span className={`cbom-assess-pill tone-${statusTone}`}>{req.status}</span>
                      </td>
                      <td>
                        {req.impacted.length === 0 ? (
                          <span className="cbom-clean-tag">0 hosts</span>
                        ) : (
                          <span className="cbom-weak-badge">{req.impacted.length} host(s) ▾</span>
                        )}
                      </td>
                    </tr>

                    {isOpen && (
                      <tr className="cbom-detail-tr">
                        <td colSpan={5}>
                          <div className="cbom-detail-box">
                            <div className="cbom-detail-grid">
                              <div className="cbom-detail-card">
                                <h4>Recommended Engineering Action</h4>
                                <p className="cov-info-body">{req.action}</p>
                              </div>
                              <div className="cbom-detail-card">
                                <h4>Impacted Endpoints ({req.impacted.length})</h4>
                                {req.impacted.length === 0 ? (
                                  <span className="cbom-clean-tag">✓ All scanned endpoints meet this target requirement.</span>
                                ) : (
                                  <div className="cbom-ports-row">
                                    {req.impacted.map((ip) => (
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

      {/* Approved Target Cryptographic Reference Standard */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">02</span>
          <div className="ov-panel-title-wrap">
            <h3>Approved Enterprise Target Standard</h3>
            <p>Reference target cryptographic profile for new deployments and PQC migration wave planning.</p>
          </div>
          <span className="eng-count-pill">Reference Profile</span>
        </div>

        <div className="cov-key-grid" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))' }}>
          <div className="cov-key-box">
            <span>Transport Protocol</span>
            <strong>TLS 1.3 (RFC 8446)</strong>
          </div>
          <div className="cov-key-box">
            <span>Key Exchange (Hybrid PQC)</span>
            <strong>X25519MLKEM768 (FIPS 203)</strong>
          </div>
          <div className="cov-key-box">
            <span>Symmetric AEAD Cipher</span>
            <strong>AES-256-GCM / ChaCha20-Poly1305</strong>
          </div>
          <div className="cov-key-box">
            <span>Signatures &amp; PKI</span>
            <strong>ECDSA P-384 / RSA-3072 → ML-DSA (FIPS 204)</strong>
          </div>
        </div>
      </section>
    </div>
  );
}
