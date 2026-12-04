import React, { useMemo, useState } from 'react';
import { sevBadge } from '../utils/uiHelpers.js';
import TablePagination, { usePagination } from '../components/TablePagination.jsx';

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

function assignRiskWave(r) {
  const sev = String(r.effective_severity || r.automated_severity || '').toLowerCase();
  const hay = `${r.rule_id || ''} ${r.component || ''} ${r.payload?.title || ''}`.toLowerCase();
  if (hay.includes('quantum') || hay.includes('pqc') || hay.includes('hndl') || hay.includes('ml-kem')) {
    return hay.includes('cert') || hay.includes('sign') ? 'wave4' : 'wave3';
  }
  if (sev === 'critical' || hay.includes('ssl') || hay.includes('rc4') || hay.includes('md5') || hay.includes('1024') || hay.includes('des') || hay.includes('expired')) {
    return 'wave1';
  }
  return 'wave2';
}

export default function MigrationRoadmapPage({ assets = [], risks = [], updateTreatment }) {
  const [waveFilter, setWaveFilter] = useState('ALL');

  const hosts = useMemo(() => extractFlatHosts(assets), [assets]);

  const waves = useMemo(() => {
    const w1Hosts = hosts
      .filter((h) => {
        const weak = String(h.cs.weak_algorithms_detected || '');
        const sig = String(h.cs.certificate_signature_algorithm || '');
        const key = String(h.cs.certificate_key_length || '');
        return (
          /ssl|rc4|des|3des|md5/i.test(weak) ||
          /md5|sha1/i.test(sig) ||
          key.includes('1024') ||
          isExpiredOrEpoch(h.cs.certificate_expiry_date)
        );
      })
      .map((h) => h.ip);

    const w2Hosts = hosts
      .filter((h) => {
        const hasOldTls = h.protos.some((p) => /1\.0|1\.1/i.test(p));
        const isPlainHttp = !h.hasTls && h.openPorts.some((p) => [80, 8080].includes(p));
        return hasOldTls || isPlainHttp;
      })
      .map((h) => h.ip);

    const w3Hosts = hosts
      .filter((h) => h.hasTls && (h.hybridGroups || []).length === 0)
      .map((h) => h.ip);

    const w4Hosts = hosts
      .filter((h) => h.certs.length > 0)
      .map((h) => h.ip);

    return [
      {
        id: 'wave1',
        num: 'WAVE 01',
        horizon: '0 – 30 Days',
        tone: 'critical',
        title: 'Emergency Classical Hygiene & Broken PKI',
        standard: 'NIST SP 800-52r2 / CA-B',
        summary: 'Eliminate immediately exploitable SSL 3.0, RC4/DES/3DES ciphers, MD5 signatures, 1024-bit RSA keys, and expired/epoch-default certificates.',
        hosts: w1Hosts,
        milestones: [
          'Disable SSL 3.0 & RC4/DES/3DES on legacy appliances',
          'Re-key all 1024-bit RSA & MD5-signed certificates to >= 2048-bit SHA-256',
          'Fix NTP clocks and renew expired / 1969–1972 epoch-default certificates',
        ],
      },
      {
        id: 'wave2',
        num: 'WAVE 02',
        horizon: '30 – 90 Days',
        tone: 'high',
        title: 'TLS 1.2 / 1.3 Baseline & Transport Hardening',
        standard: 'NCA NCS / Zero Trust',
        summary: 'Retire TLS 1.0/1.1 across network routers and web services, encrypt plaintext HTTP endpoints, and issue unique per-device certificates.',
        hosts: w2Hosts,
        milestones: [
          'Disable TLS 1.0 & TLS 1.1 on Netgear routers and embedded web interfaces',
          'Enable HTTPS or restrict plaintext port 80 services',
          'Replace shared certificates with unique per-endpoint identities',
        ],
      },
      {
        id: 'wave3',
        num: 'WAVE 03',
        horizon: '3 – 9 Months',
        tone: 'quantum',
        title: 'Hybrid Post-Quantum Key Exchange (HNDL Defense)',
        standard: 'NIST FIPS 203 (ML-KEM)',
        summary: 'Deploy TLS 1.3 with hybrid X25519MLKEM768 key exchange on internet-facing gateways, load balancers, and high-confidentiality applications.',
        hosts: w3Hosts,
        milestones: [
          'Upgrade TLS terminators to OpenSSL 3.5+ / BoringSSL / PQC-ready proxies',
          'Enable hybrid X25519MLKEM768 alongside classical ECDHE',
          'Verify negotiated hybrid groups with pqcscan in CI/CD & scheduled scans',
        ],
      },
      {
        id: 'wave4',
        num: 'WAVE 04',
        horizon: '9 – 18 Months',
        tone: 'blue',
        title: 'PQC Signatures, PKI Modernization & Crypto Agility',
        standard: 'NIST FIPS 204 / 205 (ML-DSA / SLH-DSA)',
        summary: 'Transition enterprise CAs, code signing, and service certificates to post-quantum digital signatures with automated certificate rotation.',
        hosts: w4Hosts,
        milestones: [
          'Inventory internal & vendor CA chains for ML-DSA / SLH-DSA support',
          'Establish automated ACME / short-lived certificate lifecycle management',
          'Integrate continuous CycloneDX 1.7 CBOM validation into release gates',
        ],
      },
    ];
  }, [hosts]);

  const mappedRisks = useMemo(
    () =>
      (risks || []).map((r) => ({
        ...r,
        waveId: assignRiskWave(r),
        effSev: r.effective_severity || r.automated_severity || 'Unknown',
        stateLabel: r.state || 'Open',
      })),
    [risks]
  );

  const resolvedRisks = mappedRisks.filter((r) => /resolv|mitigat|closed/i.test(r.stateLabel)).length;
  const progressPct = mappedRisks.length > 0 ? Math.round((resolvedRisks / mappedRisks.length) * 100) : 0;

  const filteredRisks = waveFilter === 'ALL'
    ? mappedRisks
    : mappedRisks.filter((r) => r.waveId === waveFilter);
  const risksPaged = usePagination(filteredRisks, 10);

  const exportCsv = () => {
    const header = ['Wave', 'Horizon', 'Title', 'Standard', 'Impacted Hosts Count', 'Impacted Hosts'];
    const lines = [
      header.join(','),
      ...waves.map((w) =>
        [w.num, w.horizon, w.title, w.standard, w.hosts.length, w.hosts.join('; ')]
          .map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'zeno-pqc-migration-roadmap.csv';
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
              04 DESIGN · PHASED PQC &amp; CRYPTOGRAPHIC MIGRATION ROADMAP
            </span>
            <h2>Migration Roadmap</h2>
            <p>
              Risk-prioritized 4-wave remediation plan sequencing immediate classical TLS/PKI fixes,
              hybrid ML-KEM key exchange rollout, and full post-quantum cryptographic agility.
            </p>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">4 Migration Waves</span>
              <span className="diw-hero-pill">{hosts.length} Scanned Hosts</span>
              <span className="diw-hero-pill">{mappedRisks.length} Tracked Risks</span>
              <span className="diw-hero-pill diw-hero-pill-live">{progressPct}% Resolved</span>
            </div>
            <div className="ov-hero-btns">
              <button type="button" className="diw-hero-cta" onClick={exportCsv}>
                Export Roadmap CSV
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <section className="ov-kpi-grid" aria-label="Migration wave counts">
        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Wave 1 · 0–30d</span>
            <span className="ov-kpi-tag">Immediate</span>
          </div>
          <strong className="ov-kpi-val">{waves[0].hosts.length}</strong>
          <small className="ov-kpi-sub">Hosts with broken crypto / PKI</small>
        </div>

        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Wave 2 · 30–90d</span>
            <span className="ov-kpi-tag">Short-Term</span>
          </div>
          <strong className="ov-kpi-val">{waves[1].hosts.length}</strong>
          <small className="ov-kpi-sub">Hosts with TLS 1.0/1.1 or HTTP</small>
        </div>

        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Wave 3 · 3–9m</span>
            <span className="ov-kpi-tag">FIPS 203</span>
          </div>
          <strong className="ov-kpi-val">{waves[2].hosts.length}</strong>
          <small className="ov-kpi-sub">TLS hosts for hybrid ML-KEM</small>
        </div>

        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Wave 4 · 9–18m</span>
            <span className="ov-kpi-tag">FIPS 204/205</span>
          </div>
          <strong className="ov-kpi-val">{waves[3].hosts.length}</strong>
          <small className="ov-kpi-sub">PKI endpoints for PQC certs</small>
        </div>

        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Remediation</span>
            <span className="ov-kpi-tag">Progress</span>
          </div>
          <strong className="ov-kpi-val">{progressPct}%</strong>
          <small className="ov-kpi-sub">{resolvedRisks} of {mappedRisks.length} risks resolved</small>
        </div>
      </section>

      {/* Panel 01: 4-Wave Phased Timeline */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Phased Migration Waves</h3>
            <p>Each wave is populated directly from your live discovered infrastructure and certificate telemetry.</p>
          </div>
          <span className="eng-count-pill">18-Month Horizon</span>
        </div>

        <div className="road-waves-grid">
          {waves.map((w) => (
            <article key={w.id} className={`road-wave-card tone-${w.tone}`}>
              <div className="road-wave-top">
                <span className="road-wave-badge">{w.num}</span>
                <span className="road-wave-horizon">{w.horizon}</span>
              </div>
              <h4>{w.title}</h4>
              <div className="road-wave-std">{w.standard}</div>
              <p className="road-wave-summary">{w.summary}</p>

              <ul className="road-milestones">
                {w.milestones.map((m) => (
                  <li key={m}>{m}</li>
                ))}
              </ul>

              <div className="road-wave-foot">
                <span className="road-hosts-lbl">Impacted Hosts ({w.hosts.length})</span>
                {w.hosts.length === 0 ? (
                  <span className="cbom-clean-tag">✓ 0 hosts in this wave</span>
                ) : (
                  <div className="cbom-ports-row">
                    {w.hosts.slice(0, 6).map((ip) => (
                      <code key={ip} className="hist-id-chip">{ip}</code>
                    ))}
                    {w.hosts.length > 6 && (
                      <span className="cbom-more-tag">+{w.hosts.length - 6} more</span>
                    )}
                  </div>
                )}
              </div>
            </article>
          ))}
        </div>
      </section>

      {/* Panel 02: Actionable Risk Backlog by Wave */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">02</span>
          <div className="ov-panel-title-wrap">
            <h3>Wave Remediation Backlog</h3>
            <p>Track and update live treatment status for every finding assigned to a migration wave.</p>
          </div>
          <span className="eng-count-pill">{filteredRisks.length} items</span>
        </div>

        <div className="cov-filter-row">
          <div className="cbom-cat-tabs">
            {[
              { id: 'ALL', label: `All Waves (${mappedRisks.length})` },
              { id: 'wave1', label: 'Wave 1 · Immediate' },
              { id: 'wave2', label: 'Wave 2 · Short-Term' },
              { id: 'wave3', label: 'Wave 3 · Hybrid PQC' },
              { id: 'wave4', label: 'Wave 4 · PQC PKI' },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                className={`cbom-cat-tab ${waveFilter === t.id ? 'active' : ''}`}
                onClick={() => setWaveFilter(t.id)}
              >
                {t.label}
              </button>
            ))}
          </div>
        </div>

        {filteredRisks.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No tracked risk items in this wave</strong>
            <p>Select another wave or run a scan to populate actionable remediation tasks.</p>
          </div>
        ) : (
          <>
          <div className="table cbom-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Wave</th>
                  <th>Asset &amp; Rule</th>
                  <th>Component</th>
                  <th>Severity</th>
                  <th>State</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                {risksPaged.pageItems.map((r) => {
                  const isResolved = /resolv|mitigat|closed/i.test(r.stateLabel);
                  const isProg = /progress|remediat/i.test(r.stateLabel);
                  return (
                    <tr key={r.id}>
                      <td><code className="hist-id-chip">{r.waveId.toUpperCase()}</code></td>
                      <td>
                        <div className="cbom-asset-cell">
                          <strong className="ov-cell-strong">{r.asset_id}</strong>
                          <small className="cbom-algo-sub">{r.rule_id}</small>
                        </div>
                      </td>
                      <td className="ov-cell-muted">{r.component}</td>
                      <td><span className={sevBadge(r.effSev)}>{r.effSev}</span></td>
                      <td>
                        <span className={`rr-state-pill state-${isResolved ? 'resolved' : isProg ? 'progress' : 'open'}`}>
                          {r.stateLabel}
                        </span>
                      </td>
                      <td>
                        <div className="cbom-actions">
                          {!isProg && !isResolved && (
                            <button
                              type="button"
                              className="cbom-act-btn"
                              onClick={() => updateTreatment(r.id, 'In Progress')}
                            >
                              Start
                            </button>
                          )}
                          {!isResolved ? (
                            <button
                              type="button"
                              className="cbom-act-btn primary"
                              onClick={() => updateTreatment(r.id, 'Resolved')}
                            >
                              Resolve
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="cbom-act-btn"
                              onClick={() => updateTreatment(r.id, 'Open')}
                            >
                              Reopen
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <TablePagination
            page={risksPaged.page}
            totalPages={risksPaged.totalPages}
            total={risksPaged.total}
            pageSize={risksPaged.pageSize}
            onPageChange={risksPaged.setPage}
            onPageSizeChange={risksPaged.setPageSize}
          />
          </>
        )}
      </section>
    </div>
  );
}
