import React, { useMemo, useState } from 'react';
import { sevBadge } from '../utils/uiHelpers.js';
import TablePagination, { usePagination } from '../components/TablePagination.jsx';

const NON_RAW_TLS_PORTS = {
  445: 'SMB',
  3306: 'MySQL',
  5432: 'PostgreSQL',
  1433: 'MSSQL',
  1521: 'Oracle',
};

const DEFAULT_SCANNED_PORTS = [22, 80, 443, 445, 1433, 3306, 5432, 8080, 8443];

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

function isDeprecatedProto(proto) {
  const p = String(proto || '').toLowerCase();
  return p.includes('ssl') || p.includes('1.0') || p.includes('1.1');
}

function isEpochOrExpired(dateStr) {
  if (!dateStr || dateStr === 'N/A' || dateStr === '-') return false;
  const ts = Date.parse(dateStr);
  return Number.isFinite(ts) && ts < Date.now();
}

function buildCoverageModel(analytics, assets, scans) {
  const hostMap = new Map();
  const protoCounts = new Map();
  const publicKeys = new Set();
  const symmetricKeys = new Set();
  const hashAlgos = new Set();
  let totalObservations = 0;
  let hybridObservedHosts = 0;

  for (const a of assets || []) {
    const ctx = a.context || {};
    const latest = a.latest || null;
    const appName = ctx.application_name || 'Unassigned';
    const scanId = a.latest_scan_id || null;

    if (Array.isArray(latest?.observations)) {
      totalObservations += latest.observations.length;
    }

    const subHosts = latest?.discovered_hosts || [];
    const list = subHosts.length > 0
      ? subHosts.map((h) => ({
        ip: h.host || h.ip || a.id,
        name: h.actual_name || h.hostname || h.host || a.id,
        openPorts: (h.open_ports || []).map((p) => Number(typeof p === 'object' ? p.port : p)),
        tlsPorts: (h.tls_ports || []).map(Number),
        cs: h.crypto_summary || {},
        certs: (h.certificates || []).filter((c) => c.type !== 'short'),
        ciphers: h.ciphers || [],
        hybridGroups: h.hybrid_groups || [],
        portsScanned: h.ports_scanned || null,
        tlsStatusOverride: h.tls_assessment_status || null,
      }))
      : [
        {
          ip: a.id,
          name: latest?.actual_asset_name || ctx.asset_name || a.id,
          openPorts: latest?.discovered_open_ports || (a.port > 0 ? [a.port] : []),
          tlsPorts: [],
          cs: latest?.crypto_summary || {},
          certs: (latest?.certificates || []).filter((c) => c.type !== 'short'),
          ciphers: latest?.ciphers || [],
          hybridGroups: latest?.hybrid_groups || [],
          portsScanned: null,
          tlsStatusOverride: null,
        },
      ];

    for (const item of list) {
      const protocols = [
        ...parseTokens(item.cs.ssl_version),
        ...parseTokens(item.cs.tls_version),
      ];
      const hasTls = protocols.length > 0 || item.certs.length > 0 || item.ciphers.length > 0;
      const unsupportedPorts = item.openPorts.filter((p) => NON_RAW_TLS_PORTS[p]);
      const portsScanned = Array.from(new Set([...(item.portsScanned || DEFAULT_SCANNED_PORTS), ...item.openPorts])).sort((x, y) => x - y);

      let tlsStatus = item.tlsStatusOverride;
      let statusTone = 'assessed';
      if (!tlsStatus) {
        if (hasTls) {
          tlsStatus = 'assessed';
          statusTone = 'assessed';
        } else if (unsupportedPorts.length > 0) {
          const names = unsupportedPorts.map((p) => `${NON_RAW_TLS_PORTS[p]}:${p}`).join(', ');
          tlsStatus = `not_assessed: TLS probe unsupported (${names})`;
          statusTone = 'not_assessed';
        } else {
          tlsStatus = 'no_tls_observed on scanned ports';
          statusTone = 'no_tls';
        }
      } else if (tlsStatus.startsWith('not_assessed')) {
        statusTone = 'not_assessed';
      } else if (tlsStatus.startsWith('no_tls')) {
        statusTone = 'no_tls';
      }

      const diagFlags = [];
      if (item.cs.certificate_key_length && item.cs.certificate_key_length.includes('1024')) {
        diagFlags.push('RSA-1024');
      }
      if (isEpochOrExpired(item.cs.certificate_expiry_date)) {
        diagFlags.push(
          String(item.cs.certificate_expiry_date || '').includes('1972')
            ? 'epoch_default_validity'
            : 'expired_at_scan_time'
        );
      }
      if (String(item.cs.certificate_signature_algorithm || '').toLowerCase().includes('md5')) {
        diagFlags.push('MD5-RSA');
      }
      const weakTokens = parseTokens(item.cs.weak_algorithms_detected);
      if (weakTokens.some((w) => /RC4|DES|3DES/i.test(w))) {
        diagFlags.push('weak_cipher');
      }

      // Separate key-size classes (Group B10)
      if (item.cs.certificate_key_length && item.cs.certificate_key_length !== 'N/A') {
        publicKeys.add(item.cs.certificate_key_length);
      }
      for (const hAlg of parseTokens(item.cs.hashing_algorithm)) {
        hashAlgos.add(hAlg);
      }
      for (const cAlg of parseTokens(item.cs.cryptographic_algorithm)) {
        if (!/^RSA$/i.test(cAlg)) symmetricKeys.add(cAlg);
      }

      if (item.hybridGroups.length > 0) hybridObservedHosts += 1;

      const existing = hostMap.get(item.ip);
      if (!existing || (hasTls && existing.statusTone !== 'assessed')) {
        hostMap.set(item.ip, {
          ip: item.ip,
          name: item.name,
          application: appName,
          openPorts: item.openPorts,
          portsScanned,
          protocols,
          tlsStatus,
          statusTone,
          diagFlags,
          pqcStatus: !hasTls ? 'not_applicable' : item.hybridGroups.length > 0 ? 'hybrid_observed' : 'no_hybrid_detected',
          scanId,
        });
      }
    }
  }

  const hosts = Array.from(hostMap.values()).sort((a, b) => a.ip.localeCompare(b.ip));

  for (const h of hosts) {
    for (const p of h.protocols) {
      protoCounts.set(p, (protoCounts.get(p) || 0) + 1);
    }
  }
  // Fallback to backend analytics.protocol_counts if hosts had none
  if (protoCounts.size === 0 && analytics?.protocol_counts) {
    for (const [k, v] of Object.entries(analytics.protocol_counts)) {
      protoCounts.set(k, Number(v) || 0);
    }
  }

  const protocols = Array.from(protoCounts.entries())
    .map(([name, count]) => ({ name, count, deprecated: isDeprecatedProto(name) }))
    .sort((a, b) => b.count - a.count);

  const assessedCount = hosts.filter((h) => h.statusTone === 'assessed').length;
  const notAssessedCount = hosts.filter((h) => h.statusTone === 'not_assessed').length;
  const noTlsCount = hosts.filter((h) => h.statusTone === 'no_tls').length;

  return {
    hosts,
    protocols,
    assessedCount,
    notAssessedCount,
    noTlsCount,
    totalObservations,
    hybridObservedHosts: hybridObservedHosts || (analytics?.hybrid_ready_assets ?? 0),
    publicKeys: Array.from(publicKeys).sort(),
    symmetricAlgos: Array.from(symmetricKeys).sort(),
    hashAlgos: Array.from(hashAlgos).sort(),
  };
}

export default function AnalyticsPage({ analytics, assets = [], scans = [], inspectScan }) {
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [search, setSearch] = useState('');

  const model = useMemo(() => buildCoverageModel(analytics, assets, scans), [analytics, assets, scans]);
  const totalHosts = model.hosts.length;

  const filteredHosts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return model.hosts.filter((h) => {
      if (statusFilter !== 'ALL' && h.statusTone !== statusFilter) return false;
      if (q) {
        const hay = [
          h.ip, h.name, h.application, h.tlsStatus, h.protocols.join(' '),
          h.openPorts.join(' '), h.diagFlags.join(' '),
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [model.hosts, statusFilter, search]);

  const hostsPaged = usePagination(filteredHosts, 10);
  const scansPaged = usePagination(scans, 10);
  const maxProtoCount = Math.max(1, ...model.protocols.map((p) => p.count));

  return (
    <div className="eng-shell">
      {/* Executive Hero Banner */}
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              02 DISCOVER · COVERAGE, PORT TELEMETRY &amp; EVIDENCE ASSURANCE
            </span>
            <h2>Coverage &amp; Evidence</h2>

          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{totalHosts} Live Hosts</span>
              <span className="diw-hero-pill diw-hero-pill-live">{model.assessedCount} TLS Assessed</span>
              <span className="diw-hero-pill">{model.notAssessedCount + model.noTlsCount} Non-TLS</span>
              <span className="diw-hero-pill">{model.totalObservations} Observations</span>
            </div>
          </div>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <section className="ov-kpi-grid" aria-label="Coverage metrics">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Live Hosts</span>
            <span className="ov-kpi-tag">Coverage</span>
          </div>
          <strong className="ov-kpi-val">{totalHosts}</strong>
          <small className="ov-kpi-sub">Unique hosts observed across scans</small>
        </div>

        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">TLS Assessed</span>
            <span className="ov-kpi-tag">Verified</span>
          </div>
          <strong className="ov-kpi-val">{model.assessedCount}</strong>
          <small className="ov-kpi-sub">Endpoints with TLS/cert evidence</small>
        </div>

        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Not Assessed</span>
            <span className="ov-kpi-tag">Protocol</span>
          </div>
          <strong className="ov-kpi-val">{model.notAssessedCount}</strong>
          <small className="ov-kpi-sub">MySQL/SMB requiring protocol probe</small>
        </div>

        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">No TLS Observed</span>
            <span className="ov-kpi-tag">Plaintext</span>
          </div>
          <strong className="ov-kpi-val">{model.noTlsCount}</strong>
          <small className="ov-kpi-sub">No TLS on scanned ports</small>
        </div>

        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Observations</span>
            <span className="ov-kpi-tag">Evidence</span>
          </div>
          <strong className="ov-kpi-val">{model.totalObservations}</strong>
          <small className="ov-kpi-sub">Tool-linked cryptographic records</small>
        </div>
      </section>

      {/* 2-Column Analytics: Protocol Adoption + Coverage & Key-Class Breakdown */}
      <div className="ov-analytics-grid">
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">01</span>
            <div className="ov-panel-title-wrap">
              <h3>TLS / SSL Protocol Adoption</h3>
              <p>Distribution of active transport protocols across assessed endpoints.</p>
            </div>
            <span className="eng-count-pill">{model.protocols.length} protocols</span>
          </div>

          {model.protocols.length === 0 ? (
            <div className="ov-empty-state">
              <strong>No protocol telemetry yet</strong>
              <p>Run a TLS discovery scan to measure protocol adoption.</p>
            </div>
          ) : (
            <div className="inv-algo-list">
              {model.protocols.map((p) => {
                const pct = Math.round((p.count / maxProtoCount) * 100);
                return (
                  <div className="inv-algo-row" key={p.name}>
                    <div className="inv-algo-top">
                      <div className="inv-algo-name-wrap">
                        <span className={`cbom-proto-chip ${p.deprecated ? 'deprecated' : p.name.includes('1.3') ? 'modern' : 'standard'}`}>
                          {p.name}
                        </span>
                        {p.deprecated && <span className="cbom-weak-badge">Deprecated</span>}
                      </div>
                      <span className="inv-algo-count">
                        <strong>{p.count}</strong> host(s)
                      </span>
                    </div>
                    <div className="ov-bar-track">
                      <div
                        className={`ov-bar-fill ${p.deprecated ? 'inv-bar-weak' : 'ov-bar-fill-classical'}`}
                        style={{ width: `${Math.max(4, pct)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </section>

        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">02</span>
            <div className="ov-panel-title-wrap">
              <h3>Assurance &amp; Primitive Summary</h3>
              <p>Separated key-class coverage and honest post-quantum probe statement.</p>
            </div>
            <span className="eng-count-pill">Audit View</span>
          </div>

          <div className="cov-summary-stack">
            <div className="cov-info-card">
              <span className="cov-info-kicker">Post-Quantum / Hybrid Key Exchange</span>
              <p className="cov-info-body">
                {model.hybridObservedHosts > 0
                  ? `Hybrid post-quantum key exchange observed on ${model.hybridObservedHosts} TLS host(s).`
                  : `No hybrid or post-quantum key exchange detected in the tested set (${model.assessedCount} TLS hosts evaluated; ${model.notAssessedCount + model.noTlsCount} non-TLS hosts marked not_applicable).`}
              </p>
            </div>

            <div className="cov-key-grid">
              <div className="cov-key-box">
                <span>Public-Key Sizes</span>
                <strong>{model.publicKeys.length > 0 ? model.publicKeys.join(' · ') : 'None observed'}</strong>
              </div>
              <div className="cov-key-box">
                <span>Symmetric Algorithms</span>
                <strong>{model.symmetricAlgos.length > 0 ? model.symmetricAlgos.join(', ') : 'None observed'}</strong>
              </div>
              <div className="cov-key-box">
                <span>Hash Primitives</span>
                <strong>{model.hashAlgos.length > 0 ? model.hashAlgos.join(', ') : 'None observed'}</strong>
              </div>
            </div>
          </div>
        </section>
      </div>

      {/* Panel 03: Per-Host Port Coverage & Assessment Matrix */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">03</span>
          <div className="ov-panel-title-wrap">
            <h3>Per-Host Port Coverage &amp; Assessment Status</h3>
            <p>Exact ports scanned, open ports, TLS probe status, and validity diagnostics per host.</p>
          </div>
          <span className="eng-count-pill">{filteredHosts.length} of {totalHosts} hosts</span>
        </div>

        <div className="cov-filter-row">
          <div className="cbom-cat-tabs">
            {[
              { id: 'ALL', label: `All (${totalHosts})` },
              { id: 'assessed', label: `TLS Assessed (${model.assessedCount})` },
              { id: 'not_assessed', label: `Not Assessed (${model.notAssessedCount})` },
              { id: 'no_tls', label: `No TLS Observed (${model.noTlsCount})` },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                className={`cbom-cat-tab ${statusFilter === t.id ? 'active' : ''}`}
                onClick={() => setStatusFilter(t.id)}
              >
                {t.label}
              </button>
            ))}
          </div>
          <input
            type="search"
            className="diw-search cbom-search"
            placeholder="Filter by IP, application, port, status, diagnostic..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        {filteredHosts.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No hosts match the current filter</strong>
            <p>Run a discovery scan or clear the filter to inspect per-host port coverage.</p>
          </div>
        ) : (
          <>
          <div className="table cbom-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Host / IP &amp; App</th>
                  <th>Open / Scanned Ports</th>
                  <th>TLS Assessment Status</th>
                  <th>Protocols</th>
                  <th>Diagnostics</th>
                  <th>Evidence</th>
                </tr>
              </thead>
              <tbody>
                {hostsPaged.pageItems.map((h) => (
                  <tr key={h.ip}>
                    <td>
                      <div className="cbom-asset-cell">
                        <strong className="ov-cell-strong">{h.ip}</strong>
                        <div className="cbom-asset-meta">
                          <span className="cbom-app-tag">{h.application}</span>
                          {h.name !== h.ip && <span>{h.name}</span>}
                        </div>
                      </div>
                    </td>
                    <td>
                      <div className="cbom-ports-row">
                        {h.openPorts.length > 0 ? (
                          h.openPorts.map((p) => (
                            <code key={p} className="diw-port-tag">:{p}</code>
                          ))
                        ) : (
                          <span className="muted">None open</span>
                        )}
                      </div>
                      <small className="cbom-algo-sub">Scanned: {h.portsScanned.join(', ')}</small>
                    </td>
                    <td>
                      <span
                        className={`cbom-assess-pill tone-${h.statusTone === 'assessed'
                            ? 'hybrid'
                            : h.statusTone === 'not_assessed'
                              ? 'conventional'
                              : 'notls'
                          }`}
                      >
                        {h.tlsStatus}
                      </span>
                    </td>
                    <td>
                      <div className="cbom-proto-list">
                        {h.protocols.length > 0 ? (
                          h.protocols.map((p) => (
                            <span
                              key={p}
                              className={`cbom-proto-chip ${isDeprecatedProto(p) ? 'deprecated' : p.includes('1.3') ? 'modern' : 'standard'}`}
                            >
                              {p}
                            </span>
                          ))
                        ) : (
                          <span className="cbom-proto-chip none">—</span>
                        )}
                      </div>
                    </td>
                    <td>
                      {h.diagFlags.length > 0 ? (
                        <div className="cbom-weak-chips">
                          {h.diagFlags.map((d) => (
                            <span key={d} className="cbom-weak-chip">{d}</span>
                          ))}
                        </div>
                      ) : (
                        <span className="cbom-clean-tag">Clean</span>
                      )}
                    </td>
                    <td>
                      {h.scanId && inspectScan ? (
                        <button
                          type="button"
                          className="cbom-act-btn primary"
                          onClick={() => inspectScan(h.scanId)}
                        >
                          Inspect ↗
                        </button>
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
            page={hostsPaged.page}
            totalPages={hostsPaged.totalPages}
            total={hostsPaged.total}
            pageSize={hostsPaged.pageSize}
            onPageChange={hostsPaged.setPage}
            onPageSizeChange={hostsPaged.setPageSize}
          />
          </>
        )}
      </section>

      {/* Panel 04: Scan Evidence Bundles */}
      {scans.length > 0 && (
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">04</span>
            <div className="ov-panel-title-wrap">
              <h3>Scan Evidence Runs</h3>
              <p>Traceable collector executions backing the coverage and cryptographic inventory above.</p>
            </div>
            <span className="eng-count-pill">{scans.length} runs</span>
          </div>

          <div className="table cbom-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Scan ID</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Worker</th>
                  <th>Execution</th>
                  <th>Evidence</th>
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
                      {inspectScan ? (
                        <button type="button" className="cbom-act-btn primary" onClick={() => inspectScan(s.id)}>
                          View Evidence ↗
                        </button>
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
          />
        </section>
      )}
    </div>
  );
}
