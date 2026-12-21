import React, { useMemo, useState } from 'react';
import TablePagination, { usePagination } from '../components/TablePagination.jsx';
import ScanPicker from '../components/ScanPicker.jsx';

import { checkSsh, checkTls, hasPqc, isSsh, isTls, uncheckedReason } from './dashboardShared.jsx';
import { groupByScanId, scanOptionLabel } from '../utils/scanScope.js';

function isDeprecatedProto(proto) {
  const p = String(proto || '').toLowerCase();
  return p.includes('ssl') || p.includes('1.0') || p.includes('1.1');
}

const CHECKED_STATES = ['confirmed_tls', 'confirmed_ssh'];
const NOT_CHECKED_STATES = ['unsupported_protocol', 'failed_handshake', 'open_port_only', 'not_assessed'];

/**
 * One row per host, built from the analysed enterprise data (the same services, checks and
 * certificates the dashboards use), so this page cannot disagree with them.
 */
function buildCoverageModel(enterpriseData) {
  const assets = Array.isArray(enterpriseData?.assets) ? enterpriseData.assets : [];
  const services = Array.isArray(enterpriseData?.services) ? enterpriseData.services : [];
  const certs = Array.isArray(enterpriseData?.certificates?.items) ? enterpriseData.certificates.items : [];
  const algs = Array.isArray(enterpriseData?.algorithm_inventory?.all) ? enterpriseData.algorithm_inventory.all : [];

  const assetById = new Map(assets.map((a) => [a.id, a]));
  const hostMap = new Map();
  const hostOf = (a) => String(a.host || '').trim();

  for (const a of assets) {
    const host = hostOf(a);
    if (!host || host.includes('/')) continue; // a subnet record is not a host
    const h = hostMap.get(host) || {
      ip: host,
      name: null,
      applications: new Set(),
      services: new Map(),
      scanId: null,
      lastAssessed: null,
      scanError: null,
    };
    if (a.display_name && a.display_name !== host && !h.name) h.name = a.display_name;
    if (a.application && a.application !== 'Unassigned') h.applications.add(a.application);
    if (a.last_scan_error) h.scanError = a.last_scan_error;
    if (a.latest_scan_id && (!h.lastAssessed || String(a.last_assessed) > String(h.lastAssessed))) {
      h.scanId = a.latest_scan_id;
      h.lastAssessed = a.last_assessed;
    }
    hostMap.set(host, h);
  }
  for (const s of services) {
    const a = assetById.get(s.asset_id);
    const h = a && hostMap.get(hostOf(a));
    if (!h || !(s.port > 0)) continue;
    const prev = h.services.get(s.port);
    // Two records for one host (e.g. a subnet scan and a direct scan): keep the checked one.
    if (!prev || (!CHECKED_STATES.includes(prev.crypto_status) && CHECKED_STATES.includes(s.crypto_status))) {
      h.services.set(s.port, s);
    }
  }

  const certsByEndpoint = new Map();
  for (const c of certs) {
    if (c.chain_role && c.chain_role !== 'leaf') continue;
    for (const ep of c.associated_endpoints || []) certsByEndpoint.set(ep, c);
  }

  const hosts = [];
  const protoCounts = new Map();
  let hybridObservedHosts = 0;

  for (const h of hostMap.values()) {
    const svcs = Array.from(h.services.values()).sort((x, y) => x.port - y.port);
    const checked = svcs.filter((s) => CHECKED_STATES.includes(s.crypto_status));
    const notChecked = svcs.filter((s) => NOT_CHECKED_STATES.includes(s.crypto_status));

    const protocols = Array.from(new Set(checked.flatMap((s) => s.tls_ssh_versions || []))).sort();
    for (const p of protocols) protoCounts.set(p, (protoCounts.get(p) || 0) + 1);

    const diag = new Set();
    for (const s of checked) {
      if (isTls(s)) {
        const c = checkTls(s);
        if (c.weak.length) diag.add(`${c.weak.join('/')} enabled`);
        if (c.ciphers.length) diag.add('Weak ciphers');
        const dh = Number(s.evidence?.min_dh_bits) || 0;
        if (dh > 0 && dh < 2048) diag.add(`DH ${dh}-bit`);
        if (!c.enabled.has('TLS 1.3')) diag.add('No TLS 1.3');
        const cert = certsByEndpoint.get(s.endpoint);
        if (cert) {
          if (/RSA/i.test(cert.pk_algorithm) && cert.pk_bits && cert.pk_bits < 2048) diag.add(`RSA-${cert.pk_bits} certificate`);
          if (cert.validity_status === 'expired') diag.add('Certificate expired');
          if (cert.validity_status === 'suspicious_metadata') diag.add('Certificate dates invalid');
          if (cert.self_signed) diag.add('Self-signed');
        }
      } else if (isSsh(s)) {
        const c = checkSsh(s);
        if (c.result !== 'pass') diag.add(`SSH: ${c.weak.length ? c.weak.join(', ') : c.reason}`);
      }
    }

    const pqc = checked.some(hasPqc);
    if (pqc) hybridObservedHosts += 1;

    let statusTone;
    let tlsStatus;
    if (checked.length) {
      statusTone = 'assessed';
      const kinds = [checked.some(isTls) && 'TLS', checked.some(isSsh) && 'SSH'].filter(Boolean).join(' + ');
      tlsStatus = notChecked.length ? `${kinds} checked; ${notChecked.length} port(s) not checked` : `${kinds} checked`;
    } else if (h.scanError) {
      statusTone = 'not_assessed';
      tlsStatus = `Scan failed: ${h.scanError}`;
    } else if (notChecked.length) {
      statusTone = 'not_assessed';
      tlsStatus = notChecked.map((s) => `${s.port}: ${uncheckedReason(s)}`).join('; ');
    } else {
      statusTone = 'no_tls';
      tlsStatus = svcs.length ? 'Plain HTTP only, no encryption' : 'No open ports found';
    }

    hosts.push({
      ip: h.ip,
      name: h.name || h.ip,
      application: Array.from(h.applications).join(', ') || 'Unassigned',
      openPorts: svcs.map((s) => s.port),
      protocols,
      tlsStatus,
      statusTone,
      diagFlags: Array.from(diag),
      pqcStatus: !checked.length ? 'not_applicable' : pqc ? 'hybrid_observed' : 'no_hybrid_detected',
      scanId: h.scanId,
    });
  }
  hosts.sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));

  const protocols = Array.from(protoCounts.entries())
    .map(([name, count]) => ({ name, count, deprecated: isDeprecatedProto(name) }))
    .sort((a, b) => b.count - a.count);

  const namesOf = (group) => Array.from(new Set(algs.filter((a) => a.function_group === group).map((a) => a.name))).sort();
  const keySizes = new Map();
  for (const c of certs) {
    if (c.chain_role && c.chain_role !== 'leaf') continue;
    const k = `${c.pk_algorithm}${c.pk_bits ? `-${c.pk_bits}` : ''}`;
    keySizes.set(k, (keySizes.get(k) || 0) + 1);
  }

  return {
    hosts,
    protocols,
    assessedCount: hosts.filter((h) => h.statusTone === 'assessed').length,
    notAssessedCount: hosts.filter((h) => h.statusTone === 'not_assessed').length,
    noTlsCount: hosts.filter((h) => h.statusTone === 'no_tls').length,
    totalObservations: (enterpriseData?.crypto_register?.endpoint_observations || []).length,
    hybridObservedHosts,
    publicKeys: Array.from(keySizes.entries()).map(([k, n]) => `${k} (${n})`).sort(),
    symmetricAlgos: namesOf('Symmetric Encryption'),
    hashAlgos: namesOf('Hashes'),
  };
}

const isHostRecord = (a) => {
  const host = String(a?.host || '').trim();
  return host && !host.includes('/');
};

/** Hosts each scan found: from the services it recorded, plus hosts whose latest scan it was (no open ports). */
function hostsByScan(enterpriseData) {
  const assets = Array.isArray(enterpriseData?.assets) ? enterpriseData.assets : [];
  const assetById = new Map(assets.map((a) => [a.id, a]));
  const m = new Map();
  const add = (id, host) => {
    if (!id || !host) return;
    if (!m.has(id)) m.set(id, new Set());
    m.get(id).add(host);
  };
  for (const s of enterpriseData?.services || []) {
    const a = assetById.get(s.asset_id);
    if (a && isHostRecord(a)) add(s.scan_id, String(a.host).trim());
  }
  for (const a of assets) if (isHostRecord(a)) add(a.latest_scan_id, String(a.host).trim());
  return m;
}

/** The enterprise data cut down to what one scan found, so the same model builds this page for it. */
function scopeToScan(enterpriseData, scanId, hosts) {
  if (!enterpriseData || scanId === 'ALL') return enterpriseData;
  const services = (enterpriseData.services || []).filter((s) => s.scan_id === scanId);
  const svcIds = new Set(services.map((s) => s.id));
  const endpoints = new Set(services.map((s) => s.endpoint));
  const assets = (enterpriseData.assets || [])
    .filter((a) => isHostRecord(a) && hosts.has(String(a.host).trim()))
    .map((a) => ({ ...a, latest_scan_id: scanId, last_scan_error: a.latest_scan_id === scanId ? a.last_scan_error : null }));
  const items = (enterpriseData.certificates?.items || []).filter((c) => (c.associated_endpoints || []).some((ep) => endpoints.has(ep)));
  const all = (enterpriseData.algorithm_inventory?.all || []).filter((a) => (a.endpoints || []).some((ep) => endpoints.has(ep)));
  const obs = (enterpriseData.crypto_register?.endpoint_observations || []).filter((o) => svcIds.has(o.service_id));
  return {
    ...enterpriseData,
    assets,
    services,
    certificates: { ...enterpriseData.certificates, items },
    algorithm_inventory: { ...enterpriseData.algorithm_inventory, all },
    crypto_register: { ...enterpriseData.crypto_register, endpoint_observations: obs },
  };
}

export default function AnalyticsPage({ enterpriseData, scans = [], inspectScan }) {
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [search, setSearch] = useState('');
  const [scanFilter, setScanFilter] = useState('ALL');

  const scansById = useMemo(() => new Map(scans.map((s) => [s.id, s])), [scans]);
  const scanHosts = useMemo(() => hostsByScan(enterpriseData), [enterpriseData]);
  const scanGroups = useMemo(
    () =>
      groupByScanId(Array.from(scanHosts.keys()).map((id) => ({ scanId: id })), scansById)
        .filter((g) => g.id !== 'NONE')
        .map((g) => ({ ...g, count: scanHosts.get(g.id).size })),
    [scanHosts, scansById]
  );
  const selectedScan = scanFilter === 'ALL' ? null : scanGroups.find((g) => g.id === scanFilter) || null;

  const model = useMemo(
    () => buildCoverageModel(scopeToScan(enterpriseData, scanFilter, scanHosts.get(scanFilter) || new Set())),
    [enterpriseData, scanFilter, scanHosts]
  );
  const totalHosts = model.hosts.length;
  const pickScan = (id) => {
    setScanFilter(id);
    setStatusFilter('ALL');
    hostsPaged.setPage?.(1);
  };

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
              <span className="diw-hero-pill diw-hero-pill-live">{model.assessedCount} Checked</span>
              <span className="diw-hero-pill">{model.notAssessedCount + model.noTlsCount} Not Encrypted / Not Checked</span>
              <span className="diw-hero-pill">{model.totalObservations} Observations</span>
            </div>
          </div>
        </div>
      </section>

      <ScanPicker groups={scanGroups} value={scanFilter} onChange={pickScan} unit="host" inspectScan={inspectScan} />

      {/* Executive KPI Strip */}
      <section className="ov-kpi-grid" aria-label="Coverage metrics">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Live Hosts</span>
            <span className="ov-kpi-tag">Coverage</span>
          </div>
          <strong className="ov-kpi-val">{totalHosts}</strong>
          <small className="ov-kpi-sub">{selectedScan ? 'Hosts found by this scan' : 'Unique hosts observed across scans'}</small>
        </div>

        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Encryption Checked</span>
            <span className="ov-kpi-tag">Verified</span>
          </div>
          <strong className="ov-kpi-val">{model.assessedCount}</strong>
          <small className="ov-kpi-sub">Hosts with TLS or SSH evidence</small>
        </div>

        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Not Assessed</span>
            <span className="ov-kpi-tag">Protocol</span>
          </div>
          <strong className="ov-kpi-val">{model.notAssessedCount}</strong>
          <small className="ov-kpi-sub">Open ports the scanner could not check</small>
        </div>

        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">No Encryption</span>
            <span className="ov-kpi-tag">Plaintext</span>
          </div>
          <strong className="ov-kpi-val">{model.noTlsCount}</strong>
          <small className="ov-kpi-sub">Only plain HTTP, or no open ports</small>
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
              <span className="cov-info-kicker">Post-Quantum Key Exchange</span>
              <p className="cov-info-body">
                {model.hybridObservedHosts > 0
                  ? `Post-quantum key exchange offered on ${model.hybridObservedHosts} of ${model.assessedCount} checked host(s).`
                  : `No post-quantum key exchange found on the ${model.assessedCount} checked host(s).`}
              </p>
            </div>

            <div className="cov-key-grid">
              <div className="cov-key-box">
                <span>Certificate Keys</span>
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
            <p>Open ports, what could be checked, and the problems found on each host.</p>
          </div>
          <span className="eng-count-pill">{filteredHosts.length} of {totalHosts} hosts</span>
        </div>

        <div className="cov-filter-row">
          <div className="cbom-cat-tabs">
            {[
              { id: 'ALL', label: `All (${totalHosts})` },
              { id: 'assessed', label: `Checked (${model.assessedCount})` },
              { id: 'not_assessed', label: `Not Assessed (${model.notAssessedCount})` },
              { id: 'no_tls', label: `No Encryption (${model.noTlsCount})` },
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
                  <th>Open Ports</th>
                  <th>Status</th>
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
                        h.statusTone === 'assessed' ? <span className="cbom-clean-tag">No issues</span> : <span className="muted">—</span>
                      )}
                    </td>
                    <td>
                      {h.scanId && inspectScan && scansById.has(h.scanId) ? (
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

    </div>
  );
}
