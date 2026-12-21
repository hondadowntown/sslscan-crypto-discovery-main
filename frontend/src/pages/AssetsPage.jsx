import React, { useMemo, useState } from 'react';
import { finishedNewestFirst, groupByScanId, newerScanMissing, scanOptionLabel, scanTarget, shortWhen } from "../utils/scanScope.js";
import { apiDownload } from '../api.js';
import TablePagination, { usePagination } from '../components/TablePagination.jsx';
import ScanPicker from '../components/ScanPicker.jsx';

function classifyCategory(assetType, openPorts = []) {
  const t = String(assetType || '').toLowerCase();
  const ports = (openPorts || []).map((p) => Number(typeof p === 'object' ? p.port : p));
  if (
    t.includes('database') || t.includes('mysql') || t.includes('postgres') ||
    t.includes('mssql') || t.includes('oracle') || t.includes('mongo') || t.includes('redis') ||
    ports.some((p) => [1433, 1521, 3306, 5432, 6379, 27017].includes(p))
  ) {
    return 'Database';
  }
  if (
    t.includes('network') || t.includes('router') || t.includes('switch') ||
    t.includes('firewall') || t.includes('gateway') || t.includes('vpn') || t.includes('load balancer')
  ) {
    return 'Network';
  }
  if (
    t.includes('server') || t.includes('web') || t.includes('api') ||
    t.includes('app') || t.includes('host') || t.includes('ssh') || t.includes('mail') ||
    ports.some((p) => [22, 80, 443, 8080, 8443].includes(p))
  ) {
    return 'Server';
  }
  return 'Endpoint';
}

function parseUniqueTokens(str) {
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

function buildAssetRow(asset) {
  const ctx = asset.context || {};
  const latest = asset.latest || null;
  const cs = latest?.crypto_summary || {};
  const hybridGroups = latest?.hybrid_groups || [];
  const certs = latest?.certificates || [];
  const ciphers = latest?.ciphers || [];
  const discoveredHosts = latest?.discovered_hosts || [];
  const openPortsArr = latest?.discovered_open_ports || (asset.port > 0 ? [asset.port] : []);

  const tlsVersions = parseUniqueTokens(cs.tls_version);
  const sslVersions = parseUniqueTokens(cs.ssl_version);
  const protocols = [...sslVersions, ...tlsVersions];

  const weakTokens = parseUniqueTokens(cs.weak_algorithms_detected);
  const certKeyStr = cs.certificate_key_length || '';
  if (certKeyStr.includes('1024') && !weakTokens.some((w) => w.includes('1024'))) {
    weakTokens.push('RSA-1024');
  }
  const hasWeak = weakTokens.length > 0 || protocols.some(isDeprecatedProto);

  let algorithm = 'Unknown';
  if (hybridGroups.length) {
    algorithm = hybridGroups[0];
  } else if (cs.cryptographic_algorithm && cs.cryptographic_algorithm !== 'N/A') {
    algorithm = cs.cryptographic_algorithm;
  } else if (certs.length && (certs[0].public_key_algorithm || certs[0].pk_algorithm)) {
    const alg = certs[0].public_key_algorithm || certs[0].pk_algorithm;
    const bits = certs[0].public_key_bits || certs[0].pk_bits;
    algorithm = bits ? `${alg}-${bits}` : alg;
  } else if (ciphers.length && ciphers[0].cipher) {
    algorithm = ciphers[0].cipher;
  }

  let assessment = 'Not assessed';
  let assessTone = 'unassessed';
  if (latest) {
    if (hybridGroups.length > 0) {
      assessment = 'Hybrid PQC';
      assessTone = 'hybrid';
    } else if (protocols.length === 0 && cs.encryption_enabled === 'No') {
      assessment = 'No TLS';
      assessTone = 'notls';
    } else {
      assessment = 'Conventional';
      assessTone = 'conventional';
    }
  }

  const assetType = latest?.detected_asset_type || ctx.asset_type || (discoveredHosts.length > 0 ? 'Subnet' : 'Auto-detect');
  const category = classifyCategory(assetType, openPortsArr);

  const cryptoType = hybridGroups.length
    ? 'Hybrid Key Exchange'
    : certs.length
      ? 'X.509 Certificate & TLS'
      : latest
        ? (protocols.length ? 'TLS Service' : 'Plaintext Service')
        : (ctx.asset_type || 'Endpoint');

  return {
    raw: asset,
    id: asset.id,
    name: latest?.actual_asset_name || ctx.asset_name || ctx.application_name || asset.id,
    target: asset.id,
    application: ctx.application_name || 'Unassigned',
    source: ctx.hosting_type || 'On-premises',
    environment: ctx.environment || 'Production',
    location: ctx.location || '',
    assetType,
    category,
    cryptoType,
    openPorts: openPortsArr,
    protocols,
    algorithm,
    keyLength: cs.key_length || certKeyStr || '-',
    hashing: cs.hashing_algorithm || '-',
    keyExchange: cs.key_exchange_algorithm || '-',
    signatureAlgo: cs.digital_signature_algorithm || cs.certificate_signature_algorithm || '-',
    cipherSuites: cs.cipher_suites || '-',
    certIssuer: cs.certificate_issuer || '-',
    certExpiry: cs.certificate_expiry_date || '-',
    certKeyLength: certKeyStr || '-',
    selfSigned: cs.self_signed_certificate || 'N/A',
    encryptionEnabled: cs.encryption_enabled === 'Yes' || protocols.length > 0,
    certCount: certs.length,
    weakTokens,
    hasWeak,
    assessment,
    assessTone,
    discoveredHosts,
    findingsCount: (latest?.findings || []).length,
    latestScanId: asset.latest_scan_id,
    isRange: String(asset.host || "").includes("/"),
    lastObserved: asset.last_observed || '',
  };
}

export default function AssetsPage({ assets, scans, setMessage, inspectScan }) {
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [sourceFilter, setSourceFilter] = useState('ALL');
  const [assessFilter, setAssessFilter] = useState('ALL');
  const [riskFilter, setRiskFilter] = useState('ALL');
  const [expandedId, setExpandedId] = useState(null);
  const [scanFilter, setScanFilter] = useState("ALL");
  const [groupByScan, setGroupByScan] = useState(true);

  const scansById = useMemo(() => new Map((scans || []).map((s) => [s.id, s])), [scans]);
  const rows = useMemo(() => {
    const finished = finishedNewestFirst(scans);
    return (assets || []).map((asset) => {
      const r = buildAssetRow(asset);
      const missingInNewer = newerScanMissing(
        { host: asset.host, port: asset.port, scanId: asset.latest_scan_id, lastObserved: asset.last_observed },
        finished
      );
      return { ...r, scan: scansById.get(asset.latest_scan_id) || null, missingInNewer };
    });
  }, [assets, scans, scansById]);

  // One entry per scan that reported assets, newest first; deleted scans are listed last.
  const scanGroups = useMemo(() => groupByScanId(rows, scansById, (r) => r.latestScanId), [rows, scansById]);
  const groupOrder = useMemo(() => new Map(scanGroups.map((g, i) => [g.id, i])), [scanGroups]);

  // Cards, category tabs and the hosting list follow the selected scan.
  const scopedRows = useMemo(
    () => (scanFilter === "ALL" ? rows : rows.filter((r) => (r.latestScanId || "NONE") === scanFilter)),
    [rows, scanFilter]
  );
  const selectedGroup = scanFilter === "ALL" ? null : scanGroups.find((g) => g.id === scanFilter) || null;
  const scopeLabel = selectedGroup
    ? `${selectedGroup.id}${selectedGroup.scan ? ` · ${scanTarget(selectedGroup.scan)}` : " (deleted)"}`
    : "All scans";

  const sources = useMemo(() => Array.from(new Set(scopedRows.map((r) => r.source))).sort(), [scopedRows]);

  const categoryCounts = useMemo(() => {
    const counts = { ALL: scopedRows.length, Network: 0, Database: 0, Server: 0, Endpoint: 0 };
    scopedRows.forEach((r) => {
      counts[r.category] = (counts[r.category] || 0) + 1;
    });
    return counts;
  }, [scopedRows]);

  // A scanned range (e.g. 192.168.2.0/24) sums up its hosts, which are also listed one by one:
  // count hosts and endpoints only, so nothing is counted twice.
  const kpis = useMemo(() => {
    const units = scopedRows.filter((r) => !r.isRange);
    const ranges = scopedRows.length - units.length;
    const total = units.length;
    const encrypted = units.filter((r) => r.encryptionEnabled).length;
    const weak = units.filter((r) => r.hasWeak).length;
    const hybrid = units.filter((r) => r.assessTone === 'hybrid').length;
    const certs = units.reduce((sum, r) => sum + (r.certCount || 0), 0);
    const missing = units.filter((r) => r.missingInNewer).length;
    return { total, ranges, encrypted, weak, hybrid, certs, missing };
  }, [scopedRows]);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return rows.filter((r) => {
      if (categoryFilter !== 'ALL' && r.category !== categoryFilter) return false;
      if (sourceFilter !== 'ALL' && r.source !== sourceFilter) return false;
      if (assessFilter !== 'ALL' && r.assessment !== assessFilter) return false;
      if (riskFilter === 'WEAK' && !r.hasWeak) return false;
      if (riskFilter === 'CLEAN' && r.hasWeak) return false;
      if (scanFilter !== "ALL" && (r.latestScanId || "NONE") !== scanFilter) return false;
      if (q) {
        const hay = [
          r.name, r.target, r.application, r.source, r.assetType, r.category,
          r.algorithm, r.certIssuer, r.protocols.join(' '), r.weakTokens.join(' '),
          r.openPorts.join(' '), r.latestScanId || '',
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    }).sort((a, b) => {
      if (!groupByScan) return 0;
      // Within a scan: the scanned range first, then hosts by IP.
      return (
        (groupOrder.get(a.latestScanId || "NONE") ?? 999) - (groupOrder.get(b.latestScanId || "NONE") ?? 999) ||
        Number(b.isRange) - Number(a.isRange) ||
        String(a.target).localeCompare(String(b.target), undefined, { numeric: true })
      );
    });
  }, [rows, search, categoryFilter, sourceFilter, assessFilter, riskFilter, scanFilter, groupByScan, groupOrder]);

  const paged = usePagination(filtered, 10);

  const exportCsv = () => {
    const header = [
      'Asset Name', 'Target', 'Application', 'Category', 'Hosting', 'Environment',
      'Open Ports', 'Protocols', 'Algorithms', 'Key Length', 'PQC Assessment',
      'Weak Algorithms', 'Certificates', 'Found By Scan', 'Scan Target', 'Last Seen', 'Not Found In',
    ];
    const lines = [
      header.join(','),
      ...filtered.map((r) =>
        [
          r.name, r.target, r.application, r.category, r.source, r.environment,
          r.openPorts.join('; '), r.protocols.join('; '), r.algorithm, r.keyLength,
          r.assessment, r.weakTokens.join('; '), r.certCount, r.latestScanId || '',
          r.scan ? scanTarget(r.scan) : r.latestScanId ? 'deleted' : '', shortWhen(r.lastObserved), r.missingInNewer?.id || '',
        ]
          .map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'zeno-cbom-inventory.csv';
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
              02 DISCOVER · CYCLONEDX CBOM 1.7 / 1.6 LIBRARY
            </span>
            <h2>CBOM Library &amp; Cryptographic Inventory</h2>

          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{kpis.total} Asset{kpis.total === 1 ? "" : "s"}</span>
              <span className="diw-hero-pill">{kpis.certs} Certificate{kpis.certs === 1 ? "" : "s"}</span>
              {kpis.weak > 0 && (
                <span className="diw-hero-pill cbom-pill-warn">{kpis.weak} Weak Crypto</span>
              )}
              <span className="diw-hero-pill diw-hero-pill-live">{kpis.hybrid} PQC Ready</span>
            </div>
            <div className="ov-hero-btns">
              <button
                type="button"
                className="diw-hero-cta"
                onClick={() =>
                  apiDownload('/api/cbom?version=1.7&download=1', 'zeno-cbom-1.7.json').catch((err) =>
                    setMessage({ type: 'error', text: err.message })
                  )
                }
              >
                Export CBOM 1.7
              </button>
              <button
                type="button"
                className="ov-hero-btn-ghost"
                onClick={() =>
                  apiDownload('/api/cbom?version=1.6&download=1', 'zeno-cbom-1.6.json').catch((err) =>
                    setMessage({ type: 'error', text: err.message })
                  )
                }
              >
                CBOM 1.6
              </button>
              <button type="button" className="ov-hero-btn-ghost" onClick={exportCsv}>
                CSV
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <ScanPicker groups={scanGroups} value={scanFilter} onChange={setScanFilter} unit="asset" inspectScan={inspectScan}>
        <label className="cbom-group-toggle">
          <input type="checkbox" checked={groupByScan} onChange={(e) => setGroupByScan(e.target.checked)} />
          Group by scan
        </label>
      </ScanPicker>

      <section className="ov-kpi-grid" aria-label="CBOM inventory summary">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">CBOM Assets</span>
            <span className="ov-kpi-tag">Inventory</span>
          </div>
          <strong className="ov-kpi-val">{kpis.total}</strong>
          <small className="ov-kpi-sub">
            {selectedGroup ? `Found by ${selectedGroup.id}` : "Hosts & endpoints"}
            {kpis.ranges > 0 ? ` · ${kpis.ranges} range${kpis.ranges > 1 ? "s" : ""} scanned` : ""}
            {kpis.missing > 0 ? ` · ${kpis.missing} not in newer scan` : ""}
          </small>
        </div>

        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">TLS Encrypted</span>
            <span className="ov-kpi-tag">In-Transit</span>
          </div>
          <strong className="ov-kpi-val">{kpis.encrypted}</strong>
          <small className="ov-kpi-sub">{kpis.total ? `${Math.round((kpis.encrypted / kpis.total) * 100)}% of assets use TLS/SSL` : "No assets"}</small>
        </div>

        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Weak Crypto</span>
            <span className="ov-kpi-tag">Action</span>
          </div>
          <strong className="ov-kpi-val">{kpis.weak}</strong>
          <small className="ov-kpi-sub">Deprecated TLS, RC4, DES, RSA-1024</small>
        </div>

        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">PQC / Hybrid</span>
            <span className="ov-kpi-tag">ML-KEM</span>
          </div>
          <strong className="ov-kpi-val">{kpis.hybrid}</strong>
          <small className="ov-kpi-sub">Quantum-resistant key exchange</small>
        </div>

        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Certificates</span>
            <span className="ov-kpi-tag">X.509</span>
          </div>
          <strong className="ov-kpi-val">{kpis.certs}</strong>
          <small className="ov-kpi-sub">Public key certs observed</small>
        </div>
      </section>

      {/* Category Tabs & Filter Bar */}
      <section className="cbom-filter-panel">
        <div className="cbom-cat-tabs" role="tablist" aria-label="Filter by asset category">
          {['ALL', 'Network', 'Database', 'Server', 'Endpoint'].map((cat) => (
            <button
              key={cat}
              type="button"
              role="tab"
              aria-selected={categoryFilter === cat}
              className={`cbom-cat-tab ${categoryFilter === cat ? 'active' : ''}`}
              onClick={() => setCategoryFilter(cat)}
            >
              <span>{cat === 'ALL' ? 'All Assets' : cat}</span>
              <span className="cbom-cat-count">{categoryCounts[cat] ?? 0}</span>
            </button>
          ))}
        </div>

        <div className="cbom-filter-controls">
          <input
            type="search"
            className="diw-search cbom-search"
            placeholder="Search host, IP, application, algorithm, issuer, port..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
          <select value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)} aria-label="Filter by hosting source">
            <option value="ALL">All Hosting Sources</option>
            {sources.map((s) => (
              <option key={s} value={s}>{s}</option>
            ))}
          </select>
          <select value={assessFilter} onChange={(e) => setAssessFilter(e.target.value)} aria-label="Filter by PQC assessment">
            <option value="ALL">All PQC Assessments</option>
            <option value="Hybrid PQC">Hybrid PQC</option>
            <option value="Conventional">Conventional</option>
            <option value="No TLS">No TLS</option>
            <option value="Not assessed">Not assessed</option>
          </select>
          <select value={riskFilter} onChange={(e) => setRiskFilter(e.target.value)} aria-label="Filter by crypto risk">
            <option value="ALL">All Crypto Risk</option>
            <option value="WEAK">Weak Crypto Only</option>
            <option value="CLEAN">No Weak Crypto</option>
          </select>
        </div>
      </section>

      {/* Main CBOM Inventory Table */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Cryptographic Asset Register</h3>
            <p>Click any asset row to inspect its full CycloneDX CBOM primitives, certificates, and discovered subnet hosts.</p>
          </div>
          <span className="eng-count-pill">{filtered.length} of {scopedRows.length} shown{selectedGroup ? ` · ${selectedGroup.id}` : ""}</span>
        </div>

        {filtered.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No cryptographic assets match your filters</strong>
            <p>Adjust your search or category filter, or run a new discovery scan to populate the CBOM library.</p>
            {(search || categoryFilter !== 'ALL' || sourceFilter !== 'ALL' || assessFilter !== 'ALL' || riskFilter !== 'ALL' || scanFilter !== 'ALL') && (
              <button
                type="button"
                className="button"
                onClick={() => {
                  setSearch('');
                  setCategoryFilter('ALL');
                  setSourceFilter('ALL');
                  setAssessFilter('ALL');
                  setRiskFilter('ALL');
                  setScanFilter('ALL');
                }}
              >
                Reset Filters
              </button>
            )}
          </div>
        ) : (
          <>
          <div className="table cbom-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Asset &amp; Application</th>
                  <th>Found by scan</th>
                  <th>Category &amp; Ports</th>
                  <th>Protocols</th>
                  <th>Algorithms &amp; Keys</th>
                  <th>PQC &amp; Risk</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {paged.pageItems.map((r, i) => {
                  const isOpen = expandedId === r.id;
                  const gid = r.latestScanId || "NONE";
                  const prev = paged.pageItems[i - 1];
                  const showGroup = groupByScan && (!prev || (prev.latestScanId || "NONE") !== gid);
                  const group = scanGroups.find((g) => g.id === gid);
                  return (
                    <React.Fragment key={r.id}>
                      {showGroup && (
                        <tr className="cbom-scan-group-tr">
                          <td colSpan={7}>
                            <div className="cbom-scan-group">
                              <strong>{gid === "NONE" ? "Not scanned yet" : gid}</strong>
                              {r.scan ? (
                                <>
                                  <code className="hist-id-chip">{scanTarget(r.scan)}</code>
                                  <span>{r.scan.status}</span>
                                  <span>·</span>
                                  <span>{shortWhen(r.scan.completed_at || r.scan.created_at)} UTC</span>
                                </>
                              ) : gid !== "NONE" ? (
                                <span className="cbom-scan-gone">Scan was deleted; these assets are from its results</span>
                              ) : null}
                              <span className="cbom-scan-group-count">{group?.count ?? 0} asset{group?.count === 1 ? "" : "s"}</span>
                              {r.scan && (
                                <button type="button" className="cbom-act-btn" onClick={() => inspectScan(gid)}>
                                  Open scan ↗
                                </button>
                              )}
                            </div>
                          </td>
                        </tr>
                      )}
                      <tr
                        className={`cbom-row ${isOpen ? 'is-open' : ''}`}
                        onClick={() => setExpandedId(isOpen ? null : r.id)}
                      >
                        <td>
                          <div className="cbom-asset-cell">
                            <strong className="ov-cell-strong">{r.name}</strong>
                            <div className="cbom-asset-meta">
                              <code className="hist-id-chip">{r.target}</code>
                              <span className="cbom-app-tag">{r.application}</span>
                              <span>{r.source}</span>
                              <span>·</span>
                              <span>{r.environment}</span>
                              {r.discoveredHosts.length > 0 && (
                                <span className="cbom-hosts-pill">{r.discoveredHosts.length} hosts</span>
                              )}
                            </div>
                          </div>
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          {r.latestScanId ? (
                            <div className="cbom-scan-cell">
                              {r.scan ? (
                                <button type="button" className="cbom-scan-link" onClick={() => inspectScan(r.latestScanId)}>
                                  {r.latestScanId}
                                </button>
                              ) : (
                                <span className="cbom-scan-id-gone" title="This scan was deleted">{r.latestScanId}</span>
                              )}
                              <small>
                                {r.scan ? `${r.isRange ? "Range scanned" : scanTarget(r.scan) === r.target ? "Direct scan" : `Found in ${scanTarget(r.scan)}`} · ${shortWhen(r.lastObserved)}` : `Scan deleted · ${shortWhen(r.lastObserved)}`}
                              </small>
                              {r.missingInNewer && (
                                <span className="cbom-weak-badge" title={`${r.missingInNewer.id} scanned ${scanTarget(r.missingInNewer)} on ${shortWhen(r.missingInNewer.completed_at)} UTC and did not report this asset.`}>
                                  Not found in {r.missingInNewer.id}
                                </span>
                              )}
                            </div>
                          ) : (
                            <span className="muted">Not scanned</span>
                          )}
                        </td>
                        <td>
                          <div className="cbom-cat-cell">
                            <span className={`cbom-cat-badge cat-${r.category.toLowerCase()}`}>{r.category}</span>
                            <div className="cbom-ports-row">
                              {r.openPorts.length > 0 ? (
                                r.openPorts.slice(0, 4).map((p) => (
                                  <code key={p} className="diw-port-tag">:{p}</code>
                                ))
                              ) : (
                                <span className="muted">—</span>
                              )}
                              {r.openPorts.length > 4 && (
                                <span className="cbom-more-tag">+{r.openPorts.length - 4}</span>
                              )}
                            </div>
                          </div>
                        </td>
                        <td>
                          <div className="cbom-proto-list">
                            {r.protocols.length > 0 ? (
                              r.protocols.map((p) => (
                                <span
                                  key={p}
                                  className={`cbom-proto-chip ${isDeprecatedProto(p) ? 'deprecated' : p.includes('1.3') ? 'modern' : 'standard'}`}
                                >
                                  {p}
                                </span>
                              ))
                            ) : (
                              <span className="cbom-proto-chip none">No TLS</span>
                            )}
                          </div>
                        </td>
                        <td>
                          <div className="cbom-algo-cell">
                            <code className="cbom-algo-main">{r.algorithm}</code>
                            <small className="cbom-algo-sub">
                              {r.certKeyLength !== '-' ? r.certKeyLength : r.cryptoType}
                              {r.certCount > 0 ? ` · ${r.certCount} cert(s)` : ''}
                            </small>
                          </div>
                        </td>
                        <td>
                          <div className="cbom-risk-cell">
                            <span className={`cbom-assess-pill tone-${r.assessTone}`}>{r.assessment}</span>
                            {r.hasWeak && (
                              <span className="cbom-weak-badge" title={r.weakTokens.join(', ')}>
                                ⚠ {r.weakTokens.length || 1} weak
                              </span>
                            )}
                          </div>
                        </td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <div className="cbom-actions">
                            <button
                              type="button"
                              className="cbom-act-btn"
                              onClick={() => setExpandedId(isOpen ? null : r.id)}
                            >
                              {isOpen ? 'Hide ▴' : 'CBOM ▾'}
                            </button>
                            {r.scan && (
                              <button
                                type="button"
                                className="cbom-act-btn primary"
                                onClick={() => inspectScan(r.latestScanId)}
                              >
                                Evidence ↗
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>

                      {isOpen && (
                        <tr className="cbom-detail-tr">
                          <td colSpan={7}>
                            <div className="cbom-detail-box">
                              <div className="cbom-detail-grid">
                                <div className="cbom-detail-card">
                                  <h4>Cryptographic Primitives</h4>
                                  <dl className="cbom-dl">
                                    <div><dt>Algorithms</dt><dd>{r.algorithm}</dd></div>
                                    <div><dt>Key Lengths</dt><dd>{r.keyLength}</dd></div>
                                    <div><dt>Hashing</dt><dd>{r.hashing}</dd></div>
                                    <div><dt>Key Exchange</dt><dd>{r.keyExchange}</dd></div>
                                    <div><dt>Signature</dt><dd>{r.signatureAlgo}</dd></div>
                                    <div><dt>Cipher Suites</dt><dd className="cbom-cipher-val">{r.cipherSuites}</dd></div>
                                  </dl>
                                </div>

                                <div className="cbom-detail-card">
                                  <h4>Certificate &amp; Weaknesses</h4>
                                  <dl className="cbom-dl">
                                    <div><dt>Issuer</dt><dd>{r.certIssuer}</dd></div>
                                    <div><dt>Cert Key Size</dt><dd>{r.certKeyLength}</dd></div>
                                    <div><dt>Expiry Date</dt><dd>{r.certExpiry}</dd></div>
                                    <div><dt>Self-Signed</dt><dd>{r.selfSigned}</dd></div>
                                  </dl>
                                  <div className="cbom-weak-section">
                                    <span className="cbom-weak-lbl">Weak / Deprecated Algorithms Detected</span>
                                    {r.weakTokens.length > 0 ? (
                                      <div className="cbom-weak-chips">
                                        {r.weakTokens.map((w) => (
                                          <span key={w} className="cbom-weak-chip">{w}</span>
                                        ))}
                                      </div>
                                    ) : (
                                      <span className="cbom-clean-tag">✓ No weak algorithms detected</span>
                                    )}
                                  </div>
                                  {r.scan && (
                                    <div className="cbom-detail-actions">
                                      <button
                                        type="button"
                                        className="button"
                                        onClick={() =>
                                          apiDownload(`/api/scans/${r.latestScanId}/cbom?version=1.7&download=1`, `cbom-${r.latestScanId}-1.7.json`).catch((err) =>
                                            setMessage({ type: 'error', text: err.message })
                                          )
                                        }
                                      >
                                        Download Asset CBOM 1.7
                                      </button>
                                      <button
                                        type="button"
                                        className="button primary"
                                        onClick={() => inspectScan(r.latestScanId)}
                                      >
                                        Open Full Scan Inspector ↗
                                      </button>
                                    </div>
                                  )}
                                </div>
                              </div>

                              {r.discoveredHosts.length > 0 && (
                                <div className="cbom-subnet-block">
                                  <div className="cbom-subnet-head">
                                    <strong>Discovered Subnet Hosts ({r.discoveredHosts.length})</strong>
                                    <span>Per-host CBOM telemetry inside {r.target}</span>
                                  </div>
                                  <div className="table cbom-subtable">
                                    <table>
                                      <thead>
                                        <tr>
                                          <th>Host IP</th>
                                          <th>Name</th>
                                          <th>Type</th>
                                          <th>Ports</th>
                                          <th>TLS / SSL</th>
                                          <th>Certificate Key</th>
                                          <th>Weaknesses</th>
                                        </tr>
                                      </thead>
                                      <tbody>
                                        {r.discoveredHosts.map((h) => {
                                          const hcs = h.crypto_summary || {};
                                          const hProtos = [
                                            ...parseUniqueTokens(hcs.ssl_version),
                                            ...parseUniqueTokens(hcs.tls_version),
                                          ];
                                          const hWeak = parseUniqueTokens(hcs.weak_algorithms_detected);
                                          return (
                                            <tr key={h.host || h.ip}>
                                              <td><code className="hist-id-chip">{h.host || h.ip}</code></td>
                                              <td className="ov-cell-muted">{h.actual_name || h.hostname || '—'}</td>
                                              <td>
                                                <span className={`cbom-cat-badge cat-${classifyCategory(h.asset_type, h.open_ports).toLowerCase()}`}>
                                                  {h.asset_type || 'Host'}
                                                </span>
                                              </td>
                                              <td><code>{(h.open_ports || []).join(', ') || '—'}</code></td>
                                              <td>
                                                <div className="cbom-proto-list">
                                                  {hProtos.length > 0 ? (
                                                    hProtos.map((p) => (
                                                      <span key={p} className={`cbom-proto-chip ${isDeprecatedProto(p) ? 'deprecated' : p.includes('1.3') ? 'modern' : 'standard'}`}>
                                                        {p}
                                                      </span>
                                                    ))
                                                  ) : (
                                                    <span className="cbom-proto-chip none">No TLS</span>
                                                  )}
                                                </div>
                                              </td>
                                              <td className="ov-cell-muted">{hcs.certificate_key_length || '—'}</td>
                                              <td>
                                                {hWeak.length > 0 ? (
                                                  <span className="cbom-weak-badge">{hWeak.slice(0, 3).join(', ')}{hWeak.length > 3 ? ` +${hWeak.length - 3}` : ''}</span>
                                                ) : (
                                                  <span className="cbom-clean-tag">Clean</span>
                                                )}
                                              </td>
                                            </tr>
                                          );
                                        })}
                                      </tbody>
                                    </table>
                                  </div>
                                </div>
                              )}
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
          <TablePagination
            page={paged.page}
            totalPages={paged.totalPages}
            total={paged.total}
            pageSize={paged.pageSize}
            onPageChange={paged.setPage}
            onPageSizeChange={paged.setPageSize}
          />
          </>
        )}
      </section>
    </div>
  );
}
