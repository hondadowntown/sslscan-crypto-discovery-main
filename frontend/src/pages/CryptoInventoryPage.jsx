import React, { useMemo, useState } from 'react';
import { finishedNewestFirst, groupByScanId, newerScanMissing, scanOptionLabel, scanTarget, shortWhen } from '../utils/scanScope.js';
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

function isWeakAlgoName(name) {
  const s = String(name || '').toUpperCase();
  return (
    s.includes('RC4') || s.includes('DES') || s.includes('3DES') ||
    s.includes('MD5') || s.includes('SHA-1') || s === 'SHA' ||
    s.includes('SSL') || s.includes('TLS 1.0') || s.includes('TLS 1.1') ||
    s.includes('1024')
  );
}

function isQuantumVulnAlgo(name) {
  const s = String(name || '').toUpperCase();
  return s.includes('RSA') || s.includes('ECDSA') || s.includes('ECDHE') || s.includes('DHE') || s.includes('DH');
}

function isCertExpired(dateStr) {
  if (!dateStr || dateStr === 'N/A' || dateStr === '-') return false;
  const parsed = Date.parse(dateStr);
  return Number.isFinite(parsed) && parsed < Date.now();
}

function buildInventoryData(assets) {
  const hostMap = new Map();
  const certMap = new Map();
  const algoMap = new Map();
  const protoMap = new Map();
  const hostSeen = new Map(); // ip -> { ids: Set of scan ids, lastObserved, port }
  const noteHost = (ip, scanId, lastObserved, port) => {
    const e = hostSeen.get(ip) || { ids: new Set(), lastObserved: '', port: 0 };
    if (scanId) e.ids.add(scanId);
    if (String(lastObserved || '') > e.lastObserved) e.lastObserved = String(lastObserved);
    if (port && !e.port) e.port = port;
    hostSeen.set(ip, e);
  };

  const registerAlgo = (name, hostKey, kind) => {
    const clean = String(name || '').trim();
    if (!clean || clean === 'N/A' || clean === 'None' || clean === 'Disabled') return;
    const map = kind === 'protocol' ? protoMap : algoMap;
    if (!map.has(clean)) {
      map.set(clean, {
        name: clean,
        kind,
        hosts: new Set(),
        weak: isWeakAlgoName(clean),
        quantumVuln: isQuantumVulnAlgo(clean),
      });
    }
    map.get(clean).hosts.add(hostKey);
  };

  const registerCert = (cert, hostKey, appName, scanId) => {
    const subj = cert.subject || cert.cn || 'Unknown Subject';
    const issuer = cert.issuer || 'Unknown Issuer';
    const bits = cert.public_key_bits || cert.pk_bits || null;
    const pkAlg = cert.public_key_algorithm || cert.pk_algorithm || 'RSA';
    const sig = String(cert.signature_algorithm || '').replace(/^Signature Algorithm:\s*/i, '').trim() || 'Unknown';
    const expiry = cert.not_valid_after || cert.expiry || 'N/A';
    const selfSigned = Boolean(cert.self_signed);
    const key = `${subj}|${issuer}|${bits}|${expiry}`;
    if (!certMap.has(key)) {
      certMap.set(key, {
        key,
        subject: subj,
        issuer,
        pkAlg,
        bits,
        sig,
        expiry,
        expired: isCertExpired(expiry),
        // The 2048-bit floor applies to RSA / DSA / DH keys; EC-256 and Ed25519 are strong.
        weakKey: bits !== null && /RSA|DSA|DH/i.test(pkAlg) && Number(bits) < 2048,
        weakSig: /md5|sha1/i.test(sig),
        selfSigned,
        hosts: new Set(),
        apps: new Set(),
        scanId,
      });
    }
    const entry = certMap.get(key);
    entry.hosts.add(hostKey);
    if (appName) entry.apps.add(appName);
  };

  for (const asset of assets || []) {
    const ctx = asset.context || {};
    const latest = asset.latest || null;
    const appName = ctx.application_name || 'Unassigned';
    const hosting = ctx.hosting_type || 'On-premises';
    const env = ctx.environment || 'Production';
    const scanId = asset.latest_scan_id || null;

    const subHosts = latest?.discovered_hosts || [];
    if (subHosts.length > 0) {
      for (const h of subHosts) {
        const ip = h.host || h.ip || asset.id;
        const cs = h.crypto_summary || {};
        const openPorts = h.open_ports || [];
        const tlsPorts = h.tls_ports || [];
        const protocols = [...parseTokens(cs.ssl_version), ...parseTokens(cs.tls_version)];
        const algos = parseTokens(cs.cryptographic_algorithm);
        const hashes = parseTokens(cs.hashing_algorithm);
        const weakTokens = parseTokens(cs.weak_algorithms_detected);
        const certKey = cs.certificate_key_length || '-';
        if (certKey.includes('1024') && !weakTokens.some((w) => w.includes('1024'))) {
          weakTokens.push('RSA-1024');
        }
        const hybridGroups = h.hybrid_groups || [];
        const pqcStatus = hybridGroups.length > 0
          ? 'Hybrid PQC'
          : protocols.length === 0
            ? 'No TLS'
            : 'Quantum-Vulnerable';

        const row = {
          key: ip,
          host: ip,
          name: h.actual_name || h.hostname || ip,
          application: appName,
          parentTarget: asset.id,
          hosting,
          environment: env,
          category: classifyCategory(h.asset_type, openPorts),
          assetType: h.asset_type || 'Host',
          openPorts,
          tlsPorts,
          protocols,
          algos,
          hashes,
          keyLength: cs.key_length || certKey,
          certIssuer: cs.certificate_issuer || '-',
          certExpiry: cs.certificate_expiry_date || '-',
          certKeyLength: certKey,
          weakTokens,
          hasWeak: weakTokens.length > 0 || protocols.some(isDeprecatedProto),
          encrypted: cs.encryption_enabled === 'Yes' || protocols.length > 0,
          pqcStatus,
          scanId,
        };
        if (!hostMap.has(ip) || row.encrypted) {
          hostMap.set(ip, row);
        }
        noteHost(ip, scanId, asset.last_observed, 0);

        protocols.forEach((p) => registerAlgo(p, ip, 'protocol'));
        algos.forEach((a) => registerAlgo(a, ip, 'algorithm'));
        hashes.forEach((ha) => registerAlgo(ha, ip, 'hash'));
        (h.certificates || [])
          .filter((c) => c.type !== 'short')
          .forEach((c) => registerCert(c, ip, appName, scanId));
      }
    } else {
      const ip = asset.id;
      const cs = latest?.crypto_summary || {};
      const openPorts = latest?.discovered_open_ports || (asset.port > 0 ? [asset.port] : []);
      const protocols = [...parseTokens(cs.ssl_version), ...parseTokens(cs.tls_version)];
      const algos = parseTokens(cs.cryptographic_algorithm);
      const hashes = parseTokens(cs.hashing_algorithm);
      const weakTokens = parseTokens(cs.weak_algorithms_detected);
      const certKey = cs.certificate_key_length || '-';
      if (certKey.includes('1024') && !weakTokens.some((w) => w.includes('1024'))) {
        weakTokens.push('RSA-1024');
      }
      const hybridGroups = latest?.hybrid_groups || [];
      const pqcStatus = !latest
        ? 'Not Assessed'
        : hybridGroups.length > 0
          ? 'Hybrid PQC'
          : protocols.length === 0
            ? 'No TLS'
            : 'Quantum-Vulnerable';

      noteHost(ip, scanId, asset.last_observed, Number(asset.port) || 0);
      if (!hostMap.has(ip)) {
        hostMap.set(ip, {
          key: ip,
          host: ip,
          name: latest?.actual_asset_name || ctx.asset_name || appName || ip,
          application: appName,
          parentTarget: asset.id,
          hosting,
          environment: env,
          category: classifyCategory(latest?.detected_asset_type || ctx.asset_type, openPorts),
          assetType: latest?.detected_asset_type || ctx.asset_type || 'Endpoint',
          openPorts,
          tlsPorts: [],
          protocols,
          algos,
          hashes,
          keyLength: cs.key_length || certKey,
          certIssuer: cs.certificate_issuer || '-',
          certExpiry: cs.certificate_expiry_date || '-',
          certKeyLength: certKey,
          weakTokens,
          hasWeak: weakTokens.length > 0 || protocols.some(isDeprecatedProto),
          encrypted: cs.encryption_enabled === 'Yes' || protocols.length > 0,
          pqcStatus,
          scanId,
        });
      }

      protocols.forEach((p) => registerAlgo(p, ip, 'protocol'));
      algos.forEach((a) => registerAlgo(a, ip, 'algorithm'));
      hashes.forEach((ha) => registerAlgo(ha, ip, 'hash'));
      (latest?.certificates || [])
        .filter((c) => c.type !== 'short')
        .forEach((c) => registerCert(c, ip, appName, scanId));
    }
  }

  const hosts = Array.from(hostMap.values())
    .map((h) => {
      const seen = hostSeen.get(h.key) || { ids: new Set(), lastObserved: '', port: 0 };
      return { ...h, scanIds: Array.from(seen.ids), lastObserved: seen.lastObserved, port: seen.port };
    })
    .sort((a, b) => Number(b.hasWeak) - Number(a.hasWeak) || a.host.localeCompare(b.host));
  const certs = Array.from(certMap.values())
    .map((c) => ({ ...c, hostList: Array.from(c.hosts), appList: Array.from(c.apps) }))
    .sort((a, b) => Number(b.expired || b.weakKey || b.weakSig) - Number(a.expired || a.weakKey || a.weakSig));
  const protocols = Array.from(protoMap.values())
    .map((p) => ({ ...p, count: p.hosts.size, hostList: Array.from(p.hosts) }))
    .sort((a, b) => b.count - a.count);
  const algorithms = Array.from(algoMap.values())
    .map((a) => ({ ...a, count: a.hosts.size, hostList: Array.from(a.hosts) }))
    .sort((a, b) => Number(b.weak) - Number(a.weak) || b.count - a.count);

  return { hosts, certs, protocols, algorithms };
}

export default function CryptoInventoryPage({ assets, scans, inspectScan }) {
  const [viewMode, setViewMode] = useState('hosts'); // 'hosts' | 'certs' | 'algos'
  const [categoryFilter, setCategoryFilter] = useState('ALL');
  const [appFilter, setAppFilter] = useState('ALL');
  const [statusFilter, setStatusFilter] = useState('ALL');
  const [search, setSearch] = useState('');
  const [scanFilter, setScanFilter] = useState('ALL');
  const [groupByScan, setGroupByScan] = useState(true);

  const scansById = useMemo(() => new Map((scans || []).map((x) => [x.id, x])), [scans]);
  const scanTime = (id) => String(scansById.get(id)?.completed_at || scansById.get(id)?.created_at || '');

  // Scan options: every scan whose results are in the inventory, with its host count.
  const scanGroups = useMemo(() => {
    const byScan = new Map();
    for (const a of assets || []) {
      const id = a.latest_scan_id || 'NONE';
      if (!byScan.has(id)) byScan.set(id, []);
      byScan.get(id).push(a);
    }
    const groups = groupByScanId(Array.from(byScan.keys()).map((id) => ({ scanId: id })), scansById);
    return groups.map((g) => ({ ...g, count: buildInventoryData(byScan.get(g.id)).hosts.length }));
  }, [assets, scansById]);

  // Everything on the page (cards, tabs, tables, charts) follows the selected scan.
  const scopedAssets = useMemo(
    () => (scanFilter === 'ALL' ? assets || [] : (assets || []).filter((a) => (a.latest_scan_id || 'NONE') === scanFilter)),
    [assets, scanFilter]
  );
  const selectedGroup = scanFilter === 'ALL' ? null : scanGroups.find((g) => g.id === scanFilter) || null;

  // Every scan that reported each host, from all scans (not only the selected one).
  const reportedBy = useMemo(() => {
    const m = new Map();
    for (const h of buildInventoryData(assets).hosts) m.set(h.key, new Set(h.scanIds));
    return m;
  }, [assets]);

  const { hosts, certs, protocols, algorithms } = useMemo(() => {
    const data = buildInventoryData(scopedAssets);
    const finished = finishedNewestFirst(scans);
    const withScan = data.hosts.map((h) => {
      const ids = scanFilter === 'ALL' ? h.scanIds : h.scanIds.filter((id) => id === scanFilter);
      const primary = [...ids].sort((a, b) => scanTime(b).localeCompare(scanTime(a)))[0] || h.scanId || null;
      return {
        ...h,
        scanIds: ids,
        primaryScanId: primary,
        primaryScan: scansById.get(primary) || null,
        missingInNewer: newerScanMissing({ host: h.host, port: h.port, scanId: primary, lastObserved: h.lastObserved, reportedBy: reportedBy.get(h.key) }, finished),
      };
    });
    return { ...data, hosts: withScan };
  }, [scopedAssets, scans, scansById, scanFilter, reportedBy]);

  const groupOrder = useMemo(() => {
    const ids = groupByScanId(hosts, scansById, (h) => h.primaryScanId);
    return new Map(ids.map((g, i) => [g.id, { i, ...g }]));
  }, [hosts, scansById]);

  const apps = useMemo(() => Array.from(new Set(hosts.map((h) => h.application))).sort(), [hosts]);

  const kpis = useMemo(() => {
    const totalHosts = hosts.length;
    const encryptedHosts = hosts.filter((h) => h.encrypted).length;
    const weakHosts = hosts.filter((h) => h.hasWeak).length;
    const expiredOrWeakCerts = certs.filter((c) => c.expired || c.weakKey || c.weakSig).length;
    const uniqueAlgos = algorithms.length;
    const missing = hosts.filter((h) => h.missingInNewer).length;
    return { totalHosts, encryptedHosts, weakHosts, totalCerts: certs.length, expiredOrWeakCerts, uniqueAlgos, missing };
  }, [hosts, certs, algorithms]);

  const filteredHosts = useMemo(() => {
    const q = search.trim().toLowerCase();
    return hosts.filter((h) => {
      if (categoryFilter !== 'ALL' && h.category !== categoryFilter) return false;
      if (appFilter !== 'ALL' && h.application !== appFilter) return false;
      if (statusFilter === 'WEAK' && !h.hasWeak) return false;
      if (statusFilter === 'NOTLS' && h.encrypted) return false;
      if (statusFilter === 'CLEAN' && (h.hasWeak || !h.encrypted)) return false;
      if (q) {
        const hay = [
          h.host, h.name, h.application, h.category, h.protocols.join(' '),
          h.algos.join(' '), h.certIssuer, h.weakTokens.join(' '), h.openPorts.join(' '), h.scanIds.join(' '),
        ].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    }).sort((a, b) => {
      if (!groupByScan) return 0;
      return (
        (groupOrder.get(a.primaryScanId || 'NONE')?.i ?? 999) - (groupOrder.get(b.primaryScanId || 'NONE')?.i ?? 999) ||
        String(a.host).localeCompare(String(b.host), undefined, { numeric: true })
      );
    });
  }, [hosts, categoryFilter, appFilter, statusFilter, search, groupByScan, groupOrder]);

  const filteredCerts = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return certs;
    return certs.filter((c) =>
      [c.subject, c.issuer, c.sig, c.pkAlg, c.hostList.join(' '), c.appList.join(' ')]
        .join(' ')
        .toLowerCase()
        .includes(q)
    );
  }, [certs, search]);

  const hostsPaged = usePagination(filteredHosts, 10);
  const certsPaged = usePagination(filteredCerts, 10);

  const exportInventoryCsv = () => {
    const header = [
      'Host / IP', 'Name', 'Application', 'Category', 'Open Ports',
      'Protocols', 'Algorithms', 'Cert Key Size', 'PQC Status', 'Weak Algorithms',
      'Found By Scan', 'Also In Scans', 'Last Seen', 'Not Found In',
    ];
    const lines = [
      header.join(','),
      ...filteredHosts.map((h) =>
        [
          h.host, h.name, h.application, h.category, h.openPorts.join('; '),
          h.protocols.join('; '), h.algos.join('; '), h.certKeyLength, h.pqcStatus, h.weakTokens.join('; '),
          h.primaryScanId || '', h.scanIds.filter((id) => id !== h.primaryScanId).join('; '), shortWhen(h.lastObserved), h.missingInNewer?.id || '',
        ]
          .map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'zeno-cryptographic-inventory-hosts.csv';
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
              02 DISCOVER · ENTERPRISE CRYPTOGRAPHIC INVENTORY
            </span>
            <h2>Cryptographic Inventory</h2>

          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{kpis.totalHosts} Unique Host{kpis.totalHosts === 1 ? '' : 's'}</span>
              <span className="diw-hero-pill">{kpis.totalCerts} Certificate{kpis.totalCerts === 1 ? '' : 's'}</span>
              <span className="diw-hero-pill">{kpis.uniqueAlgos} Algorithm{kpis.uniqueAlgos === 1 ? '' : 's'}</span>
              {kpis.weakHosts > 0 && (
                <span className="diw-hero-pill cbom-pill-warn">{kpis.weakHosts} At Risk</span>
              )}
            </div>
            <div className="ov-hero-btns">
              <button type="button" className="diw-hero-cta" onClick={exportInventoryCsv}>
                Export Inventory CSV
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <ScanPicker groups={scanGroups} value={scanFilter} onChange={setScanFilter} unit="host" inspectScan={inspectScan}>
        {viewMode === 'hosts' && (
          <label className="cbom-group-toggle">
            <input type="checkbox" checked={groupByScan} onChange={(e) => setGroupByScan(e.target.checked)} />
            Group by scan
          </label>
        )}
      </ScanPicker>

      <section className="ov-kpi-grid" aria-label="Inventory key metrics">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Unique Hosts</span>
            <span className="ov-kpi-tag">Discovered</span>
          </div>
          <strong className="ov-kpi-val">{kpis.totalHosts}</strong>
          <small className="ov-kpi-sub">
            {selectedGroup ? `Found by ${selectedGroup.id}` : 'Individual IPs & endpoints'}
            {kpis.missing > 0 ? ` · ${kpis.missing} not in newer scan` : ''}
          </small>
        </div>

        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">TLS / Encrypted</span>
            <span className="ov-kpi-tag">Protected</span>
          </div>
          <strong className="ov-kpi-val">{kpis.encryptedHosts}</strong>
          <small className="ov-kpi-sub">{kpis.totalHosts ? `${Math.round((kpis.encryptedHosts / kpis.totalHosts) * 100)}% of hosts use TLS/SSL` : 'No hosts'}</small>
        </div>

        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Weak Crypto Hosts</span>
            <span className="ov-kpi-tag">Remediation</span>
          </div>
          <strong className="ov-kpi-val">{kpis.weakHosts}</strong>
          <small className="ov-kpi-sub">SSL3, TLS 1.0/1.1, RC4, RSA-1024</small>
        </div>

        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">X.509 Certificates</span>
            <span className="ov-kpi-tag">PKI</span>
          </div>
          <strong className="ov-kpi-val">{kpis.totalCerts}</strong>
          <small className="ov-kpi-sub">{kpis.expiredOrWeakCerts} expired or weak key/sig</small>
        </div>

        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Crypto Primitives</span>
            <span className="ov-kpi-tag">Algorithms</span>
          </div>
          <strong className="ov-kpi-val">{kpis.uniqueAlgos}</strong>
          <small className="ov-kpi-sub">Distinct ciphers &amp; hashes found</small>
        </div>
      </section>

      {/* View Lens Switcher & Search */}
      <section className="cbom-filter-panel">
        <div className="inv-lens-bar">
          <div className="ov-seg-toggle" role="tablist" aria-label="Inventory lens">
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'hosts'}
              className={`ov-seg-btn ${viewMode === 'hosts' ? 'active' : ''}`}
              onClick={() => setViewMode('hosts')}
            >
              Hosts &amp; Endpoints ({hosts.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'certs'}
              className={`ov-seg-btn ${viewMode === 'certs' ? 'active' : ''}`}
              onClick={() => setViewMode('certs')}
            >
              Certificates ({certs.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode === 'algos'}
              className={`ov-seg-btn ${viewMode === 'algos' ? 'active' : ''}`}
              onClick={() => setViewMode('algos')}
            >
              Algorithms &amp; Protocols ({algorithms.length + protocols.length})
            </button>
          </div>

          <input
            type="search"
            className="diw-search cbom-search"
            placeholder={
              viewMode === 'certs'
                ? 'Search certificate subject, issuer, signature, host...'
                : 'Search IP, hostname, application, protocol, algorithm...'
            }
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        {viewMode === 'hosts' && (
          <div className="cbom-filter-controls">
            <div className="cbom-cat-tabs">
              {['ALL', 'Network', 'Database', 'Server', 'Endpoint'].map((cat) => (
                <button
                  key={cat}
                  type="button"
                  className={`cbom-cat-tab ${categoryFilter === cat ? 'active' : ''}`}
                  onClick={() => setCategoryFilter(cat)}
                >
                  <span>{cat === 'ALL' ? 'All Categories' : cat}</span>
                </button>
              ))}
            </div>
            <select value={appFilter} onChange={(e) => setAppFilter(e.target.value)} aria-label="Filter by application">
              <option value="ALL">All Applications</option>
              {apps.map((a) => (
                <option key={a} value={a}>{a}</option>
              ))}
            </select>
            <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} aria-label="Filter by crypto health">
              <option value="ALL">All Crypto Health</option>
              <option value="WEAK">Weak / Deprecated Crypto</option>
              <option value="NOTLS">Plaintext (No TLS)</option>
              <option value="CLEAN">Modern TLS (Clean)</option>
            </select>
          </div>
        )}
      </section>

      {/* LENS 1: Hosts & Endpoints */}
      {viewMode === 'hosts' && (
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">01</span>
            <div className="ov-panel-title-wrap">
              <h3>Discovered Hosts &amp; Cryptographic Endpoints</h3>
              <p>Every individual host extracted from single-host and subnet discovery scans.</p>
            </div>
            <span className="eng-count-pill">{filteredHosts.length} of {hosts.length} hosts</span>
          </div>

          {filteredHosts.length === 0 ? (
            <div className="ov-empty-state">
              <strong>No matching hosts in inventory</strong>
              <p>Try clearing filters or run a discovery scan to populate live endpoints.</p>
            </div>
          ) : (
            <>
            <div className="table cbom-table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Host / IP &amp; Application</th>
                    <th>Found by scan</th>
                    <th>Category &amp; Ports</th>
                    <th>Protocols</th>
                    <th>Algorithms &amp; Cert Key</th>
                    <th>Crypto &amp; PQC Status</th>
                    <th>Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {hostsPaged.pageItems.map((h, i) => {
                    const gid = h.primaryScanId || 'NONE';
                    const prev = hostsPaged.pageItems[i - 1];
                    const showGroup = groupByScan && (!prev || (prev.primaryScanId || 'NONE') !== gid);
                    const g = groupOrder.get(gid);
                    return (
                    <React.Fragment key={h.key}>
                    {showGroup && (
                      <tr className="cbom-scan-group-tr">
                        <td colSpan={7}>
                          <div className="cbom-scan-group">
                            <strong>{gid === 'NONE' ? 'Not scanned yet' : gid}</strong>
                            {h.primaryScan ? (
                              <>
                                <code className="hist-id-chip">{scanTarget(h.primaryScan)}</code>
                                <span>{h.primaryScan.status}</span>
                                <span>·</span>
                                <span>{shortWhen(h.primaryScan.completed_at || h.primaryScan.created_at)} UTC</span>
                              </>
                            ) : gid !== 'NONE' ? (
                              <span className="cbom-scan-gone">Scan was deleted; these hosts are from its results</span>
                            ) : null}
                            <span className="cbom-scan-group-count">{g?.count ?? 0} host{g?.count === 1 ? '' : 's'}</span>
                            {h.primaryScan && (
                              <button type="button" className="cbom-act-btn" onClick={() => inspectScan(gid)}>Open scan ↗</button>
                            )}
                          </div>
                        </td>
                      </tr>
                    )}
                    <tr>
                      <td>
                        <div className="cbom-asset-cell">
                          <strong className="ov-cell-strong">{h.host}</strong>
                          <div className="cbom-asset-meta">
                            {h.name !== h.host && <span>{h.name}</span>}
                            <span className="cbom-app-tag">{h.application}</span>
                            <span>{h.hosting}</span>
                          </div>
                        </div>
                      </td>
                      <td>
                        {h.primaryScanId ? (
                          <div className="cbom-scan-cell">
                            {h.primaryScan ? (
                              <button type="button" className="cbom-scan-link" onClick={() => inspectScan(h.primaryScanId)}>{h.primaryScanId}</button>
                            ) : (
                              <span className="cbom-scan-id-gone" title="This scan was deleted">{h.primaryScanId}</span>
                            )}
                            <small>
                              {h.primaryScan
                                ? scanTarget(h.primaryScan) === h.host ? 'Direct scan' : `Found in ${scanTarget(h.primaryScan)}`
                                : 'Scan deleted'}
                              {h.lastObserved ? ` · ${shortWhen(h.lastObserved)}` : ''}
                            </small>
                            {h.scanIds.length > 1 && (
                              <small title={h.scanIds.join(', ')}>Also in {h.scanIds.filter((id) => id !== h.primaryScanId).join(', ')}</small>
                            )}
                            {h.missingInNewer && (
                              <span className="cbom-weak-badge" title={`${h.missingInNewer.id} scanned ${scanTarget(h.missingInNewer)} on ${shortWhen(h.missingInNewer.completed_at)} UTC and did not report this host.`}>
                                Not found in {h.missingInNewer.id}
                              </span>
                            )}
                          </div>
                        ) : (
                          <span className="muted">Not scanned</span>
                        )}
                      </td>
                      <td>
                        <div className="cbom-cat-cell">
                          <span className={`cbom-cat-badge cat-${h.category.toLowerCase()}`}>{h.category}</span>
                          <div className="cbom-ports-row">
                            {h.openPorts.length > 0 ? (
                              h.openPorts.slice(0, 4).map((p) => (
                                <code key={p} className="diw-port-tag">:{p}</code>
                              ))
                            ) : (
                              <span className="muted">—</span>
                            )}
                          </div>
                        </div>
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
                            <span className="cbom-proto-chip none">Plaintext</span>
                          )}
                        </div>
                      </td>
                      <td>
                        <div className="cbom-algo-cell">
                          <code className="cbom-algo-main">{h.algos.join(', ') || 'None'}</code>
                          <small className="cbom-algo-sub">{h.certKeyLength !== '-' ? h.certKeyLength : 'No certificate'}</small>
                        </div>
                      </td>
                      <td>
                        <div className="cbom-risk-cell">
                          <span
                            className={`cbom-assess-pill tone-${h.pqcStatus === 'Hybrid PQC'
                                ? 'hybrid'
                                : h.pqcStatus === 'No TLS'
                                  ? 'notls'
                                  : h.pqcStatus === 'Not Assessed'
                                    ? 'unassessed'
                                    : 'conventional'
                              }`}
                          >
                            {h.pqcStatus}
                          </span>
                          {h.hasWeak && (
                            <span className="cbom-weak-badge" title={h.weakTokens.join(', ')}>
                              ⚠ {h.weakTokens.slice(0, 2).join(', ')}{h.weakTokens.length > 2 ? ` +${h.weakTokens.length - 2}` : ''}
                            </span>
                          )}
                        </div>
                      </td>
                      <td>
                        {h.primaryScan ? (
                          <button
                            type="button"
                            className="cbom-act-btn primary"
                            onClick={() => inspectScan(h.primaryScanId)}
                          >
                            Inspect ↗
                          </button>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                    </tr>
                    </React.Fragment>
                    );
                  })}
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
      )}

      {/* LENS 2: X.509 Certificates */}
      {viewMode === 'certs' && (
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">02</span>
            <div className="ov-panel-title-wrap">
              <h3>X.509 Certificate Inventory</h3>
              <p>Deduplicated public-key certificates observed across all scanned TLS services.</p>
            </div>
            <span className="eng-count-pill">{filteredCerts.length} certificates</span>
          </div>

          {filteredCerts.length === 0 ? (
            <div className="ov-empty-state">
              <strong>No certificates recorded</strong>
              <p>TLS certificate metadata will appear here after scanning HTTPS/TLS services.</p>
            </div>
          ) : (
            <>
            <div className="table cbom-table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Subject &amp; Issuer</th>
                    <th>Key &amp; Signature</th>
                    <th>Expiry &amp; Trust</th>
                    <th>Affected Hosts</th>
                  </tr>
                </thead>
                <tbody>
                  {certsPaged.pageItems.map((c) => (
                    <tr key={c.key}>
                      <td>
                        <div className="cbom-asset-cell">
                          <strong className="ov-cell-strong">{c.subject}</strong>
                          <small className="cbom-algo-sub">Issuer: {c.issuer}</small>
                        </div>
                      </td>
                      <td>
                        <div className="cbom-risk-cell">
                          <code className="cbom-algo-main">
                            {c.pkAlg}{c.bits ? `-${c.bits}` : ''}
                          </code>
                          <small className="cbom-algo-sub">{c.sig}</small>
                          {c.weakKey && <span className="cbom-weak-badge">Weak Key (&lt;2048-bit)</span>}
                          {c.weakSig && <span className="cbom-weak-badge">Weak Signature ({c.sig})</span>}
                        </div>
                      </td>
                      <td>
                        <div className="cbom-risk-cell">
                          <span className="ov-cell-muted">{c.expiry}</span>
                          {c.expired && <span className="cbom-weak-badge">Expired</span>}
                          {c.selfSigned && <span className="cbom-assess-pill tone-conventional">Self-Signed</span>}
                        </div>
                      </td>
                      <td>
                        <div className="cbom-ports-row">
                          {c.hostList.map((ip) => (
                            <code key={ip} className="hist-id-chip">{ip}</code>
                          ))}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <TablePagination
              page={certsPaged.page}
              totalPages={certsPaged.totalPages}
              total={certsPaged.total}
              pageSize={certsPaged.pageSize}
              onPageChange={certsPaged.setPage}
              onPageSizeChange={certsPaged.setPageSize}
            />
            </>
          )}
        </section>
      )}

      {/* LENS 3: Algorithms & Protocols Matrix */}
      {viewMode === 'algos' && (
        <div className="ov-analytics-grid">
          <section className="eng-panel">
            <div className="eng-panel-head">
              <span className="eng-badge-num">01</span>
              <div className="ov-panel-title-wrap">
                <h3>TLS / SSL Protocol Distribution</h3>
                <p>Active transport protocols observed across {kpis.totalHosts} discovered hosts.</p>
              </div>
              <span className="eng-count-pill">{protocols.length} protocols</span>
            </div>

            <div className="inv-algo-list">
              {protocols.map((p) => {
                const pct = kpis.totalHosts > 0 ? Math.round((p.count / kpis.totalHosts) * 100) : 0;
                return (
                  <div className="inv-algo-row" key={p.name}>
                    <div className="inv-algo-top">
                      <span className={`cbom-proto-chip ${p.weak ? 'deprecated' : p.name.includes('1.3') ? 'modern' : 'standard'}`}>
                        {p.name}
                      </span>
                      <span className="inv-algo-count">
                        <strong>{p.count}</strong> host(s) ({pct}%)
                      </span>
                    </div>
                    <div className="ov-bar-track">
                      <div
                        className={`ov-bar-fill ${p.weak ? 'inv-bar-weak' : 'ov-bar-fill-classical'}`}
                        style={{ width: `${Math.max(4, pct)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </section>

          <section className="eng-panel">
            <div className="eng-panel-head">
              <span className="eng-badge-num">02</span>
              <div className="ov-panel-title-wrap">
                <h3>Cryptographic Algorithms &amp; Hashes</h3>
                <p>Symmetric, asymmetric, and hashing primitives detected across your estate.</p>
              </div>
              <span className="eng-count-pill">{algorithms.length} primitives</span>
            </div>

            <div className="inv-algo-list">
              {algorithms.map((a) => {
                const pct = kpis.totalHosts > 0 ? Math.round((a.count / kpis.totalHosts) * 100) : 0;
                return (
                  <div className="inv-algo-row" key={a.name}>
                    <div className="inv-algo-top">
                      <div className="inv-algo-name-wrap">
                        <code className="cbom-algo-main">{a.name}</code>
                        {a.weak && <span className="cbom-weak-badge">Deprecated / Weak</span>}
                        {!a.weak && a.quantumVuln && (
                          <span className="cbom-assess-pill tone-conventional">Quantum-Vulnerable</span>
                        )}
                      </div>
                      <span className="inv-algo-count">
                        <strong>{a.count}</strong> host(s)
                      </span>
                    </div>
                    <div className="ov-bar-track">
                      <div
                        className={`ov-bar-fill ${a.weak ? 'inv-bar-weak' : a.quantumVuln ? 'ov-bar-fill-quantum' : 'ov-bar-fill-classical'}`}
                        style={{ width: `${Math.max(4, pct)}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
