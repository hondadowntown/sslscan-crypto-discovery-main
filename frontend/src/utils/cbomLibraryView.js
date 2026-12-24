// CBOM Library: register rows (one per scanned asset), honest summary counts, filters and CSV.
// A register row is an ASSET (a host or a scanned range). The CBOM file lists the cryptographic
// COMPONENTS found on those assets (algorithms, protocols, certificates, keys).

export function classifyCategory(assetType, openPorts = []) {
  const t = String(assetType || '').toLowerCase();
  const ports = (openPorts || []).map((p) => Number(typeof p === 'object' ? p.port : p));
  if (
    t.includes('database') || t.includes('mysql') || t.includes('postgres') ||
    t.includes('mssql') || t.includes('oracle') || t.includes('mongo') || t.includes('redis') ||
    ports.some((p) => [1433, 1521, 3306, 5432, 6379, 27017].includes(p))
  ) return 'Database';
  if (
    t.includes('network') || t.includes('router') || t.includes('switch') ||
    t.includes('firewall') || t.includes('gateway') || t.includes('vpn') || t.includes('load balancer') || t.includes('proxy')
  ) return 'Network';
  if (
    t.includes('server') || t.includes('web') || t.includes('api') ||
    t.includes('app') || t.includes('host') || t.includes('ssh') || t.includes('mail') ||
    t.includes('directory') || t.includes('identity') || t.includes('pki') || t.includes('hsm') || t.includes('kms') ||
    t.includes('kubernetes') || t.includes('storage') || t.includes('broker') || t.includes('transfer') ||
    t.includes('dns') || t.includes('voip') || t.includes('virtualization') ||
    ports.some((p) => [22, 80, 443, 8080, 8443].includes(p))
  ) return 'Server';
  return 'Endpoint';
}

export function parseUniqueTokens(str) {
  if (!str || str === 'N/A' || str === 'None' || str === 'Disabled') return [];
  return Array.from(new Set(String(str).split(',').map((s) => s.trim())
    .filter((s) => s && s !== 'N/A' && s !== 'None' && s !== 'Disabled')));
}

export function isDeprecatedProto(proto) {
  const p = String(proto || '').toLowerCase();
  return p.includes('ssl') || p.includes('1.0') || p.includes('1.1');
}

// What the scan says about TLS on an asset. "No TLS" is a finding; "Not assessed" means no result yet.
export const TLS_STATE = {
  tls: { label: 'TLS observed', tone: 'tls' },
  none: { label: 'No TLS', tone: 'notls', hint: 'Scanned: open ports answered, none with TLS.' },
  unknown: { label: 'Not determined', tone: 'unknown', hint: 'Scanned, but the result does not say whether TLS is used.' },
  pending: { label: 'Not assessed', tone: 'unassessed', hint: 'No scan result yet for this asset.' },
};

export function tlsState(latest, cs, protocols) {
  if (!latest) return 'pending';
  if (protocols.length > 0 || cs.encryption_enabled === 'Yes') return 'tls';
  if (cs.encryption_enabled === 'No') return 'none';
  return 'unknown';
}

export const ASSESSMENTS = ['Hybrid PQC', 'Conventional', 'No TLS', 'Not determined', 'Not assessed'];
const ASSESS_BY_STATE = { tls: 'Conventional', none: 'No TLS', unknown: 'Not determined', pending: 'Not assessed' };
const ASSESS_TONE = { 'Hybrid PQC': 'hybrid', Conventional: 'conventional', 'No TLS': 'notls', 'Not determined': 'unknown', 'Not assessed': 'unassessed' };

function weakOf(cs, protocols) {
  const weak = parseUniqueTokens(cs.weak_algorithms_detected);
  const certKey = String(cs.certificate_key_length || '');
  if (certKey.includes('1024') && !weak.some((w) => w.includes('1024'))) weak.push('RSA-1024');
  return { weak, hasWeak: weak.length > 0 || protocols.some(isDeprecatedProto) };
}

export const isRange = (asset) => {
  const l = asset?.latest;
  return Boolean(l?.subnet || (l?.discovered_hosts || []).length || /\/\d{1,3}$/.test(String(asset?.id || asset?.host || '')));
};

export function buildAssetRow(asset) {
  const ctx = asset.context || {};
  const latest = asset.latest || null;
  const cs = latest?.crypto_summary || {};
  const hybridGroups = latest?.hybrid_groups || [];
  const certs = latest?.certificates || [];
  const ciphers = latest?.ciphers || [];
  const discoveredHosts = latest?.discovered_hosts || [];
  const openPorts = latest?.discovered_open_ports || (asset.port > 0 ? [asset.port] : []);
  const protocols = [...parseUniqueTokens(cs.ssl_version), ...parseUniqueTokens(cs.tls_version)];
  const { weak, hasWeak } = weakOf(cs, protocols);
  const certKey = cs.certificate_key_length || '';

  let algorithm = 'Unknown';
  if (hybridGroups.length) algorithm = hybridGroups[0];
  else if (cs.cryptographic_algorithm && cs.cryptographic_algorithm !== 'N/A') algorithm = cs.cryptographic_algorithm;
  else if (certs.length && (certs[0].public_key_algorithm || certs[0].pk_algorithm)) {
    const alg = certs[0].public_key_algorithm || certs[0].pk_algorithm;
    const bits = certs[0].public_key_bits || certs[0].pk_bits;
    algorithm = bits ? `${alg}-${bits}` : alg;
  } else if (ciphers.length && ciphers[0].cipher) algorithm = ciphers[0].cipher;

  const state = tlsState(latest, cs, protocols);
  const assessment = hybridGroups.length && latest ? 'Hybrid PQC' : ASSESS_BY_STATE[state];
  const range = isRange(asset);
  const assetType = asset.manual_overrides?.asset_type || latest?.detected_asset_type || ctx.asset_type || (range ? 'Subnet' : 'Auto-detect');

  return {
    raw: asset,
    id: asset.id,
    kind: range ? 'range' : 'host',
    name: latest?.actual_asset_name || ctx.asset_name || ctx.application_name || asset.id,
    target: asset.id,
    application: ctx.application_name || 'Unassigned',
    source: ctx.hosting_type || 'On-premises',
    environment: ctx.environment || 'Production',
    assetType,
    category: range ? 'Range' : classifyCategory(assetType, openPorts),
    openPorts,
    protocols,
    algorithm,
    keyLength: cs.key_length || certKey || '-',
    hashing: cs.hashing_algorithm || '-',
    keyExchange: cs.key_exchange_algorithm || '-',
    signatureAlgo: cs.digital_signature_algorithm || cs.certificate_signature_algorithm || '-',
    cipherSuites: cs.cipher_suites || '-',
    certIssuer: cs.certificate_issuer || '-',
    certExpiry: cs.certificate_expiry_date || '-',
    certKeyLength: certKey || '-',
    selfSigned: cs.self_signed_certificate || 'N/A',
    certificates: certs,
    certCount: certs.length,
    weakTokens: weak,
    hasWeak,
    tls: state,
    assessment,
    assessTone: ASSESS_TONE[assessment],
    hybrid: hybridGroups.length > 0,
    discoveredHosts,
    liveHosts: Number(latest?.live_hosts_count) || discoveredHosts.length,
    findingsCount: (latest?.findings || []).length,
    latestScanId: asset.latest_scan_id || latest?.scan_id || null,
    lastObserved: asset.last_observed || '',
    inCbom: Boolean(latest),
  };
}

// One host found inside a scanned range, in the same shape the summary needs.
export function discoveredHostRow(h) {
  const cs = h.crypto_summary || {};
  const protocols = [...parseUniqueTokens(cs.ssl_version), ...parseUniqueTokens(cs.tls_version)];
  const { weak, hasWeak } = weakOf(cs, protocols);
  return {
    host: h.host || h.ip,
    name: h.actual_name || h.hostname || '',
    assetType: h.asset_type || 'Host',
    openPorts: h.open_ports || [],
    protocols,
    weakTokens: weak,
    hasWeak,
    tls: tlsState(h, cs, protocols),
    hybrid: (h.hybrid_groups || []).length > 0,
    certKeyLength: cs.certificate_key_length || '',
  };
}

const certKey = (c) => (c.sha256 || c.fingerprint_sha256 || c.fingerprint
  || (c.serial ? `${c.issuer || ''}|${c.serial}` : `${c.subject || ''}|${c.not_valid_after || ''}|${c.public_key_bits || ''}`));

// Library summary: hosts are counted once, even when they appear both as their own row and
// inside a scanned range; certificates are counted once per certificate.
export function summarize(rows) {
  const hosts = new Map();
  for (const r of rows) if (r.kind === 'host') hosts.set(r.target, r);
  for (const r of rows) {
    if (r.kind !== 'range') continue;
    for (const h of r.discoveredHosts) {
      const d = discoveredHostRow(h);
      if (d.host && !hosts.has(d.host)) hosts.set(d.host, d);
    }
  }
  const list = [...hosts.values()];
  const certs = new Set();
  for (const r of rows) for (const c of r.certificates) certs.add(certKey(c));
  return {
    rows: rows.length,
    ranges: rows.filter((r) => r.kind === 'range').length,
    hosts: list.length,
    tls: list.filter((h) => h.tls === 'tls').length,
    noTls: list.filter((h) => h.tls === 'none').length,
    notAssessed: list.filter((h) => h.tls === 'pending' || h.tls === 'unknown').length,
    weak: list.filter((h) => h.hasWeak).length,
    hybrid: list.filter((h) => h.hybrid).length,
    certificates: certs.size,
    inCbom: rows.filter((r) => r.inCbom).length,
  };
}

export const CATEGORIES = ['ALL', 'Server', 'Database', 'Network', 'Endpoint', 'Range'];
export const CATEGORY_LABEL = { ALL: 'All assets', Range: 'Scanned ranges' };

export function matchesSearch(r, q) {
  if (!q) return true;
  return [
    r.name, r.target, r.application, r.source, r.assetType, r.category, r.algorithm, r.certIssuer,
    r.protocols.join(' '), r.weakTokens.join(' '), r.openPorts.join(' '), r.latestScanId, TLS_STATE[r.tls].label,
    ...r.discoveredHosts.map((h) => `${h.host || ''} ${h.actual_name || ''}`),
  ].join(' ').toLowerCase().includes(q);
}

// Filters combine. Category counts apply every other filter, so a tab's number is the rows it shows.
export function filterAssets(rows, { category = 'ALL', source = 'ALL', assess = 'ALL', risk = 'ALL', search = '' } = {}) {
  const q = String(search || '').trim().toLowerCase();
  const base = rows.filter((r) => (source === 'ALL' || r.source === source)
    && (assess === 'ALL' || r.assessment === assess)
    && (risk === 'ALL' || (risk === 'WEAK' ? r.hasWeak : !r.hasWeak))
    && matchesSearch(r, q));
  const categoryCounts = Object.fromEntries(CATEGORIES.map((c) => [c, c === 'ALL' ? base.length : base.filter((r) => r.category === c).length]));
  return { rows: category === 'ALL' ? base : base.filter((r) => r.category === category), categoryCounts };
}

export function filterSummary({ category = 'ALL', source = 'ALL', assess = 'ALL', risk = 'ALL', search = '' } = {}) {
  return [
    category !== 'ALL' ? (CATEGORY_LABEL[category] || category) : '',
    source !== 'ALL' ? source : '',
    assess !== 'ALL' ? assess : '',
    risk === 'WEAK' ? 'Weak crypto only' : risk === 'CLEAN' ? 'No weak crypto' : '',
    String(search || '').trim() ? `“${String(search).trim()}”` : '',
  ].filter(Boolean);
}

// Spreadsheet apps run cells that start with = + - @ (or tab / CR) as formulas: keep them as text.
export function csvCell(v) {
  let s = String(v ?? '');
  if (/^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

export const CSV_HEADER = [
  'Asset Name', 'Target', 'Application', 'Category', 'Hosting', 'Environment',
  'Open Ports', 'Protocols', 'Algorithms', 'Key Length', 'PQC Assessment',
  'Weak Algorithms', 'Certificates', 'Latest Scan',
];

export function buildCsv(rows) {
  return [
    CSV_HEADER.join(','),
    ...rows.map((r) => [
      r.name, r.target, r.application, r.category, r.source, r.environment,
      r.openPorts.join('; '), r.protocols.join('; '), r.algorithm, r.keyLength,
      r.assessment, r.weakTokens.join('; '), r.certCount, r.latestScanId || '',
    ].map(csvCell).join(',')),
  ].join('\n');
}
