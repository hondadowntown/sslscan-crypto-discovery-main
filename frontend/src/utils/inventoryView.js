// Cryptographic Inventory overview: hosts, certificates and algorithms/protocols from the latest
// scan result of each asset (GET /api/assets). Hosts and certificates are counted with the CBOM
// Library rules (cbomLibraryView.js), so both pages show the same numbers.
import {
  TLS_STATE, buildAssetRow, certIdentity, csvCell, inventoryHosts, isDeprecatedProto,
} from './cbomLibraryView.js';

export const VIEWS = [
  { id: 'hosts', label: 'Hosts & endpoints' },
  // Host-scoped lenses (they follow the host filters); the full lists are the Certificates and Algorithms views.
  { id: 'certs', label: 'Certificates in use' },
  { id: 'algos', label: 'Algorithms in use' },
];

export const HOST_CATEGORIES = ['ALL', 'Server', 'Database', 'Network', 'Endpoint'];

// "Crypto health" of a host. No TLS is a finding; Not determined / Not assessed are missing evidence.
export const HEALTH = [
  { id: 'ALL', label: 'All crypto health' },
  { id: 'WEAK', label: 'Weak or deprecated crypto' },
  { id: 'CLEAN', label: 'TLS, no weak crypto found' },
  { id: 'NOTLS', label: 'No TLS (scanned)' },
  { id: 'UNKNOWN', label: 'Not determined or not assessed' },
];

export function isWeakAlgoName(name) {
  const s = String(name || '').toUpperCase();
  return s.includes('RC4') || s.includes('DES') || s.includes('MD5') || s.includes('SHA-1') || s === 'SHA'
    || s.includes('SSL') || s.includes('TLS 1.0') || s.includes('TLS 1.1') || s.includes('1024');
}

// Classical public-key families that Shor's algorithm breaks.
export function isQuantumVulnAlgo(name) {
  const s = String(name || '').toUpperCase();
  return s.includes('RSA') || s.includes('ECDSA') || s.includes('ECDHE') || s.includes('DHE') || /\bDH\b/.test(s);
}

export function certExpired(c, now = Date.now()) {
  if (c.expired === true) return true;
  const t = Date.parse(c.not_valid_after || c.expiry || '');
  return Number.isFinite(t) && t < now;
}

const hostOf = (r) => ({
  key: r.host,
  host: r.host,
  name: r.name && r.name !== r.host ? r.name : '',
  application: r.application,
  hosting: r.source,
  environment: r.environment,
  category: r.category === 'Range' ? 'Endpoint' : r.category,
  assetType: r.assetType,
  openPorts: r.openPorts,
  protocols: r.protocols,
  algos: r.algos || [],
  hashes: r.hashes || [],
  certKeyLength: r.certKeyLength && r.certKeyLength !== '-' ? r.certKeyLength : '',
  weakTokens: r.weakTokens,
  hasWeak: r.hasWeak,
  tls: r.tls,
  assessment: r.assessment,
  assessTone: r.assessTone,
  scanId: r.latestScanId || null,
  rangeId: r.rangeId || null,
  certificates: r.certificates || [],
});

export function buildInventory(assets, now = Date.now()) {
  const rows = (assets || []).map(buildAssetRow);
  const hosts = inventoryHosts(rows).map(hostOf)
    .sort((a, b) => Number(b.hasWeak) - Number(a.hasWeak) || a.host.localeCompare(b.host));

  // Certificates: one entry per certificate; which hosts and applications present it.
  const certMap = new Map();
  const addCert = (c, hostKey, app, scanId) => {
    const id = certIdentity(c);
    if (!certMap.has(id)) {
      const bits = c.public_key_bits || c.pk_bits || null;
      const sig = String(c.signature_algorithm || '').replace(/^Signature Algorithm:\s*/i, '').trim();
      certMap.set(id, {
        key: id,
        subject: c.subject || c.cn || '',
        issuer: c.issuer || '',
        serial: c.serial || '',
        pkAlg: c.public_key_algorithm || c.pk_algorithm || '',
        bits,
        sig,
        expiry: c.not_valid_after || c.expiry || '',
        expired: certExpired(c, now),
        weakKey: bits !== null && Number(bits) < 2048 && !/ec|ed25519|ed448/i.test(c.public_key_algorithm || ''),
        weakSig: /md5|sha1/i.test(sig),
        selfSigned: Boolean(c.self_signed),
        hosts: new Set(),
        apps: new Set(),
        scanIds: new Set(),
      });
    }
    const e = certMap.get(id);
    e.hosts.add(hostKey);
    if (app) e.apps.add(app);
    if (scanId) e.scanIds.add(scanId);
  };
  for (const h of hosts) for (const c of h.certificates) addCert(c, h.host, h.application, h.scanId);
  // A range row can hold certificates its host list does not: count those against the range.
  for (const r of rows) {
    if (r.kind !== 'range') continue;
    for (const c of r.certificates) if (!certMap.has(certIdentity(c))) addCert(c, r.target, r.application, r.latestScanId);
  }
  const certs = [...certMap.values()]
    .map((c) => ({ ...c, hostList: [...c.hosts].sort(), appList: [...c.apps].sort(), scanList: [...c.scanIds] }))
    .sort((a, b) => Number(b.expired || b.weakKey || b.weakSig) - Number(a.expired || a.weakKey || a.weakSig)
      || a.subject.localeCompare(b.subject));

  return { rows, hosts, certs };
}

// Algorithms and protocols on a set of hosts, with the hosts that use each.
export function primitivesOf(hosts) {
  const algo = new Map();
  const proto = new Map();
  const add = (map, name, host, kind) => {
    if (!map.has(name)) map.set(name, { name, kind, hosts: new Set(), weak: isWeakAlgoName(name) || (kind === 'protocol' && isDeprecatedProto(name)), quantumVuln: kind !== 'protocol' && isQuantumVulnAlgo(name) });
    map.get(name).hosts.add(host);
  };
  for (const h of hosts) {
    h.protocols.forEach((p) => add(proto, p, h.host, 'protocol'));
    h.algos.forEach((a) => add(algo, a, h.host, 'algorithm'));
    h.hashes.forEach((a) => add(algo, a, h.host, 'hash'));
  }
  const out = (m) => [...m.values()].map((x) => ({ ...x, count: x.hosts.size, hostList: [...x.hosts].sort() }));
  return {
    protocols: out(proto).sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)),
    algorithms: out(algo).sort((a, b) => Number(b.weak) - Number(a.weak) || b.count - a.count || a.name.localeCompare(b.name)),
  };
}

export function healthOf(h) {
  if (h.tls === 'pending' || h.tls === 'unknown') return 'UNKNOWN';
  if (h.tls === 'none') return 'NOTLS';
  return h.hasWeak ? 'WEAK' : 'CLEAN';
}

const hostText = (h) => [h.host, h.name, h.application, h.category, h.assetType, h.protocols.join(' '), h.algos.join(' '),
  h.hashes.join(' '), h.weakTokens.join(' '), h.openPorts.join(' '), h.scanId, h.assessment, TLS_STATE[h.tls]?.label].join(' ').toLowerCase();
const certText = (c) => [c.subject, c.issuer, c.serial, c.sig, c.pkAlg, c.hostList.join(' '), c.appList.join(' ')].join(' ').toLowerCase();

// Application, category and crypto health choose the hosts in scope; every tab shows what those hosts
// carry. Search narrows each tab by its own fields. Each tab's count is the number it shows.
export function filterInventory(inv, { app = 'ALL', category = 'ALL', health = 'ALL', search = '' } = {}) {
  const q = String(search || '').trim().toLowerCase();
  const inApp = inv.hosts.filter((h) => app === 'ALL' || h.application === app);
  const healthOk = (h) => health === 'ALL' || healthOf(h) === health;
  const categoryCounts = Object.fromEntries(HOST_CATEGORIES.map((c) => [c,
    inApp.filter((h) => healthOk(h) && (c === 'ALL' || h.category === c) && (!q || hostText(h).includes(q))).length]));
  const scoped = inApp.filter((h) => healthOk(h) && (category === 'ALL' || h.category === category));
  const scopedKeys = new Set(scoped.map((h) => h.host));
  const allInScope = app === 'ALL' && category === 'ALL' && health === 'ALL';

  const hosts = q ? scoped.filter((h) => hostText(h).includes(q)) : scoped;
  const certs = inv.certs
    .filter((c) => allInScope || c.hostList.some((k) => scopedKeys.has(k)))
    .filter((c) => !q || certText(c).includes(q));
  const prim = primitivesOf(scoped);
  const keep = (x) => !q || x.name.toLowerCase().includes(q) || x.hostList.some((k) => k.toLowerCase().includes(q));
  const protocols = prim.protocols.filter(keep);
  const algorithms = prim.algorithms.filter(keep);
  return {
    hosts,
    certs,
    protocols,
    algorithms,
    scopedHosts: scoped.length,
    categoryCounts,
    counts: { hosts: hosts.length, certs: certs.length, algos: protocols.length + algorithms.length },
  };
}

export function scopeSummary({ app = 'ALL', category = 'ALL', health = 'ALL', search = '' } = {}) {
  return [
    app !== 'ALL' ? app : '',
    category !== 'ALL' ? category : '',
    health !== 'ALL' ? HEALTH.find((x) => x.id === health)?.label : '',
    String(search || '').trim() ? `“${String(search).trim()}”` : '',
  ].filter(Boolean);
}

export function summarizeInventory(inv) {
  const { protocols, algorithms } = primitivesOf(inv.hosts);
  const hs = inv.hosts;
  return {
    hosts: hs.length,
    tls: hs.filter((h) => h.tls === 'tls').length,
    noTls: hs.filter((h) => h.tls === 'none').length,
    unknown: hs.filter((h) => h.tls === 'pending' || h.tls === 'unknown').length,
    weak: hs.filter((h) => h.hasWeak).length,
    certs: inv.certs.length,
    flaggedCerts: inv.certs.filter((c) => c.expired || c.weakKey || c.weakSig).length,
    algorithms: algorithms.length,
    protocols: protocols.length,
    ranges: inv.rows.filter((r) => r.kind === 'range').length,
  };
}

// Paging kept outside the page component, so the page can be restored after leaving it.
export function pageSlice(list, page, size) {
  const totalPages = Math.max(1, Math.ceil(list.length / size));
  const p = Math.min(Math.max(1, page), totalPages);
  return { page: p, totalPages, items: list.slice((p - 1) * size, p * size) };
}

export const CSV_HEADER = [
  'Host / IP', 'Name', 'Application', 'Category', 'Open Ports',
  'Protocols', 'Algorithms', 'Cert Key Size', 'PQC Status', 'Weak Algorithms',
];

export function buildHostsCsv(hosts) {
  return [
    CSV_HEADER.join(','),
    ...hosts.map((h) => [
      h.host, h.name || h.host, h.application, h.category, h.openPorts.join('; '),
      h.protocols.join('; '), h.algos.join('; '), h.certKeyLength, h.assessment, h.weakTokens.join('; '),
    ].map(csvCell).join(',')),
  ].join('\n');
}


// Certificate details for the drawer: every field the inventory keeps, as plain values (the sets of
// hosts, applications and scans become full lists, so nothing is cut to the three shown in the table).
export const CERT_FIELDS = [
  { key: 'subject', label: 'Subject', group: 'Certificate' },
  { key: 'issuer', label: 'Issuer', group: 'Certificate' },
  { key: 'serial', label: 'Serial', group: 'Certificate' },
  { key: 'expiry', label: 'Valid until', group: 'Certificate' },
  { key: 'key', label: 'Key', group: 'Key and signature' },
  { key: 'signature', label: 'Signature algorithm', group: 'Key and signature' },
  { key: 'flags', label: 'Findings', group: 'Key and signature' },
  { key: 'hosts', label: 'Presented by', group: 'Where it is used' },
  { key: 'applications', label: 'Applications', group: 'Where it is used' },
  { key: 'scans', label: 'Seen in scans', group: 'Where it is used' },
];

export function certRecord(c) {
  const flags = [c.expired && 'Expired', c.weakKey && 'Weak key (RSA under 2048 bits)', c.weakSig && 'Weak signature', c.selfSigned && 'Self-signed'].filter(Boolean);
  return {
    subject: c.subject || '',
    issuer: c.issuer || '',
    serial: c.serial || '',
    expiry: c.expiry || '',
    key: c.pkAlg ? `${c.pkAlg}${c.bits ? `-${c.bits}` : ''}` : (c.bits ? `${c.bits} bits` : ''),
    signature: c.sig || '',
    flags: flags.length ? flags.join(' · ') : 'None found',
    hosts: (c.hostList || []).join(', '),
    applications: (c.appList || []).join(', '),
    scans: (c.scanList || []).join(', '),
  };
}
