// PAGE-022 Validation Plan: pure view logic (no JSX, so node tests can load it).
// Gates are evaluated from evidence the app already loads: GET /api/assets (each asset's latest scan),
// GET /api/cbom/snapshots (stored CycloneDX validation results) and GET /api/workers (collector
// heartbeats). A host counts as tested for a gate only when its latest scan holds the field that gate
// needs; a gate is "Passed" only when every host in its scope was tested and none failed.
// Zeno stores no sign-off record and no per-gate owner: the page says so instead of showing one.

export const STATUS = {
  passed: { label: 'Passed', tone: 'pass', note: 'Every host in scope was tested and none failed.' },
  failed: { label: 'Failed', tone: 'fail', note: 'At least one tested host fails the criteria.' },
  partial: { label: 'Partly tested', tone: 'part', note: 'No failure among the hosts tested, but some hosts in scope have no evidence for this gate. Not a pass.' },
  not_tested: { label: 'Not tested', tone: 'none', note: 'No host in scope has the evidence this gate needs.' },
  no_scope: { label: 'No hosts in scope', tone: 'none', note: 'Nothing the gate applies to has been scanned yet.' },
  unknown: { label: 'Unknown', tone: 'none', note: 'The evidence could not be loaded.' },
};
export const STATUS_ORDER = ['failed', 'partial', 'not_tested', 'no_scope', 'unknown', 'passed'];
export const CATEGORIES = ['Transport', 'PKI', 'PQC', 'Assurance'];

// Server-side permissions (backend securityGuard.ROLE_PERMISSIONS). The frontend does not know the
// signed-in role; the server checks it when a scan is queued.
export const RESCAN_ROLES = 'admin, architect or analyst (write:scans)';
const SIGN_OFF = 'Not recorded: Zeno stores no sign-off or gate owner.';

const isNa = (v) => v === undefined || v === null || v === '' || /^(n\/a|none recorded|-|unknown)\b/i.test(String(v).trim());
const tokens = (str) => (isNa(str) || /^(none|disabled)$/i.test(String(str).trim()) ? [] : [...new Set(String(str).split(',').map((s) => s.trim()).filter((s) => s && !isNa(s) && !/^(none|disabled)$/i.test(s)))]);
const time = (v) => { const t = Date.parse(v); return Number.isFinite(t) ? t : null; };

// One row per scanned host (a sub-host of a network scan, else the asset itself).
export function hostEvidence(assets = []) {
  const out = new Map();
  for (const a of assets || []) {
    const latest = a?.latest;
    if (!latest) continue;
    const base = { asset_id: a.id, scan_id: a.latest_scan_id || latest.scan_id || '', observed_at: a.last_observed || null };
    const subs = (latest.discovered_hosts || []).length
      ? latest.discovered_hosts.map((h) => ({ host: h.host || h.ip || a.id, cs: h.crypto_summary || {}, certs: h.certificates || [], groups: h.groups || [], hybrid: h.hybrid_groups || [] }))
      : [{ host: a.id, cs: latest.crypto_summary || {}, certs: latest.certificates || [], groups: latest.groups || [], hybrid: latest.hybrid_groups || [] }];
    for (const s of subs) {
      const certs = (s.certs || []).filter((c) => c && c.type !== 'short');
      const protos = [...tokens(s.cs.ssl_version), ...tokens(s.cs.tls_version)];
      const row = { ...base, host: s.host, cs: s.cs, certs, groups: s.groups, hybrid: s.hybrid, protos, tls: protos.length > 0 || certs.length > 0 };
      const prev = out.get(s.host);
      if (!prev || (row.tls && !prev.tls) || (row.tls === prev.tls && (time(row.observed_at) || 0) > (time(prev.observed_at) || 0))) out.set(s.host, row);
    }
  }
  return [...out.values()].sort((x, y) => String(x.host).localeCompare(String(y.host)));
}

const hasCert = (h) => h.certs.length > 0 || !isNa(h.cs.certificate_key_length) || !isNa(h.cs.certificate_signature_algorithm) || !isNa(h.cs.certificate_expiry_date);

function keyStrength(h) {
  const list = h.certs.filter((c) => Number(c.public_key_bits) > 0).map((c) => ({ alg: String(c.public_key_algorithm || ''), bits: Number(c.public_key_bits) }));
  if (!list.length) {
    for (const m of String(h.cs.certificate_key_length || '').matchAll(/(\d+)\s*bits?\s*\(([^)]+)\)/gi)) list.push({ alg: m[2], bits: Number(m[1]) });
  }
  if (!list.length) return null;
  const weak = list.filter((k) => (/ec|ed25519|ed448/i.test(k.alg) ? k.bits < 256 : /rsa|dsa|dh/i.test(k.alg) ? k.bits < 2048 : false));
  return { tested: true, fail: weak.length > 0, detail: list.map((k) => `${k.bits}-bit ${k.alg}`).join(', ') };
}
function signature(h) {
  const algs = h.certs.map((c) => c.signature_algorithm).filter((v) => !isNa(v));
  if (!algs.length && !isNa(h.cs.certificate_signature_algorithm)) algs.push(...tokens(h.cs.certificate_signature_algorithm));
  if (!algs.length) return null;
  return { tested: true, fail: algs.some((v) => /md5|sha-?1(?![0-9])/i.test(v)), detail: [...new Set(algs)].join(', ') };
}
function validity(h) {
  const scanAt = time(h.observed_at);
  const dates = h.certs.map((c) => ({ end: time(c.not_valid_after), raw: c.not_valid_after, expired: c.expired })).filter((d) => d.end !== null || d.expired === true);
  if (!dates.length && !isNa(h.cs.certificate_expiry_date)) {
    const end = time(String(h.cs.certificate_expiry_date).replace(/\s+GMT$/, ' UTC'));
    if (end !== null) dates.push({ end, raw: h.cs.certificate_expiry_date });
  }
  if (!dates.length) return null;
  const bad = dates.filter((d) => d.expired === true || (d.end !== null && ((scanAt !== null && d.end < scanAt) || new Date(d.end).getUTCFullYear() <= 1972)));
  return { tested: true, fail: bad.length > 0, detail: dates.map((d) => d.raw || new Date(d.end).toISOString()).join(', ') };
}

const HOST_GATES = [
  {
    id: 'VAL-01', category: 'Transport', title: 'Zero Deprecated SSL/TLS Protocols',
    criteria: 'No endpoint accepts SSL 3.0, TLS 1.0, or TLS 1.1.',
    scope: 'TLS endpoints', evidence: 'Protocol versions the latest scan enumerated (ssl_version, tls_version)',
    tool: 'sslscan / testssl.sh', command: 'sslscan --no-colour <host>:<port>',
    inScope: (h) => h.tls,
    test: (h) => (h.protos.length ? { tested: true, fail: h.protos.some((p) => /ssl|1\.0|1\.1/i.test(p)), detail: h.protos.join(', ') } : null),
  },
  {
    id: 'VAL-02', category: 'Transport', title: 'Zero Weak or Broken Cipher Suites',
    criteria: 'No endpoint offers RC4, DES, 3DES, EXPORT, or NULL cipher suites.',
    scope: 'TLS endpoints', evidence: 'Weak-algorithm result of the latest cipher enumeration (weak_algorithms_detected)',
    tool: 'sslscan / openssl', command: 'openssl s_client -connect <host>:<port> -cipher LOW:EXPORT:RC4:DES:3DES',
    inScope: (h) => h.tls,
    test: (h) => {
      const v = h.cs.weak_algorithms_detected;
      if (isNa(v)) return null;
      const weak = tokens(v).filter((t) => /RC4|DES|NULL|EXPORT/i.test(t));
      return { tested: true, fail: weak.length > 0, detail: weak.length ? weak.join(', ') : 'None of these suites offered' };
    },
  },
  {
    id: 'VAL-03', category: 'PKI', title: 'Public-Key Strength >= 2048-bit RSA / P-256+',
    criteria: 'Every observed X.509 certificate has RSA >= 2048 bits or ECDSA >= 256 bits.',
    scope: 'Endpoints that presented a certificate', evidence: 'Certificate public-key algorithm and size',
    tool: 'openssl x509 / sslscan', command: 'openssl s_client -connect <host>:<port> -showcerts | openssl x509 -noout -text',
    inScope: hasCert, test: keyStrength,
  },
  {
    id: 'VAL-04', category: 'PKI', title: 'Zero MD5 / SHA-1 Certificate Signatures',
    criteria: 'All certificate signatures use SHA-256, SHA-384, SHA-512, or Ed25519/ML-DSA.',
    scope: 'Endpoints that presented a certificate', evidence: 'Certificate signature algorithm',
    tool: 'openssl x509 / sslscan', command: 'openssl x509 -in cert.pem -noout -text | grep "Signature Algorithm"',
    inScope: hasCert, test: signature,
  },
  {
    id: 'VAL-05', category: 'PKI', title: 'Valid Certificate Dates (No Expired / Epoch-Default)',
    criteria: 'Zero certificates expired at scan time or with an epoch-default validity (1969–1972).',
    scope: 'Endpoints that presented a certificate', evidence: 'Certificate notAfter date, compared with the scan time',
    tool: 'cryptoinv-agent diagnostics', command: 'cryptoinv validate-cbom --strict',
    inScope: hasCert, test: validity,
  },
  {
    id: 'VAL-06', category: 'PQC', title: 'Hybrid Post-Quantum Key Exchange Verification',
    criteria: 'TLS 1.3 gateways negotiate hybrid X25519MLKEM768 (NIST FIPS 203).',
    scope: 'TLS endpoints', evidence: 'Named-group probe results (groups); a host whose groups were not probed is not tested',
    tool: 'pqcscan / openssl 3.5+', command: 'pqcscan tls <host>:443 --json',
    inScope: (h) => h.tls,
    test: (h) => ((h.groups || []).length ? { tested: true, fail: (h.hybrid || []).length === 0, detail: (h.hybrid || []).length ? `Hybrid: ${h.hybrid.map((g) => g.name || g).join(', ')}` : 'No hybrid group offered' } : null),
  },
];

const statusOf = (scope, tested, failing) => {
  if (!scope) return 'no_scope';
  if (!tested) return 'not_tested';
  if (failing) return 'failed';
  return tested < scope ? 'partial' : 'passed';
};
const latestIso = (list) => { const ts = list.map(time).filter((t) => t !== null); return ts.length ? new Date(Math.max(...ts)).toISOString() : null; };

function hostGate(g, hosts) {
  const results = hosts.filter(g.inScope).map((h) => {
    const r = g.test(h);
    return { host: h.host, scan_id: h.scan_id, observed_at: h.observed_at, tested: Boolean(r), fail: Boolean(r?.fail), detail: r?.detail || 'No evidence in the latest scan' };
  });
  const tested = results.filter((r) => r.tested);
  const failing = tested.filter((r) => r.fail);
  return {
    id: g.id, category: g.category, title: g.title, criteria: g.criteria, scope: g.scope, evidence: g.evidence, tool: g.tool, command: g.command,
    role: `Re-verify with a scan: ${RESCAN_ROLES}`, sign_off: SIGN_OFF,
    status: statusOf(results.length, tested.length, failing.length),
    scope_count: results.length, tested_count: tested.length, failing_count: failing.length, untested_count: results.length - tested.length,
    result_at: latestIso(tested.map((r) => r.observed_at)),
    results, failing_hosts: failing.map((r) => r.host), untested_hosts: results.filter((r) => !r.tested).map((r) => r.host),
  };
}

// VAL-07: the newest stored validation per CBOM scope (GET /api/cbom/snapshots).
function cbomGate(snapshots) {
  const base = {
    id: 'VAL-07', category: 'Assurance', title: 'CycloneDX 1.7 CBOM Schema & Reference Integrity',
    criteria: '0 schema errors and 0 semantic (reference) errors in the newest CBOM of every scope.',
    scope: 'Newest stored CBOM per scope', evidence: 'Schema and semantic validation stored with each CBOM snapshot',
    tool: 'cbom_validator.py (Draft-07 offline)', command: 'pytest -v tests/test_regression_b1b80b4200b6.py',
    role: 'Stored when a scan or import creates a CBOM (import: write:cbom_ingest, admin or architect)', sign_off: SIGN_OFF,
  };
  if (snapshots === null) return { ...base, status: 'unknown', scope_count: 0, tested_count: 0, failing_count: 0, untested_count: 0, result_at: null, results: [], failing_hosts: [], untested_hosts: [] };
  const newest = new Map();
  for (const s of snapshots || []) {
    const k = `${s.scope_level}:${s.scope_ref}`;
    if (!newest.has(k) || (time(s.created_at) || 0) > (time(newest.get(k).created_at) || 0)) newest.set(k, s);
  }
  const results = [...newest.values()].map((s) => {
    const errs = [...(s.schema_errors || []), ...(s.semantic_errors || [])];
    const fail = !s.schema_valid || !s.semantic_valid || errs.length > 0;
    return { host: `${s.scope_level} ${s.scope_ref}`, scan_id: s.scope_level === 'scan' ? s.scope_ref : '', observed_at: s.created_at, tested: true, fail, detail: fail ? errs.slice(0, 3).join('; ') || 'Marked invalid' : `Valid (${s.component_count ?? 0} components)` };
  });
  const failing = results.filter((r) => r.fail);
  return {
    ...base, status: statusOf(results.length, results.length, failing.length), scope_count: results.length, tested_count: results.length,
    failing_count: failing.length, untested_count: 0, result_at: latestIso(results.map((r) => r.observed_at)), results,
    failing_hosts: failing.map((r) => r.host), untested_hosts: [],
  };
}

// VAL-08: collector heartbeats (GET /api/workers).
function collectorGate(workers) {
  const base = {
    id: 'VAL-08', category: 'Assurance', title: 'Distributed Collector Heartbeat & Readiness',
    criteria: 'At least 1 registered collector online (heartbeat within 5 minutes) for re-verification.',
    scope: 'Registered collectors', evidence: 'Last heartbeat of each collector',
    tool: 'Zeno SaaS Worker Telemetry', command: 'docker logs --tail 20 sslscan-worker',
    role: 'Collectors are enrolled and approved by an admin', sign_off: SIGN_OFF,
  };
  if (workers === null) return { ...base, status: 'unknown', scope_count: 0, tested_count: 0, failing_count: 0, untested_count: 0, result_at: null, results: [], failing_hosts: [], untested_hosts: [] };
  const results = (workers || []).map((w) => {
    const online = w.connected === true || w.status === 'online';
    return { host: w.hostname || w.id, scan_id: '', observed_at: w.last_seen || null, tested: true, fail: !online, detail: online ? 'Online' : `Offline${w.last_seen ? `, last heartbeat ${w.last_seen}` : ''}` };
  });
  const online = results.filter((r) => !r.fail).length;
  const status = !results.length ? 'no_scope' : online ? 'passed' : 'failed';
  return {
    ...base, status, scope_count: results.length, tested_count: results.length, failing_count: online ? 0 : results.length, untested_count: 0,
    result_at: latestIso(results.map((r) => r.observed_at)), results, failing_hosts: online ? [] : results.map((r) => r.host), untested_hosts: [],
  };
}

// assets: array or null (failed to load); snapshots / workers: array or null (failed to load).
export function evaluateGates({ assets, snapshots, workers }) {
  const hosts = assets === null ? null : hostEvidence(assets);
  const hostGates = HOST_GATES.map((g) => (hosts === null
    ? { ...hostGate(g, []), status: 'unknown' }
    : hostGate(g, hosts)));
  return [...hostGates, cbomGate(snapshots), collectorGate(workers)];
}

export function gateSummary(gates, assets) {
  const n = (s) => gates.filter((g) => g.status === s).length;
  const list = Array.isArray(assets) ? assets : [];
  const hosts = hostEvidence(list);
  return {
    total: gates.length, passed: n('passed'), failed: n('failed'), partial: n('partial'),
    untested: n('not_tested') + n('no_scope') + n('unknown'),
    hosts: hosts.length, tlsHosts: hosts.filter((h) => h.tls).length,
    notScanned: list.filter((a) => !a?.latest).length,
    latestEvidence: latestIso(hosts.map((h) => h.observed_at)),
  };
}

export const FILTER_DEFAULTS = { category: 'ALL', status: 'ALL', q: '' };
const match = (g, f, skip) => {
  if (skip !== 'category' && f.category !== 'ALL' && g.category !== f.category) return false;
  if (skip !== 'status' && f.status !== 'ALL' && g.status !== f.status) return false;
  const q = String(f.q || '').trim().toLowerCase();
  if (q && ![g.id, g.title, g.criteria, g.category, g.tool, ...g.failing_hosts].join(' ').toLowerCase().includes(q)) return false;
  return true;
};
export function filterGates(gates, f = FILTER_DEFAULTS) { const ff = { ...FILTER_DEFAULTS, ...f }; return gates.filter((g) => match(g, ff)); }
export function gateFacets(gates, f, facet) {
  const ff = { ...FILTER_DEFAULTS, ...f };
  const out = { ALL: 0 };
  for (const g of gates.filter((x) => match(x, ff, facet))) { out.ALL++; const k = g[facet]; out[k] = (out[k] || 0) + 1; }
  return out;
}

// Sign-off steps, each with the evidence Zeno holds for it. There is no sign-off record.
export function signOffSteps({ snapshots, scans }) {
  const snaps = Array.isArray(snapshots) ? snapshots : [];
  const done = (Array.isArray(scans) ? scans : []).filter((s) => /completed/i.test(String(s.status || '')));
  const lastScan = done.reduce((m, s) => ((time(s.completed_at) || 0) > (time(m?.completed_at) || 0) ? s : m), null);
  return [
    { id: 'baseline', title: 'Step 1 · Pre-change baseline', action: 'Keep the CBOM snapshot taken before the TLS/PKI change.',
      evidence: snapshots === null ? 'CBOM snapshots could not be loaded.' : snaps.length ? `${snaps.length} CBOM snapshot${snaps.length === 1 ? '' : 's'} stored; newest at` : 'No CBOM snapshot stored yet.',
      at: latestIso(snaps.map((s) => s.created_at)), link: null },
    { id: 'rescan', title: 'Step 2 · Post-change re-scan', action: 'Re-scan the changed hosts and check that no gate regressed.',
      evidence: scans === null ? 'Scans could not be loaded.' : lastScan ? `${done.length} completed scan${done.length === 1 ? '' : 's'}; newest ${lastScan.id} (${lastScan.host || 'host not recorded'}), finished` : 'No completed scan yet.',
      at: lastScan?.completed_at || null, link: 'history' },
    { id: 'signoff', title: 'Step 3 · Audit sign-off', action: 'Record the decision with the gate results and the CBOM it was based on.',
      evidence: 'Zeno does not record sign-offs. Keep the decision outside Zeno with the exported gate CSV; scan and treatment changes are in the audit log.',
      at: null, link: 'audit_logs' },
  ];
}

export const GATE_EXPORT_COLUMNS = [
  { key: 'id', label: 'Gate ID' }, { key: 'category', label: 'Category' }, { key: 'title', label: 'Title' }, { key: 'tool', label: 'Tool' },
  { key: 'status', label: 'Status', exportValue: (g) => STATUS[g.status].label }, { key: 'criteria', label: 'Acceptance Criteria' },
  { key: 'failing_hosts', label: 'Failing Hosts' }, { key: 'scope', label: 'Scope' }, { key: 'scope_count', label: 'In Scope' },
  { key: 'tested_count', label: 'Tested' }, { key: 'untested_hosts', label: 'Not Tested' }, { key: 'evidence', label: 'Required Evidence' },
  { key: 'result_at', label: 'Result Time (UTC)' }, { key: 'role', label: 'Responsible Role' }, { key: 'sign_off', label: 'Sign-off' },
];
