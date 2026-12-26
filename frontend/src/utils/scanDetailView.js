// PAGE-043 Scan Result Detail: pure view logic (no JSX, so node tests can load it).
// Data: GET /api/scans/:id (scan row with request/result) and GET /api/scans/:id/workspace
// (backend services/governanceOperationsEngine.js buildScanResultsWorkspace). Everything shown is
// read from those two answers for the ONE selected scan; nothing is guessed. A count that is not
// known yet (loading) or not available (error) is null, never 0.
import { formatEvidenceUtc } from './uiHelpers.js';
import { DATE_STATES, BASIS, dateState, invalidDateReason, utcDate, trustOf, keyLabel } from './certificateView.js';

// ---------------------------------------------------------------------------
// Moved unchanged from components/ScanInspectDrawer.jsx (reader-facing view of the raw tabs).
// ---------------------------------------------------------------------------
export const cnOf = (dn) => {
  const m = String(dn || '').match(/CN=([^/,]+)/);
  return m ? m[1] : String(dn || '');
};

// VIEW-043-02: every crypto_status the backend sets (evidenceProcessor.js deriveServiceInstancesForAsset),
// each with its own label and what it does and does not prove. Order: confirmed first, untested last.
export const ENCRYPTION = {
  confirmed_tls: { label: 'TLS', cls: 'isx-ok', meaning: 'A TLS handshake completed on this port.' },
  confirmed_ssh: { label: 'SSH', cls: 'isx-ok', meaning: 'An SSH server answered and sent its banner.' },
  confirmed_plaintext: { label: 'Plain text', cls: 'isx-bad', meaning: 'The service answered without encryption: its banner was read in clear text.' },
  identified_service: { label: 'Plain text by port number', cls: 'isx-warn', meaning: 'The port number belongs to a plain-text service (for example 80 for HTTP). No TLS evidence was collected and no banner confirmed plain text, so this is not confirmed.' },
  failed_handshake: { label: 'TLS handshake failed', cls: 'isx-warn', meaning: 'TLS was expected or tried on this port, and no handshake completed.' },
  unsupported_protocol: { label: 'Not tested', cls: 'isx-muted', meaning: 'A raw TLS probe does not apply to this protocol (it needs STARTTLS or its own wire protocol), so encryption was not tested.' },
  open_port_only: { label: 'Open port, not identified', cls: 'isx-muted', meaning: 'The port was open, but the scan could not tell what answered or whether it is encrypted.' },
  not_assessed: { label: 'Not assessed', cls: 'isx-muted', meaning: 'No port or handshake evidence was collected for this host.' },
};
export const encryptionOf = (s) => ENCRYPTION[s] || { label: String(s || '—').replace(/_/g, ' '), cls: 'isx-muted', meaning: `The server reported "${String(s || 'nothing')}", which this page does not describe.` };

// How the state was found (backend verification_status).
const EVIDENCE = {
  handshake_verified: 'TLS handshake',
  banner_verified: 'Banner read',
  port_heuristic: 'Port number only',
  probe_attempted: 'Probe tried',
  handshake_failed: 'Handshake tried, failed',
  unprobed: 'Nothing collected',
};
export const evidenceOf = (v) => (v ? EVIDENCE[v] || String(v).replace(/_/g, ' ') : 'Not recorded');

// The states present in this scan's services, with counts (for the legend above the table).
export function serviceStates(services = []) {
  const counts = new Map();
  for (const s of services) counts.set(s.status, (counts.get(s.status) || 0) + 1);
  const order = Object.keys(ENCRYPTION);
  return [...counts.entries()]
    .sort((a, b) => (order.indexOf(a[0]) + 1 || 99) - (order.indexOf(b[0]) + 1 || 99))
    .map(([status, count]) => ({ status, count, ...encryptionOf(status) }));
}
export function servicesEntity(services = []) {
  const hosts = new Set(services.map((s) => s.host)).size;
  return `One row per address, port and transport (${services.length} service${services.length === 1 ? '' : 's'} on ${hosts} host${hosts === 1 ? '' : 's'}).`;
}

export function pqcOf(status) {
  const s = String(status || '').toLowerCase();
  if (s.includes('hybrid') || s.includes('pqc_') || s.includes('ml-kem')) return { label: 'PQC hybrid', cls: 'isx-ok' };
  if (s.includes('classical')) return { label: 'Classical only', cls: 'isx-warn' };
  return { label: '—', cls: 'isx-muted' };
}

export const TYPE_CHECK_STATUS = {
  ok: { label: 'OK', cls: 'is-ok' },
  risk: { label: 'Risk', cls: 'is-risk' },
  unknown: { label: 'No answer', cls: 'is-unknown' },
  not_checked: { label: 'Not checked', cls: 'is-off' },
  info: { label: 'Info', cls: 'is-info' },
};

export const WARNING_TEXT = {
  TLS_PROBE_UNSUPPORTED: 'Protocol not probed',
  ENGINE_04_LIMITATION: 'Host login not used',
  ENGINE_05_LIMITATION: 'Cloud API not available',
  ENGINE_06_LIMITATION: 'Software path skipped',
};

// ---------------------------------------------------------------------------
// Hosts (VIEW-043-01)
// ---------------------------------------------------------------------------
// backend evidenceProcessor.js idConfidence: how the host's type was worked out.
const TYPE_FROM = {
  'Verified (Manual)': 'Confirmed by a person',
  'High (Cert/Handshake)': 'Certificate and handshake',
  'Medium (Banner)': 'Service banner',
  'Low (Port Heuristic)': 'Open ports only (a guess)',
};
export const typeFromOf = (c) => (c ? TYPE_FROM[c] || String(c) : 'Not recorded');

// What the scan could check on the host. Uses the server's per-host is_assessed and
// confirmed_crypto_service_count (TLS or SSH handshake), so an SSH-only host is not called
// "no handshake" as the TLS-only assessment_status text would.
export function hostDetection(a, serviceCount) {
  const total = Number.isFinite(serviceCount) ? serviceCount : Number(a?.service_count) || 0;
  if (a?.is_assessed === undefined && a?.confirmed_crypto_service_count === undefined) return { label: 'Not recorded', cls: 'isx-muted' };
  if (!a.is_assessed) return { label: 'Not assessed', cls: 'isx-muted' };
  const ok = Number(a.confirmed_crypto_service_count) || 0;
  if (ok > 0) return { label: `Encryption checked on ${ok} of ${total} service${total === 1 ? '' : 's'}`, cls: 'isx-ok' };
  return { label: total ? 'Ports answered, no TLS or SSH handshake' : 'Answered, no open port found', cls: 'isx-warn' };
}

// The line above the Hosts table: what one row is, which run and scope, and when.
// The scanner records one time for the whole run, not one per host, so the run's times are shown.
export function hostsContext(scan, job = {}, hosts = []) {
  const facts = Object.fromEntries(headerFacts(scan, job));
  const named = hosts.filter((h) => h.name);
  const byName = new Map();
  for (const h of named) byName.set(h.name, (byName.get(h.name) || 0) + 1);
  const shared = [...byName.values()].filter((n) => n > 1).length;
  return {
    entity: `One row per address that answered this scan (${hosts.length} address${hosts.length === 1 ? '' : 'es'}). A name is shown when the scanner found one${shared ? `; ${shared} name${shared === 1 ? ' is' : 's are'} shared by more than one address, and each address keeps its own row` : ''}.`,
    facts: [
      ['Scope', facts.Run],
      ['Target', facts.Target],
      ['Scan started', scan?.started_at ? formatEvidenceUtc(scan.started_at) || 'Not recorded' : 'Not recorded'],
      ['Results as of', facts['Results as of']],
    ],
    note: 'These rows are this run\'s own evidence and stay as recorded when a host is scanned again. Assets shows each host\'s latest evidence from any scan.',
  };
}

// Build the reader-facing view of one scan from the raw workspace tabs.
export function buildView(ws, result) {
  const raw = Object.fromEntries((ws?.tabs || []).map((t) => [t.id, t]));
  const items = (id) => raw[id]?.items || [];

  const services = items('services').map((s) => ({
    host: s.address || s.asset_id,
    endpoint: s.endpoint,
    transport: s.transport ? String(s.transport).toUpperCase() : '',
    protocol: s.detected_protocol || '—',
    status: s.crypto_status || '',
    enc: encryptionOf(s.crypto_status),
    evidence: evidenceOf(s.verification_status),
    versions: (s.tls_ssh_versions || []).join(', '),
    pqc: pqcOf(s.pqc_status),
    product: [s.product_name, s.product_version].filter(Boolean).join(' '),
    note: s.limitations || '',
  }));

  // VIEW-043-01: one row per address that answered (the worker keeps one entry per live IP).
  // Detection and "type from" are read from the server's own per-host fields, not recomputed.
  const hosts = items('infrastructure_assets').map((a) => {
    const endpoints = services.filter((s) => s.host === a.host).map((s) => s.endpoint);
    return {
      host: a.host,
      name: a.display_name && a.display_name !== a.host ? a.display_name : '',
      type: a.asset_type || a.inferred_asset_type || '—',
      typeFrom: typeFromOf(a.identification_confidence),
      detection: hostDetection(a, endpoints.length),
      services: endpoints.length,
      endpoints,
    };
  });

  const algorithms = items('algorithms').map((a) => ({
    name: a.name,
    purpose: a.purpose,
    params: a.parameter_set,
    classical: a.classical_status,
    quantum: a.quantum_status,
    priority: a.migration_priority,
    used: a.affected_services_count,
    observations: Number.isFinite(a.observation_count) ? a.observation_count : null,
    endpoints: Array.isArray(a.endpoints) ? a.endpoints : [],
    direction: a.migration_direction,
  }));

  // VIEW-043-04: identity, trust, validity and evidence kept apart. Date and trust wording comes from
  // utils/certificateView.js (shared with Certificate Inventory), so both pages say the same thing.
  const certificates = items('certificates').map((c) => {
    const ds = dateState(c);
    return {
      id: c.id,
      cn: cnOf(c.subject),
      sans: Array.isArray(c.sans) ? c.sans.filter(Boolean).map(String) : [],
      names: Array.isArray(c.sans) ? c.sans.filter(Boolean).join(', ') : '',
      // The server sends "Not Captured" when the worker recorded no serial.
      serial: c.serial_number && !/^not captured$/i.test(c.serial_number) ? c.serial_number : '',
      identity: c.fingerprint_verified ? 'SHA-256 fingerprint' : 'Provisional (from its fields)',
      verified: Boolean(c.fingerprint_verified),
      issuer: cnOf(c.issuer),
      trust: trustOf(c).label,
      role: CHAIN_ROLE[c.chain_role] || (c.chain_role ? String(c.chain_role) : ''),
      key: keyLabel(c),
      sig: c.signature_algorithm,
      validFrom: utcDay(c.not_valid_before_iso),
      validUntil: utcDay(c.not_valid_after_iso),
      dateState: ds,
      state: { label: DATE_STATES[ds].label, cls: DATE_TONE[ds] || 'isx-muted' },
      dateNote: invalidDateReason(c),
      // A count from an invalid date is not shown as if it were real.
      days: ds === 'invalid_dates' ? null : (c.days_remaining ?? null),
      basisType: c.date_basis_type || '',
      basisIso: c.date_basis_iso || '',
      selfSigned: Boolean(c.self_signed),
      quantum: c.quantum_status,
      endpoints: Array.isArray(c.associated_endpoints) ? c.associated_endpoints : [],
      used: Array.isArray(c.associated_endpoints) ? c.associated_endpoints.length : 0,
      reused: Boolean(c.public_key_reused),
    };
  });

  // One row per endpoint + algorithm + purpose (the raw list has one per cipher suite).
  const riskMap = new Map();
  for (const q of items('quantum_vulnerabilities')) {
    const k = `${q.endpoint}|${q.algorithm}|${q.purpose}`;
    const prev = riskMap.get(k);
    const protos = new Set([...(prev?.protocols || []), q.protocol_version].filter(Boolean));
    riskMap.set(k, {
      endpoint: q.endpoint,
      algorithm: q.named_group && q.named_group !== '—' && !String(q.algorithm).includes(q.named_group) ? `${q.algorithm} (${q.named_group})` : q.algorithm,
      purpose: q.purpose,
      protocols: [...protos].sort(),
      concern: q.quantum_classification,
      priority: q.migration_priority,
      direction: q.migration_direction,
    });
  }
  const risks = [...riskMap.values()].map((r) => ({ ...r, protocols: r.protocols.join(', ') }));

  const pqcSeen = new Set();
  const pqc = items('pqc_evidence')
    .filter((p) => !['UnsupportedCheck', 'Unknown'].includes(p.family_bucket))
    .filter((p) => { const k = `${p.endpoint}|${p.algorithm}`; if (pqcSeen.has(k)) return false; pqcSeen.add(k); return true; })
    .map((p) => ({ endpoint: p.endpoint, algorithm: p.algorithm, protocol: p.protocol, family: p.family_bucket, status: String(p.verification_status || '').replace(/_/g, ' '), fallback: p.fallback_behavior }));

  const keys = items('key_management')
    .filter((k) => /public key/i.test(k.type || ''))
    .map((k) => ({ algorithm: k.algorithm, endpoints: k.endpoints, reused: k.reused ? 'Yes' : 'No' }));

  const actions = items('migration_actions').map((m) => ({
    endpoint: m.service_endpoint,
    current: m.current_mechanism,
    protocol: m.protocol,
    concern: m.quantum_concern,
    classical: m.classical_concern,
    target: m.treatment_target,
    priority: m.priority,
    wave: m.wave,
  }));

  const warnings = items('warnings').map((w) => ({ kind: WARNING_TEXT[w.code] || String(w.code || 'Warning').replace(/_/g, ' '), target: w.target, message: w.message }));
  const limits = items('evidence_and_limitations').map((l) => ({ target: l.target, enc: encryptionOf(l.crypto_status), message: l.limitation }));

  const checks = result?.type_checks?.items || [];
  const loginItem = checks.find((c) => c.check === 'ssh_login' || c.check === 'device_login');

  return {
    job: ws?.job || {},
    hosts, services, algorithms, certificates, risks, pqc, keys, actions, warnings, limits, checks, loginItem,
    cbom: { items: items('cbom'), meta: raw.cbom?.meta || null },
    hndlAssessed: raw.hndl?.state === 'executed',
    encrypted: services.filter((s) => s.enc.cls === 'isx-ok').length,
    plain: services.filter((s) => s.enc.label === 'Plain text').length,
  };
}

const CHAIN_ROLE = { leaf: 'Server (leaf)', intermediate: 'Intermediate', root: 'Root' };
const DATE_TONE = { in_validity: 'isx-ok', expiring: 'isx-warn', not_yet_valid: 'isx-warn', expired: 'isx-bad', invalid_dates: 'isx-bad', dates_unknown: 'isx-muted' };
// The calendar day in UTC, as recorded in the certificate ("" when there is none).
const utcDay = (iso) => (iso && !Number.isNaN(new Date(iso).getTime()) ? new Date(iso).toISOString().slice(0, 10) : '');

export const COLS = {
  hosts: [
    { key: 'host', label: 'Host', mono: true },
    { key: 'name', label: 'Name' },
    { key: 'type', label: 'Type' },
    { key: 'typeFrom', label: 'Type from' },
    { key: 'detection', label: 'Detection', tag: true, text: (r) => r.detection?.label || '' },
    { key: 'services', label: 'Services', expand: (r) => r.endpoints, unit: ['service', 'services'] },
  ],
  services: [
    { key: 'endpoint', label: 'Endpoint', mono: true },
    { key: 'protocol', label: 'Transport · protocol', text: (r) => [r.transport, r.protocol].filter(Boolean).join(' · ') },
    { key: 'enc', label: 'Encryption', tag: true, text: (r) => r.enc?.label || '' },
    { key: 'evidence', label: 'Evidence' },
    { key: 'versions', label: 'TLS / SSH versions' },
    { key: 'pqc', label: 'Key exchange', tag: true, text: (r) => r.pqc?.label || '' },
    { key: 'product', label: 'Product' },
    { key: 'note', label: 'Limit', minW: 180 }, // long server text: keep rows short on narrow screens
  ],
  algorithms: [
    { key: 'name', label: 'Algorithm', strong: true },
    { key: 'purpose', label: 'Used for' },
    { key: 'params', label: 'Parameters' },
    { key: 'classical', label: 'Today', pill: true },
    { key: 'quantum', label: 'Against quantum', pill: true },
    { key: 'priority', label: 'Priority', pill: true },
    { key: 'used', label: 'Services', expand: (r) => r.endpoints, unit: ['service', 'services'] },
    { key: 'observations', label: 'Observations' },
  ],
  // Identity | Trust | Validity | Key | Evidence. Long values wrap (wrap) instead of being cut.
  certificates: [
    { key: 'cn', label: 'Common name', strong: true, wrap: true },
    // More than one name: the first is shown, the rest open in a native disclosure (search and CSV use all).
    { key: 'names', label: 'Other names (SAN)', wrap: true, details: (r) => r.sans, csv: (r) => r.sans.join('; ') },
    { key: 'identity', label: 'Identity', wrap: true, text: (r) => `${r.identity} · ${r.serial ? `serial ${r.serial}` : 'no serial recorded'}` },
    { key: 'issuer', label: 'Issuer', wrap: true },
    { key: 'trust', label: 'Trust', text: (r) => [r.trust, r.role].filter(Boolean).join(' · ') },
    { key: 'key', label: 'Key · signature', text: (r) => [r.key, r.sig].filter(Boolean).join(' · ') },
    { key: 'valid', label: 'Valid (UTC)', minW: 110, text: (r) => (r.validFrom || r.validUntil ? `${r.validFrom || '?'} to ${r.validUntil || '?'}` : '') },
    { key: 'state', label: 'Dates', tag: true, text: (r) => (r.dateNote ? `${r.state.label}: ${r.dateNote}` : r.state.label) },
    { key: 'days', label: 'Days left' },
    { key: 'used', label: 'Endpoints', expand: (r) => r.endpoints, unit: ['endpoint', 'endpoints'], csv: (r) => r.endpoints.join('; ') },
  ],
  risks: [
    { key: 'endpoint', label: 'Endpoint', mono: true },
    { key: 'algorithm', label: 'Algorithm', strong: true },
    { key: 'purpose', label: 'Used for' },
    { key: 'protocols', label: 'Protocols' },
    { key: 'concern', label: 'Quantum concern', pill: true },
    { key: 'priority', label: 'Priority', pill: true },
  ],
  pqc: [
    { key: 'endpoint', label: 'Endpoint', mono: true },
    { key: 'algorithm', label: 'Key exchange', strong: true },
    { key: 'protocol', label: 'Protocol' },
    { key: 'status', label: 'Evidence' },
    { key: 'fallback', label: 'Fallback' },
  ],
  keys: [
    { key: 'algorithm', label: 'Public key', strong: true },
    { key: 'endpoints', label: 'Used on', mono: true },
    { key: 'reused', label: 'Same key on other endpoints' },
  ],
  actions: [
    { key: 'endpoint', label: 'Endpoint', mono: true },
    { key: 'current', label: 'Now', strong: true },
    { key: 'protocol', label: 'Protocol' },
    { key: 'concern', label: 'Why', text: (r) => [r.concern, r.classical && !/^none/i.test(r.classical) ? r.classical : ''].filter(Boolean).join(' · ') },
    { key: 'target', label: 'Change to' },
    { key: 'priority', label: 'Priority', pill: true },
  ],
  cbom: [
    { key: 'name', label: 'Component', strong: true },
    { key: 'type', label: 'Type' },
    { key: 'asset', label: 'Crypto asset type', text: (r) => r.cryptoProperties?.assetType || '' },
    { key: 'where', label: 'Seen on', mono: true, text: (r) => (r.evidence?.occurrences || []).map((o) => o.location).slice(0, 3).join(', ') },
  ],
};


// ---------------------------------------------------------------------------
// Views, groups and units
// ---------------------------------------------------------------------------
const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

// Each view counts one kind of thing; the unit says which. `count(v)` reads the built view.
export const VIEWS = [
  { id: 'summary', label: 'Summary', group: 'overview' },
  { id: 'hosts', label: 'Hosts', group: 'overview', unit: ['host', 'hosts'], count: (v) => v.hosts.length },
  { id: 'services', label: 'Services', group: 'overview', unit: ['service', 'services'], count: (v) => v.services.length },
  { id: 'checks', label: 'Host checks', group: 'overview', unit: ['check', 'checks'], count: (v) => v.checks.length },
  // VIEW-043-03: a row is a variant (algorithm + use + parameter set), not a distinct algorithm name.
  { id: 'algorithms', label: 'Algorithms', group: 'evidence', unit: ['algorithm variant', 'algorithm variants'], count: (v) => v.algorithms.length },
  { id: 'certificates', label: 'Certificates', group: 'evidence', unit: ['certificate', 'certificates'], count: (v) => v.certificates.length },
  { id: 'keys', label: 'Keys', group: 'evidence', unit: ['verified public key', 'verified public keys'], count: (v) => v.keys.length },
  { id: 'cbom', label: 'CBOM', group: 'evidence', unit: ['CBOM component', 'CBOM components'], count: (v) => v.cbom.items.length },
  { id: 'notes', label: 'Warnings & limits', group: 'risk', unit: ['warning or limit', 'warnings and limits'], count: (v) => v.warnings.length + v.limits.length },
  { id: 'risks', label: 'Quantum risk', group: 'risk', unit: ['endpoint–algorithm use', 'endpoint–algorithm uses'], count: (v) => v.risks.length },
  { id: 'actions', label: 'Actions', group: 'risk', unit: ['suggested change', 'suggested changes'], count: (v) => v.actions.length },
  { id: 'export', label: 'Export', group: 'export' },
];
export const GROUPS = [
  { id: 'overview', label: 'Overview' },
  { id: 'evidence', label: 'Evidence' },
  { id: 'risk', label: 'Risk' },
  { id: 'export', label: 'Export' },
];
export const viewsOf = (group) => VIEWS.filter((x) => x.group === group);
export const groupOf = (view) => (VIEWS.find((x) => x.id === view) || VIEWS[0]).group;
export const firstViewOf = (group) => viewsOf(group)[0]?.id || 'summary';

// The count a view shows: null while loading or when the results could not be loaded.
export function viewCount(view, v, state) {
  const def = VIEWS.find((x) => x.id === view);
  if (!def?.count) return null;
  return state === 'ok' ? def.count(v) : null;
}
// Visible badge text and the accessible name of the view tab.
export function viewBadge(view, v, state) {
  const def = VIEWS.find((x) => x.id === view);
  if (!def?.count) return { text: '', name: def?.label || view };
  if (state === 'loading') return { text: '…', name: `${def.label}, loading` };
  if (state !== 'ok') return { text: '—', name: `${def.label}, not available` };
  const n = def.count(v);
  return { text: String(n), name: `${def.label}, ${plural(n, def.unit[0], def.unit[1])}` };
}

// Deep links: #/history/scan/<id>/<view>. An unknown or missing view is the summary.
export function viewFromHash(hash) {
  const parts = String(hash || '').replace(/^#\/?/, '').split('/');
  if (parts[0] !== 'history' || parts[1] !== 'scan') return 'summary';
  const v = decodeURIComponent(parts[3] || '');
  return VIEWS.some((x) => x.id === v) ? v : 'summary';
}
export const viewHref = (scanId, view) => `#/history/scan/${encodeURIComponent(scanId)}${view && view !== 'summary' ? `/${view}` : ''}`;

// Arrow/Home/End movement in a tablist of n items.
export function tabMove(key, i, n) {
  if (key === 'ArrowRight') return (i + 1) % n;
  if (key === 'ArrowLeft') return (i - 1 + n) % n;
  if (key === 'Home') return 0;
  if (key === 'End') return n - 1;
  return null;
}

// ---------------------------------------------------------------------------
// Header facts: identity, scope and as-of time of the selected scan
// ---------------------------------------------------------------------------
const RUN_KIND = { scope: 'Scope start', rescan: 'Re-scan', schedule: 'Scheduled run' };
export function headerFacts(scan, job = {}) {
  const req = scan?.request || {};
  const meta = req.asset_metadata || {};
  const rg = req.run_group || scan?.run_group || null;
  const target = scan?.port > 0 ? `${scan.host}:${scan.port}` : scan?.host || '';
  const utc = (t) => formatEvidenceUtc(t) || 'Not recorded';
  return [
    ['Scan ID', scan?.id || 'Not recorded'],
    ['Run', rg ? `${RUN_KIND[rg.kind] || 'Run'}${rg.label ? ` · ${rg.label}` : ''}` : 'Not recorded (started on its own)'],
    ['Application', meta.application_name || job.application || 'Not recorded'],
    ['Environment', meta.environment || job.environment || 'Not recorded'],
    ['Target', target || 'Not recorded'],
    ['Requested', utc(scan?.created_at)],
    ['Results as of', scan?.completed_at || job.completed_at ? utc(scan?.completed_at || job.completed_at) : 'Not finished'],
    ['Scanner', job.active_scanner || scan?.worker_id || 'Not recorded'],
  ];
}

// ---------------------------------------------------------------------------
// Assessment state: warnings, limits and checks that were not run come first
// ---------------------------------------------------------------------------
// Raw workspace tabs whose state says a part of the assessment did not run, with the server's reason.
const NOT_RUN = {
  authenticated_discovery: 'Host login inspection',
  cloud_resources: 'Cloud resources',
  software_cryptography: 'Software cryptography',
  key_management: 'Key management',
  hndl: 'Harvest-now-decrypt-later (HNDL) risk',
  pqc_evidence: 'Post-quantum key exchange',
};
export function notRunParts(ws) {
  return (ws?.tabs || [])
    .filter((t) => NOT_RUN[t.id] && t.state && t.state !== 'executed')
    .map((t) => ({ id: t.id, label: NOT_RUN[t.id], state: t.state === 'unsupported' ? 'Not supported' : 'Not run', reason: t.state_reason || 'No reason recorded.' }));
}

// state: 'loading' | 'error' | 'ok'. Returns the banner shown above every view.
export function assessmentState(scan, ws, v, state) {
  const status = String(scan?.status || '');
  if (state === 'loading') return { tone: 'info', title: 'Loading the results of this scan…', points: [] };
  if (state !== 'ok') return { tone: 'error', title: 'The results of this scan could not be loaded, so nothing about them is shown.', points: [] };
  const warn = v.warnings.length;
  const lim = v.limits.length;
  const notRun = notRunParts(ws);
  const points = [];
  if (warn) points.push(`${plural(warn, 'scanner warning', 'scanner warnings')}.`);
  if (lim) points.push(`${plural(lim, 'target or service', 'targets or services')} could not be fully checked.`);
  if (/warning/i.test(status) && !warn && !lim) points.push('The scan is marked with warnings, but the scanner sent no warning details.');
  if (notRun.length) points.push(`Not part of this scan: ${notRun.map((p) => p.label).join(', ')}.`);
  if (!v.hosts.length) {
    return { tone: 'warn', title: 'No host answered this scan, so nothing was assessed.', points };
  }
  if (warn || lim || /warning|partial/i.test(status)) {
    return { tone: 'warn', title: `${status || 'Finished'}: this is not a full assessment.`, points };
  }
  return { tone: 'info', title: 'No warnings or limits were reported for the checks that ran.', points };
}

// Summary cards with their unit. Values come from the built view only.
export function summaryCards(v) {
  const quantumVuln = v.algorithms.filter((a) => /shor|insufficient/i.test(a.quantum || '')).length;
  const weakNow = v.algorithms.filter((a) => /weak|legacy|broken|insecure/i.test(a.classical || '')).length;
  // Not "valid": the scan does not check chains, so a certificate can only be within its dates.
  const expiring = v.certificates.filter((c) => c.dateState !== 'in_validity' || (typeof c.days === 'number' && c.days < 30)).length;
  const pqcEndpoints = new Set(v.pqc.map((p) => p.endpoint)).size;
  return [
    { label: 'Hosts', value: v.hosts.length, sub: v.hosts.length === 1 ? 'host answered' : 'hosts answered', view: 'hosts' },
    { label: 'Services', value: v.services.length, sub: v.services.length ? `${v.encrypted} encrypted · ${v.services.length - v.encrypted} without TLS` : 'none found', view: 'services' },
    { label: 'Algorithms', value: v.algorithms.length, sub: v.algorithms.length ? `${plural(new Set(v.algorithms.map((a) => a.name)).size, 'name', 'names')} · ${weakNow} weak today` : 'none observed', view: 'algorithms' },
    { label: 'Quantum-vulnerable', value: quantumVuln, sub: quantumVuln === 1 ? 'algorithm variant' : 'algorithm variants', view: 'risks', bad: quantumVuln > 0 },
    { label: 'PQC hybrid', value: pqcEndpoints, sub: pqcEndpoints === 1 ? 'endpoint' : 'endpoints', view: 'risks', good: pqcEndpoints > 0 },
    { label: 'Certificates', value: v.certificates.length, sub: !v.certificates.length ? 'none presented' : expiring ? `${expiring} expired, invalid or < 30 days left` : 'all within their dates', view: 'certificates', bad: expiring > 0 },
  ];
}

// How these counts relate to other pages (asked by PAGE-043: scope counts vs result counts).
export const COUNT_SOURCE = 'Counts on this page come from this scan\'s own result. Run Scan / Start and the inventories show each host\'s latest evidence from any scan, so a host scanned again later, or by another scope, is counted there under that newer scan. Scan History shows the scanner\'s own summary line, which counts risk findings and observations, not hosts.';

export const KEYS_EMPTY = 'No certificate public key was verified by its fingerprint (SPKI) in this scan. The key type and size of each certificate are listed under Certificates.';

// CSV columns for tableExport.rowsToCsv: the shown text of every column.
export const csvColumns = (cols) => cols.map((c) => ({ key: c.key, label: c.label, exportValue: c.csv || c.text || ((r) => r[c.key]) }));

// VIEW-043-04: what one row of Certificates is, how it links to endpoints, and the date basis.
// Backend: cbom.js extractCertIdentity (id), evidenceProcessor.js evaluateCertificateValidity (status, days).
export function certificatesEntity(certs = [], scan = {}) {
  const verified = certs.filter((c) => c.verified).length;
  const endpoints = new Set(certs.flatMap((c) => c.endpoints)).size;
  const multi = certs.filter((c) => c.endpoints.length > 1).length;
  const bases = [...new Set(certs.map((c) => c.basisType).filter(Boolean))];
  const at = [...new Set(certs.map((c) => c.basisIso).filter(Boolean))].sort();
  const basis = bases.length === 1 ? bases[0] : '';
  const ran = scan.started_at || scan.created_at || '';
  let dates;
  if (!certs.length) dates = '';
  else if (basis === 'report') dates = `Dates and Days left are counted from the report date, ${utcDate(at[at.length - 1]) || 'when this page loaded'}, not from the scan time${ran ? ` (${utcDate(ran)})` : ''}. So a certificate that was within its dates during the scan can show as expired later. The valid-from and valid-until dates are as recorded in the certificate and do not change.`;
  else if (basis === 'observation') dates = `Dates and Days left are counted from when each host was last observed by a scan (${at.length === 1 ? utcDate(at[0]) : `${at.length} times`}). The valid-from and valid-until dates are as recorded in the certificate.`;
  else dates = 'The server did not say which date Dates and Days left are counted from. The valid-from and valid-until dates are as recorded in the certificate.';
  return {
    line: `One row per certificate: ${plural(certs.length, 'certificate', 'certificates')}, presented on ${plural(endpoints, 'endpoint', 'endpoints')}${multi ? ` (${plural(multi, 'certificate is', 'certificates are')} on more than one)` : ''}.`,
    counted: `A certificate is counted once by its SHA-256 fingerprint when the scanner recorded the certificate itself (${verified} here); otherwise by a provisional ID made from its subject, issuer, serial, dates and key (${certs.length - verified} here). Trust is what the captured chain shows; the chain was not checked against a trust store.`,
    dates,
    basisLabel: BASIS[basis]?.label || '',
  };
}

// VIEW-043-03: what one row of Algorithms is, and how variants, names, endpoints and observations differ.
// Backend key (evidenceProcessor.js algorithmAggMap): function_group | name | parameter_set.
export function algorithmsEntity(algorithms = []) {
  const names = new Set(algorithms.map((a) => a.name)).size;
  const endpoints = new Set(algorithms.flatMap((a) => a.endpoints || [])).size;
  const known = algorithms.filter((a) => a.observations !== null && a.observations !== undefined);
  const obs = known.reduce((n, a) => n + a.observations, 0);
  return {
    line: `One row per algorithm, use and parameter set: ${plural(algorithms.length, 'variant', 'variants')} of ${plural(names, 'algorithm', 'algorithms')}, seen on ${plural(endpoints, 'endpoint', 'endpoints')}${known.length === algorithms.length ? ` in ${plural(obs, 'observation', 'observations')}` : ''}.`,
    note: 'Services counts the endpoints a variant was seen on; open it to list them. Observations counts each sighting, for example once per cipher suite on an endpoint, so it can be larger than Services.',
  };
}
