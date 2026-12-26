import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  buildView, VIEWS, GROUPS, viewsOf, groupOf, firstViewOf, viewBadge, viewCount, viewFromHash, viewHref, tabMove,
  headerFacts, assessmentState, notRunParts, summaryCards, csvColumns, COLS, KEYS_EMPTY,
  hostDetection, typeFromOf, hostsContext, ENCRYPTION, encryptionOf, evidenceOf, serviceStates, servicesEntity, algorithmsEntity, certificatesEntity,
} from '../src/utils/scanDetailView.js';
import { rowsToCsv } from '../src/utils/tableExport.js';
import { buildScanResultsWorkspace } from '../../backend/src/services/governanceOperationsEngine.js';

const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
// The repository's own regression scan (names already hashed); ids and metadata here are synthetic.
const raw = JSON.parse(read('../../worker/tests/fixtures/regression/scan-b1b80b4200b6-raw.json'));
const result = raw.result || JSON.parse(raw.result_json);
const request = { ...(raw.request || JSON.parse(raw.request_json)), asset_metadata: { application_name: 'zz-app', environment: 'Production' }, run_group: { id: 'zz-run', kind: 'scope', label: 'zz-app' } };
const row = { ...raw, id: 'zz-app-1', status: 'Completed with Warnings', created_at: '2026-12-20T09:00:00.000Z', completed_at: '2026-12-20T09:14:40.000Z', request_json: JSON.stringify(request), result_json: JSON.stringify({ ...result, warnings: [{ code: 'TLS_PROBE_UNSUPPORTED', target: 'zz-host', message: 'Raw TLS probe unsupported.' }] }) };
const ws = buildScanResultsWorkspace(row, { risks: [] });
const tabCount = (id) => ws.tabs.find((t) => t.id === id).count;
const scan = { id: 'zz-app-1', host: row.host, port: 0, status: row.status, created_at: row.created_at, completed_at: row.completed_at, request, result };

test('counts of one scan agree with the server workspace it came from', () => {
  const v = buildView(ws, result);
  assert.equal(v.hosts.length, tabCount('infrastructure_assets'));
  assert.equal(v.services.length, tabCount('services'));
  assert.equal(v.algorithms.length, tabCount('algorithms'));
  assert.equal(v.certificates.length, tabCount('certificates'));
  assert.equal(v.cbom.items.length, tabCount('cbom'));
  assert.equal(v.warnings.length, tabCount('warnings'));
  assert.equal(v.limits.length, tabCount('evidence_and_limitations'));
  // The summary cards and the view badges use the same built view.
  const cards = Object.fromEntries(summaryCards(v).map((c) => [c.label, c.value]));
  for (const [card, view] of [['Hosts', 'hosts'], ['Services', 'services'], ['Algorithms', 'algorithms'], ['Certificates', 'certificates']]) {
    assert.equal(String(cards[card]), viewBadge(view, v, 'ok').text, card);
  }
});

test('views keep every earlier tab, sit in four groups and name their unit', () => {
  const ids = VIEWS.map((x) => x.id);
  for (const old of ['summary', 'hosts', 'services', 'algorithms', 'certificates', 'risks', 'keys', 'checks', 'actions', 'notes', 'cbom']) assert.ok(ids.includes(old), old);
  assert.deepEqual(GROUPS.map((g) => g.id), ['overview', 'evidence', 'risk', 'export']);
  for (const x of VIEWS) assert.ok(GROUPS.some((g) => g.id === x.group), x.id);
  assert.equal(firstViewOf('risk'), viewsOf('risk')[0].id);
  assert.equal(groupOf('certificates'), 'evidence');
  assert.equal(groupOf('nope'), 'overview');
  const v = buildView(ws, result);
  for (const x of VIEWS.filter((y) => y.count)) {
    const b = viewBadge(x.id, v, 'ok');
    assert.match(b.name, new RegExp(`^${x.label}, \\d+ `), x.id);
    assert.ok(b.name.endsWith(x.unit[0]) || b.name.endsWith(x.unit[1]), x.id);
  }
  assert.equal(viewBadge('risks', v, 'ok').name.includes('endpoint–algorithm use'), true);
});

test('loading and error never show a count of 0', () => {
  const v = buildView(null, null);
  assert.deepEqual(viewBadge('hosts', v, 'loading'), { text: '…', name: 'Hosts, loading' });
  assert.deepEqual(viewBadge('hosts', v, 'error'), { text: '—', name: 'Hosts, not available' });
  assert.equal(viewCount('hosts', v, 'error'), null);
  assert.equal(viewCount('hosts', v, 'loading'), null);
  assert.equal(assessmentState(scan, null, v, 'loading').tone, 'info');
  assert.equal(assessmentState(scan, null, v, 'error').tone, 'error');
});

test('deep links: #/history/scan/<id>/<view>, compatible with the App route', () => {
  assert.equal(viewHref('zz-app-1', 'certificates'), '#/history/scan/zz-app-1/certificates');
  assert.equal(viewHref('zz-app-1', 'summary'), '#/history/scan/zz-app-1');
  assert.equal(viewFromHash('#/history/scan/zz-app-1/certificates'), 'certificates');
  assert.equal(viewFromHash('#/history/scan/zz-app-1/nope'), 'summary');
  assert.equal(viewFromHash('#/history/scan/zz-app-1'), 'summary');
  assert.equal(viewFromHash('#/overview/certificates'), 'summary');
  // App reads the scan id from the third part only, so a fourth part does not change the scan.
  const app = read('../src/App.jsx');
  assert.match(app, /parts\[0\] === 'history' && parts\[1\] === 'scan' && parts\[2\] \? decodeURIComponent\(parts\[2\]\) : ''/);
  assert.deepEqual([tabMove('ArrowRight', 3, 4), tabMove('ArrowLeft', 0, 4), tabMove('End', 0, 4), tabMove('Home', 2, 4), tabMove('x', 0, 4)], [0, 3, 3, 0, null]);
});

test('header: scan id, run, application and as-of time in UTC; missing values are stated', () => {
  const f = Object.fromEntries(headerFacts(scan, {}));
  assert.equal(f['Scan ID'], 'zz-app-1');
  assert.equal(f.Run, 'Scope start · zz-app');
  assert.equal(f.Application, 'zz-app');
  assert.equal(f.Requested, '2026-12-20 09:00 UTC');
  assert.equal(f['Results as of'], '2026-12-20 09:14 UTC');
  const g = Object.fromEntries(headerFacts({ id: 'zz-2', host: 'zz', port: 443, request: {} }, {}));
  assert.equal(g.Run, 'Not recorded (started on its own)');
  assert.equal(g['Results as of'], 'Not finished');
  assert.equal(g.Target, 'zz:443');
  assert.equal(g.Application, 'Not recorded');
});

test('warnings and unscored parts come first; no claim of a full assessment', () => {
  const v = buildView(ws, result);
  const a = assessmentState(scan, ws, v, 'ok');
  assert.equal(a.tone, 'warn');
  assert.match(a.title, /not a full assessment/);
  assert.ok(a.points.some((p) => /1 scanner warning\./.test(p)));
  assert.ok(a.points.some((p) => /could not be fully checked/.test(p)));
  const nr = notRunParts(ws);
  const fromServer = ws.tabs.filter((t) => ['authenticated_discovery', 'cloud_resources', 'software_cryptography', 'key_management', 'hndl', 'pqc_evidence'].includes(t.id) && t.state !== 'executed');
  assert.equal(nr.length, fromServer.length);
  for (const p of nr) assert.equal(p.reason, ws.tabs.find((t) => t.id === p.id).state_reason || 'No reason recorded.');
  // Marked with warnings but no details sent.
  const bare = { ...v, warnings: [], limits: [] };
  assert.ok(assessmentState(scan, { tabs: [] }, bare, 'ok').points.some((p) => /sent no warning details/.test(p)));
  // No host answered.
  const empty = buildView({ tabs: [] }, {});
  assert.match(assessmentState({ ...scan, status: 'Completed' }, { tabs: [] }, empty, 'ok').title, /No host answered/);
  // A clean scan says only what is true of the checks that ran.
  const clean = assessmentState({ ...scan, status: 'Completed' }, { tabs: [] }, { ...v, warnings: [], limits: [] }, 'ok');
  assert.equal(clean.title, 'No warnings or limits were reported for the checks that ran.');
  for (const s of [a, clean]) assert.ok(!/full assessment (is )?complete|fully assessed|all checks passed/i.test(JSON.stringify(s)));
});

test('cards: no "all valid" without certificates; keys text matches what the server lists', () => {
  const none = summaryCards(buildView({ tabs: [] }, {}));
  assert.equal(none.find((c) => c.label === 'Certificates').sub, 'none presented');
  assert.equal(none.find((c) => c.label === 'Services').sub, 'none found');
  const eng = read('../../backend/src/services/governanceOperationsEngine.js');
  assert.match(eng, /type: 'Verified SPKI Public Key'/);
  assert.ok(/public key/i.test('Verified SPKI Public Key'));
  assert.match(KEYS_EMPTY, /verified by its fingerprint \(SPKI\)/);
});

test('CSV export uses the shared formula-safe writer with the shown text', () => {
  const rows = [{ host: '=1+1', name: 'zz', type: 'Server', typeFrom: 'Service banner', detection: { label: 'Not assessed' }, services: 2, endpoints: [] }];
  const csv = rowsToCsv(csvColumns(COLS.hosts), rows);
  assert.equal(csv.split('\n')[0], '"Host","Name","Type","Type from","Detection","Services"');
  assert.match(csv.split('\n')[1], /"Not assessed","2"/);
  assert.ok(!/(^|,)"?=1\+1/.test(csv.split('\n')[1]), 'formula kept as text');
  const svc = rowsToCsv(csvColumns(COLS.services), [{ endpoint: 'e', protocol: 'p', enc: { label: 'TLS' }, versions: '', pqc: { label: 'Classical only' }, product: '' }]);
  assert.match(svc, /"TLS"/);
  const comp = read('../src/components/ScanInspectDrawer.jsx');
  assert.ok(!/function exportCsv/.test(comp));
  assert.match(comp, /exportRowsCsv\(/);
  assert.match(comp, /role="tab"/);
  assert.match(comp, /<th key=\{c\.key\} scope="col" style=\{c\.minW \? \{ minWidth: c\.minW \} : undefined\}>/);
  assert.match(comp, /if \(asPage && selectedScan\?\.id\) \{[\s\S]*?replaceState/);
  assert.ok(!/method:\s*'(POST|PUT|DELETE|PATCH)'/.test(comp), 'read-only');
});

test('hosts (VIEW-043-01): one row per address, detection and type from the server, services drill down', () => {
  const v = buildView(ws, result);
  const assets = ws.tabs.find((x) => x.id === 'infrastructure_assets').items;
  // The defined entity: one address per row, equal to the server's count and to the worker's live hosts.
  assert.equal(v.hosts.length, tabCount('infrastructure_assets'));
  assert.equal(new Set(v.hosts.map((h) => h.host)).size, v.hosts.length, 'no address twice');
  assert.equal(v.hosts.length, result.discovered_hosts.length);
  assert.equal(new Set(result.discovered_hosts.map((d) => d.host)).size, result.discovered_hosts.length);
  // The worker keeps one entry per live IP (host_results is keyed by address).
  const worker = read('../../worker/worker.py').replace(/\r\n/g, '\n');
  assert.match(worker, /host_results\[futures\[fut\]\] = fut\.result\(\)/);
  assert.match(worker, /"host": ip_str,/);
  for (const h of v.hosts) {
    const a = assets.find((x) => x.host === h.host);
    // Drilldown lists exactly the host's rows of the Services view; the count is the server's own.
    assert.deepEqual(h.endpoints, v.services.filter((s) => s.host === h.host).map((s) => s.endpoint));
    assert.equal(h.services, a.service_count, h.host);
    assert.equal(h.typeFrom, typeFromOf(a.identification_confidence));
    assert.ok(h.detection.label && h.detection.cls);
  }
  // Every host the server checked over TLS or SSH says so with its numbers.
  const checked = v.hosts.filter((h) => /^Encryption checked on \d+ of \d+ services?$/.test(h.detection.label));
  assert.equal(checked.length, assets.filter((a) => a.confirmed_crypto_service_count > 0).length);
  assert.ok(checked.length > 0 && checked.length < v.hosts.length, 'fixture has both kinds');
  // Sum of drilldown rows = Services count (no service lost or counted twice).
  assert.equal(v.hosts.reduce((n, h) => n + h.services, 0), v.services.length);
});

test('hosts: SSH-only, not assessed, unknown and empty states are said plainly', () => {
  // The TLS-only server text would call an SSH-only host "No TLS Handshake"; detection uses the TLS-or-SSH count.
  const ssh = { is_assessed: true, confirmed_crypto_service_count: 1, assessment_status: 'Discovered (No TLS Handshake)' };
  assert.deepEqual(hostDetection(ssh, 1), { label: 'Encryption checked on 1 of 1 service', cls: 'isx-ok' });
  const eng = read('../../backend/src/services/evidenceProcessor.js');
  assert.match(eng, /confirmedCryptoServices = services\.filter\(\(s\) => \['confirmed_tls', 'confirmed_ssh'\]\.includes\(s\.crypto_status\)\)/);
  assert.match(eng, /confirmed_crypto_service_count: confirmedCryptoServices\.length/);
  assert.equal(hostDetection({ is_assessed: true, confirmed_crypto_service_count: 0 }, 2).label, 'Ports answered, no TLS or SSH handshake');
  assert.equal(hostDetection({ is_assessed: true, confirmed_crypto_service_count: 0 }, 0).label, 'Answered, no open port found');
  assert.equal(hostDetection({ is_assessed: false, confirmed_crypto_service_count: 0 }, 1).label, 'Not assessed');
  assert.equal(hostDetection({}, 1).label, 'Not recorded');
  assert.equal(typeFromOf(undefined), 'Not recorded');
  assert.equal(typeFromOf('Low (Port Heuristic)'), 'Open ports only (a guess)');
  for (const k of ['Verified (Manual)', 'High (Cert/Handshake)', 'Medium (Banner)', 'Low (Port Heuristic)']) assert.ok(eng.includes(`'${k}'`), k);
  const empty = buildView({ tabs: [] }, {});
  assert.equal(empty.hosts.length, 0);
  assert.match(hostsContext(scan, {}, empty.hosts).entity, /\(0 addresses\)/);
});

test('hosts: context names the run, scope and time; the past run is not changed by later scans', () => {
  const v = buildView(ws, result);
  const started = { ...scan, started_at: '2026-12-20T09:00:05.000Z' };
  const c = hostsContext(started, {}, v.hosts);
  assert.match(c.entity, new RegExp(`^One row per address that answered this scan \\(${v.hosts.length} addresses\\)`));
  const f = Object.fromEntries(c.facts);
  assert.equal(f.Scope, 'Scope start · zz-app');
  assert.equal(f['Scan started'], '2026-12-20 09:00 UTC');
  assert.equal(f['Results as of'], '2026-12-20 09:14 UTC');
  assert.equal(Object.fromEntries(hostsContext({ ...scan, started_at: null }, {}, v.hosts).facts)['Scan started'], 'Not recorded');
  // Names shared by several addresses are counted from the rows, not guessed.
  const names = new Map(); v.hosts.filter((h) => h.name).forEach((h) => names.set(h.name, (names.get(h.name) || 0) + 1));
  const shared = [...names.values()].filter((n) => n > 1).length;
  if (shared) assert.match(c.entity, new RegExp(`; ${shared} names? (is|are) shared by more than one address`)); else assert.ok(!/shared/.test(c.entity));
  // The workspace is built from this scan row only (latest_scan_id = this run), so a newer scan
  // of the same host (what Assets shows) cannot change these rows.
  const assets = ws.tabs.find((x) => x.id === 'infrastructure_assets').items;
  assert.ok(assets.every((a) => a.latest_scan_id === row.id));
  const again = buildView(buildScanResultsWorkspace(row, { risks: [] }), result);
  assert.deepEqual(again.hosts, v.hosts);
  // Component: hosts view shows the context; expand buttons carry a name; tables reset per view.
  const comp = read('../src/components/ScanInspectDrawer.jsx');
  assert.match(comp, /view === 'hosts'\) \{\s*const hc = hostsContext\(scan, workspace\?\.job, v\.hosts\)/);
  assert.match(comp, /aria-label=\{`\$\{isOpen \? 'Hide' : 'Show'\} the/);
  assert.match(comp, /className="isx-body" key=\{view\}/);
});

test('tables keep the page-size control while rows exceed the smallest page', () => {
  const comp = read('../src/components/ScanInspectDrawer.jsx');
  assert.match(comp, /const PAGE_SIZES = \[25, 50, 100\];/);
  assert.match(comp, /\{shown\.length > PAGE_SIZES\[0\] && \(\s*<TablePagination/);
  assert.ok(!/paged\.totalPages > 1 &&/.test(comp), 'control no longer vanishes at 100 per page');
});

// VIEW-043-02: a synthetic single host with every probe outcome the worker reports (built by the backend's own builder).
const tlsDh = result.discovered_hosts.find((d) => (d.tls_ports || []).includes(443));
const stRes = { scan_id: 'zz-app-45', target: { host: '203.0.113.200', port: 443 }, discovered_open_ports: [21, 22, 80, 443, 445, 8443, 9999], tls_ports: [443],
  protocols: tlsDh.protocols, ciphers: tlsDh.ciphers, groups: tlsDh.groups || [], hybrid_groups: [], certificates: tlsDh.certificates, findings: [], warnings: [],
  ssh_banners: { 22: 'SSH-2.0-OpenSSH_9.6 zz-test' }, http_banners: { 80: { status_line: 'HTTP/1.1 200 OK', server: 'zz-httpd' } },
  port_probes: { 8443: { status: 'failed_handshake', error: 'Connection reset (test).' } } };
const stRow = { id: 'zz-app-45', host: '203.0.113.200', port: 443, status: 'Completed', created_at: row.created_at, completed_at: row.completed_at, request_json: JSON.stringify(request), result_json: JSON.stringify(stRes) };
const wsStates = buildScanResultsWorkspace(stRow, { risks: [] });

test('services (VIEW-043-02): every server state has its own label and meaning', () => {
  const eng = read('../../backend/src/services/evidenceProcessor.js');
  const doc = eng.match(/Strictly distinguishes:([\s\S]*?)Never labels/)[1].match(/- (\w+)/g).map((x) => x.slice(2));
  assert.equal(doc.length, 8);
  const set = [...eng.matchAll(/cryptoStatus = '(\w+)'|crypto_status: '(\w+)'/g)].map((m) => m[1] || m[2]);
  for (const st of new Set([...doc, ...set])) assert.ok(ENCRYPTION[st], st);
  const labels = Object.values(ENCRYPTION).map((e) => e.label);
  assert.equal(new Set(labels).size, labels.length, 'no two states share a label');
  for (const e of Object.values(ENCRYPTION)) assert.ok(e.meaning && e.cls, e.label);
  // Not seen, plain text, untested and failed are different things.
  assert.notEqual(ENCRYPTION.identified_service.label, ENCRYPTION.confirmed_plaintext.label);
  assert.match(ENCRYPTION.identified_service.meaning, /not confirmed/);
  assert.match(ENCRYPTION.unsupported_protocol.meaning, /not tested/);
  assert.match(ENCRYPTION.failed_handshake.meaning, /no handshake completed/);
  assert.ok(!/No TLS seen/.test(labels.join()), 'old label that read like a TLS result is gone');
  assert.match(encryptionOf('zz_new').meaning, /does not describe/);
  // Every evidence value the server sets is named.
  const ver = new Set([...eng.matchAll(/verificationStatus = (?:probeInfo \? )?'(\w+)'(?: : '(\w+)')?|verification_status: '(\w+)'/g)].flatMap((m) => [m[1], m[2], m[3]]).filter(Boolean));
  assert.ok(ver.size >= 5);
  for (const v of ver) assert.ok(!/_/.test(evidenceOf(v)), v);
  assert.equal(evidenceOf(undefined), 'Not recorded');
});

test('services: fixture mapping, legend counts and entity agree with the server rows', () => {
  const v = buildView(wsStates, stRes);
  const raw = wsStates.tabs.find((x) => x.id === 'services').items;
  assert.equal(v.services.length, raw.length);
  const by = Object.fromEntries(v.services.map((s) => [s.endpoint.split(':').pop(), s]));
  assert.deepEqual(Object.fromEntries(Object.entries(by).map(([p, s]) => [p, s.enc.label])), {
    21: 'Plain text by port number', 22: 'SSH', 80: 'Plain text', 443: 'TLS', 445: 'Not tested', 8443: 'TLS handshake failed', 9999: 'Open port, not identified',
  });
  assert.equal(by[80].evidence, 'Banner read');
  assert.equal(by[21].evidence, 'Port number only');
  assert.equal(by[443].evidence, 'TLS handshake');
  assert.equal(by[443].transport, 'TCP');
  assert.equal(by[8443].note, 'Connection reset (test).');
  const legend = serviceStates(v.services);
  assert.equal(legend.reduce((n, x) => n + x.count, 0), v.services.length);
  assert.deepEqual(legend.map((x) => x.status), ['confirmed_tls', 'confirmed_ssh', 'confirmed_plaintext', 'identified_service', 'failed_handshake', 'unsupported_protocol', 'open_port_only']);
  assert.equal(servicesEntity(v.services), 'One row per address, port and transport (7 services on 1 host).');
  // The regression subnet: one row per endpoint, counts per state from the rows.
  const big = buildView(ws, result);
  assert.equal(new Set(big.services.map((s) => `${s.endpoint}/${s.transport}`)).size, big.services.length);
  for (const x of serviceStates(big.services)) assert.equal(x.count, ws.tabs.find((t) => t.id === 'services').items.filter((s) => s.crypto_status === x.status).length);
  assert.deepEqual(serviceStates([]), []);
  // The summary card counts are unchanged by the new labels.
  assert.equal(big.encrypted, big.services.filter((s) => ['confirmed_tls', 'confirmed_ssh'].includes(s.status)).length);
  assert.equal(big.plain, big.services.filter((s) => s.status === 'confirmed_plaintext').length);
});

test('services: CSV columns, historical run and component wiring', () => {
  const v = buildView(wsStates, stRes);
  const csv = rowsToCsv(csvColumns(COLS.services), v.services).split('\n');
  assert.equal(csv[0], '"Endpoint","Transport · protocol","Encryption","Evidence","TLS / SSH versions","Key exchange","Product","Limit"');
  assert.equal(csv.length, v.services.length + 1);
  assert.ok(csv.some((l) => /"TCP · ftp","Plain text by port number","Port number only"/.test(l)));
  // Rows come from this scan only and do not change when rebuilt.
  assert.ok(wsStates.tabs.find((x) => x.id === 'services').items.every((s) => s.scan_id === 'zz-app-45'));
  assert.deepEqual(buildView(buildScanResultsWorkspace(stRow, { risks: [] }), stRes).services, v.services);
  const comp = read('../src/components/ScanInspectDrawer.jsx');
  assert.match(comp, /view === 'services'\) \{\s*const states = serviceStates\(v\.services\)/);
  assert.match(comp, /<dl className="isx-svc-states" aria-labelledby="isx-svc-legend">/);
});

test('algorithms (VIEW-043-03): a row is a variant (use + parameter set), counted against the server', () => {
  const eng = read('../../backend/src/services/evidenceProcessor.js');
  assert.match(eng, /const algKey = `\$\{ev\.function_group\}\|\$\{ev\.name\}\|\$\{ev\.parameter_set\}`;/);
  assert.match(eng, /affected_services_count: a\.services\.size,\s*observation_count: a\.observation_count,\s*endpoints: Array\.from\(a\.endpoints\),/);
  const v = buildView(ws, result);
  const raw = ws.tabs.find((x) => x.id === 'algorithms').items;
  assert.equal(v.algorithms.length, tabCount('algorithms'));
  assert.equal(new Set(v.algorithms.map((a) => `${a.purpose}|${a.name}|${a.params}`)).size, v.algorithms.length, 'no variant twice');
  const names = new Set(raw.map((a) => a.name)).size;
  assert.ok(names < v.algorithms.length, 'fixture has one name in several variants');
  const endpoints = new Set(raw.flatMap((a) => a.endpoints)).size;
  const obs = raw.reduce((n, a) => n + a.observation_count, 0);
  const e = algorithmsEntity(v.algorithms);
  assert.equal(e.line, `One row per algorithm, use and parameter set: ${v.algorithms.length} variants of ${names} algorithms, seen on ${endpoints} endpoints in ${obs} observations.`);
  for (const a of v.algorithms) {
    // Services and the opened list are the same endpoints; observations are sightings, at least one per endpoint.
    assert.equal(a.used, a.endpoints.length, a.name);
    assert.ok(a.observations >= a.endpoints.length, a.name);
    for (const ep of a.endpoints) assert.ok(v.services.some((s) => s.endpoint === ep), ep);
  }
  assert.equal(viewBadge('algorithms', v, 'ok').name, `Algorithms, ${v.algorithms.length} algorithm variants`);
  const cards = Object.fromEntries(summaryCards(v).map((c) => [c.label, c.sub]));
  assert.match(cards.Algorithms, new RegExp(`^${names} names · \\d+ weak today$`));
  assert.match(cards['Quantum-vulnerable'], /^algorithm variants?$/);
});

test('algorithms: unknown observations, empty scan, CSV and expansion wiring', () => {
  const v = buildView(ws, result);
  const unknown = v.algorithms.map((a, i) => (i ? a : { ...a, observations: null }));
  assert.ok(!/observation/.test(algorithmsEntity(unknown).line), 'no total when one row has none');
  assert.equal(buildView({ tabs: [{ id: 'algorithms', items: [{ name: 'zz', endpoints: [] }] }] }, {}).algorithms[0].observations, null);
  assert.match(algorithmsEntity([]).line, /0 variants of 0 algorithms, seen on 0 endpoints in 0 observations/);
  const csv = rowsToCsv(csvColumns(COLS.algorithms), v.algorithms).split('\n');
  assert.equal(csv[0], '"Algorithm","Used for","Parameters","Today","Against quantum","Priority","Services","Observations"');
  assert.equal(csv.length, v.algorithms.length + 1);
  assert.deepEqual(COLS.algorithms.find((c) => c.expand).unit, ['service', 'services']);
  assert.deepEqual(COLS.hosts.find((c) => c.expand).unit, ['service', 'services']);
  const comp = read('../src/components/ScanInspectDrawer.jsx');
  assert.match(comp, /const uid = useId\(\);/);
  assert.match(comp, /aria-controls=\{isOpen \? `\$\{uid\}-\$\{rowNo\}` : undefined\}/);
  assert.match(comp, /<tr className="isx-expand-row" id=\{`\$\{uid\}-\$\{rowNo\}`\}>/);
  assert.match(comp, /\{n\} \{unit\} <span aria-hidden="true">/);
  assert.match(comp, /view === 'algorithms'\) \{\s*const ae = algorithmsEntity\(v\.algorithms\)/);
});

// VIEW-043-04: certificates. Identity, trust, validity and evidence are separate; wording is shared with Certificate Inventory.
test('certificates (VIEW-043-04): one row per certificate ID, counts and links agree with the server', () => {
  const eng = read('../../backend/src/cbom.js');
  assert.match(eng, /canonicalId: derSha256 \? `cert:sha256:\$\{derSha256\.slice\(0, 16\)\}` : `cert:prov:/);
  const v = buildView(ws, result);
  const raw = ws.tabs.find((t) => t.id === 'certificates').items;
  assert.equal(v.certificates.length, tabCount('certificates'));
  assert.equal(v.certificates.length, raw.length);
  assert.equal(new Set(v.certificates.map((c) => c.id)).size, v.certificates.length, 'no certificate twice');
  for (const c of v.certificates) {
    const r = raw.find((x) => x.id === c.id);
    assert.deepEqual(c.endpoints, r.associated_endpoints);
    assert.equal(c.used, r.associated_endpoints_count);
    assert.equal(c.verified, Boolean(r.fingerprint_verified));
    assert.equal(c.validUntil, r.not_valid_after_iso ? r.not_valid_after_iso.slice(0, 10) : '');
    if (r.validity_status === 'suspicious_metadata') { assert.equal(c.state.label, 'Invalid dates'); assert.equal(c.days, null); assert.ok(c.dateNote); }
  }
  const e = certificatesEntity(v.certificates, scan);
  const eps = new Set(raw.flatMap((r) => r.associated_endpoints)).size;
  assert.match(e.line, new RegExp(`^One row per certificate: ${raw.length} certificates?, presented on ${eps} endpoints?`));
  const ver = raw.filter((r) => r.fingerprint_verified).length;
  assert.match(e.counted, new RegExp(`SHA-256 fingerprint .*\\(${ver} here\\).*\\(${raw.length - ver} here\\)`));
  assert.match(e.counted, /not checked against a trust store/);
  // Date basis named, with the scan time, so a historical run is not read as live.
  assert.equal(e.basisLabel, 'Report date');
  assert.match(e.dates, /counted from the report date, \d{4}-\d\d-\d\d \d\d:\d\d UTC, not from the scan time \(2026-12-20 09:00 UTC\)/);
  assert.match(e.dates, /as recorded in the certificate and do not change/);
  assert.match(certificatesEntity(v.certificates.map((c) => ({ ...c, basisType: 'observation' })), scan).dates, /last observed/);
  assert.match(certificatesEntity(v.certificates.map((c) => ({ ...c, basisType: '' })), scan).dates, /did not say/);
  assert.equal(certificatesEntity([], scan).dates, '');
});

test('certificates: states and trust use the shared Certificate Inventory wording', () => {
  const mk = (o) => buildView({ tabs: [{ id: 'certificates', items: [{ id: 'cert:prov:zz', subject: 'CN=zz-a', issuer: 'CN=zz-ca', associated_endpoints: ['203.0.113.9:443'], ...o }] }] }, {}).certificates[0];
  // "unverified" with good dates means the fingerprint, not the dates: it is within validity, not "unverified".
  assert.equal(mk({ validity_status: 'unverified', days_remaining: 40 }).state.label, 'Within validity');
  assert.equal(mk({ validity_status: 'unverified', days_remaining: null }).state.label, 'Dates unknown');
  assert.equal(mk({ validity_status: 'expired', days_remaining: -3 }).state.cls, 'isx-bad');
  assert.equal(mk({ validity_status: 'suspicious_metadata', days_remaining: 1101, suspicious_flags: ['EPOCH_DEFAULT_TIMESTAMP_1970'] }).days, null);
  assert.equal(mk({ trust_status: 'ca_issued_observed' }).trust, 'CA-issued (chain not validated)');
  assert.equal(mk({ trust_status: 'self_signed', chain_role: 'leaf' }).role, 'Server (leaf)');
  assert.equal(mk({ fingerprint_verified: true }).identity, 'SHA-256 fingerprint');
  assert.equal(mk({}).identity, 'Provisional (from its fields)');
  assert.equal(mk({ sans: ['zz-a', 'zz-b'] }).names, 'zz-a, zz-b');
  // Card: no "all valid" claim; only certificates outside their dates (or < 30 days) are counted.
  const card = (rows) => summaryCards({ ...buildView({ tabs: [] }, {}), certificates: rows }).find((c) => c.label === 'Certificates').sub;
  assert.equal(card([mk({ validity_status: 'unverified', days_remaining: 400 })]), 'all within their dates');
  assert.equal(card([mk({ validity_status: 'unverified', days_remaining: 400 }), mk({ validity_status: 'expired', days_remaining: -1 })]), '1 expired, invalid or < 30 days left');
});

test('certificates: CSV, wrap, historical run and component wiring', () => {
  const v = buildView(ws, result);
  const csv = rowsToCsv(csvColumns(COLS.certificates), v.certificates).split('\n');
  assert.equal(csv[0], '"Common name","Other names (SAN)","Identity","Issuer","Trust","Key · signature","Valid (UTC)","Dates","Days left","Endpoints"');
  assert.equal(csv.length, v.certificates.length + 1);
  const multi = v.certificates.find((c) => c.endpoints.length);
  assert.ok(csv.some((l) => l.endsWith(`"${multi.endpoints.join('; ')}"`)), 'CSV lists the endpoints, not a count');
  for (const k of ['cn', 'names', 'identity', 'issuer']) assert.ok(COLS.certificates.find((c) => c.key === k).wrap, k);
  const exp = COLS.certificates.find((c) => c.expand);
  assert.deepEqual(exp.unit, ['endpoint', 'endpoints']);
  // Rebuilding the same run gives the same rows (the reference time is the only moving part).
  const strip = (rows) => rows.map(({ basisIso, ...r }) => r);
  assert.deepEqual(strip(buildView(buildScanResultsWorkspace(row, { risks: [] }), result).certificates), strip(v.certificates));
  assert.ok(ws.tabs.find((t) => t.id === 'certificates').items.length === tabCount('certificates'));
  const comp = read('../src/components/ScanInspectDrawer.jsx');
  assert.match(comp, /view === 'certificates'\) \{\s*const ce = certificatesEntity\(v\.certificates, scan\)/);
  assert.match(comp, /const wc = c\.wrap \? 'isx-wrap' : undefined;/);
  const css = read('../src/styles.css');
  assert.match(css, /\.isx-table td\.isx-wrap \{ overflow-wrap: anywhere;/);
});

test('certificates: many SAN names fold into a native disclosure; search and CSV keep all', () => {
  const col = COLS.certificates.find((c) => c.key === 'names');
  const r = buildView({ tabs: [{ id: 'certificates', items: [{ id: 'cert:prov:zz', subject: 'CN=zz', sans: ['zz-1.example.test', 'zz-2.example.test', 'zz-3.example.test'], associated_endpoints: [] }] }] }, {}).certificates[0];
  assert.deepEqual(col.details(r), ['zz-1.example.test', 'zz-2.example.test', 'zz-3.example.test']);
  assert.equal(String(r[col.key]), 'zz-1.example.test, zz-2.example.test, zz-3.example.test');
  assert.equal(col.csv(r), 'zz-1.example.test; zz-2.example.test; zz-3.example.test');
  const comp = read('../src/components/ScanInspectDrawer.jsx');
  assert.match(comp, /<details className="isx-cell-details">\s*<summary>\{dl\[0\]\} <span className="isx-more">\+ \{dl\.length - 1\} more<\/span><\/summary>/);
});
