import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  NO_CHECKSUM, NO_VERSION, USE, cleanVersion, packageOf, platformsOf, scannerRows, scannerSummary, toolCell, toolNames, toolUse,
} from '../src/utils/sensorsView.js';
import { PREREQS } from '../src/utils/setupView.js';

const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
// Synthetic, redacted data only.
const tool = (available, version, used) => ({ available, status: available ? 'available' : 'unsupported', version, used_by_worker: used });
const w1 = { id: 'zz-1', hostname: 'h1', connected: true, last_seen: '2026-12-24T10:00:00Z', scanner_version: '\u001b[32msslscan 2.1.9\u001b[0m', docker_available: 1,
  metadata: { schema_version: '2.0', scan_engine_available: true, tools: { sslscan: tool(true, 'sslscan 2.1.9', 'yes'), 'testssl.sh': tool(true, null, 'no'), nmap: tool(false, null, 'no'), 'ssh-audit': tool(true, 'v3', 'fallback') } } };
const w2 = { id: 'zz-2', connected: false, last_seen: '2026-12-01T10:00:00Z', docker_available: 0, metadata: { tools: { sslscan: tool(false, null, 'yes'), 'ssh-audit': tool(true, 'v3', 'no') } } };
const w3 = { id: 'zz-3', connected: false, last_seen: null, docker_available: 0, metadata: {} };

test('package: loading and errors are Unknown, never "Missing" or "Not set" (old page)', () => {
  for (const load of ['loading', 'error']) {
    const p = packageOf(null, load);
    assert.equal(p.bundle.state, 'unknown'); assert.equal(p.token.state, 'unknown'); assert.equal(p.files, null);
  }
  const ok = packageOf({ bundle_ready: true, bundle_files: 42, bundle_source: 'prebuilt', token_configured: false, poll_interval: 60, default_windows_dir: 'C:\\Z', default_linux_dir: '/z' }, 'ok');
  assert.deepEqual([ok.bundle.state, ok.token.state, ok.files, ok.poll, ok.dirs.windows], ['yes', 'no', 42, 60, 'C:\\Z']);
  assert.match(ok.source, /Prebuilt/);
  assert.equal(packageOf({ bundle_ready: false, bundle_searched: ['/a'] }, 'ok').searched.length, 1);
  assert.equal(packageOf({}, 'ok').bundle.state, 'unknown');
});

test('platforms reuse Collection Setup prerequisites (one source)', () => {
  const p = platformsOf(packageOf({}, 'ok'));
  assert.deepEqual(p.map((x) => x.id), ['windows', 'linux']);
  assert.equal(p[0].prereqs, PREREQS.windows);
  assert.equal(p[1].prereqs, PREREQS.linux);
});

test('version and checksum: stated as absent because the server has none', () => {
  assert.match(NO_VERSION, /^Not reported/); assert.match(NO_CHECKSUM, /^None/);
  const bundle = read('../../backend/src/services/workerBundle.js');
  const api = read('../../backend/src/routes/api.js');
  const setupInfo = api.slice(api.indexOf("router.get('/workers/setup-info'"), api.indexOf("router.get('/workers/download-installer'"));
  assert.ok(!/createHash|sha256|checksum/i.test(bundle), 'the bundle has no checksum');
  assert.ok(!/version|checksum|sha/i.test(setupInfo.replace(/poll_interval/, '')), 'setup-info sends no package version or checksum');
  assert.match(api, /router\.get\('\/workers\/download-installer', requireAdminAuth, requirePermission\('admin'\)/);
});

test('tool cells: no report is "Not reported", not "Not installed"; unknown version is said', () => {
  assert.deepEqual(toolCell(w1, 'sslscan'), { state: 'yes', text: '2.1.9' });
  assert.deepEqual(toolCell(w1, 'testssl.sh'), { state: 'yes', text: 'Installed, version not reported' });
  assert.deepEqual(toolCell(w1, 'nmap'), { state: 'no', text: 'Not installed' });
  assert.deepEqual(toolCell(w3, 'sslscan'), { state: 'unknown', text: 'Not reported' });
  assert.deepEqual(toolCell(w2, 'nmap'), { state: 'unknown', text: 'Not reported' });
  assert.equal(cleanVersion('\u001b[32mOpenSSL 3.5 (Library: x)\u001b[0m'), 'OpenSSL 3.5');
});

test('tool use comes from the scanners own used_by_worker field', () => {
  assert.equal(toolUse([w1], 'sslscan'), USE.yes);
  assert.equal(toolUse([w1], 'testssl.sh'), USE.no);
  assert.match(toolUse([w1, w2], 'ssh-audit'), /^Varies by scanner/);
  assert.equal(toolUse([w3], 'sslscan'), 'Not reported');
  assert.deepEqual(toolNames([w1, w2, w3]), ['sslscan', 'ssh-audit', 'testssl.sh', 'nmap']);
  const spec = read('../../worker/scanner_spec.py');
  assert.match(spec, /"used_by_worker": "yes" if name in WORKER_EXECUTED_TOOLS/);
  assert.match(spec, /WORKER_EXECUTED_TOOLS = \{"sslscan", "openssl"\}/);
});

test('scanner rows: data age, engine readiness and reported schema version', () => {
  const [a, b, c] = scannerRows([w1, w2, w3]);
  assert.equal(a.connection, 'Online'); assert.equal(a.engine.state, 'yes'); assert.equal(a.schema, '2.0'); assert.equal(a.engineVersion, 'sslscan 2.1.9');
  assert.match(b.age, /may be out of date/); assert.equal(b.engine.state, 'no'); assert.equal(b.schema, '');
  assert.equal(c.age, 'Never reported'); assert.equal(c.engine.state, 'unknown'); assert.equal(c.reported, false);
  assert.match(scannerSummary([w1, w2, w3], 'ok'), /^3 scanners registered, 1 online/);
  assert.match(scannerSummary([], 'loading'), /^Loading/);
  assert.match(scannerSummary([], 'error'), /^Unknown/);
  const worker = read('../../worker/worker.py');
  assert.match(worker, /"schema_version": SCHEMA_VERSION,\s*\n\s*"scan_engine_available": docker_ok/);
});

test('route: section renders the new read-only component', () => {
  const page = read('../src/pages/AdminConsolePage.jsx');
  assert.match(page, /admin_sensors: SensorsSection/);
  assert.match(page, /<SensorPackages ctx=\{ctx\} \/>/);
  assert.ok(!page.includes('TOOL_TEXT') && !page.includes('cleanVer'), 'one copy of the tool text');
  const comp = read('../src/components/SensorPackages.jsx');
  assert.ok(!/method:|apiDownload|download-installer/.test(comp), 'no download or change from this page');
});
