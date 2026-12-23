// API integration test (baseline 23-Dec-2026): saved logins, bulk login scans, the single-host
// login rescan, roles and audit. Needs the backend running and its database:
//   cd backend && npm run test:integration         (API_BASE defaults to http://127.0.0.1:8010/api)
// Synthetic data only:
// scanner zz-fake-worker (never online), base scan zztest-login-* on TEST-NET 192.0.2.0/29, user zz_test_auditor.
// Every job is assigned to zz-fake-worker, so the real scanner never runs them. Everything is removed at the end.
import crypto from 'node:crypto';
import test from 'node:test';
import pool, { hashPassword, toMysqlDate } from '../src/db.js';

const B = process.env.API_BASE || 'http://127.0.0.1:8010/api';
const T = process.env.ADMIN_TOKEN;
const FAKE = 'zz-fake-worker';
const KEY1 = 'a1b2c3d4e5f60718';
const KEY2 = '0f1e2d3c4b5a6978';
const BASE = `zztest-login-${Date.now().toString(36)}`;
const AUD = 'zz_test_auditor';
const AUD_PW = `zz-${crypto.randomBytes(8).toString('hex')}`;
let pass = 0; let total = 0;
const created = { scans: new Set([BASE]), logins: new Set(), runGroups: new Set() };

function check(name, ok, detail = '') {
  total += 1; if (ok) pass += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ` :: ${detail}` : ''}`);
}
async function call(method, path, body, token = T) {
  const r = await fetch(B + path, { method, headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, body: body ? JSON.stringify(body) : undefined });
  let j = null; try { j = await r.json(); } catch { /* empty */ }
  return [r.status, j];
}
const b64 = (n) => crypto.randomBytes(n).toString('base64');
const fakeEnc = (keyId) => ({ v: 1, key_id: keyId, ek: b64(256), iv: b64(16), ct: b64(96), mac: b64(32) });

async function setup() {
  await pool.execute(
    `INSERT INTO workers (id, hostname, scanner_version, docker_available, status, last_seen, metadata)
     VALUES (?, 'zz-test', 'test', FALSE, 'offline', DATE_SUB(UTC_TIMESTAMP(3), INTERVAL 2 DAY), ?)`,
    [FAKE, JSON.stringify({ cred_key_id: KEY1, cred_public_key: 'zz-test', ssh_credentials: ['zz-linux-ro'] })],
  );
  const req = {
    host: '192.0.2.0/29', port: 0, target_type: 'subnet', scan_mode: 'subnet', assigned_scanner_id: FAKE,
    asset_metadata: { application_name: 'ZZTestLogin', asset_type: 'Subnet', asset_name: 'zz subnet' },
    type_params: {}, run_group: { id: `RG-zztest-${BASE}`, kind: 'scope', label: 'zz test' },
  };
  const now = toMysqlDate();
  await pool.execute(
    `INSERT INTO scans (id, host, port, status, request_json, created_at) VALUES (?, '192.0.2.0/29', 0, 'Completed', ?, ?)`,
    [BASE, JSON.stringify(req), now],
  );
  await pool.execute('INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?, ?, ?, TRUE, ?)',
    [AUD, hashPassword(AUD_PW), 'auditor', now]);
}

async function cleanup() {
  const [rows] = await pool.query("SELECT id FROM scans WHERE id = ? OR JSON_UNQUOTE(JSON_EXTRACT(request_json, '$.assigned_scanner_id')) = ?", [BASE, FAKE]);
  const ids = [...new Set([...rows.map((r) => r.id), ...created.scans])];
  for (const id of ids) {
    for (const t of ['assessments', 'risks', 'worker_logs']) {
      try { await pool.execute(`DELETE FROM ${t} WHERE scan_id = ?`, [id]); } catch { /* table without scan_id */ }
    }
    await pool.execute('DELETE FROM scans WHERE id = ?', [id]);
    await pool.execute('DELETE FROM audit_logs WHERE subject = ?', [id]).catch(() => {});
  }
  for (const id of created.logins) await pool.execute('DELETE FROM audit_logs WHERE subject = ?', [id]).catch(() => {});
  for (const rg of created.runGroups) await pool.execute('DELETE FROM audit_logs WHERE subject = ?', [rg]).catch(() => {});
  await pool.execute("DELETE FROM saved_logins WHERE scanner_id = ?", [FAKE]);
  await pool.execute('DELETE FROM user_sessions WHERE username = ?', [AUD]).catch(() => {});
  await pool.execute('DELETE FROM audit_logs WHERE subject = ?', [AUD]);
  await pool.execute('DELETE FROM users WHERE username = ?', [AUD]);
  await pool.execute('DELETE FROM workers WHERE id = ?', [FAKE]);
  const [left] = await pool.query("SELECT (SELECT COUNT(*) FROM scans WHERE id LIKE 'zztest-login-%' OR JSON_UNQUOTE(JSON_EXTRACT(request_json, '$.assigned_scanner_id')) = ?) AS s, (SELECT COUNT(*) FROM saved_logins WHERE scanner_id = ?) AS l, (SELECT COUNT(*) FROM workers WHERE id = ?) AS w, (SELECT COUNT(*) FROM users WHERE username = ?) AS u", [FAKE, FAKE, FAKE, AUD]);
  console.log(`cleanup left: scans=${left[0].s} saved_logins=${left[0].l} workers=${left[0].w} users=${left[0].u}`);
}

async function scanRow(id) {
  const [r] = await pool.execute('SELECT id, host, status, request_json FROM scans WHERE id = ?', [id]);
  if (!r.length) return null;
  return { ...r[0], req: typeof r[0].request_json === 'string' ? JSON.parse(r[0].request_json) : r[0].request_json };
}

// Known defect DEF-01: these read routes answer without a session. Reported as TODO until fixed.
test('DEF-01: scan and scanner lists need a session', { todo: 'DEF-01 open: GET /workers, /scans, /scans/:id are public' }, async () => {
  for (const p of ['/workers', '/scans?limit=1']) {
    const r = await fetch(B + p);
    if (r.status !== 401) throw new Error(`${p} answered ${r.status} without a session`);
  }
});

test('login scans, saved logins, roles and audit (35 checks)', async () => {
try {
  await setup();

  // ---- saved logins: validation ----
  let [st, j] = await call('POST', '/saved-logins', { name: 'x', scanner_id: FAKE, system: 'linux', ssh_login_enc: fakeEnc(KEY1), ssh_login_user: 'zz' });
  check('saved login: bad name refused', st === 400 && /Login name/.test(j?.error), `${st} ${j?.error}`);
  [st, j] = await call('POST', '/saved-logins', { name: 'zz-linux', scanner_id: FAKE, system: 'linux', ssh_credential: 'zz-linux-ro' });
  check('saved login: needs an encrypted login', st === 400 && /encrypted in the browser/.test(j?.error), `${st} ${j?.error}`);
  [st, j] = await call('POST', '/saved-logins', { name: 'zz-linux', scanner_id: FAKE, system: 'linux', ssh_login_enc: fakeEnc(KEY2), ssh_login_user: 'zz' });
  check('saved login: key of another scanner refused', st === 400 && /not encrypted for scanner/.test(j?.error), `${st} ${j?.error}`);
  [st, j] = await call('POST', '/saved-logins', { name: 'zz-fw', scanner_id: FAKE, system: 'device', ssh_login_enc: fakeEnc(KEY1), ssh_login_user: 'zz' });
  check('saved login: device needs Device OS', st === 400 && /Device OS/.test(j?.error), `${st} ${j?.error}`);

  // ---- saved logins: create, list, duplicate ----
  [st, j] = await call('POST', '/saved-logins', { name: 'zz-linux', scanner_id: FAKE, system: 'linux', ssh_login_enc: fakeEnc(KEY1), ssh_login_user: 'zz-ro' });
  const linuxId = j?.id; if (linuxId) created.logins.add(linuxId);
  check('saved login: created', st === 201 && linuxId && j.usable === true && j.username === 'zz-ro', `${st}`);
  [st, j] = await call('POST', '/saved-logins', { name: 'zz-win', scanner_id: FAKE, system: 'windows', ssh_login_enc: fakeEnc(KEY1), ssh_login_user: 'zz-win' });
  const winId = j?.id; if (winId) created.logins.add(winId);
  check('saved login: windows created', st === 201 && j.system === 'windows');
  [st, j] = await call('POST', '/saved-logins', { name: 'zz-linux', scanner_id: FAKE, system: 'linux', ssh_login_enc: fakeEnc(KEY1), ssh_login_user: 'x' });
  check('saved login: duplicate name 409', st === 409, `${st} ${j?.error}`);
  [st, j] = await call('GET', '/saved-logins');
  const mine = (j?.logins || []).filter((l) => l.scanner_id === FAKE);
  check('saved login: list shows both, no ciphertext', mine.length === 2 && mine.every((l) => !('enc_json' in l) && !('ssh_login_enc' in l) && !JSON.stringify(l).includes(KEY1)), JSON.stringify(mine.map((l) => Object.keys(l))));
  const [[dbRow]] = await pool.execute('SELECT enc_json FROM saved_logins WHERE id = ?', [linuxId]);
  const encStored = typeof dbRow.enc_json === 'string' ? JSON.parse(dbRow.enc_json) : dbRow.enc_json;
  check('saved login: database holds only the encrypted blob', encStored.key_id === KEY1 && encStored.ct && !('password' in encStored));

  // ---- bulk login scan with a saved login ----
  [st, j] = await call('POST', '/scans/login-scan', {
    saved_login_id: linuxId,
    targets: [
      { scan_id: BASE, host: '192.0.2.1', asset_type: 'Server' },
      { scan_id: BASE, host: '192.0.2.2', asset_type: 'Linux Server' },
      { scan_id: BASE, host: '192.0.2.2', asset_type: 'Server' },
      { scan_id: BASE, host: '198.51.100.5', asset_type: 'Server' },
    ],
  });
  (j?.queued || []).forEach((q) => created.scans.add(q.id)); if (j?.run_group?.id) created.runGroups.add(j.run_group.id);
  check('bulk saved: 2 queued, duplicate dropped, outside host skipped', st === 202 && j.queued.length === 2 && j.failed.length === 1 && j.failed[0].host === '198.51.100.5' && /not part of the original scan/.test(j.failed[0].error),
    `${st} queued=${j?.queued?.length} failed=${JSON.stringify(j?.failed)}`);
  const rows = await Promise.all((j?.queued || []).map((q) => scanRow(q.id)));
  check('bulk saved: one run group for the batch', rows.length === 2 && new Set(rows.map((r) => r.req.run_group?.id)).size === 1 && rows[0].req.run_group.kind === 'rescan');
  check('bulk saved: assigned to the login\'s scanner', rows.every((r) => r.req.assigned_scanner_id === FAKE));
  check('bulk saved: login in type_params, encrypted, no secret', rows.every((r) => r.req.type_params?.ssh_login_enc?.key_id === KEY1 && r.req.type_params.ssh_login_user === 'zz-ro' && !r.req.type_params.host_os));
  check('bulk saved: per-host asset type kept', rows.find((r) => r.host === '192.0.2.2')?.req.asset_metadata?.asset_type === 'Linux Server' || rows.find((r) => r.host === '192.0.2.2')?.req.asset_type === 'Linux Server',
    JSON.stringify(rows.map((r) => [r.host, r.req.asset_metadata?.asset_type || r.req.asset_type])));
  [st, j] = await call('GET', '/saved-logins');
  check('bulk saved: use count updated', (j?.logins || []).find((l) => l.id === linuxId)?.use_count === 2);

  [st, j] = await call('POST', '/scans/login-scan', { saved_login_id: winId, targets: [{ scan_id: BASE, host: '192.0.2.3', asset_type: 'Server' }] });
  (j?.queued || []).forEach((q) => created.scans.add(q.id)); if (j?.run_group?.id) created.runGroups.add(j.run_group.id);
  const winRow = j?.queued?.[0] ? await scanRow(j.queued[0].id) : null;
  check('bulk saved windows: host_os windows sent', st === 202 && winRow?.req.type_params?.host_os === 'windows', `${st} ${JSON.stringify(winRow?.req.type_params && Object.keys(winRow.req.type_params))}`);

  [st, j] = await call('POST', '/scans/login-scan', { saved_login_id: linuxId, scanner_id: 'docker-sslscan-worker', targets: [{ scan_id: BASE, host: '192.0.2.4' }] });
  check('bulk saved: another scanner refused', st === 400 && /encrypted for scanner/.test(j?.error), `${st} ${j?.error}`);

  // ---- typed and scanner-file logins ----
  [st, j] = await call('POST', '/scans/login-scan', { system: 'device', login: { ssh_login_enc: fakeEnc(KEY1), ssh_login_user: 'zz' }, scanner_id: FAKE, targets: [{ scan_id: BASE, host: '192.0.2.5', asset_type: 'Firewall' }] });
  check('typed device login without Device OS refused', st === 400 && /Device OS/.test(j?.error), `${st} ${j?.error}`);
  [st, j] = await call('POST', '/scans/login-scan', { system: 'device', device_os: 'FortiGate (FortiOS)', login: { ssh_login_enc: fakeEnc(KEY1), ssh_login_user: 'zz' }, scanner_id: FAKE, targets: [{ scan_id: BASE, host: '192.0.2.5', asset_type: 'Firewall' }, { scan_id: BASE, host: '192.0.2.6', asset_type: 'Firewall' }] });
  (j?.queued || []).forEach((q) => created.scans.add(q.id)); if (j?.run_group?.id) created.runGroups.add(j.run_group.id);
  const devRow = j?.queued?.[0] ? await scanRow(j.queued[0].id) : null;
  check('typed device login: 2 queued with device_os', st === 202 && j.queued.length === 2 && devRow?.req.type_params?.device_os === 'FortiGate (FortiOS)', `${st}`);
  [st, j] = await call('POST', '/scans/login-scan', { system: 'linux', login: { ssh_credential: 'zz-linux-ro' }, scanner_id: FAKE, targets: [{ scan_id: BASE, host: '192.0.2.7' }] });
  (j?.queued || []).forEach((q) => created.scans.add(q.id)); if (j?.run_group?.id) created.runGroups.add(j.run_group.id);
  check('scanner-file login queued', st === 202 && j.queued.length === 1, `${st} ${j?.error || ''}`);
  [st, j] = await call('POST', '/scans/login-scan', { system: 'linux', login: {}, targets: [{ scan_id: BASE, host: '192.0.2.1' }] });
  check('no login refused', st === 400 && /Add a login/.test(j?.error), `${st} ${j?.error}`);
  [st, j] = await call('POST', '/scans/login-scan', { saved_login_id: linuxId, targets: [] });
  check('no hosts refused', st === 400 && /at least one host/.test(j?.error), `${st} ${j?.error}`);
  [st, j] = await call('POST', '/scans/login-scan', { saved_login_id: linuxId, targets: Array.from({ length: 201 }, (_, i) => ({ scan_id: BASE, host: `10.9.${Math.floor(i / 250)}.${i % 250}` })) });
  check('more than 200 hosts refused', st === 400 && /at most 200/.test(j?.error), `${st} ${j?.error}`);

  // ---- old single-host route still works ----
  [st, j] = await call('POST', `/scans/${BASE}/rescan-with-login`, { host: '192.0.2.6', asset_type: 'Server', login: { ssh_login_enc: fakeEnc(KEY1), ssh_login_user: 'zz-one' }, scanner_id: FAKE });
  if (j?.id) created.scans.add(j.id);
  const oneRow = j?.id ? await scanRow(j.id) : null;
  check('single-host route still queues', st === 202 && oneRow?.req.type_params?.ssh_login_user === 'zz-one' && oneRow.host === '192.0.2.6', `${st} ${j?.error || ''}`);
  [st, j] = await call('POST', `/scans/${BASE}/rescan-with-login`, { host: '192.0.2.0/30', login: { ssh_credential: 'zz-linux-ro' } });
  check('single-host route: subnet refused', st === 400 && /one host/.test(j?.error), `${st} ${j?.error}`);

  // ---- scanner key changed: saved login no longer usable ----
  await pool.execute('UPDATE workers SET metadata = JSON_SET(metadata, "$.cred_key_id", ?) WHERE id = ?', [KEY2, FAKE]);
  [st, j] = await call('GET', '/saved-logins');
  check('key changed: list marks login not usable', (j?.logins || []).find((l) => l.id === linuxId)?.usable === false);
  [st, j] = await call('POST', '/scans/login-scan', { saved_login_id: linuxId, targets: [{ scan_id: BASE, host: '192.0.2.1' }] });
  check('key changed: login scan refused 409', st === 409 && /new login key/.test(j?.error), `${st} ${j?.error}`);

  // ---- roles ----
  const lr = await fetch(`${B}/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: AUD, password: AUD_PW }) });
  const A = (await lr.json())?.token;
  check('auditor logged in', lr.status === 200 && Boolean(A), `${lr.status}`);
  for (const [m, p] of [['GET', '/saved-logins'], ['POST', '/saved-logins'], ['DELETE', `/saved-logins/${linuxId}`], ['POST', '/scans/login-scan']]) {
    [st] = await call(m, p, m === 'GET' || m === 'DELETE' ? undefined : {}, A);
    check(`auditor blocked: ${m} ${p.replace(linuxId, ':id')}`, st === 403, `${st}`);
  }

  // ---- audit + delete ----
  const [aud] = await pool.query("SELECT action FROM audit_logs WHERE subject IN (?) ", [[linuxId, winId, ...created.runGroups]]);
  const actions = new Set(aud.map((a) => a.action));
  check('audit: saved_login_created and login_scan_queued recorded', actions.has('saved_login_created') && actions.has('login_scan_queued'), [...actions].join(','));
  [st, j] = await call('DELETE', `/saved-logins/${winId}`);
  check('saved login deleted', st === 200 && j?.ok === true);
  [st, j] = await call('DELETE', `/saved-logins/${winId}`);
  check('deleting again gives 404', st === 404);
} catch (err) {
  check('test run without exception', false, err.stack?.split('\n').slice(0, 3).join(' | '));
} finally {
  await cleanup();
  await pool.end();
  console.log(`\nSUMMARY ${pass}/${total} passed`);
}
if (pass !== total || total < 35) throw new Error(`${total - pass} of ${total} checks failed`);
});
