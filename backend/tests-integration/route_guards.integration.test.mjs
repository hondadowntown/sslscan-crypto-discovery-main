// API integration test: sign-in on scanner/scan reads, admin-only installer, bad scope targets
// answered with 400 (not a crash), and scope start refused without a recorded authorization.
// Needs the backend running and its database (npm run test:integration).
// Synthetic data only: user zz_test_guard_aud, scope "ZZ Test Guard Scope" on TEST-NET 192.0.2.231,
// installer name zz-test-guard. Nothing is queued. Everything is removed at the end.
import crypto from 'node:crypto';
import test from 'node:test';
import pool, { hashPassword, toMysqlDate } from '../src/db.js';

const B = process.env.API_BASE || 'http://127.0.0.1:8010/api';
const T = process.env.ADMIN_TOKEN;
const AUD = 'zz_test_guard_aud';
const AUD_PW = `zz-${crypto.randomBytes(8).toString('hex')}`;
const APP = 'ZZ Test Guard Scope';
const HOST = '192.0.2.231';
const WORKER = 'zz-test-guard';
let pass = 0; let total = 0;
let scopeId = null;

function check(name, ok, detail = '') {
  total += 1; if (ok) pass += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ` :: ${detail}` : ''}`);
}
async function call(method, path, body, token = T) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const r = await fetch(B + path, { method, headers, body: body ? JSON.stringify(body) : undefined });
  const text = await r.text();
  let j = null; try { j = JSON.parse(text); } catch { /* not JSON (installer file) */ }
  return [r.status, j];
}
const scansOf = async () => (await pool.query('SELECT COUNT(*) n FROM scans WHERE host = ?', [HOST]))[0][0].n;

async function cleanup() {
  const [scopes] = await pool.query('SELECT id FROM scan_scopes WHERE application_name = ?', [APP]);
  for (const s of scopes) {
    await pool.execute('DELETE FROM audit_logs WHERE subject = ?', [s.id]);
    await pool.execute('DELETE FROM scan_scopes WHERE id = ?', [s.id]);
  }
  await pool.execute('DELETE FROM applications WHERE name = ?', [APP]);
  await pool.execute("DELETE FROM audit_logs WHERE action = 'worker_installer_downloaded' AND subject = ?", [WORKER]);
  await pool.execute('DELETE FROM user_sessions WHERE username = ?', [AUD]).catch(() => {});
  await pool.execute('DELETE FROM audit_logs WHERE subject = ? OR actor = ?', [AUD, AUD]);
  await pool.execute('DELETE FROM users WHERE username = ?', [AUD]);
  const [[l]] = await pool.query(
    `SELECT (SELECT COUNT(*) FROM scan_scopes WHERE application_name = ?) s,
            (SELECT COUNT(*) FROM applications WHERE name = ?) a,
            (SELECT COUNT(*) FROM users WHERE username = ?) u,
            (SELECT COUNT(*) FROM scans WHERE host = ?) q,
            (SELECT COUNT(*) FROM audit_logs WHERE subject IN (?, ?) OR actor = ? OR details LIKE ?) au`,
    [APP, APP, AUD, HOST, AUD, WORKER, AUD, `%${APP}%`],
  );
  console.log(`cleanup left: scopes=${l.s} applications=${l.a} users=${l.u} scans=${l.q} audit=${l.au}`);
}

test('route guards', async () => {
  if (!T) throw new Error('ADMIN_TOKEN is not set (run with --env-file=.env).');
  try {
    await cleanup();
    // 1. Sign-in needed for scanner list and scan results; health stays public.
    for (const path of ['/workers', '/scans', '/scans/zz-no-such-scan']) {
      const [st] = await call('GET', path, null, null);
      check(`GET ${path} without sign-in is 401`, st === 401, String(st));
      const [st2] = await call('GET', path, null, 'zeno_not_a_real_session');
      check(`GET ${path} with a bad token is 401`, st2 === 401, String(st2));
    }
    let [st, j] = await call('GET', '/workers');
    check('GET /workers signed in', st === 200 && Array.isArray(j), String(st));
    [st, j] = await call('GET', '/scans?limit=1');
    check('GET /scans signed in', st === 200 && Array.isArray(j), String(st));
    [st] = await call('GET', '/scans/zz-no-such-scan');
    check('GET /scans/:id signed in reaches the route (404)', st === 404, String(st));
    [st, j] = await call('GET', '/health', null, null);
    check('GET /health stays public', st === 200 && j?.status === 'ok', String(st));

    // 2. Installer (embeds WORKER_TOKEN): admin only.
    await pool.execute('INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?, ?, ?, TRUE, ?)', [AUD, hashPassword(AUD_PW), 'auditor', toMysqlDate()]);
    [st, j] = await call('POST', '/auth/login', { username: AUD, password: AUD_PW }, null);
    const audToken = j?.token;
    check('auditor can sign in', st === 200 && Boolean(audToken), String(st));
    [st, j] = await call('GET', `/workers/download-installer?os=linux&worker_id=${WORKER}`, null, audToken);
    check('auditor cannot download the installer (403)', st === 403 && /admin/.test(j?.error || ''), `${st} ${j?.error || ''}`);
    [st] = await call('GET', '/workers', null, audToken);
    check('auditor can still read the scanner list', st === 200, String(st));
    [st] = await call('GET', `/workers/download-installer?os=linux&worker_id=${WORKER}`);
    check('admin is not refused the installer', st !== 401 && st !== 403, String(st));

    // 3. Bad target: 400 with the row, not an unhandled rejection; backend still answers after.
    const base = { application_name: APP, environment: 'Test', deployment_model: 'Hybrid', authorized: true };
    const bad = [{ ip_address: HOST, port: 443 }, { ip_address: 'ftp://zz.invalid', port: 21 }];
    [st, j] = await call('POST', '/scopes', { ...base, items: bad });
    check('POST /scopes bad target is 400', st === 400 && /^Row 2 /.test(j?.error || '') && j?.errors?.[0]?.row === 2, `${st} ${j?.error}`);
    [st, j] = await call('POST', '/scopes', { ...base, items: [{ ip_address: HOST, port: 70000 }] });
    check('POST /scopes bad port is 400', st === 400 && /valid port/.test(j?.error || ''), `${st} ${j?.error}`);
    [st] = await call('GET', '/health', null, null);
    check('backend still up after bad targets', st === 200, String(st));
    [st, j] = await call('POST', '/scopes', { ...base, items: [{ ip_address: HOST, port: 443 }] });
    scopeId = j?.id;
    check('POST /scopes valid target saves (status Saved)', st === 201 && j?.status === 'Saved' && Boolean(scopeId), `${st} ${JSON.stringify(j)}`);
    [st, j] = await call('PUT', `/scopes/${scopeId}`, { ...base, items: bad });
    check('PUT /scopes/:id bad target is 400', st === 400 && /^Row 2 /.test(j?.error || ''), `${st} ${j?.error}`);
    const [[saved]] = await pool.query('SELECT items_json, status FROM scan_scopes WHERE id = ?', [scopeId]);
    check('PUT with a bad target leaves the scope unchanged', saved.status === 'Saved' && !String(saved.items_json).includes('ftp://'));

    // 4. Start without authorization recorded or confirmed: refused, nothing queued.
    const before = await scansOf();
    [st, j] = await call('POST', '/scopes/start', { scope_ids: [scopeId] });
    check('start of a Saved scope without authorization is 400', st === 400 && /no authorization recorded/.test(j?.error || ''), `${st} ${j?.error}`);
    [st, j] = await call('POST', '/scopes/start', { scope_ids: [scopeId], authorized: 'true' });
    check('authorized must be boolean true (string refused)', st === 400 && /no authorization recorded/.test(j?.error || ''), `${st} ${j?.error}`);
    const [[after]] = await pool.query('SELECT status, last_started_at FROM scan_scopes WHERE id = ?', [scopeId]);
    check('scope not marked Started, no scan queued', after.status === 'Saved' && !after.last_started_at && (await scansOf()) === before, JSON.stringify(after));
    [st, j] = await call('POST', '/scopes/start', { scope_ids: [scopeId] }, audToken);
    check('auditor cannot start scopes (403)', st === 403, String(st));
  } finally {
    await cleanup();
    await pool.end();
    console.log(`${pass}/${total} passed`);
  }
  if (pass !== total) throw new Error(`${total - pass} check(s) failed`);
});
