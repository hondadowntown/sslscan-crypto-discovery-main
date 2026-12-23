// API integration test: a person corrects the host type (PUT /api/assets/type).
// Needs the backend running and its database (npm run test:integration).
// Synthetic data only: asset rows for TEST-NET hosts 192.0.2.201 (two ports) and 192.0.2.202, user zz_test_auditor2.
// Everything is removed at the end.
import crypto from 'node:crypto';
import test from 'node:test';
import pool, { hashPassword, toMysqlDate } from '../src/db.js';

const B = process.env.API_BASE || 'http://127.0.0.1:8010/api';
const T = process.env.ADMIN_TOKEN;
const H1 = '192.0.2.201';
const H2 = '192.0.2.202';
const ROWS = [[H1, `${H1}`, 0], [`${H1}:443`, H1, 443], [H2, H2, 0]];
const AUD = 'zz_test_auditor2';
const AUD_PW = `zz-${crypto.randomBytes(8).toString('hex')}`;
let pass = 0; let total = 0;

function check(name, ok, detail = '') {
  total += 1; if (ok) pass += 1;
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}${detail ? ` :: ${detail}` : ''}`);
}
async function call(method, path, body, token = T) {
  const r = await fetch(B + path, { method, headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${token}` }, body: body ? JSON.stringify(body) : undefined });
  let j = null; try { j = await r.json(); } catch { /* empty */ }
  return [r.status, j];
}
const rowsOf = async (host) => (await pool.query('SELECT id, manual_overrides_json mo, verified_by FROM assets WHERE host = ? ORDER BY id', [host]))[0]
  .map((r) => ({ ...r, mo: typeof r.mo === 'string' ? JSON.parse(r.mo) : r.mo }));

async function cleanup() {
  for (const [id] of ROWS) await pool.execute('DELETE FROM assets WHERE id = ?', [id]);
  await pool.execute("DELETE FROM audit_logs WHERE action IN ('asset_type_set', 'asset_type_cleared') AND (subject IN (?, ?) OR details LIKE ?)", [H1, H2, `%${H1}%`]);
  await pool.execute('DELETE FROM user_sessions WHERE username = ?', [AUD]).catch(() => {});
  await pool.execute('DELETE FROM audit_logs WHERE subject = ? OR actor = ?', [AUD, AUD]);
  await pool.execute('DELETE FROM users WHERE username = ?', [AUD]);
  const [[l]] = await pool.query("SELECT (SELECT COUNT(*) FROM assets WHERE host IN (?, ?)) a, (SELECT COUNT(*) FROM users WHERE username = ?) u, (SELECT COUNT(*) FROM audit_logs WHERE action LIKE 'asset_type_%' AND details LIKE '%192.0.2.20%') au", [H1, H2, AUD]);
  console.log(`cleanup left: assets=${l.a} users=${l.u} audit=${l.au}`);
}

test('host type set by a person', async () => {
  if (!T) throw new Error('ADMIN_TOKEN is not set (run with --env-file=.env).');
  const now = toMysqlDate();
  try {
    for (const [id, host, port] of ROWS) {
      await pool.execute(
        'INSERT INTO assets (id, host, port, first_observed, last_observed, latest_scan_id, latest_json, context_json) VALUES (?, ?, ?, ?, ?, NULL, ?, ?)',
        [id, host, port, now, now, JSON.stringify({ detected_asset_type: 'Server' }), JSON.stringify({ asset_type: 'Server' })],
      );
    }
    await pool.execute('INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?, ?, ?, TRUE, ?)', [AUD, hashPassword(AUD_PW), 'auditor', now]);

    let [st, j] = await call('PUT', '/assets/type', { hosts: [H1], asset_type: 'Router / Switch' });
    check('set one host', st === 200 && j?.updated?.[0] === H1, `${st} ${JSON.stringify(j)}`);
    let rows = await rowsOf(H1);
    check('set on every row of the host', rows.length === 2 && rows.every((r) => r.mo?.asset_type === 'Router / Switch' && r.verified_by), JSON.stringify(rows));
    check('other host untouched', (await rowsOf(H2))[0].mo == null);

    [st, j] = await call('GET', '/assets');
    const mine = (j || []).filter((a) => a.host === H1);
    check('GET /assets returns manual_overrides', mine.length === 2 && mine.every((a) => a.manual_overrides?.asset_type === 'Router / Switch' && !('manual_overrides_json' in a)));

    [st, j] = await call('PUT', '/assets/type', { hosts: [H1, H2, '192.0.2.250'], asset_type: 'Firewall' });
    check('several hosts, unknown one reported', st === 200 && j.updated.length === 2 && j.not_found[0] === '192.0.2.250', JSON.stringify(j));

    [st] = await call('PUT', '/assets/type', { hosts: [H1], asset_type: 'Toaster' });
    check('unknown type refused 400', st === 400);
    [st] = await call('PUT', '/assets/type', { hosts: ['192.0.2.0/24'], asset_type: 'Firewall' });
    check('range refused 400', st === 400);
    [st] = await call('PUT', '/assets/type', { hosts: ['192.0.2.251'], asset_type: 'Firewall' });
    check('no such host 404', st === 404);
    [st] = await call('PUT', '/assets/type', { hosts: [H1], asset_type: 'Firewall' }, 'zz-wrong-token');
    check('no session refused 401', st === 401, `${st}`);

    const lr = await fetch(`${B}/auth/login`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ username: AUD, password: AUD_PW }) });
    const A = (await lr.json())?.token;
    [st] = await call('PUT', '/assets/type', { hosts: [H1], asset_type: 'Server' }, A);
    check('auditor blocked 403', st === 403, `${st}`);
    check('auditor did not change it', (await rowsOf(H1)).every((r) => r.mo?.asset_type === 'Firewall'));

    [st, j] = await call('PUT', '/assets/type', { hosts: [H1], asset_type: '' });
    rows = await rowsOf(H1);
    check('back to the scanner type', st === 200 && j.asset_type === null && rows.every((r) => !r.mo?.asset_type), JSON.stringify(rows));

    const [aud] = await pool.query("SELECT action FROM audit_logs WHERE action LIKE 'asset_type_%' AND details LIKE ? ORDER BY id", [`%${H1}%`]);
    check('audited', aud.map((a) => a.action).join(',') === 'asset_type_set,asset_type_set,asset_type_cleared', aud.map((a) => a.action).join(','));
  } finally {
    await cleanup();
    await pool.end();
  }
  console.log(`${pass}/${total} checks`);
  if (pass !== total) throw new Error(`${total - pass} check(s) failed`);
});
