// Server-side permission guards on state-changing enterprise routes, and the user create/role route.
// No database: the shared pool's execute/query are replaced by an in-memory fake for this file only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import pool from '../src/db.js';
import router from '../src/routes/enterprise.js';
import { ROLE_PERMISSIONS, VALID_ROLES, hasPermission, requirePermission } from '../src/services/securityGuard.js';

const src = fs.readFileSync(new URL('../src/routes/enterprise.js', import.meta.url), 'utf8');

test('every state-changing enterprise route names a server-side permission', () => {
  const writes = [...src.matchAll(/router\.(post|put|delete|patch)\('([^']+)',([^\n]*)/g)].map((m) => ({ route: `${m[1].toUpperCase()} ${m[2]}`, args: m[3] }));
  assert.ok(writes.length >= 16);
  const open = writes.filter((w) => !/requirePermission\('[^']+'\)/.test(w.args)).map((w) => w.route);
  assert.deepEqual(open, [], 'routes without requirePermission');
});

test('the three routes that had none now require the matching permission', () => {
  assert.match(src, /router\.put\('\/enterprise\/methodology', requirePermission\('admin'\),/);
  assert.match(src, /router\.post\('\/cbom\/ingest', requirePermission\('write:cbom_ingest'\),/);
  assert.match(src, /router\.post\('\/enterprise\/baselines\/:id\/validate-activate', requirePermission\('write:compliance_validate'\),/);
});

test('role matrix: who may do what after the change', () => {
  const allow = (perm) => VALID_ROLES.filter((r) => hasPermission(r, perm));
  assert.deepEqual(VALID_ROLES, ['admin', 'architect', 'analyst', 'auditor', 'executive']);
  assert.deepEqual(allow('admin'), ['admin']);
  assert.deepEqual(allow('write:cbom_ingest'), ['admin', 'architect', 'analyst'], 'analysts keep CBOM import');
  assert.deepEqual(allow('write:compliance_validate'), ['admin', 'architect']);
  assert.equal(hasPermission('superuser', 'read:all'), false, 'an unknown role gets nothing');
  assert.equal(hasPermission('ADMIN', 'admin'), true);
  assert.ok(ROLE_PERMISSIONS.analyst.includes('write:scans'));
});

test('requirePermission answers 403 with the role and permission, else calls next', () => {
  const run = (role) => {
    let code = 0; let body = null; let nexted = false;
    const res = { status(c) { code = c; return this; }, json(b) { body = b; return this; } };
    requirePermission('admin')({ user: role ? { role } : undefined }, res, () => { nexted = true; });
    return { code, body, nexted };
  };
  assert.equal(run('admin').nexted, true);
  const r = run('executive');
  assert.equal(r.code, 403); assert.match(r.body.error, /role "executive" lacks required server-side permission "admin"/);
  assert.equal(run('').code, 403, 'no user falls back to auditor');
});

// ---- POST /enterprise/users against an in-memory fake ----
const layer = router.stack.find((l) => l.route?.path === '/enterprise/users' && l.route.methods.post);
const handlers = layer.route.stack.map((s) => s.handle);

function fakeDb(users) {
  const state = { users: users.map((u) => ({ ...u })), sessions: [], audit: [], sql: [] };
  const exec = async (sql, params = []) => {
    state.sql.push(sql.replace(/\s+/g, ' ').trim());
    if (/^SELECT id, role, is_active FROM users WHERE username = \?/.test(sql)) return [state.users.filter((u) => u.username === params[0]).slice(0, 1)];
    if (/^INSERT INTO users/.test(sql)) { if (state.users.some((u) => u.username === params[0])) { const e = new Error('dup'); e.code = 'ER_DUP_ENTRY'; throw e; } state.users.push({ id: state.users.length + 1, username: params[0], password_hash: params[1], role: params[2], is_active: true }); return [{ affectedRows: 1 }]; }
    if (/^UPDATE users SET role = \?/.test(sql)) { const u = state.users.find((x) => x.id === params[1]); u.role = params[0]; u.is_active = true; return [{ affectedRows: 1 }]; }
    if (/^UPDATE user_sessions SET revoked_at/.test(sql)) { const open = state.sessions.filter((s) => s.user_id === params[1] && !s.revoked_at); open.forEach((s) => { s.revoked_at = params[0]; }); return [{ affectedRows: open.length }]; }
    if (/^INSERT INTO audit_logs/.test(sql)) { state.audit.push({ action: params[2], subject: params[3], details: params[4] }); return [{ affectedRows: 1 }]; }
    if (/SELECT COUNT\(\*\) AS n FROM users WHERE LOWER\(role\) = 'admin'/.test(sql)) return [[{ n: state.users.filter((u) => String(u.role).toLowerCase() === 'admin' && u.is_active).length }]];
    throw new Error(`unexpected SQL in test: ${sql}`);
  };
  return { state, exec };
}

async function call(db, body, role = 'admin') {
  const saved = { execute: pool.execute, query: pool.query };
  pool.execute = db.exec; pool.query = db.exec;
  let code = 200; let out = null;
  const res = { status(c) { code = c; return this; }, json(b) { out = b; return this; } };
  try {
    const req = { body, user: { role }, actor: 'zz-admin' };
    let i = 0;
    const next = async () => { const h = handlers[i++]; if (h) await h(req, res, next); };
    await next();
  } finally { pool.execute = saved.execute; pool.query = saved.query; }
  return { code, out };
}

test('users: non-admin is refused before any query', async () => {
  const db = fakeDb([]);
  const r = await call(db, { username: 'zz-new', role: 'analyst', password: 'Strong-Pass-2026!' }, 'architect');
  assert.equal(r.code, 403); assert.equal(db.state.sql.length, 0);
});

test('users: unknown role refused, nothing written', async () => {
  const db = fakeDb([]);
  const r = await call(db, { username: 'zz-new', role: 'superuser', password: 'Strong-Pass-2026!' });
  assert.equal(r.code, 400); assert.match(r.out.error, /Unknown role "superuser"\. Use one of: admin, architect, analyst, auditor, executive/);
  assert.equal(db.state.sql.length, 0);
});

test('users: a new user needs a real password; no default password exists any more', async () => {
  const db = fakeDb([]);
  // Prompt 25: a new password meets the policy (12+ characters, upper, lower, number, symbol, not the username).
  for (const password of [undefined, '', 'short', 'longenough1', 'Longenough12', 'Zz-new-Pass12!', `Aa1!${'x'.repeat(254)}`, 12345678]) {
    const r = await call(db, { username: 'zz-new', role: 'analyst', password });
    assert.equal(r.code, 400, `password ${String(password).slice(0, 10)}`); assert.match(r.out.error, /The password needs/);
  }
  assert.equal(db.state.users.length, 0);
  assert.doesNotMatch(src, /zeno-enterprise-user/);
  const ok = await call(db, { username: 'zz-new', role: 'Analyst', password: 'Strong-Pass-2026!' });
  assert.equal(ok.code, 201); assert.deepEqual(ok.out, { ok: true, username: 'zz-new', role: 'analyst', created: true });
  assert.equal(db.state.users[0].role, 'analyst'); assert.notEqual(db.state.users[0].password_hash, 'Strong-Pass-2026!');
  assert.equal(db.state.audit[0].action, 'user_created'); assert.doesNotMatch(db.state.audit[0].details, /Strong-Pass-2026!/);
});

test('users: role change keeps the password, ends open sessions and audits old -> new', async () => {
  const db = fakeDb([{ id: 1, username: 'zz-admin', role: 'admin', is_active: true }, { id: 2, username: 'zz-ana', role: 'analyst', is_active: true, password_hash: 'H' }]);
  db.state.sessions.push({ user_id: 2 }, { user_id: 2 }, { user_id: 1 });
  const r = await call(db, { username: 'zz-ana', role: 'executive', password: 'ignored-pass' });
  assert.equal(r.code, 201); assert.equal(r.out.created, false); assert.equal(r.out.previous_role, 'analyst'); assert.equal(r.out.sessions_ended, 2);
  assert.equal(db.state.users[1].password_hash, 'H', 'password untouched');
  assert.equal(db.state.sessions.filter((s) => s.user_id === 1 && s.revoked_at).length, 0, 'other users keep their sessions');
  assert.match(db.state.audit.at(-1).details, /analyst -> executive; 2 open session\(s\) ended/);
  const same = await call(db, { username: 'zz-ana', role: 'executive' });
  assert.equal(same.out.sessions_ended, 0, 'no role change, no sign-out');
});

test('users: the last active admin cannot be demoted; with two admins it works', async () => {
  const db = fakeDb([{ id: 1, username: 'zz-admin', role: 'admin', is_active: true }]);
  const r = await call(db, { username: 'zz-admin', role: 'auditor' });
  assert.equal(r.code, 409); assert.match(r.out.error, /only active admin/); assert.equal(db.state.users[0].role, 'admin');
  db.state.users.push({ id: 2, username: 'zz-admin2', role: 'admin', is_active: true });
  assert.equal((await call(db, { username: 'zz-admin', role: 'auditor' })).code, 201);
});

test('users: a race on create answers 409, not 500', async () => {
  const db = fakeDb([]);
  const orig = db.exec;
  db.exec = async (sql, p) => (/^SELECT id, role/.test(sql) ? [[]] : orig(sql, p));
  db.state.users.push({ id: 9, username: 'zz-race', role: 'analyst', is_active: true });
  const r = await call(db, { username: 'zz-race', role: 'analyst', password: 'Strong-Pass-2026!' });
  assert.equal(r.code, 409);
});

test.after(async () => { await pool.end().catch(() => {}); });
