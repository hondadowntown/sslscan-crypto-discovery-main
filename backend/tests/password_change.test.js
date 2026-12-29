// Prompt 25: a user changes their own password. In-memory fake database; synthetic values only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { hashPassword, verifyPassword } from '../src/db.js';
import { changeOwnPassword } from '../src/services/passwordChange.js';

const OLD = 'zz-old-pass';
const NEW = 'Zz-New-Pass-2026!';

function fakeDb() {
  const state = {
    users: [{ id: 7, username: 'zz-ana', password_hash: hashPassword(OLD), is_active: true }],
    sessions: [{ user_id: 7, token_hash: 'this', revoked_at: null }, { user_id: 7, token_hash: 'other', revoked_at: null }, { user_id: 8, token_hash: 'someone', revoked_at: null }],
    audit: [],
  };
  const execute = async (sql, p = []) => {
    if (/^SELECT id, username, password_hash, is_active FROM users WHERE id = \?/.test(sql)) return [state.users.filter((u) => u.id === p[0])];
    if (/^UPDATE users SET password_hash = \? WHERE id = \?/.test(sql)) { state.users.find((u) => u.id === p[1]).password_hash = p[0]; return [{ affectedRows: 1 }]; }
    if (/^UPDATE user_sessions SET revoked_at = \? WHERE user_id = \? AND revoked_at IS NULL AND token_hash <> \?/.test(sql)) {
      const hit = state.sessions.filter((s) => s.user_id === p[1] && !s.revoked_at && s.token_hash !== p[2]); hit.forEach((s) => { s.revoked_at = p[0]; }); return [{ affectedRows: hit.length }];
    }
    if (/^INSERT INTO audit_logs/.test(sql)) { state.audit.push({ actor: p[1], action: p[2], subject: p[3], details: p[4] }); return [{}]; }
    throw new Error(`unexpected SQL: ${sql}`);
  };
  return { execute, state };
}
const me = { id: 7, username: 'zz-ana', role: 'analyst' };

test('25: the right current password and a strong new one change it; other sessions end, this one stays', async () => {
  const db = fakeDb();
  const r = await changeOwnPassword(db, me, 'this', { current_password: OLD, new_password: NEW });
  assert.deepEqual(r, { code: 200, body: { ok: true, sessions_ended: 1 } });
  assert.equal(verifyPassword(NEW, db.state.users[0].password_hash), true);
  assert.equal(verifyPassword(OLD, db.state.users[0].password_hash), false);
  assert.deepEqual(db.state.sessions.map((s) => Boolean(s.revoked_at)), [false, true, false], 'only the user\'s other session ends');
  assert.equal(db.state.audit[0].action, 'password_changed');
  assert.doesNotMatch(JSON.stringify(db.state.audit), new RegExp(`${OLD}|${NEW}`), 'no password in the audit log');
});

test('25: refused without the right current password, with a weak or unchanged new one, or with the server token', async () => {
  const cases = [
    [me, 'this', { current_password: 'wrong', new_password: NEW }, 403, /current password is not correct/],
    [me, 'this', { current_password: OLD, new_password: 'short' }, 400, /The password needs at least 12 characters/],
    [me, 'this', { current_password: OLD, new_password: 'My-zz-ana-Pass1!' }, 400, /not the username/],
    [me, 'this', { current_password: OLD, new_password: OLD }, 400, /differs from the current one/],
    [me, 'this', { current_password: OLD }, 400, /Enter your current password and a new password/],
    [{ id: 0, username: 'admin', role: 'admin' }, 'x', { current_password: OLD, new_password: NEW }, 400, /server token has no account password/],
    [{ id: 99, username: 'zz-gone' }, 'this', { current_password: OLD, new_password: NEW }, 401, /not active/],
  ];
  for (const [user, tok, body, code, re] of cases) {
    const db = fakeDb();
    const r = await changeOwnPassword(db, user, tok, body);
    assert.equal(r.code, code, JSON.stringify(body)); assert.match(r.body.error, re);
    assert.equal(verifyPassword(OLD, db.state.users[0].password_hash), true, 'password unchanged');
    assert.equal(db.state.audit.length, 0);
  }
});

test('25: the route is behind sign-in', () => {
  const src = fs.readFileSync(new URL('../src/routes/api.js', import.meta.url), 'utf8');
  const at = src.indexOf("router.post('/auth/change-password'");
  assert.ok(at > src.indexOf('router.use(requireAdminAuth);'), 'registered after requireAdminAuth');
  assert.match(src, /changeOwnPassword\(pool, req\.user, req\.tokenHash, req\.body \|\| \{\}\)/);
});
