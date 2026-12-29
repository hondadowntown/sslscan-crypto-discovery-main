// PAGE-027 Users & Permissions. Synthetic data only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import {
  ROLES, ROLE_PERMS, PERMS, ENFORCED, enforcementOf, can, userRows, validateCreate, permDiff, changeNotes, createBody, roleBody, activeAdmins,
} from '../src/utils/usersView.js';

const backend = (p) => readFileSync(new URL(`../../backend/src/${p}`, import.meta.url), 'utf8');

test('the role matrix is the server\'s, and every permission has a row', () => {
  const src = backend('services/securityGuard.js');
  const block = src.slice(src.indexOf('export const ROLE_PERMISSIONS = {'), src.indexOf('};', src.indexOf('export const ROLE_PERMISSIONS = {')));
  const server = {};
  for (const m of block.matchAll(/(\w+): \[([^\]]*)\]/g)) server[m[1]] = [...m[2].matchAll(/'([^']+)'/g)].map((x) => x[1]);
  assert.deepEqual(server, ROLE_PERMS);
  assert.deepEqual(ROLES.map((r) => r.id), Object.keys(server));
  const all = new Set(Object.values(server).flat().filter((p) => p !== '*'));
  for (const p of all) assert.ok(PERMS.some(([k]) => k === p), `row for ${p}`);
});

test('ENFORCED is exactly the set of permissions some route checks', () => {
  const dir = new URL('../../backend/src/routes/', import.meta.url);
  const used = new Set();
  for (const f of readdirSync(dir)) for (const m of readFileSync(new URL(f, dir), 'utf8').matchAll(/requirePermission\('([^']+)'\)/g)) used.add(m[1]);
  assert.deepEqual([...used].sort(), [...ENFORCED].sort());
  assert.equal(enforcementOf('write:scans'), 'enforced');
  assert.equal(enforcementOf('read:all'), 'login');
  assert.equal(enforcementOf('write:cbom_ingest'), 'enforced');
  assert.equal(enforcementOf('write:hndl'), 'listed');
});

test('the server creates (password required) or changes the role (password ignored, sessions ended), and has no reset/disable/delete', () => {
  const src = backend('routes/enterprise.js');
  assert.match(src, /const weak = passwordError\(password, username\);/);
  assert.match(src, /UPDATE users SET role = \?, is_active = TRUE WHERE id = \?/);
  assert.match(src, /UPDATE user_sessions SET revoked_at = \? WHERE user_id = \? AND revoked_at IS NULL/);
  assert.match(src, /if \(!VALID_ROLES\.includes\(role\)\)/);
  assert.doesNotMatch(src, /zeno-enterprise-user/);
  assert.match(src, /router\.post\('\/enterprise\/users', requirePermission\('admin'\)/);
  assert.doesNotMatch(src, /router\.(put|patch|delete)\('\/enterprise\/users/);
  const auth = backend('auth.js');
  assert.match(auth, /SELECT s\.user_id, s\.username, s\.role\s+FROM user_sessions s/, 'the session keeps the role it was created with');
});

const users = [
  { id: 1, username: 'zz-admin', role: 'admin', is_active: 1 }, { id: 2, username: 'zz-analyst', role: 'analyst', is_active: 0 },
  { id: 3, username: 'zz-legacy', role: 'superuser', is_active: 1 },
];

test('rows: unknown roles get no permissions and are labelled', () => {
  const r = userRows(users);
  assert.equal(r[2].known_role, false); assert.match(r[2].role_label, /superuser \(not a known role: no permissions\)/);
  assert.equal(can('superuser', 'read:all'), false);
  assert.equal(r[1].active, false);
  assert.equal(activeAdmins(users).length, 1);
});

test('create validation: existing username (any case), lengths, matching passwords, a chosen role', () => {
  const ok = { username: 'zz-new', password: 'Zz-Pass-2026!', confirm: 'Zz-Pass-2026!', role: 'analyst' };
  assert.equal(validateCreate(ok, users).valid, true);
  assert.match(validateCreate({ ...ok, username: 'ZZ-Analyst' }, users).errors.username, /already exists.*Change role/);
  assert.match(validateCreate({ ...ok, username: 'ab' }, users).errors.username, /at least 3/);
  assert.match(validateCreate({ ...ok, username: 'x'.repeat(129) }, users).errors.username, /at most 128/);
  assert.match(validateCreate({ ...ok, password: 'short', confirm: 'short' }, users).errors.password, /needs: at least 12 characters, an uppercase letter, a number, a symbol/);
  assert.match(validateCreate({ ...ok, password: 'zz-new-Pass2026!', confirm: 'zz-new-Pass2026!' }, users).errors.password, /does not contain the username/);
  assert.match(validateCreate({ ...ok, confirm: 'Zz-Pass-2027!' }, users).errors.confirm, /do not match/);
  assert.match(validateCreate({ ...ok, role: '' }, users).errors.role, /Choose a role/);
  assert.match(validateCreate({ ...ok, role: 'superuser' }, users).errors.role, /Choose a role/);
});

test('privilege change: gained/lost permissions with enforcement, and the notes that apply', () => {
  const d = permDiff('analyst', 'admin');
  assert.deepEqual(d.lost, []);
  assert.ok(d.gained.some((p) => p.key === 'admin' && p.enforcement === 'enforced'));
  assert.ok(permDiff('executive', 'admin').gained.some((p) => p.key === 'write:cbom_ingest' && p.enforcement === 'enforced'));
  assert.ok(!d.gained.some((p) => p.key === 'write:cbom_ingest'), 'analysts already import CBOM');
  assert.deepEqual(permDiff('executive', 'executive'), { gained: [], lost: [] });
  const r = userRows(users);
  const n1 = changeNotes({ user: r[1], toRole: 'admin', users, me: 'zz-admin' });
  assert.match(n1[0], /ends the user's open sessions/); assert.ok(n1.some((n) => /re-enables/.test(n)));
  const n2 = changeNotes({ user: r[0], toRole: 'analyst', users, me: 'ZZ-ADMIN' });
  assert.ok(n2.some((n) => /your own account/.test(n))); assert.ok(n2.some((n) => /only active admin/.test(n)));
});

test('request bodies: a role change never carries a password', () => {
  assert.deepEqual(roleBody('zz-analyst', 'auditor'), { username: 'zz-analyst', role: 'auditor' });
  assert.deepEqual(createBody({ username: ' zz-new ', password: 'p', confirm: 'p', role: 'analyst' }), { username: 'zz-new', password: 'p', role: 'analyst' });
});

test('wiring: two operations, confirmation before each, password cleared, nothing logged', () => {
  const src = readFileSync(new URL('../src/components/UsersSettings.jsx', import.meta.url), 'utf8');
  assert.equal((src.match(/apiFetch\('\/api\/enterprise\/users', \{ method: 'POST', body: JSON\.stringify\(body\) \}\)/g) || []).length, 1);
  assert.match(src, /<ConfirmDialog title=\{`Create account/); assert.match(src, /<ConfirmDialog title=\{`Change \$\{edit\.user\.username\}/);
  assert.match(src, /onClick=\{askCreate\}/); assert.match(src, /onClick=\{askRole\}/);
  assert.match(src, /autoComplete="new-password"/);
  assert.match(src, /if \(what === 'create'\) clearSecrets\(\);/);
  assert.doesNotMatch(src, /console\.|>\{form\.password\}|\$\{form\.password\}/, 'no logging and the password is never rendered');
  const admin = readFileSync(new URL('../src/pages/AdminConsolePage.jsx', import.meta.url), 'utf8');
  assert.match(admin, /function UsersSection\(\{ ctx \}\) \{\n  return <UsersSettings ctx=\{ctx\} \/>;/);
  assert.doesNotMatch(admin, /const ROLE_PERMS|const PERMS = /, 'no second copy of the matrix');
});
