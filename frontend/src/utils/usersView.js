// PAGE-027 Users & Permissions. The role matrix is the server's (backend/src/services/securityGuard.js
// ROLE_PERMISSIONS); ENFORCED lists the permissions some route actually checks with requirePermission.
// tests/usersView.test.mjs reads both backend files, so this file fails the tests if they drift.
//
// The API offers two operations only: GET /api/enterprise/users and POST /api/enterprise/users, which
// creates a user, or for an existing username changes the role and re-enables the account (the
// password is ignored). There is no password reset, disable or delete.

export const ROLES = [
  { id: 'admin', name: 'Admin', about: 'Everything, including users, scanners and settings.' },
  { id: 'architect', name: 'Architect', about: 'Scopes, scans, CBOM import, compliance and migration plans.' },
  { id: 'analyst', name: 'Analyst', about: 'Scopes, scans, CBOM import, warnings and migration tasks.' },
  { id: 'auditor', name: 'Auditor', about: 'Reading, plus audit logs and report export.' },
  { id: 'executive', name: 'Executive', about: 'Reading, plus report export.' },
];
export const ROLE_IDS = ROLES.map((r) => r.id);

export const ROLE_PERMS = {
  admin: ['*'],
  architect: ['read:all', 'write:assessments', 'write:scans', 'write:assets_verify', 'write:cbom_ingest', 'write:hndl', 'write:agility_vendor', 'write:compliance_validate', 'write:migration_tasks', 'write:warnings', 'export:reports'],
  analyst: ['read:all', 'write:assessments', 'write:scans', 'write:assets_verify', 'write:cbom_ingest', 'write:warnings', 'write:migration_tasks', 'export:reports'],
  auditor: ['read:all', 'read:audit', 'export:reports'],
  executive: ['read:all', 'export:reports'],
};

export const PERMS = [
  ['read:all', 'View dashboards, inventory and risks'],
  ['write:assessments', 'Create and edit scopes'],
  ['write:scans', 'Start and stop scans'],
  ['write:assets_verify', 'Verify assets'],
  ['write:cbom_ingest', 'Import CBOM files'],
  ['write:hndl', 'Edit data lifetime (HNDL)'],
  ['write:agility_vendor', 'Edit vendor crypto-agility data'],
  ['write:compliance_validate', 'Turn compliance frameworks on/off'],
  ['write:migration_tasks', 'Update migration tasks'],
  ['write:warnings', 'Triage scan warnings'],
  ['read:audit', 'Read audit logs'],
  ['export:reports', 'Export reports'],
  ['admin', 'Users, scanners and settings'],
];

// Permissions at least one API route checks (requirePermission). Every other request only needs a
// signed-in session, whatever the role.
export const ENFORCED = ['admin', 'write:assessments', 'write:assets_verify', 'write:cbom_ingest', 'write:compliance_validate', 'write:scans'];
export const ENFORCEMENT = {
  enforced: { label: 'Checked by the server', tone: 'pass' },
  login: { label: 'Any signed-in user', tone: 'part' },
  listed: { label: 'Listed, not checked by any route', tone: 'fail' },
};
export const enforcementOf = (perm) => (ENFORCED.includes(perm) ? 'enforced' : perm === 'read:all' ? 'login' : 'listed');

export const can = (role, perm) => {
  const p = ROLE_PERMS[String(role || '').toLowerCase()] || [];
  return p.includes('*') || p.includes(perm);
};
export const roleName = (id) => ROLES.find((r) => r.id === String(id || '').toLowerCase())?.name || null;

export function userRows(users) {
  return (Array.isArray(users) ? users : []).map((u) => {
    const role = String(u.role || '').toLowerCase();
    return {
      ...u,
      role_key: role,
      role_label: roleName(role) || `${u.role || 'none'} (not a known role: no permissions)`,
      known_role: Boolean(roleName(role)),
      active: Boolean(Number(u.is_active)),
    };
  });
}

export const USERNAME = { min: 3, max: 128 }; // users.username VARCHAR(128)
export const PASSWORD = { min: 8, max: 256 };

const sameName = (a, b) => String(a).trim().toLowerCase() === String(b).trim().toLowerCase(); // MySQL default collation ignores case

export function validateCreate(f, users = []) {
  const e = {};
  const name = String(f.username || '');
  const t = name.trim();
  if (!t) e.username = 'Enter a username.';
  else if (t.length < USERNAME.min) e.username = `Use at least ${USERNAME.min} characters.`;
  else if (t.length > USERNAME.max) e.username = `Use at most ${USERNAME.max} characters (now ${t.length}).`;
  else if (users.some((u) => sameName(u.username, t))) e.username = `${t} already exists. To change its role, use Change role in the list; this form only creates new accounts.`;
  const p = String(f.password || '');
  if (!p) e.password = 'Enter a password.';
  else if (p.length < PASSWORD.min) e.password = `Use at least ${PASSWORD.min} characters (now ${p.length}).`;
  else if (p.length > PASSWORD.max) e.password = `Use at most ${PASSWORD.max} characters.`;
  if (p && f.confirm !== p) e.confirm = 'The two passwords do not match.';
  if (!ROLE_IDS.includes(f.role)) e.role = 'Choose a role.';
  return { errors: e, valid: Object.keys(e).length === 0 };
}

export function permDiff(from, to) {
  const gained = PERMS.filter(([k]) => can(to, k) && !can(from, k)).map(([k, l]) => ({ key: k, label: l, enforcement: enforcementOf(k) }));
  const lost = PERMS.filter(([k]) => can(from, k) && !can(to, k)).map(([k, l]) => ({ key: k, label: l, enforcement: enforcementOf(k) }));
  return { gained, lost };
}

export function activeAdmins(users) {
  return userRows(users).filter((u) => u.active && u.role_key === 'admin');
}

// What happens when this role change is saved, from the server's code.
export function changeNotes({ user, toRole, users = [], me = '' }) {
  const notes = [];
  notes.push('Saving ends the user\'s open sessions, so the new role applies at once; they sign in again. The password is not changed.');
  if (user && !user.active) notes.push(`${user.username} is disabled now. Saving re-enables the account.`);
  if (me && user && sameName(me, user.username)) notes.push('This is your own account: saving signs you out, and you sign in again with the new role.');
  if (user?.role_key === 'admin' && toRole !== 'admin' && activeAdmins(users).length <= 1) {
    notes.push('This is the only active admin. The server refuses this change; give another user the admin role first.');
  }
  return notes;
}

// Request bodies. A role change never carries a password, so a password is never changed by it.
export const createBody = (f) => ({ username: String(f.username).trim(), password: f.password, role: f.role });
export const roleBody = (username, role) => ({ username, role });
