// PAGE-028 Groups & Owners. Owners are free text kept in organizations.settings_json.owners, keyed by
// saved-scope id: { team, business_owner, technical_owner, email }. They are saved with the existing
// PUT /api/enterprise/organizations/:id (admin), which writes the whole settings object in one UPDATE.
// Nothing else in Zeno reads these values yet.

export const FIELDS = [
  { key: 'team', label: 'Team / group', placeholder: 'e.g. Infrastructure' },
  { key: 'business_owner', label: 'Business owner', placeholder: 'Name' },
  { key: 'technical_owner', label: 'Technical owner', placeholder: 'Name' },
  { key: 'email', label: 'Contact email', placeholder: 'team@example.com', type: 'email' },
];
export const MAX_LEN = 200;
const KEYS = FIELDS.map((f) => f.key);
const val = (o, k) => String(o?.[k] ?? '');

export const ownersOf = (org) => {
  const o = org?.settings?.owners;
  return o && typeof o === 'object' && !Array.isArray(o) ? o : {};
};

export const OWNER_STATE = {
  none: { label: 'No owner', tone: 'fail', note: 'No team, owner or contact recorded.' },
  partial: { label: 'Partly assigned', tone: 'part', note: 'Some fields are empty.' },
  complete: { label: 'Assigned', tone: 'pass', note: 'Team, both owners and a contact are recorded.' },
};
export function ownerState(o) {
  const n = KEYS.filter((k) => val(o, k).trim()).length;
  return n === 0 ? 'none' : n === KEYS.length ? 'complete' : 'partial';
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
export function fieldError(key, value) {
  const v = String(value ?? '');
  if (v.length > MAX_LEN) return `Use at most ${MAX_LEN} characters (now ${v.length}).`;
  if (key === 'email' && v.trim() && !EMAIL_RE.test(v.trim())) return 'Enter an email address such as team@example.com, or leave it empty.';
  if (v && v.trim() !== v) return 'Remove the spaces at the start or end.';
  return '';
}

// One row per saved scope, with the saved values, the edited values and what differs.
export function ownerRows(scopes = [], saved = {}, draft = {}) {
  return (scopes || []).map((s) => {
    const was = saved[s.id] || {};
    const now = { ...was, ...(draft[s.id] || {}) };
    const changed = KEYS.filter((k) => val(was, k) !== val(now, k));
    const errors = Object.fromEntries(KEYS.map((k) => [k, changed.includes(k) ? fieldError(k, now[k]) : '']).filter(([, e]) => e));
    return {
      id: s.id, name: s.application_name || s.id, environment: s.environment || '', created_by: s.created_by || '',
      saved: was, value: now, changed, errors, state: ownerState(was), nextState: ownerState(now),
    };
  });
}

export function changeList(rows) {
  return rows.flatMap((r) => r.changed.map((k) => ({ id: r.id, name: r.name, key: k, label: FIELDS.find((f) => f.key === k).label, from: val(r.saved, k) || 'empty', to: val(r.value, k) || 'empty' })));
}

// Teams counted from the saved values; a team typed but not saved is marked.
export function teamCounts(rows) {
  const m = new Map();
  for (const r of rows) {
    const t = val(r.value, 'team').trim();
    if (!t) continue;
    const e = m.get(t) || { team: t, count: 0, saved: false };
    e.count++; if (val(r.saved, 'team').trim() === t) e.saved = true;
    m.set(t, e);
  }
  return [...m.values()].sort((a, b) => a.team.localeCompare(b.team));
}
export function filterRows(rows, team) {
  if (!team) return rows;
  if (team === '__none') return rows.filter((r) => !val(r.value, 'team').trim());
  return rows.filter((r) => val(r.value, 'team').trim() === team);
}

export function summaryOf(rows) {
  const n = (k) => rows.filter((r) => r.state === k).length;
  return { total: rows.length, none: n('none'), partial: n('partial'), complete: n('complete') };
}

// Merge only the changed fields onto the owners now on the server, and keep every other setting
// and every owner entry (including entries of scopes that are not loaded or no longer exist).
export function mergedSettings(serverSettings, rows) {
  const settings = serverSettings && typeof serverSettings === 'object' ? serverSettings : {};
  const owners = { ...(settings.owners && typeof settings.owners === 'object' ? settings.owners : {}) };
  for (const r of rows) {
    if (!r.changed.length) continue;
    const next = { ...(owners[r.id] || {}) };
    for (const k of r.changed) {
      const v = val(r.value, k).trim();
      if (v) next[k] = v; else delete next[k];
    }
    owners[r.id] = next;
  }
  return { ...settings, owners };
}

// Fields someone else changed on the server since this page loaded them.
export function conflicts(rows, serverOwners = {}) {
  const out = [];
  for (const r of rows) for (const k of r.changed) {
    if (val(serverOwners[r.id], k) !== val(r.saved, k)) out.push(`${r.name}: ${FIELDS.find((f) => f.key === k).label}`);
  }
  return out;
}

export const orphanCount = (saved, scopes) => Object.keys(saved || {}).filter((id) => !(scopes || []).some((s) => s.id === id)).length;
