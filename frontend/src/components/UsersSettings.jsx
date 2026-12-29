import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import PasswordStrength from './PasswordStrength.jsx';
import { apiFetch } from '../api.js';
import ConfirmDialog from './ConfirmDialog.jsx';
import EnterpriseDataTable from './EnterpriseDataTable.jsx';
import { formatEvidenceUtc } from '../utils/uiHelpers.js';
import { fmtDate } from '../utils/scopeView.js';
import { saveCue } from '../utils/orgView.js';
import {
  ENFORCEMENT, PASSWORD, PERMS, ROLES, can, changeNotes, createBody, enforcementOf, permDiff, roleBody, roleName, userRows, validateCreate,
} from '../utils/usersView.js';

// PAGE-027 Users & Permissions. Two separate operations, both POST /api/enterprise/users as before:
// "Create account" (username, password, role) and "Change role" (username from the list, role, no
// password). The server has no password reset, disable or delete; the page says so instead of
// offering them. Every save asks first and lists the permissions gained and lost.

const EMPTY = { username: '', password: '', confirm: '', role: '' };
const fmt = (v) => formatEvidenceUtc(v) || 'Never';

function Pill({ tone, children }) {
  return <span className={`vpx-status vpx-status-${tone}`}>{children}</span>;
}

function useUsers() {
  const [s, setS] = useState({ data: null, loading: true, error: '' });
  const load = useCallback(async () => {
    setS((x) => ({ ...x, loading: true, error: '' }));
    try { setS({ data: await apiFetch('/api/enterprise/users'), loading: false, error: '' }); }
    catch (err) { setS({ data: null, loading: false, error: err.message }); }
  }, []);
  useEffect(() => { load(); }, [load]);
  return { ...s, reload: load };
}

function Diff({ from, to }) {
  const d = permDiff(from, to);
  if (!d.gained.length && !d.lost.length) return <p className="cbx-hint">No permission changes.</p>;
  const row = (p) => <li key={p.key}>{p.label} <small className="cbx-hint">({ENFORCEMENT[p.enforcement].label.toLowerCase()})</small></li>;
  return (
    <div className="usx-diff">
      {d.gained.length > 0 && <div><strong>Gains</strong><ul>{d.gained.map(row)}</ul></div>}
      {d.lost.length > 0 && <div><strong>Loses</strong><ul>{d.lost.map(row)}</ul></div>}
    </div>
  );
}

export default function UsersSettings({ ctx }) {
  const users = useUsers();
  const rows = useMemo(() => userRows(users.data), [users.data]);
  const cue = saveCue(ctx.sessionRole);
  const blocked = cue.allowed === false;
  const [mode, setMode] = useState('create'); // create | role
  const [form, setForm] = useState(EMPTY);
  const [show, setShow] = useState(false);
  const [touched, setTouched] = useState(false);
  const [edit, setEdit] = useState(null); // { user, role }
  const [confirm, setConfirm] = useState(null); // 'create' | 'role'
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const panelRef = useRef(null);
  const v = validateCreate(form, rows);
  const err = (k) => (touched || (k !== 'role' && form[k])) ? v.errors[k] : '';
  const counts = useMemo(() => Object.fromEntries(ROLES.map((r) => [r.id, rows.filter((u) => u.role_key === r.id).length])), [rows]);
  const unknown = rows.filter((u) => !u.known_role);

  const clearSecrets = () => setForm((f) => ({ ...f, password: '', confirm: '' }));
  useEffect(() => () => setForm(EMPTY), []);

  const startRole = (u) => {
    setMode('role'); setResult(null); setEdit({ user: u, role: u.known_role ? u.role_key : '' }); clearSecrets();
    setTimeout(() => panelRef.current?.focus(), 0);
  };
  const toCreate = () => { setMode('create'); setEdit(null); setResult(null); };

  const askCreate = () => { setTouched(true); if (v.valid && !blocked) setConfirm('create'); };
  const askRole = () => { if (edit?.role && edit.role !== edit.user.role_key && !blocked) setConfirm('role'); };

  const doSave = async () => {
    const what = confirm;
    setConfirm(null); setBusy(true); setResult(null);
    const body = what === 'create' ? createBody(form) : roleBody(edit.user.username, edit.role);
    const who = body.username;
    try {
      const resp = await apiFetch('/api/enterprise/users', { method: 'POST', body: JSON.stringify(body) });
      const ended = Number(resp?.sessions_ended);
      const after = Number.isFinite(ended) ? `${ended} open session${ended === 1 ? ' was' : 's were'} ended, so it applies at once.` : 'It applies at their next sign-in.';
      const text = what === 'create' ? `Account ${who} created as ${roleName(body.role)} ${formatEvidenceUtc(new Date().toISOString())}.` : `${who} changed to ${roleName(body.role)} ${formatEvidenceUtc(new Date().toISOString())}. ${after}`;
      setResult({ ok: true, text });
      ctx.setMessage?.({ type: 'ok', text });
      if (what === 'create') { setForm(EMPTY); setTouched(false); setShow(false); } else { setEdit(null); setMode('create'); }
      await users.reload();
    } catch (e) {
      setResult({ ok: false, text: `Not saved: ${e.message}` });
    } finally {
      if (what === 'create') clearSecrets();
      setBusy(false);
    }
  };

  const columns = [
    { key: 'username', label: 'User', sticky: true, render: (u) => <span className="vpx-cell"><strong>{u.username}</strong><small className="cbx-hint">Added {fmtDate(u.created_at)}</small></span> },
    { key: 'role_label', label: 'Role', render: (u) => (u.known_role ? <span className="esx-chip">{u.role_label}</span> : <Pill tone="fail">{u.role_label}</Pill>) },
    { key: 'active', label: 'Status', sortValue: (u) => (u.active ? 1 : 0), exportValue: (u) => (u.active ? 'Active' : 'Disabled'), render: (u) => (u.active ? <Pill tone="pass">Active</Pill> : <Pill tone="none">Disabled</Pill>) },
    { key: 'last_login_at', label: 'Last sign-in', sortValue: (u) => u.last_login_at || '', exportValue: (u) => u.last_login_at || '', render: (u) => fmt(u.last_login_at) },
    { key: 'act', label: 'Role change', sortable: false, render: (u) => (
      <button type="button" className="esx-btn-ghost rrx-act" disabled={blocked} onClick={() => startRole(u)} aria-label={`Change role of ${u.username}`}>Change role…</button>
    ) },
  ];

  const roleMode = mode === 'role' && Boolean(edit);
  const editNotes = edit ? changeNotes({ user: edit.user, toRole: edit.role, users: rows, me: ctx.username }) : [];
  const listState = users.loading && !users.data ? 'loading' : users.error ? 'error' : 'ok';

  return (
    <div className="esx-define ogx-page usx-page rrx-page vpx-page">
      <p className={`ogx-cue usx-cue${blocked ? ' ogx-cue-no' : ''}`} role="note">{cue.text} Each save writes an audit log entry. The server offers create account and change role only: it has no password reset, disable or delete.</p>
      <div className="usx-grid">
        <div className="esx-col">
          <section className="esx-card" aria-labelledby="usx-list-title">
            <div className="esx-head"><h3 id="usx-list-title">Users</h3>{listState === 'ok' && <span className="esx-pill">{rows.length}</span>}</div>
            {unknown.length > 0 && <p className="rrx-info adx-pad" role="note">{unknown.length} user{unknown.length === 1 ? ' has' : 's have'} a role the server does not know, so the server grants {unknown.length === 1 ? 'it' : 'them'} no permissions.</p>}
            <EnterpriseDataTable
              tableId="users-v2"
              title="Accounts"
              rows={rows}
              columns={columns}
              searchable={false}
              loading={listState === 'loading'}
              error={listState === 'error' ? `Users could not be loaded: ${users.error}` : ''}
              emptyTitle="No user accounts"
              emptyDescription="Create the first account below. Until then only the server's ADMIN_TOKEN can sign in."
              exportFilename="zeno-users.csv"
            />
            {listState === 'error' && <div className="adx-pad"><button type="button" className="esx-btn-ghost" onClick={users.reload}>Try again</button></div>}
          </section>

          <section className="esx-card" aria-labelledby="usx-op-title" ref={panelRef} tabIndex={-1}>
            <div className="esx-head"><h3 id="usx-op-title">{roleMode ? `Change role of ${edit.user.username}` : 'Create account'}</h3>
              {roleMode && <button type="button" className="esx-btn-ghost" onClick={toCreate}>Back to create account</button>}
            </div>
            {!roleMode ? (
              <div className="esx-body">
                <p className="cbx-hint">Creates a new account. An existing username is refused here; use Change role in the list.</p>
                <div className="esx-field ogx-field">
                  <label htmlFor="usx-name">Username</label>
                  <input id="usx-name" type="text" autoComplete="off" spellCheck={false} value={form.username} aria-invalid={Boolean(err('username'))} aria-describedby={err('username') ? 'usx-name-err' : undefined} onChange={(e) => setForm({ ...form, username: e.target.value })} />
                  {err('username') && <small className="rrx-error" id="usx-name-err" role="alert">{err('username')}</small>}
                </div>
                <div className="esx-field ogx-field">
                  <label htmlFor="usx-pass">Password</label>
                  <div className="usx-pass">
                    <input id="usx-pass" type={show ? 'text' : 'password'} autoComplete="new-password" spellCheck={false} value={form.password} aria-invalid={Boolean(err('password'))} aria-describedby={`usx-pass-hint${err('password') ? ' usx-pass-err' : ''}`} onChange={(e) => setForm({ ...form, password: e.target.value })} />
                    <button type="button" className="esx-btn-ghost" aria-pressed={show} aria-controls="usx-pass usx-pass2" onClick={() => setShow((s) => !s)}>{show ? 'Hide' : 'Show'}</button>
                  </div>
                  <small className="cbx-hint" id="usx-pass-hint">At least {PASSWORD.min} characters with an uppercase and a lowercase letter, a number and a symbol. It is sent once to the server, stored only as a hash, and cleared from this page after saving.</small>
                  <PasswordStrength password={form.password} username={form.username} id="usx-pass-strength" />
                  {err('password') && <small className="rrx-error" id="usx-pass-err" role="alert">{err('password')}</small>}
                </div>
                <div className="esx-field ogx-field">
                  <label htmlFor="usx-pass2">Repeat password</label>
                  <input id="usx-pass2" type={show ? 'text' : 'password'} autoComplete="new-password" spellCheck={false} value={form.confirm} aria-invalid={Boolean(err('confirm'))} aria-describedby={err('confirm') ? 'usx-pass2-err' : undefined} onChange={(e) => setForm({ ...form, confirm: e.target.value })} />
                  {err('confirm') && <small className="rrx-error" id="usx-pass2-err" role="alert">{err('confirm')}</small>}
                </div>
                <div className="esx-field ogx-field">
                  <label htmlFor="usx-role">Role</label>
                  <select id="usx-role" value={form.role} aria-invalid={Boolean(err('role'))} aria-describedby={err('role') ? 'usx-role-err' : undefined} onChange={(e) => setForm({ ...form, role: e.target.value })}>
                    <option value="">Choose a role</option>
                    {ROLES.map((r) => <option key={r.id} value={r.id}>{r.name}: {r.about}</option>)}
                  </select>
                  {err('role') && <small className="rrx-error" id="usx-role-err" role="alert">{err('role')}</small>}
                </div>
              </div>
            ) : (
              <div className="esx-body">
                <dl className="ogx-saved" aria-label="Current account">
                  <div><dt>User</dt><dd>{edit.user.username}</dd></div>
                  <div><dt>Current role</dt><dd>{edit.user.role_label}</dd></div>
                  <div><dt>Status</dt><dd>{edit.user.active ? 'Active' : 'Disabled'}</dd></div>
                </dl>
                <div className="esx-field ogx-field">
                  <label htmlFor="usx-newrole">New role</label>
                  <select id="usx-newrole" value={edit.role} onChange={(e) => setEdit({ ...edit, role: e.target.value })}>
                    <option value="">Choose a role</option>
                    {ROLES.map((r) => <option key={r.id} value={r.id}>{r.name}{r.id === edit.user.role_key ? ' (current)' : ''}</option>)}
                  </select>
                </div>
                <p className="cbx-hint">The password is not changed. Zeno has no password reset; to give someone a new password, an administrator must change it on the server.</p>
                {edit.role && edit.role !== edit.user.role_key && <Diff from={edit.user.role_key} to={edit.role} />}
                {editNotes.length > 0 && <ul className="usx-notes">{editNotes.map((n) => <li key={n}>{n}</li>)}</ul>}
              </div>
            )}
            <div className="esx-foot adx-foot ogx-foot">
              {result && <span className={result.ok ? 'cbx-hint' : 'rrx-error'} role={result.ok ? 'status' : 'alert'}>{result.text}</span>}
              {!roleMode
                ? <button type="button" className="esx-btn-primary" aria-haspopup="dialog" disabled={busy || blocked} onClick={askCreate}>{busy ? 'Saving…' : 'Review and create…'}</button>
                : <button type="button" className="esx-btn-primary" aria-haspopup="dialog" disabled={busy || blocked || !edit.role || edit.role === edit.user.role_key} onClick={askRole}>{busy ? 'Saving…' : 'Review role change…'}</button>}
            </div>
          </section>
        </div>

        <section className="esx-card" aria-labelledby="usx-mx-title">
          <div className="esx-head"><h3 id="usx-mx-title">What each role can do</h3><span className="cbx-hint">From the server's role list</span></div>
          <p className="cbx-hint adx-pad">A tick means the role has the permission. The last column says whether the server checks it: only {PERMS.filter(([k]) => enforcementOf(k) === 'enforced').length} of {PERMS.length} are checked on a route; the others are listed but any signed-in user can do those actions.</p>
          <div className="arx-table adx-table adx-matrix usx-matrix" tabIndex={0} role="region" aria-label="Role permissions table">
            <table>
              <caption className="arx-sr">Permissions by role, with how the server enforces each</caption>
              <thead>
                <tr><th scope="col">Permission</th>{ROLES.map((r) => <th scope="col" key={r.id}>{r.name}<small>{listState === 'ok' ? `${counts[r.id]} user${counts[r.id] === 1 ? '' : 's'}` : ''}</small></th>)}<th scope="col">Server check</th></tr>
              </thead>
              <tbody>
                {PERMS.map(([k, label]) => (
                  <tr key={k}>
                    <th scope="row">{label}<small className="cbx-hint"><code>{k}</code></small></th>
                    {ROLES.map((r) => <td key={r.id}>{can(r.id, k) ? <span className="adx-yes" aria-label="Yes">✓</span> : <span className="adx-no" aria-label="No">—</span>}</td>)}
                    <td><Pill tone={ENFORCEMENT[enforcementOf(k)].tone}>{ENFORCEMENT[enforcementOf(k)].label}</Pill></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <ul className="adx-roles">{ROLES.map((r) => <li key={r.id}><strong>{r.name}</strong> {r.about}</li>)}</ul>
        </section>
      </div>

      {confirm === 'create' && (
        <ConfirmDialog title={`Create account ${form.username.trim()}?`} confirmLabel="Create account" onCancel={() => setConfirm(null)} onConfirm={doSave}>
          <dl className="rrx-dlg-dl">
            <div><dt>Username</dt><dd>{form.username.trim()}</dd></div>
            <div><dt>Role</dt><dd>{roleName(form.role)}</dd></div>
            <div><dt>Password</dt><dd>Set ({form.password.length} characters, not shown)</dd></div>
          </dl>
          <Diff from="" to={form.role} />
          <p className="rrx-info" role="note">The account can sign in right away. Zeno cannot disable or delete it later from this page.</p>
        </ConfirmDialog>
      )}
      {confirm === 'role' && edit && (
        <ConfirmDialog title={`Change ${edit.user.username} from ${edit.user.role_label} to ${roleName(edit.role)}?`} confirmLabel="Change role" onCancel={() => setConfirm(null)} onConfirm={doSave}>
          <Diff from={edit.user.role_key} to={edit.role} />
          <ul className="usx-notes">{editNotes.map((n) => <li key={n}>{n}</li>)}<li>The password is not changed.</li></ul>
        </ConfirmDialog>
      )}
    </div>
  );
}
