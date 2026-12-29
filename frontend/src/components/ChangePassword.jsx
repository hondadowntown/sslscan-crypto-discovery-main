import React, { useRef, useState } from 'react';
import { apiFetch } from '../api.js';
import PasswordStrength from './PasswordStrength.jsx';
import { passwordError } from '../utils/passwordPolicy.js';

// Prompt 25: the signed-in user changes their own password (POST /api/auth/change-password).
// The server checks the current password and the policy; fields are cleared after every attempt that
// reaches the server. Passwords are never logged or rendered.
const EMPTY = { current: '', next: '', confirm: '' };

export function changeErrors(f, username = '') {
  const e = {};
  if (!f.current) e.current = 'Enter your current password.';
  const weak = passwordError(f.next, username);
  if (weak) e.next = weak;
  else if (f.next === f.current) e.next = 'Choose a new password that differs from the current one.';
  if (f.next && f.confirm !== f.next) e.confirm = 'The two new passwords do not match.';
  return e;
}

export default function ChangePassword({ username = '', setMessage }) {
  const [f, setF] = useState(EMPTY);
  const [show, setShow] = useState(false);
  const [tried, setTried] = useState(false);
  const [busy, setBusy] = useState(false);
  const [status, setStatus] = useState({ type: '', text: '' });
  const busyRef = useRef(false);
  const errs = changeErrors(f, username);
  const err = (k) => (tried ? errs[k] : '');

  const submit = async (e) => {
    e.preventDefault();
    setTried(true);
    if (Object.keys(errs).length || busyRef.current) return;
    busyRef.current = true; setBusy(true); setStatus({ type: '', text: '' });
    try {
      const r = await apiFetch('/api/auth/change-password', { method: 'POST', body: JSON.stringify({ current_password: f.current, new_password: f.next }) });
      const n = Number(r?.sessions_ended || 0);
      const text = `Password changed.${n ? ` ${n} other ${n === 1 ? 'session was' : 'sessions were'} signed out.` : ''}`;
      setStatus({ type: 'ok', text });
      setMessage?.({ type: 'ok', text });
      setF(EMPTY); setTried(false);
    } catch (ex) {
      setStatus({ type: 'error', text: ex.message || 'The password could not be changed.' });
      setF((x) => ({ ...x, current: '' }));
    } finally {
      busyRef.current = false; setBusy(false);
    }
  };

  const field = (k, id, label, auto, extra = null) => (
    <label className="wide cpw-field" htmlFor={id}>
      {label}
      <input id={id} type={show ? 'text' : 'password'} autoComplete={auto} spellCheck={false} maxLength={256} value={f[k]}
        aria-invalid={Boolean(err(k))} aria-describedby={err(k) ? `${id}-err` : undefined}
        onChange={(e) => setF({ ...f, [k]: e.target.value })} />
      {extra}
      {err(k) && <small className="cpw-err" id={`${id}-err`} role="alert">{err(k)}</small>}
    </label>
  );

  return (
    <section className="cpw" aria-labelledby="cpw-title">
      <h3 id="cpw-title">Change password</h3>
      
      <form className="form" onSubmit={submit} noValidate>
        {field('current', 'cpw-current', 'Current password', 'current-password')}
        {field('next', 'cpw-new', 'New password', 'new-password', <PasswordStrength password={f.next} username={username} id="cpw-strength" />)}
        {field('confirm', 'cpw-confirm', 'Repeat new password', 'new-password')}
        <div className="inline wide">
          <button type="submit" className="primary" disabled={busy}>{busy ? 'Changing…' : 'Change password'}</button>
          <button type="button" aria-pressed={show} onClick={() => setShow((v) => !v)}>{show ? 'Hide passwords' : 'Show passwords'}</button>
        </div>
        <p className={status.type ? `cpw-status cpw-${status.type} wide` : 'arx-sr'} role="status">{status.text}</p>
      </form>
    </section>
  );
}
