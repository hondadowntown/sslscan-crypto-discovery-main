import React, { useEffect, useRef, useState } from 'react';
import { formatEvidenceUtc, sevBadge } from '../utils/uiHelpers.js';
import { ACTIONS, STATES, reopensFinding } from '../utils/riskRegisterView.js';

// Confirmation for a risk treatment change (Quantum Risk Register, Migration Roadmap). The change
// itself goes through App.updateTreatment -> POST /api/risk/treatment, which the server authorises
// (write:assessments) and audits. Row: a riskRegisterView.riskRows() row.
const fmt = (v) => formatEvidenceUtc(v) || v || '—';

export function StatePill({ r }) {
  const tone = r.state_key;
  return (
    <span className="rrx-state-cell">
      <span className={`rrx-state rrx-state-${tone}`}>{tone === 'other' ? r.state : STATES[tone].label}</span>
      {r.still_seen && <span className="rrx-flag">Still seen in latest scan</span>}
      {r.updated_by && <small className="cbx-hint">by {r.updated_by}{r.updated_at ? `, ${fmt(r.updated_at)}` : ''}</small>}
    </span>
  );
}

// Modal behaviour shared by the confirmation dialogs: focus the heading on open, keep Tab inside,
// Escape cancels unless a request is in flight. busyRef / cancelRef are refs kept current by the caller.
export function useModalFocus(ref, busyRef, cancelRef) {
  useEffect(() => {
    const node = ref.current;
    node?.querySelector('h2')?.focus();
    const onKey = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); if (!busyRef.current) cancelRef.current(); return; }
      if (e.key !== 'Tab' || !node) return;
      const f = [...node.querySelectorAll('button:not([disabled]), textarea:not([disabled]), [href]')];
      if (!f.length) return;
      const first = f[0]; const last = f[f.length - 1];
      if (e.shiftKey && (document.activeElement === first || !node.contains(document.activeElement))) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (document.activeElement === last || !node.contains(document.activeElement))) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);
}

export default function TreatmentDialog({ row, actionKey, onCancel, onConfirm, note = null }) {
  const action = ACTIONS[actionKey];
  const [notes, setNotes] = useState(row.notes || '');
  const [reason, setReason] = useState('');
  const needReason = reopensFinding(row, action.to);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const ref = useRef(null);
  const busyRef = useRef(false);
  busyRef.current = busy;
  const cancelRef = useRef(onCancel);
  cancelRef.current = onCancel;

  useModalFocus(ref, busyRef, cancelRef);

  const submit = async () => {
    if (needReason && !reason.trim()) { setError(`Give a reason: this finding is ${row.state}, and reopening it changes a recorded decision.`); return; }
    if (busyRef.current) return;
    busyRef.current = true; // before the re-render: a second click in the same tick must not send again
    setBusy(true); setError('');
    const changes = { ...(notes !== (row.notes || '') ? { notes } : {}), ...(needReason ? { reason: reason.trim() } : {}) };
    const res = await onConfirm(changes);
    if (!res?.ok) { setBusy(false); setError(res?.error || 'The change was not saved.'); }
  };

  return (
    <div className="six-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onCancel(); }}>
      <div ref={ref} className="rrx-dialog" role="dialog" aria-modal="true" aria-labelledby="rrx-dlg-title" aria-describedby="rrx-dlg-desc" aria-busy={busy}>
        <h2 id="rrx-dlg-title" tabIndex={-1}>{action.verb}?</h2>
        <p id="rrx-dlg-desc" className="cbx-hint">
          {row.title} on <strong>{row.asset_id}</strong>
        </p>
        <dl className="rrx-dlg-dl">
          <div><dt>Severity</dt><dd><span className={sevBadge(row.severity)}>{row.severity}</span></dd></div>
          <div><dt>State</dt><dd><strong>{row.state_key === 'other' ? row.state : STATES[row.state_key].label}</strong> → <strong>{action.to}</strong></dd></div>
          <div><dt>Latest scan</dt><dd>{row.observed}{row.last_seen ? ` (last seen ${fmt(row.last_seen)})` : ''}</dd></div>
          <div><dt>Kept as they are</dt><dd>Owner: {row.owner || 'not assigned'} · Target date: {row.target_date || 'not set'}</dd></div>
        </dl>
        {note && <p className="rrx-info" role="note">{note}</p>}
        {action.to === 'Resolved' && row.seen === true && (
          <p className="rrx-warn" role="note">The latest scan still finds this. Resolving does not change the scan evidence: if the next scan finds it again, it stays Resolved and is flagged “Still seen in latest scan”.</p>
        )}
        {needReason && (
          <label className="ent-field rrx-notes rrx-reason">
            <span>Reason for reopening (required)</span>
            <textarea rows={2} value={reason} onChange={(e) => setReason(e.target.value)} disabled={busy} maxLength={500} required aria-required="true" />
            <small className="cbx-hint">Kept in the audit log with the previous state, owner, target date and notes.</small>
          </label>
        )}
        <label className="ent-field rrx-notes">
          <span>Notes {row.notes ? '(edit to replace the current note)' : '(optional)'}</span>
          <textarea rows={3} value={notes} onChange={(e) => setNotes(e.target.value)} disabled={busy} maxLength={2000} />
        </label>
        <p className="cbx-hint">The server checks that your role may change assessments (write:assessments) and records the change, with your user name, in the audit log.</p>
        {error && <p className="rrx-error" role="alert">Not saved: {error}</p>}
        <div className="rrx-dlg-actions">
          <button type="button" className="esx-btn-ghost" onClick={onCancel} disabled={busy}>Cancel</button>
          <button type="button" className="esx-btn-primary" onClick={submit} disabled={busy}>{busy ? 'Saving…' : action.verb}</button>
        </div>
      </div>
    </div>
  );
}

// State and focus handling around the dialog. After a confirmed change, focus returns to the row's
// first action ([data-risk-actions="<id>"]); if the row no longer matches the page's filters, to the
// status message, which says so. Cancel returns focus to the button that opened the dialog.
export function useTreatmentFlow({ updateTreatment, rows }) {
  const [pending, setPending] = useState(null); // { row, actionKey, opener }
  const [status, setStatus] = useState('');
  const [focusId, setFocusId] = useState(null);
  const statusRef = useRef(null);

  useEffect(() => {
    if (!focusId) return undefined;
    const t = setTimeout(() => {
      const btn = document.querySelector(`[data-risk-actions="${CSS.escape(focusId)}"] button`);
      if (btn) btn.focus();
      else {
        setStatus((s) => `${s} It no longer matches the current filters.`);
        statusRef.current?.focus();
      }
      setFocusId(null);
    }, 0);
    return () => clearTimeout(t);
  }, [focusId, rows]);

  const open = (row, actionKey, opener) => setPending({ row, actionKey, opener });
  const confirm = async (changes) => {
    const { row, actionKey } = pending;
    const res = await updateTreatment(row.id, ACTIONS[actionKey].to, changes);
    if (res?.ok) {
      setPending(null);
      setStatus(`${row.title} on ${row.asset_id}: moved to ${ACTIONS[actionKey].to}.`);
      setFocusId(row.id);
    }
    return res;
  };
  const cancel = () => {
    const opener = pending?.opener;
    setPending(null);
    setTimeout(() => { if (opener?.isConnected) opener.focus(); }, 0);
  };
  return { pending, open, confirm, cancel, status, statusRef };
}
