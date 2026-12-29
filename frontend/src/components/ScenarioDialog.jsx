import React, { useEffect, useMemo, useRef, useState } from 'react';
import { apiFetch } from '../api.js';
import { sevBadge } from '../utils/uiHelpers.js';
import { SCENARIO_RATINGS, SCENARIO_STATES, matrixRating, scenarioBody, scenarioFormError, DECIDED_SCENARIO_STATES, changesScenarioDecision } from '../utils/riskRegisterView.js';

// Create or edit a risk scenario (prompt 11). The scenario is a person's assessment: they write it,
// rate it and choose the findings that contribute to it. Saving goes to POST /api/risk/scenarios or
// PATCH /api/risk/scenarios/:id; the server checks write:assessments and records it in the audit log.
// Findings are only linked: their ids, state and treatment do not change.

const FOCUSABLE = 'button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [href]';
const SHOW_MAX = 150;

// draft: optional { title, description } to start a new scenario with (e.g. from a failed criterion).
// reassess: optional list of reasons; the dialog then opens as a reassessment of `scenario`.
export default function ScenarioDialog({ scenario = null, findings = [], preselected = [], draft = null, reassess = null, onCancel, onSaved }) {
  const editing = Boolean(scenario);
  const [form, setForm] = useState(() => (editing ? {
    title: scenario.title, description: scenario.description, rating: scenario.rating, state: scenario.state,
    likelihood: scenario.likelihood ?? '', impact: scenario.impact ?? '', owner: scenario.owner, finding_ids: [...scenario.finding_ids],
  } : { title: draft?.title || '', description: draft?.description || '', rating: '', state: 'Draft', likelihood: '', impact: '', owner: '', finding_ids: [...preselected] }));
  const [q, setQ] = useState('');
  const [reason, setReason] = useState('');
  const decided = editing && DECIDED_SCENARIO_STATES.includes(scenario.state);
  const needReason = editing && changesScenarioDecision(scenario, form);
  const matrix = matrixRating(form.likelihood, form.impact);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const ref = useRef(null);
  const busyRef = useRef(false);
  const cancelRef = useRef(onCancel);
  cancelRef.current = onCancel;

  useEffect(() => {
    const node = ref.current;
    node?.querySelector('h2')?.focus();
    const onKey = (e) => {
      if (e.key === 'Escape') { e.preventDefault(); if (!busyRef.current) cancelRef.current(); return; }
      if (e.key !== 'Tab' || !node) return;
      const f = [...node.querySelectorAll(FOCUSABLE)];
      if (!f.length) return;
      const first = f[0]; const last = f[f.length - 1];
      if (e.shiftKey && (document.activeElement === first || !node.contains(document.activeElement))) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (document.activeElement === last || !node.contains(document.activeElement))) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const set = (k, v) => setForm((x) => ({ ...x, [k]: v }));
  const picked = useMemo(() => new Set(form.finding_ids), [form.finding_ids]);
  const toggle = (id) => set('finding_ids', picked.has(id) ? form.finding_ids.filter((x) => x !== id) : [...form.finding_ids, id]);
  // Linked findings first, then the rest; the search narrows both.
  const list = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const hit = (f) => !needle || [f.id, f.title, f.asset_id, f.component, f.rule_id, f.severity].join(' ').toLowerCase().includes(needle);
    const rows = findings.filter(hit);
    return [...rows.filter((f) => picked.has(f.id)), ...rows.filter((f) => !picked.has(f.id))];
  }, [findings, q, picked]);
  const missing = form.finding_ids.filter((id) => !findings.some((f) => f.id === id));
  const formError = scenarioFormError(form);

  const submit = async (e) => {
    e?.preventDefault();
    if (busyRef.current) return;
    if (formError) { setError(formError); return; }
    if (needReason && !reason.trim()) { setError(`Give a reason: risk scenario ${scenario.id} is ${scenario.state}, and this changes its assessment.`); return; }
    busyRef.current = true;
    setBusy(true); setError('');
    try {
      const body = { ...scenarioBody(form), ...(editing && reason.trim() ? { reason: reason.trim() } : {}) };
      const res = editing
        ? await apiFetch(`/api/risk/scenarios/${encodeURIComponent(scenario.id)}`, { method: 'PATCH', body: JSON.stringify(body) })
        : await apiFetch('/api/risk/scenarios', { method: 'POST', body: JSON.stringify(body) });
      onSaved(res?.id || scenario?.id);
    } catch (err) {
      busyRef.current = false;
      setBusy(false);
      setError(/forbidden|\(403\)/i.test(err?.message || '') || err?.status === 403 ? 'Your role cannot change assessments. An admin, architect or analyst can.' : (err?.message || 'The scenario was not saved.'));
    }
  };

  return (
    <div className="six-backdrop" role="presentation" onMouseDown={(e) => { if (e.target === e.currentTarget && !busy) onCancel(); }}>
      <form ref={ref} className="rrx-dialog rsc-dialog" role="dialog" aria-modal="true" aria-labelledby="rsc-dlg-title" aria-describedby="rsc-dlg-desc" aria-busy={busy} onSubmit={submit} noValidate>
        <h2 id="rsc-dlg-title" tabIndex={-1}>{editing ? `${reassess ? 'Reassess' : 'Edit'} risk scenario ${scenario.id}` : 'New risk scenario'}</h2>
        <p id="rsc-dlg-desc" className="cbx-hint">Describe the business risk, rate it, and choose the findings that contribute to it. The findings are only linked: their state and treatment do not change.</p>
        {reassess && (
          <div className="rsc-reasons" role="note">
            <strong>Why reassess</strong>
            {reassess.length ? <ul>{reassess.map((r) => <li key={r}>{r}</li>)}</ul> : <p>No change recorded since the last assessment; confirm likelihood, impact, rating and decision.</p>}
          </div>
        )}
        <label className="ent-field">
          <span>Title</span>
          <input type="text" value={form.title} maxLength={255} onChange={(e) => set('title', e.target.value)} disabled={busy} required aria-required="true" />
        </label>
        <label className="ent-field">
          <span>Description (optional)</span>
          <textarea rows={3} value={form.description} maxLength={4000} onChange={(e) => set('description', e.target.value)} disabled={busy} />
        </label>
        <div className="rsc-grid">
          <label className="ent-field">
            <span>Rating</span>
            <select value={form.rating} onChange={(e) => set('rating', e.target.value)} disabled={busy} required aria-required="true">
              <option value="">Choose…</option>
              {SCENARIO_RATINGS.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </label>
          <label className="ent-field">
            <span>Likelihood</span>
            <select value={form.likelihood} onChange={(e) => set('likelihood', e.target.value)} disabled={busy}>
              <option value="">Not rated</option>
              {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
            </select>
          </label>
          <label className="ent-field">
            <span>Impact</span>
            <select value={form.impact} onChange={(e) => set('impact', e.target.value)} disabled={busy}>
              <option value="">Not rated</option>
              {[1, 2, 3, 4, 5].map((n) => <option key={n} value={n}>{n}</option>)}
            </select>
          </label>
          <label className="ent-field">
            <span>State</span>
            <select value={form.state} onChange={(e) => set('state', e.target.value)} disabled={busy}>
              {Object.keys(SCENARIO_STATES).map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
          </label>
        </div>
        <p className="cbx-hint rsc-matrix" aria-live="polite">{matrix ? `Reference matrix: likelihood ${form.likelihood} × impact ${form.impact} = ${matrix.score}, ${matrix.rating}.${form.rating && form.rating !== matrix.rating ? ` Your rating (${form.rating}) differs; that is allowed, the rating is yours.` : ''}` : 'Set likelihood and impact to see the reference matrix rating. The rating you choose is the one recorded.'}</p>
        <label className="ent-field">
          <span>Owner (optional)</span>
          <input type="text" value={form.owner} maxLength={128} onChange={(e) => set('owner', e.target.value)} disabled={busy} />
        </label>
        <fieldset className="rsc-findings" disabled={busy}>
          <legend>Contributing findings <span className="rsc-count">{form.finding_ids.length} selected</span></legend>
          <label className="ent-field ent-field-search">
            <span>Search findings</span>
            <input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Asset, rule, title, ID…" />
          </label>
          <ul className="rsc-list">
            {list.slice(0, SHOW_MAX).map((f) => (
              <li key={f.id}>
                <label>
                  <input type="checkbox" checked={picked.has(f.id)} onChange={() => toggle(f.id)} />
                  <span className={sevBadge(f.severity)}>{f.severity}</span>
                  <span className="rsc-f"><strong>{f.title}</strong><small>{f.asset_id} · <code>{f.rule_id}</code> · {f.id}</small></span>
                </label>
              </li>
            ))}
          </ul>
          <p className="cbx-hint">{list.length > SHOW_MAX ? `Showing ${SHOW_MAX} of ${list.length}; search to narrow the list.` : `${list.length} of ${findings.length} findings listed.`}</p>
          {missing.length > 0 && <p className="rrx-warn" role="note">{missing.length} linked {missing.length === 1 ? 'finding is' : 'findings are'} no longer in the register ({missing.join(', ')}). {missing.length === 1 ? 'It stays' : 'They stay'} linked; to unlink, <button type="button" className="rrx-link" onClick={() => set('finding_ids', form.finding_ids.filter((id) => !missing.includes(id)))}>remove {missing.length === 1 ? 'it' : 'them'}</button>.</p>}
        </fieldset>
        {decided && (
          <label className="ent-field rrx-reason">
            <span>Reason for the change {needReason ? '(required: this changes an assessed decision)' : '(optional)'}</span>
            <textarea rows={2} value={reason} onChange={(e) => setReason(e.target.value)} disabled={busy} maxLength={500} required={needReason} aria-required={needReason} />
            <small className="cbx-hint">Kept in the audit log with the previous values.</small>
          </label>
        )}
        <p className="cbx-hint">The server checks that your role may change assessments (write:assessments) and records the change, with your user name, in the audit log.</p>
        {error && <p className="rrx-error" role="alert">Not saved: {error}</p>}
        <div className="rrx-dlg-actions">
          <button type="button" className="esx-btn-ghost" onClick={onCancel} disabled={busy}>Cancel</button>
          <button type="submit" className="esx-btn-primary" disabled={busy}>{busy ? 'Saving…' : editing ? 'Save changes' : 'Create scenario'}</button>
        </div>
      </form>
    </div>
  );
}
