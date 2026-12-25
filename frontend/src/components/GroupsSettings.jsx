import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import ConfirmDialog from './ConfirmDialog.jsx';
import { formatEvidenceUtc } from '../utils/uiHelpers.js';
import { saveCue } from '../utils/orgView.js';
import {
  FIELDS, MAX_LEN, OWNER_STATE, changeList, conflicts, filterRows, mergedSettings, orphanCount, ownerRows, ownersOf, summaryOf, teamCounts,
} from '../utils/groupsView.js';

// PAGE-028 Groups & Owners. Every input is named "<application> <field>"; the table has row and
// column headers; empty owners are shown as such; edits are listed and saved together after a
// summary. The save re-reads the organization first, refuses if someone else changed the same
// fields, and merges only the changed fields into the settings, keeping everything else.

function Pill({ tone, children }) {
  return <span className={`vpx-status vpx-status-${tone}`}>{children}</span>;
}

function useOrgs() {
  const [s, setS] = useState({ data: null, loading: true, error: '' });
  const load = useCallback(async () => {
    setS((x) => ({ ...x, loading: true, error: '' }));
    try { const d = await apiFetch('/api/enterprise/organizations'); setS({ data: d, loading: false, error: '' }); return d; }
    catch (err) { setS({ data: null, loading: false, error: err.message }); return null; }
  }, []);
  useEffect(() => { load(); }, [load]);
  return { ...s, reload: load };
}

export default function GroupsSettings({ ctx }) {
  const orgs = useOrgs();
  const org = Array.isArray(orgs.data) ? orgs.data[0] || null : null;
  const saved = useMemo(() => ownersOf(org), [org]);
  const scopes = ctx.savedScopes || [];
  const scopesLoad = ctx.scopesLoad || 'ok';
  const [draft, setDraft] = useState({});
  const [team, setTeam] = useState('');
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const cue = saveCue(ctx.sessionRole);
  const blocked = cue.allowed === false;

  const rows = useMemo(() => ownerRows(scopes, saved, draft), [scopes, saved, draft]);
  const changes = useMemo(() => changeList(rows), [rows]);
  const invalid = rows.filter((r) => Object.keys(r.errors).length);
  const teams = useMemo(() => teamCounts(rows), [rows]);
  const shown = filterRows(rows, team);
  const sum = summaryOf(rows);
  const orphans = orphanCount(saved, scopes);
  const noTeam = rows.filter((r) => !String(r.value.team || '').trim()).length;

  useEffect(() => {
    if (!changes.length) return undefined;
    const warn = (e) => { e.preventDefault(); e.returnValue = ''; };
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [changes.length]);

  const setField = (id, k, v) => setDraft((d) => ({ ...d, [id]: { ...(d[id] || {}), [k]: v } }));
  const undoRow = (id) => setDraft((d) => { const n = { ...d }; delete n[id]; return n; });

  const save = async () => {
    setConfirm(false); setBusy(true); setResult(null);
    try {
      const fresh = await apiFetch('/api/enterprise/organizations');
      const current = Array.isArray(fresh) ? fresh.find((o) => o.id === org.id) : null;
      if (!current) throw new Error('The organization could not be read again before saving.');
      const clash = conflicts(rows, ownersOf(current));
      if (clash.length) {
        setResult({ ok: false, text: `Not saved: someone else changed ${clash.join('; ')} since this page loaded. Your edits are kept; reload to see their values.` });
        return;
      }
      await apiFetch(`/api/enterprise/organizations/${org.id}`, { method: 'PUT', body: JSON.stringify({ settings: mergedSettings(current.settings, rows) }) });
      const n = changes.length;
      setResult({ ok: true, text: `Saved ${n} change${n === 1 ? '' : 's'} on ${new Set(changes.map((c) => c.id)).size} application${new Set(changes.map((c) => c.id)).size === 1 ? '' : 's'}, ${formatEvidenceUtc(new Date().toISOString())}.` });
      ctx.setMessage?.({ type: 'ok', text: 'Owners saved.' });
      setDraft({});
      await orgs.reload();
    } catch (err) {
      setResult({ ok: false, text: `Not saved: ${err.message}. Your edits are kept.` });
    } finally { setBusy(false); }
  };

  if (orgs.loading && !orgs.data) return <section className="esx-card esx-grow"><p className="cbx-hint adx-pad" role="status">Loading owners…</p></section>;
  if (orgs.error) return <section className="esx-card esx-grow"><p className="rrx-error adx-pad" role="alert">Could not load the owners: {orgs.error}</p><div className="adx-pad"><button type="button" className="esx-btn-ghost" onClick={orgs.reload}>Try again</button></div></section>;
  if (!org) return <section className="esx-card esx-grow"><p className="cbx-hint adx-pad" role="status">The server returned no organization record, so owners cannot be stored.</p></section>;

  const canEdit = scopesLoad === 'ok' && !blocked;
  const pick = (t) => () => setTeam(t);

  return (
    <div className="esx-define ogx-page grx-page rrx-page vpx-page">
      <p className={`ogx-cue${blocked ? ' ogx-cue-no' : ''}`} role="note">{cue.text} Owners are free text stored with the organization settings and saved together in one request, which writes an audit log entry. Zeno does not use them anywhere else yet: risk owners are set per risk in Actions &amp; Milestones.</p>
      <div className="grx-grid">
        <section className="esx-card" aria-labelledby="grx-t-title">
          <div className="esx-head"><h3 id="grx-t-title">Teams</h3></div>
          <dl className="cbx-stats grx-stats">
            <div><dt>Applications</dt><dd>{scopesLoad === 'ok' ? sum.total : '—'}</dd></div>
            <div><dt>No owner</dt><dd>{scopesLoad === 'ok' ? sum.none : '—'}</dd></div>
            <div><dt>Partly assigned</dt><dd>{scopesLoad === 'ok' ? sum.partial : '—'}</dd></div>
            <div><dt>Assigned</dt><dd>{scopesLoad === 'ok' ? sum.complete : '—'}</dd></div>
          </dl>
          <div className="grx-teams" role="group" aria-label="Show applications by team">
            <button type="button" className={`adx-pick ${!team ? 'is-on' : ''}`} aria-pressed={!team} onClick={pick('')}><span>All applications</span><b>{rows.length}</b></button>
            {teams.map((t) => <button key={t.team} type="button" className={`adx-pick ${team === t.team ? 'is-on' : ''}`} aria-pressed={team === t.team} onClick={pick(t.team)}><span>{t.team}{!t.saved && <small className="cbx-hint"> (not saved)</small>}</span><b>{t.count}</b></button>)}
            <button type="button" className={`adx-pick ${team === '__none' ? 'is-on' : ''}`} aria-pressed={team === '__none'} onClick={pick('__none')}><span>No team</span><b>{noTeam}</b></button>
          </div>
          <p className="cbx-hint adx-pad">Counts on the stat cards use saved values; the team list includes edits not saved yet.</p>
        </section>

        <section className="esx-card" aria-labelledby="grx-o-title">
          <div className="esx-head"><h3 id="grx-o-title">Owners per application</h3><span className="cbx-hint">One row per saved scope</span></div>
          {scopesLoad === 'loading' && <p className="cbx-hint adx-pad" role="status">Loading saved scopes…</p>}
          {scopesLoad === 'error' && <p className="rrx-error adx-pad" role="alert">Saved scopes could not be loaded, so owners cannot be edited. Owners already stored are not changed.</p>}
          {orphans > 0 && <p className="rrx-info adx-pad" role="note">{orphans} stored owner record{orphans === 1 ? ' belongs' : 's belong'} to a scope that is not in the list (deleted or not loaded). {orphans === 1 ? 'It is' : 'They are'} kept when you save.</p>}
          {scopesLoad === 'ok' && !rows.length && <p className="cbx-hint adx-pad" role="status">No saved scopes yet. Owners are recorded per saved scope; create one on Run Scan.</p>}
          {scopesLoad === 'ok' && rows.length > 0 && (
            <div className="arx-table adx-table adx-edit grx-table" role="region" aria-labelledby="grx-o-title" tabIndex={0}>
              <table>
                <caption className="arx-sr">Owners per application. Each row has a team, a business owner, a technical owner and a contact email.</caption>
                <thead><tr><th scope="col">Application</th>{FIELDS.map((f) => <th scope="col" key={f.key} id={`grx-col-${f.key}`}>{f.label}</th>)}<th scope="col">Status</th></tr></thead>
                <tbody>
                  {shown.map((r) => (
                    <tr key={r.id} className={r.changed.length ? 'grx-dirty' : ''}>
                      <th scope="row" id={`grx-row-${r.id}`}><strong>{r.name}</strong><small className="adx-sub">{r.environment || 'Environment not recorded'}{r.created_by ? ` · created by ${r.created_by}` : ''}</small></th>
                      {FIELDS.map((f) => {
                        const id = `grx-${r.id}-${f.key}`;
                        const e = r.errors[f.key];
                        return (
                          <td key={f.key} className={r.changed.includes(f.key) ? 'grx-cell-dirty' : ''}>
                            <label htmlFor={id} className="arx-sr">{r.name} {f.label}</label>
                            <input id={id} type="text" inputMode={f.type === 'email' ? 'email' : undefined} autoComplete="off" value={r.value[f.key] || ''} placeholder={f.placeholder} maxLength={MAX_LEN + 50}
                              disabled={!canEdit} aria-invalid={Boolean(e)} aria-describedby={e ? `${id}-err` : undefined} onChange={(ev) => setField(r.id, f.key, ev.target.value)} />
                            {!r.value[f.key] && <small className="cbx-hint grx-empty" aria-hidden="true">Not set</small>}
                            {e && <small className="rrx-error" id={`${id}-err`} role="alert">{e}</small>}
                          </td>
                        );
                      })}
                      <td>
                        <Pill tone={OWNER_STATE[r.state].tone}>{OWNER_STATE[r.state].label}</Pill>
                        {r.changed.length > 0 && (
                          <span className="grx-rowchg">
                            <small className="cbx-hint">{r.changed.length} unsaved</small>
                            <button type="button" className="rrx-link" onClick={() => undoRow(r.id)} aria-label={`Undo unsaved changes of ${r.name}`}>Undo</button>
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                  {!shown.length && <tr><td colSpan={FIELDS.length + 2} className="cbx-hint">No application in this team.</td></tr>}
                </tbody>
              </table>
            </div>
          )}
          <div className="esx-foot adx-foot ogx-foot">
            {result ? <span className={result.ok ? 'cbx-hint' : 'rrx-error'} role={result.ok ? 'status' : 'alert'}>{result.text}</span>
              : <span className="cbx-hint" role="status">{changes.length ? `${changes.length} unsaved change${changes.length === 1 ? '' : 's'} on ${new Set(changes.map((c) => c.id)).size} application${new Set(changes.map((c) => c.id)).size === 1 ? '' : 's'}${invalid.length ? `; fix ${invalid.length === 1 ? 'the error' : 'the errors'} first` : ''}.` : 'No unsaved changes.'}</span>}
            <button type="button" className="esx-btn-ghost" disabled={!changes.length || busy} onClick={() => { setDraft({}); setResult(null); }}>Discard all</button>
            <button type="button" className="esx-btn-primary" aria-haspopup="dialog" disabled={!changes.length || invalid.length > 0 || busy || !canEdit} onClick={() => setConfirm(true)}>{busy ? 'Saving…' : 'Review and save…'}</button>
          </div>
        </section>
      </div>

      {confirm && (
        <ConfirmDialog title={`Save ${changes.length} owner change${changes.length === 1 ? '' : 's'}?`} confirmLabel="Save all changes" onCancel={() => setConfirm(false)} onConfirm={save}>
          <ul className="ogx-dlg-list grx-dlg-list">
            {changes.map((c) => <li key={`${c.id}-${c.key}`}><strong>{c.name}</strong>, {c.label}: <s>{c.from}</s> → <b>{c.to}</b></li>)}
          </ul>
          <p className="rrx-info" role="note">All changes are saved in one request. Other owners and settings are kept as they are on the server. If someone changed the same fields since this page loaded, nothing is saved.</p>
        </ConfirmDialog>
      )}
    </div>
  );
}
