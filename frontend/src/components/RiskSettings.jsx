import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import ConfirmDialog from './ConfirmDialog.jsx';
import { fmtDate } from '../utils/scopeView.js';
import { VERSION_MAX, activeOf, permissionCue, suggestVersion, versionError } from '../utils/methodologyView.js';
import {
  SETTINGS, SEVERITY_SCALE, activeText, changes, draftOf, impact, saveBody, settingError, severityCounts, unusedWarning, valueText,
} from '../utils/riskSettingsView.js';

// PAGE-031 Risk Management Settings. Two values of the active methodology version, edited as a draft
// and saved as a NEW methodology version after a confirmation (the server keeps the old one and
// writes an audit entry). The preview counts on values the dashboard already computed; the labels on
// other pages change only after the server accepted the save and the dashboard is reloaded.

function useGet(path) {
  const [s, setS] = useState({ data: null, loading: true, error: '' });
  const load = useCallback(async () => {
    setS((x) => ({ ...x, loading: true, error: '' }));
    try { const d = await apiFetch(path); setS({ data: d, loading: false, error: '' }); return d; }
    catch (err) { setS({ data: null, loading: false, error: err.message }); return null; }
  }, [path]);
  useEffect(() => { load(); }, [load]);
  return { ...s, reload: load };
}

const sevClass = (s) => `adx-sev adx-sev-${String(s).toLowerCase()}`;
const num = (n) => (n === null || n === undefined ? 'Unknown' : String(n));

export default function RiskSettings({ ctx = {} }) {
  const meth = useGet('/api/enterprise/methodology');
  const rules = useGet('/api/enterprise/rules');
  const list = Array.isArray(meth.data) ? meth.data : [];
  const active = useMemo(() => activeOf(list), [list]);
  const [draft, setDraft] = useState(null);
  const [label, setLabel] = useState('');
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const cue = permissionCue(ctx.sessionRole);
  const blocked = cue.allowed === false;

  useEffect(() => {
    if (!active) return;
    setDraft(draftOf(active)); setLabel(suggestVersion(active, list));
  }, [active?.version, active?.config]); // eslint-disable-line react-hooks/exhaustive-deps

  const diff = useMemo(() => (active && draft ? changes(active, draft) : []), [active, draft]);
  const errors = useMemo(() => {
    const e = {};
    if (!draft) return e;
    for (const s of SETTINGS) { const m = settingError(s, draft[s.key]); if (m) e[s.key] = m; }
    const v = versionError(label, list); if (v) e.version = v;
    return e;
  }, [draft, label, list]);
  const dirty = diff.length > 0;
  const dash = ctx.dashboardLoad === 'error' ? null : ctx.enterpriseData;
  const imp = useMemo(() => (active ? impact(dash, active, draft) : null), [dash, active, draft]);
  const sev = severityCounts(rules.data);

  useEffect(() => {
    if (!dirty) return undefined;
    const warn = (e) => { e.preventDefault(); e.returnValue = ''; };
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [dirty]);

  const save = async () => {
    setConfirm(false); setBusy(true); setResult(null);
    try {
      const fresh = await apiFetch('/api/enterprise/methodology');
      const cur = activeOf(fresh);
      if (!cur || cur.version !== active.version) {
        setResult({ ok: false, text: `Not saved: the active methodology changed to ${cur ? cur.version : 'none'} since this page loaded. Your values are kept; reload to compare.` });
        return;
      }
      const clash = versionError(label, fresh);
      if (clash) { setResult({ ok: false, text: `Not saved: ${clash}` }); return; }
      const body = saveBody(cur, draft, label);
      await apiFetch('/api/enterprise/methodology', { method: 'PUT', body: JSON.stringify(body) });
      const saved = SETTINGS.map((s) => `${s.label}: ${valueText(s, Number(s.key === 'urgent' ? body.config.expiring_windows_days.urgent : body.config.quantum_horizon_years_default))}`).join('; ');
      setResult({ ok: true, text: `Saved as methodology version ${label} (${saved}). ${active.version} stays in the history. Dashboards and the Certificate Inventory use the new values from their next calculation.` });
      ctx.setMessage?.({ type: 'ok', text: `Risk settings saved as ${label}.` });
      await meth.reload();
      ctx.onRefresh?.();
    } catch (err) {
      setResult({ ok: false, text: `Not saved: ${err.message}. Your values are kept.` });
    } finally { setBusy(false); }
  };

  if (meth.loading && !meth.data) return <section className="esx-card esx-grow"><p className="cbx-hint adx-pad" role="status">Loading the risk settings…</p></section>;
  if (meth.error) return <section className="esx-card esx-grow"><p className="rrx-error adx-pad" role="alert">Could not load the risk settings: {meth.error}</p><div className="adx-pad"><button type="button" className="esx-btn-ghost" onClick={meth.reload}>Try again</button></div></section>;
  if (!active) {
    return (
      <section className="esx-card esx-grow">
        <p className="cbx-hint adx-pad" role="status">
          {list.length ? `${list.length} methodology version${list.length === 1 ? ' is' : 's are'} stored but none is marked active.` : 'No methodology version is stored.'} The server then uses its defaults: {SETTINGS.map((s) => `${s.label.toLowerCase()} ${valueText(s, s.fallback)}`).join(' and ')}. Editing needs an active version.
        </p>
      </section>
    );
  }
  if (!draft) return <section className="esx-card esx-grow"><p className="cbx-hint adx-pad" role="status">Loading the risk settings…</p></section>;

  const canSave = !blocked && dirty && !Object.keys(errors).length && !busy;
  const why = blocked ? cue.text : !dirty ? 'Change a value to save.' : Object.keys(errors).length ? 'Fix the highlighted fields first.' : '';
  const warn = unusedWarning(active);
  const rows = [
    { label: 'Certificates labelled Expiring soon', now: imp.certs.now, next: imp.certs.next, server: imp.serverCerts, unit: `within ${valueText(SETTINGS[0], imp.days.now)}`, unitNext: imp.days.next !== null ? `within ${valueText(SETTINGS[0], imp.days.next)}` : '' },
    { label: 'Assets HNDL exposed', now: imp.hndl.now, next: imp.hndl.next, server: imp.serverHndl, unit: `horizon ${valueText(SETTINGS[1], imp.years.now)}`, unitNext: imp.years.next !== null ? `horizon ${valueText(SETTINGS[1], imp.years.next)}` : '' },
  ];
  const noDash = !dash;

  return (
    <div className="esx-define ogx-page rsx-page mtx-page rrx-page vpx-page">
      <p className={`ogx-cue${blocked ? ' ogx-cue-no' : ''}`} role="note">
        {cue.text} These two values belong to the active methodology version <b>{active.version}</b> and apply to the whole workspace. Saving creates a new methodology version, keeps {active.version} in the history and writes an audit log entry (methodology updated).
      </p>

      <div className="mtx-grid">
        <section className="esx-card" aria-labelledby="rsx-edit-title">
          <div className="esx-head"><h2 id="rsx-edit-title">Settings</h2>{dirty ? <span className="vpx-status vpx-status-part">{diff.length} unsaved</span> : <span className="vpx-status vpx-status-none">No changes</span>}</div>
          <div className="esx-body">
            {SETTINGS.map((s) => {
              const id = `rsx-${s.key}`; const e = errors[s.key];
              const changed = diff.some((c) => c.key === s.key);
              return (
                <div key={s.key} className={`ogx-field${changed ? ' mtx-changed' : ''}`}>
                  <label htmlFor={id}>{s.label} ({s.unit})</label>
                  <input id={id} type="text" inputMode="numeric" value={draft[s.key]} disabled={blocked} aria-invalid={Boolean(e)} aria-describedby={`${id}-help ${id}-range ${id}-uses${e ? ` ${id}-err` : ''}`} onChange={(ev) => setDraft((d) => ({ ...d, [s.key]: ev.target.value }))} />
                  <small id={`${id}-help`} className="cbx-hint">{s.help}</small>
                  <small id={`${id}-range`} className="cbx-hint">Allowed {s.min} to {s.max} {s.unit}. Server default {valueText(s, s.fallback)}. Active now: {activeText(active, s)}.</small>
                  <small id={`${id}-uses`} className="cbx-hint">{s.uses}</small>
                  {e && <small id={`${id}-err`} className="rrx-error" role="alert">{e}</small>}
                </div>
              );
            })}
            {warn && <p className="cbx-hint mtx-unused">{warn}</p>}
            <div className="ogx-field">
              <label htmlFor="rsx-version">New methodology version label</label>
              <input id="rsx-version" type="text" value={label} maxLength={VERSION_MAX + 10} disabled={blocked} aria-invalid={Boolean(errors.version)} aria-describedby={`rsx-version-help${errors.version ? ' rsx-version-err' : ''}`} onChange={(e) => setLabel(e.target.value)} />
              <small id="rsx-version-help" className="cbx-hint">Up to {VERSION_MAX} characters; must not match a stored version. The other methodology values are copied unchanged.</small>
              {errors.version && <small id="rsx-version-err" className="rrx-error" role="alert">{errors.version}</small>}
            </div>
            {result && <p className={result.ok ? 'cbx-hint' : 'rrx-error'} role={result.ok ? 'status' : 'alert'}>{result.text}</p>}
          </div>
          <div className="esx-foot adx-foot ogx-foot">
            <span className="cbx-hint" role="status">{why || `${diff.length} change${diff.length === 1 ? '' : 's'} ready.`}</span>
            <button type="button" className="esx-btn-ghost" disabled={!dirty || busy} onClick={() => { setDraft(draftOf(active)); setLabel(suggestVersion(active, list)); setResult(null); }}>Discard changes</button>
            <button type="button" className="esx-btn-primary" aria-haspopup="dialog" disabled={!canSave} onClick={() => setConfirm(true)}>{busy ? 'Saving…' : 'Review and save…'}</button>
          </div>
        </section>

        <section className="esx-card" aria-labelledby="rsx-impact-title">
          <div className="esx-head"><h2 id="rsx-impact-title">Impact before saving</h2></div>
          <div className="esx-body">
            <p className="cbx-hint">
              {noDash
                ? (ctx.dashboardLoad === 'loading' ? 'The dashboard values are still loading.' : 'The dashboard values are not available, so the preview shows Unknown.')
                : `Counted on the values the dashboard last computed${imp.basis ? ` (certificate dates against the ${imp.basis} date)` : ''}, with the same comparisons the server uses. Nothing is recalculated or saved here.`}
            </p>
            <div className="arx-table adx-table mtx-impact" role="region" aria-labelledby="rsx-impact-cap" tabIndex={0}>
              <table>
                <caption id="rsx-impact-cap" className="arx-sr">Counts under the active values and under your values</caption>
                <thead><tr><th scope="col">What changes</th><th scope="col">Active ({active.version})</th><th scope="col">Your values</th></tr></thead>
                <tbody>
                  {rows.map((r) => (
                    <tr key={r.label}>
                      <th scope="row">{r.label}</th>
                      <td><b>{num(r.now)}</b> <span className="cbx-hint">{r.unit}{r.server !== null && r.now !== null && r.server !== r.now ? `; the dashboard reports ${r.server}` : ''}</span></td>
                      <td>{r.next === null && !noDash ? <span className="cbx-hint">Fix the values to preview.</span> : <><b>{num(r.next)}</b> <span className="cbx-hint">{r.unitNext}{r.next !== null && r.now !== null && r.next !== r.now ? ` (${r.next > r.now ? '+' : ''}${r.next - r.now})` : ''}</span></>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {!noDash && imp.unknownLifetime > 0 && <p className="cbx-hint">{imp.unknownLifetime} asset{imp.unknownLifetime === 1 ? ' has' : 's have'} quantum-vulnerable key exchange but no data lifetime, so the horizon cannot decide {imp.unknownLifetime === 1 ? 'it' : 'them'}: set the lifetime in Business Priorities.</p>}
          </div>
        </section>
      </div>

      <section className="esx-card" aria-labelledby="rsx-rate-title">
        <div className="esx-head"><h2 id="rsx-rate-title">How risks are rated</h2><span className="cbx-hint">Read-only: not changed by the settings above</span></div>
        <div className="esx-body">
          {rules.error && <p className="rrx-error" role="alert">Rule counts could not be loaded: {rules.error}</p>}
          <ul className="adx-scale">
            {SEVERITY_SCALE.map(([s, text]) => (
              <li key={s}><span className={sevClass(s)}>{s}</span><span>{text}</span><b>{sev ? `${sev[s] || 0} rule${sev[s] === 1 ? '' : 's'}` : rules.loading ? 'Loading…' : 'Unknown'}</b></li>
            ))}
          </ul>
          <p className="cbx-hint">Each finding keeps the severity from its rule. A person can change it on the Quantum Risk Register; the original stays recorded.</p>
          <button type="button" className="rrx-link" onClick={() => ctx.navigate?.('register', 'diag-risk')}>Open the Quantum Risk Register</button>
        </div>
      </section>

      <p className="cbx-hint">Active version {active.version}, stored {fmtDate(active.created_at) || 'on an unrecorded date'}. Every version and its values are listed under Assessment Methodology.</p>

      {confirm && (
        <ConfirmDialog title={`Save risk settings as ${label}?`} confirmLabel="Save and activate" onCancel={() => setConfirm(false)} onConfirm={save}>
          <p>{label} becomes the active methodology version and {active.version} moves to the history. All dashboards use it from their next calculation, including results of earlier scans.</p>
          <ul className="ogx-dlg-list">{diff.map((c) => <li key={c.key}>{c.label}: {c.from} → {c.to}</li>)}</ul>
          {!noDash && <p>Preview: {rows.map((r) => `${r.label.toLowerCase()} ${num(r.now)} → ${num(r.next)}`).join('; ')}.</p>}
        </ConfirmDialog>
      )}
    </div>
  );
}

