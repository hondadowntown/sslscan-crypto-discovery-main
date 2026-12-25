import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import ConfirmDialog from './ConfirmDialog.jsx';
import { fmtDate } from '../utils/scopeView.js';
import {
  DIMENSION_TEXT, FIXED_RULES, GATES, NAME_MAX, SERVER_FALLBACK, UNUSED, VERSION_MAX, activeOf, changes, dimensionName, draftOf, gateError, gateText,
  gatesOf, measuredOf, nameError, permissionCue, preview, saveBody, suggestVersion, versionError,
} from '../utils/methodologyView.js';

// PAGE-030 Assessment Methodology. The active version is shown read-only; edits go into a draft that
// is saved as a NEW version after a confirmation (the server keeps older versions as history). The
// impact preview compares the draft with values the dashboard already computed; nothing is recalculated.

function useVersions() {
  const [s, setS] = useState({ data: null, loading: true, error: '' });
  const load = useCallback(async () => {
    setS((x) => ({ ...x, loading: true, error: '' }));
    try { const d = await apiFetch('/api/enterprise/methodology'); setS({ data: Array.isArray(d) ? d : [], loading: false, error: '' }); return d; }
    catch (err) { setS({ data: null, loading: false, error: err.message }); return null; }
  }, []);
  useEffect(() => { load(); }, [load]);
  return { ...s, reload: load };
}

const Pill = ({ tone, children }) => <span className={`vpx-status vpx-status-${tone}`}>{children}</span>;
const tone = (p) => (p === true ? 'pass' : p === false ? 'fail' : 'none');
const word = (p, applied) => (p === true ? 'Met' : p === false ? 'Not met' : applied === false ? 'Not applied' : 'Unknown');
const overallTone = { shown: 'pass', hidden: 'fail', unknown: 'none' };
const overallWord = { shown: 'Score shown', hidden: 'Score hidden', unknown: 'Unknown' };

export default function MethodologySettings({ ctx = {} }) {
  const meth = useVersions();
  const list = meth.data || [];
  const active = useMemo(() => activeOf(list), [list]);
  const [draft, setDraft] = useState(null);
  const [label, setLabel] = useState('');
  const [name, setName] = useState('');
  const [confirm, setConfirm] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState(null);
  const cue = permissionCue(ctx.sessionRole);
  const blocked = cue.allowed === false;

  useEffect(() => {
    if (!active) return;
    setDraft(draftOf(active)); setLabel(suggestVersion(active, list)); setName(active.name || '');
  }, [active?.version, active?.config]); // eslint-disable-line react-hooks/exhaustive-deps

  const diff = useMemo(() => (active && draft ? changes(active, draft) : []), [active, draft]);
  const nameChanged = active && name.trim() !== String(active.name || '').trim();
  const errors = useMemo(() => {
    const e = {};
    if (!draft) return e;
    for (const g of GATES) { const m = gateError(g, draft[g.key]); if (m) e[g.key] = m; }
    const v = versionError(label, list); if (v) e.version = v;
    const n = nameError(name); if (n) e.name = n;
    return e;
  }, [draft, label, name, list]);
  const dirty = diff.length > 0 || Boolean(nameChanged);
  const dash = ctx.dashboardLoad === 'error' ? null : ctx.enterpriseData;
  const measured = measuredOf(dash);
  const now = useMemo(() => (active ? preview(gatesOf(active), measured) : null), [active, measured]);
  const next = useMemo(() => (draft && !GATES.some((g) => gateError(g, draft[g.key])) ? preview(draft, measured) : null), [draft, measured]);

  useEffect(() => {
    if (!dirty) return undefined;
    const warn = (e) => { e.preventDefault(); e.returnValue = ''; };
    window.addEventListener('beforeunload', warn);
    return () => window.removeEventListener('beforeunload', warn);
  }, [dirty]);

  const set = (k, v) => setDraft((d) => ({ ...d, [k]: v }));
  const reset = () => { setDraft(draftOf(active)); setName(active.name || ''); setLabel(suggestVersion(active, list)); setResult(null); };

  const save = async () => {
    setConfirm(false); setBusy(true); setResult(null);
    try {
      const fresh = await apiFetch('/api/enterprise/methodology');
      const cur = activeOf(fresh);
      if (!cur || cur.version !== active.version) {
        setResult({ ok: false, text: `Not saved: the active version changed to ${cur ? cur.version : 'none'} since this page loaded. Your draft is kept; reload to compare.` });
        return;
      }
      const clash = versionError(label, fresh);
      if (clash) { setResult({ ok: false, text: `Not saved: ${clash}` }); return; }
      const prev = active.version;
      await apiFetch('/api/enterprise/methodology', { method: 'PUT', body: JSON.stringify(saveBody(cur, draft, label, name)) });
      setResult({ ok: true, text: `Version ${label} is now active. ${prev} stays in the history below. Dashboards use the new version from their next calculation.` });
      ctx.setMessage?.({ type: 'ok', text: `Methodology ${label} saved and activated.` });
      await meth.reload();
      ctx.onRefresh?.();
    } catch (err) {
      setResult({ ok: false, text: `Not saved: ${err.message}. Your draft is kept.` });
    } finally { setBusy(false); }
  };

  if (meth.loading && !meth.data) return <section className="esx-card esx-grow"><p className="cbx-hint adx-pad" role="status">Loading the methodology…</p></section>;
  if (meth.error) return <section className="esx-card esx-grow"><p className="rrx-error adx-pad" role="alert">Could not load the methodology: {meth.error}</p><div className="adx-pad"><button type="button" className="esx-btn-ghost" onClick={meth.reload}>Try again</button></div></section>;
  if (!active) {
    return (
      <section className="esx-card esx-grow">
        <p className="cbx-hint adx-pad" role="status">
          {list.length ? `${list.length} version${list.length === 1 ? ' is' : 's are'} stored but none is marked active.` : 'No methodology version is stored.'} The server then scores with its built-in values: at least {SERVER_FALLBACK.min_assessed_assets} assessed host and {SERVER_FALLBACK.min_discovery_coverage_pct}% effective crypto coverage. A draft needs an active version to start from.
        </p>
      </section>
    );
  }

  if (!draft) return <section className="esx-card esx-grow"><p className="cbx-hint adx-pad" role="status">Loading the methodology…</p></section>;
  const cfg = active.config || {};
  const g = gatesOf(active);
  const canSave = !blocked && dirty && !Object.keys(errors).length && !busy;
  const dims = Array.isArray(cfg.dimensions) ? cfg.dimensions : [];
  const why = blocked ? cue.text : !dirty ? 'Change a value or the name to save a new version.' : Object.keys(errors).length ? 'Fix the highlighted fields first.' : '';

  return (
    <div className="esx-define ogx-page mtx-page rrx-page vpx-page">
      <p className={`ogx-cue${blocked ? ' ogx-cue-no' : ''}`} role="note">
        {cue.text} Scores are not stored: every dashboard is calculated from current evidence with the active version, so a new version applies to all results from its next calculation, including those of earlier scans. Saving creates a new version and keeps the current one in the history.
      </p>

      <div className="mtx-grid">
        <section className="esx-card" aria-labelledby="mtx-active-title">
          <div className="esx-head"><h2 id="mtx-active-title">Active version</h2><Pill tone="pass">Active</Pill></div>
          <div className="esx-body">
            <dl className="ogx-saved mtx-dl">
              <div><dt>Version</dt><dd><code>{active.version}</code></dd></div>
              <div><dt>Name</dt><dd>{active.name || 'Not recorded'}</dd></div>
              <div><dt>Stored since</dt><dd>{fmtDate(active.created_at) || 'Not recorded'}</dd></div>
              {GATES.map((x) => <div key={x.key}><dt>{x.label}</dt><dd>{gateText(x, g[x.key])}</dd></div>)}
              {UNUSED.map((x) => <div key={x.key}><dt>{x.label}</dt><dd>{g[x.key] === undefined ? 'Not set' : g[x.key] ? 'On' : 'Off'} <span className="cbx-hint">(not used by the server)</span></dd></div>)}
            </dl>
            <h3>How the overall score works</h3>
            <ul className="mtx-rules">{FIXED_RULES.map((t) => <li key={t}>{t}</li>)}</ul>
            <h3>Areas ({dims.length})</h3>
            {dims.length ? <ol className="adx-dims">{dims.map((d) => <li key={d}><b>{dimensionName(d)}</b><span>{DIMENSION_TEXT[d] || 'No description on this page.'}</span></li>)}</ol> : <p className="cbx-hint">The active version lists no areas.</p>}
            <button type="button" className="rrx-link" onClick={() => ctx.navigate?.('methodology', 'help-method')}>Full methodology in Help &amp; Support</button>
          </div>
        </section>

        <section className="esx-card" aria-labelledby="mtx-draft-title">
          <div className="esx-head"><h2 id="mtx-draft-title">Draft a new version</h2>{dirty ? <Pill tone="part">{diff.length + (nameChanged ? 1 : 0)} unsaved</Pill> : <Pill tone="none">No changes</Pill>}</div>
          <div className="esx-body">
            <p className="cbx-hint">Starts from {active.version}. The active version is not changed until you confirm.</p>
            <div className="ogx-field">
              <label htmlFor="mtx-version">New version label</label>
              <input id="mtx-version" type="text" value={label} maxLength={VERSION_MAX + 10} disabled={blocked} aria-invalid={Boolean(errors.version)} aria-describedby={`mtx-version-help${errors.version ? ' mtx-version-err' : ''}`} onChange={(e) => setLabel(e.target.value)} />
              <small id="mtx-version-help" className="cbx-hint">Up to {VERSION_MAX} characters; must not match a stored version.</small>
              {errors.version && <small id="mtx-version-err" className="rrx-error" role="alert">{errors.version}</small>}
            </div>
            <div className="ogx-field">
              <label htmlFor="mtx-name">Name</label>
              <input id="mtx-name" type="text" value={name} maxLength={NAME_MAX + 10} disabled={blocked} aria-invalid={Boolean(errors.name)} aria-describedby={errors.name ? 'mtx-name-err' : undefined} onChange={(e) => setName(e.target.value)} />
              {errors.name && <small id="mtx-name-err" className="rrx-error" role="alert">{errors.name}</small>}
            </div>
            {GATES.map((x) => {
              const id = `mtx-${x.key}`; const e = errors[x.key];
              const changed = diff.some((c) => c.key === x.key);
              const desc = `${id}-help ${id}-why${e ? ` ${id}-err` : ''}`;
              return x.kind === 'bool' ? (
                <div key={x.key} className={`ogx-field mtx-check${changed ? ' mtx-changed' : ''}`}>
                  <label className="esx-check"><input id={id} type="checkbox" checked={Boolean(draft[x.key])} disabled={blocked} aria-describedby={desc} onChange={(ev) => set(x.key, ev.target.checked)} /> {x.label}</label>
                  <small id={`${id}-help`} className="cbx-hint">{x.help}</small>
                  <small id={`${id}-why`} className="cbx-hint">{x.consequence}</small>
                </div>
              ) : (
                <div key={x.key} className={`ogx-field${changed ? ' mtx-changed' : ''}`}>
                  <label htmlFor={id}>{x.label}</label>
                  <input id={id} type="text" inputMode="numeric" value={draft[x.key]} disabled={blocked} aria-invalid={Boolean(e)} aria-describedby={desc} onChange={(ev) => set(x.key, ev.target.value)} />
                  <small id={`${id}-help`} className="cbx-hint">{x.help} Allowed: {x.min} to {x.max}. Active: {gateText(x, g[x.key])}.</small>
                  <small id={`${id}-why`} className="cbx-hint">{x.consequence}</small>
                  {e && <small id={`${id}-err`} className="rrx-error" role="alert">{e}</small>}
                </div>
              );
            })}
            {UNUSED.map((x) => <p key={x.key} className="cbx-hint mtx-unused"><b>{x.label}:</b> kept as stored ({g[x.key] ? 'On' : 'Off'}). {x.note}</p>)}
            {result && <p className={result.ok ? 'cbx-hint' : 'rrx-error'} role={result.ok ? 'status' : 'alert'}>{result.text}</p>}
          </div>
          <div className="esx-foot adx-foot ogx-foot">
            <span className="cbx-hint" role="status">{why || `${diff.length + (nameChanged ? 1 : 0)} change${diff.length + (nameChanged ? 1 : 0) === 1 ? '' : 's'} ready.`}</span>
            <button type="button" className="esx-btn-ghost" disabled={!dirty || busy} onClick={reset}>Discard draft</button>
            <button type="button" className="esx-btn-primary" aria-haspopup="dialog" disabled={!canSave} onClick={() => setConfirm(true)}>{busy ? 'Saving…' : 'Review and save as new version…'}</button>
          </div>
        </section>
      </div>

      <section className="esx-card" aria-labelledby="mtx-impact-title">
        <div className="esx-head"><h2 id="mtx-impact-title">Impact preview</h2></div>
        <div className="esx-body">
          <p className="cbx-hint">
            {measured
              ? `Compares the gates with the values the dashboard last computed${measured.version && measured.version !== active.version ? ` (under ${measured.version})` : ''}. Nothing is recalculated here; evidence can change before the next calculation.`
              : ctx.dashboardLoad === 'loading' ? 'The dashboard values are still loading.' : 'The dashboard values are not available, so the preview shows Unknown.'}
          </p>
          <div className="arx-table adx-table mtx-impact" role="region" aria-labelledby="mtx-impact-cap" tabIndex={0}>
            <table>
              <caption id="mtx-impact-cap" className="arx-sr">Each gate under the active version and under the draft</caption>
              <thead><tr><th scope="col">Check</th><th scope="col">Active ({active.version})</th><th scope="col">Draft</th></tr></thead>
              <tbody>
                {GATES.map((x, i) => {
                  const a = now.rows[i]; const d = next ? next.rows[i] : null;
                  return (
                    <tr key={x.key}>
                      <th scope="row">{x.label}</th>
                      <td><Pill tone={tone(a.pass)}>{word(a.pass, a.applied)}</Pill> <span className="cbx-hint">{a.text}</span></td>
                      <td>{d ? <><Pill tone={tone(d.pass)}>{word(d.pass, d.applied)}</Pill> <span className="cbx-hint">{d.text}</span></> : <span className="cbx-hint">Fix the draft to preview.</span>}</td>
                    </tr>
                  );
                })}
                <tr><th scope="row">At least 3 scored areas (fixed)</th><td><Pill tone={tone(now.areas.pass)}>{word(now.areas.pass)}</Pill> <span className="cbx-hint">{now.areas.text}</span></td><td><span className="cbx-hint">Same: not configurable.</span></td></tr>
                <tr className="mtx-overall"><th scope="row">Overall readiness score</th><td><Pill tone={overallTone[now.overall.state]}>{overallWord[now.overall.state]}</Pill> <span className="cbx-hint">{now.overall.text}</span></td><td>{next ? <><Pill tone={overallTone[next.overall.state]}>{overallWord[next.overall.state]}</Pill> <span className="cbx-hint">{next.overall.text}</span></> : <span className="cbx-hint">Fix the draft to preview.</span>}</td></tr>
              </tbody>
            </table>
          </div>
          {measured && measured.reasons.length > 0 && <p className="cbx-hint">The dashboard currently reports: {measured.reasons.join(' ')}</p>}
        </div>
      </section>

      <section className="esx-card" aria-labelledby="mtx-versions-title">
        <div className="esx-head"><h2 id="mtx-versions-title">Versions</h2></div>
        <div className="arx-table adx-table mtx-versions" role="region" aria-labelledby="mtx-versions-cap" tabIndex={0}>
          <table>
            <caption id="mtx-versions-cap" className="arx-sr">Stored methodology versions, newest first</caption>
            <thead><tr><th scope="col">Version</th><th scope="col">Name</th><th scope="col">Stored since</th>{GATES.map((x) => <th key={x.key} scope="col">{x.label}</th>)}<th scope="col">State</th></tr></thead>
            <tbody>
              {list.map((m) => {
                const mg = gatesOf(m);
                const on = m === active;
                return (
                  <tr key={m.version} className={on ? 'mtx-on' : ''} aria-current={on ? 'true' : undefined}>
                    <th scope="row"><code>{m.version}</code></th><td>{m.name || '—'}</td><td>{fmtDate(m.created_at) || '—'}</td>
                    {GATES.map((x) => <td key={x.key}>{gateText(x, mg[x.key])}</td>)}
                    <td>{on ? <Pill tone="pass">Active</Pill> : <Pill tone="none">Not active</Pill>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <p className="cbx-hint adx-pad">Before this page saved new versions, Save overwrote the active version in place, so a row can hold values changed after its "stored since" date.</p>
      </section>

      {confirm && (
        <ConfirmDialog title={`Save and activate ${label}?`} confirmLabel="Save and activate" onCancel={() => setConfirm(false)} onConfirm={save}>
          <p>{label} becomes the active version and {active.version} moves to the history. Every dashboard uses {label} from its next calculation, including results of earlier scans.</p>
          <ul className="ogx-dlg-list">
            {nameChanged && <li>Name: {active.name || 'empty'} → {name.trim()}</li>}
            {diff.map((c) => <li key={c.key}>{c.label}: {c.from} → {c.to}</li>)}
          </ul>
          {next && <p>{next.overall.text}</p>}
        </ConfirmDialog>
      )}
    </div>
  );
}
