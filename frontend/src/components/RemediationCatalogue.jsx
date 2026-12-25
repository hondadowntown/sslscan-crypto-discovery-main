import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import { formatEvidenceUtc } from '../utils/uiHelpers.js';
import { zeroNote } from '../utils/policiesView.js';
import { exportRowsCsv } from '../utils/tableExport.js';
import {
  COUNT_RULE, CSV_COLUMNS, CSV_NOTE, FILTER_DEFAULTS, KINDS, TYPE_ALL, VIEWS, catalogue, filterEntries, limitsOf, scopeText, severityBasisText,
} from '../utils/remediationView.js';

// PAGE-032 Remediation Catalogue: read-only. Each entry is a recommendation (text), never an action:
// the page sends no write request. Treatment of findings stays in the Quantum Risk Register.

const sevClass = (s) => `adx-sev adx-sev-${String(s || 'unknown').toLowerCase()}`;

function useGet(path) {
  const [s, setS] = useState({ data: null, loading: true, error: '' });
  const load = useCallback(async () => {
    setS((x) => ({ ...x, loading: true, error: '' }));
    try { setS({ data: await apiFetch(path), loading: false, error: '' }); }
    catch (err) { setS({ data: null, loading: false, error: err.message }); }
  }, [path]);
  useEffect(() => { load(); }, [load]);
  return { ...s, reload: load };
}

function Details({ e, id, registerTotal, ctx }) {
  const k = KINDS[e.kind];
  const c = e.counts;
  return (
    <div className="rmx-details" id={id}>
      <dl className="adx-kv plx-kv">
        <div><dt>Type</dt><dd>{k.label}: {k.about}</dd></div>
        <div><dt>Rule ID</dt><dd><code>{e.id}</code>{e.ruleVersion ? ` · version ${e.ruleVersion}` : ''}</dd></div>
        <div><dt>Severity</dt><dd>{e.severity || 'Not set'} ({severityBasisText(e).toLowerCase()})</dd></div>
        {e.area && <div><dt>Area</dt><dd>{e.area}</dd></div>}
      </dl>

      <h4>Applies when</h4>
      <p>{k.applies}</p>
      {e.kind === 'policy' && <p><b>Evidence needed:</b> {e.evidence.join(', ') || 'Not recorded'}.</p>}
      {e.rationale && <p><b>Why it matters:</b> {e.rationale}</p>}
      {e.kind !== 'policy' && ctx.navigate && <p><button type="button" className="rrx-link" onClick={() => ctx.navigate('methodology')}>See when scanner rules are raised (Methodology)</button></p>}

      <h4>Evidence in the risk register</h4>
      {!c && <p className="cbx-hint">Not shown: the risk register could not be loaded.</p>}
      {c && c.total === 0 && <p className="cbx-hint">{zeroNote(c, registerTotal)}</p>}
      {c && c.total > 0 && (
        <>
          <p className="cbx-hint">{c.total} row{c.total === 1 ? '' : 's'}: {c.unresolved} unresolved (Open {c.open}, In Progress {c.progress}), {c.resolved} resolved, {c.other} in other states{Object.keys(c.otherStates).length ? ` (${Object.entries(c.otherStates).map(([s, n]) => `${s || 'blank'} ${n}`).join(', ')})` : ''}.</p>
          <div className="arx-table adx-table plx-evidence" role="region" aria-labelledby={`${id}-cap`} tabIndex={0}>
            <table>
              <caption id={`${id}-cap`}>Findings for {e.id}</caption>
              <thead><tr><th scope="col">Asset</th><th scope="col">Component</th><th scope="col">State</th><th scope="col">Latest scan</th><th scope="col">Severity</th><th scope="col">Last seen</th></tr></thead>
              <tbody>
                {e.findings.map((x) => (
                  <tr key={x.id}><th scope="row">{x.asset || '—'}</th><td>{x.component || '—'}</td><td>{x.state}</td><td>{x.seen}</td><td>{x.severity}</td><td>{x.last_seen ? formatEvidenceUtc(x.last_seen) : '—'}</td></tr>
                ))}
              </tbody>
            </table>
          </div>
          {ctx.navigate && <p className="cbx-hint">Treat these in the <button type="button" className="rrx-link" onClick={() => ctx.navigate('risk_register')}>Quantum Risk Register</button>; search for <code>{e.id}</code> there.</p>}
        </>
      )}

      <h4>Where the fix text comes from</h4>
      <p>{e.fixSource}</p>

      {e.kind === 'policy' && (
        <>
          <h4>References</h4>
          {e.sources.length ? <ul className="adx-sources">{e.sources.map((s, i) => <li key={i}>{s}</li>)}</ul> : <p className="cbx-hint">The rule records no reference.</p>}
        </>
      )}

      <h4>Limitations</h4>
      <ul className="rmx-limits">{limitsOf(e).map((t) => <li key={t}>{t}</li>)}</ul>
    </div>
  );
}

export default function RemediationCatalogue({ ctx = {} }) {
  const rules = useGet('/api/enterprise/rules');
  const risks = useGet('/api/risk/register');
  const [f, setF] = useState({ ...FILTER_DEFAULTS });
  const [open, setOpen] = useState(() => new Set());

  const ready = !rules.loading && !risks.loading;
  const risksOk = Array.isArray(risks.data);
  const ruleList = rules.data && Array.isArray(rules.data.rules) ? rules.data.rules : null;
  const version = rules.data?.ruleset_version || '';
  const entries = useMemo(() => (ready ? catalogue(ruleList, risksOk ? risks.data : null, { version }) : []), [ready, ruleList, risks.data, risksOk, version]);
  // Without the register there is no unresolved count, so the default view falls back to all entries.
  const view = risksOk ? f.view : 'all';
  const fx = { ...f, view };
  const shown = filterEntries(entries, fx);
  const foundCount = entries.filter((e) => e.counts && e.counts.unresolved > 0).length;
  const totalUnresolved = entries.reduce((n, e) => n + (e.counts ? e.counts.unresolved : 0), 0);
  const registerTotal = risksOk ? risks.data.length : 0;
  const filtered = fx.type !== TYPE_ALL || String(fx.q).trim() || fx.view !== FILTER_DEFAULTS.view;
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));
  const toggle = (id) => setOpen((s) => { const n = new Set(s); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const kindsPresent = Object.keys(KINDS).filter((k) => entries.some((e) => e.kind === k));

  return (
    <div className="esx-define ogx-page plx-page rmx-page rrx-page vpx-page">
      <p className="ogx-cue" role="note">
        Each entry is a <b>recommendation</b>: text that says what to change for one finding type. Nothing on this page changes a host, a rule or a finding; treatment is recorded in the Quantum Risk Register. {COUNT_RULE}
      </p>

      {!ready && (
        <section className="esx-card"><p className="cbx-hint adx-pad" role="status">
          Loading {rules.loading ? 'the policy rules' : ''}{rules.loading && risks.loading ? ' and ' : ''}{risks.loading ? 'the risk register' : ''}… Entries and counts appear when both have loaded, so no count here is final yet.
        </p></section>
      )}

      {ready && (rules.error || !ruleList) && (
        <div className="rrx-error plx-banner" role="alert">
          Policy rules could not be loaded ({rules.error || 'the server sent no rule list'}), so their entries are missing below. Scanner checks and recorded rule IDs are still listed.
          <button type="button" className="esx-btn-ghost" onClick={rules.reload}>Try again</button>
        </div>
      )}
      {ready && risks.error && (
        <div className="rrx-error plx-banner" role="alert">
          The risk register could not be loaded ({risks.error}), so every count is Unknown and only All entries can be shown. Fix text is unaffected.
          <button type="button" className="esx-btn-ghost" onClick={risks.reload}>Try again</button>
        </div>
      )}

      {ready && (
        <section className="esx-card plx-filters" aria-label="Find remediation entries">
          <div className="rmx-filter-row">
            <div className="esx-seg" role="group" aria-label="Show">
              <button type="button" aria-pressed={view === 'found'} className={view === 'found' ? 'is-on' : ''} disabled={!risksOk} onClick={() => set('view', 'found')}>{VIEWS.found} ({risksOk ? foundCount : 'Unknown'})</button>
              <button type="button" aria-pressed={view === 'all'} className={view === 'all' ? 'is-on' : ''} onClick={() => set('view', 'all')}>{VIEWS.all} ({entries.length})</button>
            </div>
            <label className="esx-field"><span>Type</span>
              <select value={f.type} onChange={(e) => set('type', e.target.value)}>
                <option value={TYPE_ALL}>All types</option>
                {kindsPresent.map((k) => <option key={k} value={k}>{KINDS[k].label}</option>)}
              </select>
            </label>
            <label className="esx-field rmx-search"><span>Search</span>
              <input type="search" value={f.q} onChange={(e) => set('q', e.target.value)} placeholder="Rule ID, finding, fix text…" />
            </label>
            <button type="button" className="esx-btn-ghost" disabled={!filtered} onClick={() => setF({ ...FILTER_DEFAULTS })}>Clear filters</button>
          </div>
          <p className="cbx-hint" role="status" aria-live="polite">
            {scopeText(fx, shown.length, entries.length)}{risksOk ? ` ${totalUnresolved} unresolved finding${totalUnresolved === 1 ? '' : 's'} in the register across all entries.` : ''}
          </p>
          <div className="rmx-csv">
            <button type="button" className="esx-btn-ghost" disabled={!shown.length} aria-describedby="rmx-csv-note" onClick={() => exportRowsCsv('remediation-catalogue.csv', CSV_COLUMNS, shown)}>Download CSV ({shown.length} entr{shown.length === 1 ? 'y' : 'ies'})</button>
            <small id="rmx-csv-note" className="cbx-hint">{CSV_NOTE}</small>
          </div>
        </section>
      )}

      {ready && (
        <section className="esx-card" aria-labelledby="rmx-title">
          <div className="esx-head"><h2 id="rmx-title">Fixes by finding</h2></div>
          {shown.length === 0 ? (
            <div className="adx-pad">
              <p className="cbx-hint" role="status">
                {entries.length === 0 ? 'There is no catalogue entry to show.'
                  : view === 'found' && foundCount === 0 && !String(f.q).trim() && f.type === TYPE_ALL
                    ? (registerTotal ? 'No entry has an unresolved finding: every register row is resolved or in another state.' : 'The risk register has no findings yet, so no entry has an unresolved finding. Run a scan to collect evidence, or show All entries.')
                    : 'No entry matches these filters.'}
              </p>
              {entries.length > 0 && (filtered || view === 'found') && <button type="button" className="esx-btn-ghost" onClick={() => setF({ ...FILTER_DEFAULTS, view: 'all' })}>Show all entries</button>}
            </div>
          ) : (
            <div className="arx-table adx-table adx-wrap rmx-table" role="region" aria-labelledby="rmx-cap" tabIndex={0}>
              <table>
                <caption id="rmx-cap" className="arx-sr">Remediation entries: {scopeText(fx, shown.length, entries.length)}</caption>
                <thead><tr><th scope="col">Finding</th><th scope="col">Severity</th><th scope="col">Unresolved</th><th scope="col">What to change</th><th scope="col"><span className="arx-sr">Details</span></th></tr></thead>
                <tbody>
                  {shown.map((e) => {
                    const did = `rmx-d-${e.id.replace(/[^A-Za-z0-9_-]/g, '_')}`;
                    const isOpen = open.has(e.id);
                    return (
                      <React.Fragment key={e.id}>
                        <tr>
                          <th scope="row">
                            <strong>{e.title}</strong>
                            <small className="adx-sub"><code>{e.id}</code></small>
                            <span className={`rmx-kind rmx-kind-${e.kind}`}>{KINDS[e.kind].label}</span>
                          </th>
                          <td>
                            {e.severity ? <span className={sevClass(e.severity)}>{e.severity}</span> : <span className="cbx-hint">Not set</span>}
                            {e.severityBasis === 'findings' && <small className="adx-sub">From its findings</small>}
                          </td>
                          <td>
                            {e.counts ? (
                              <>
                                <b>{e.counts.unresolved}</b>
                                {e.counts.unresolved > 0 && <small className="adx-sub">on {e.unresolvedAssets} asset{e.unresolvedAssets === 1 ? '' : 's'}</small>}
                                {(e.counts.resolved + e.counts.other) > 0 && <small className="adx-sub">{e.counts.resolved + e.counts.other} resolved or other, not counted</small>}
                              </>
                            ) : <span className="cbx-hint">Unknown</span>}
                          </td>
                          <td className="rmx-fix">{e.fix || <span className="cbx-hint">No fix text</span>}</td>
                          <td>
                            <button type="button" className="esx-btn-ghost rmx-more" aria-expanded={isOpen} aria-controls={did} onClick={() => toggle(e.id)}>
                              {isOpen ? 'Hide details' : 'Details'}<span className="arx-sr"> for {e.id}</span>
                            </button>
                          </td>
                        </tr>
                        {isOpen && (
                          <tr className="rmx-detail-row"><td colSpan={5}><Details e={e} id={did} registerTotal={registerTotal} ctx={ctx} /></td></tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
