import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { apiFetch } from '../api.js';
import { formatEvidenceUtc } from '../utils/uiHelpers.js';
import {
  AXES, COUNT_UNIT, FILTER_DEFAULTS, FINDINGS, axisLabel, countLabel, evidenceLabel, facets, filterRules, findingRows, isFiltered,
  loadView, paramText, ruleRows, saveView, sourceText, uncatalogued, zeroNote,
} from '../utils/policiesView.js';

// PAGE-029 Cryptographic Policies: a read-only master/detail rule browser. Rules are the server's
// catalogue; counts are risk register rows matched on rule ID. The page sends no write request.

const ss = typeof sessionStorage === 'undefined' ? null : sessionStorage;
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

function Counts({ c }) {
  const other = Object.entries(c.otherStates).map(([s, n]) => `${s || 'blank'} ${n}`).join(', ');
  return (
    <dl className="plx-counts">
      <div><dt>Unresolved</dt><dd>{c.unresolved}</dd><small>Open {c.open} ({c.openSeen} seen in the latest scan, {c.openUnseen} not) and In Progress {c.progress}</small></div>
      <div><dt>Resolved</dt><dd>{c.resolved}</dd><small>Marked as treated in the register</small></div>
      <div><dt>Other states</dt><dd>{c.other}</dd><small>{other || 'None'}</small></div>
      <div><dt>Assets</dt><dd>{c.assets}</dd><small>Distinct assets with any row for this rule</small></div>
    </dl>
  );
}

export default function PoliciesBrowser({ ctx = {} }) {
  const rules = useGet('/api/enterprise/rules');
  const risks = useGet('/api/risk/register');
  const initial = useMemo(() => loadView(ss), []);
  const [pick, setPick] = useState(initial.pick);
  const [f, setF] = useState(initial.filters);
  const detailRef = useRef(null);
  const listRef = useRef(null);

  useEffect(() => { saveView(ss, { pick, filters: f }); }, [pick, f]);

  const risksOk = Array.isArray(risks.data);
  const catalogue = (rules.data && Array.isArray(rules.data.rules)) ? rules.data.rules : null;
  const rows = useMemo(() => ruleRows(catalogue || [], risks.data, risksOk), [catalogue, risks.data, risksOk]);
  const other = useMemo(() => (risksOk && catalogue ? uncatalogued(catalogue, risks.data) : []), [catalogue, risks.data, risksOk]);
  const fx = useMemo(() => facets(rows), [rows]);
  const shown = filterRules(rows, f);
  const rule = rows.find((r) => r.id === pick) || shown[0] || rows[0] || null;
  const hidden = rule && !shown.some((r) => r.id === rule.id);
  const registerTotal = risksOk ? risks.data.length : 0;
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));

  const choose = (id) => {
    setPick(id);
    if (typeof window !== 'undefined' && window.matchMedia?.('(max-width: 1023px)').matches) setTimeout(() => detailRef.current?.focus(), 0);
  };
  const backToList = () => listRef.current?.querySelector('[aria-current="true"]')?.focus();

  if (rules.loading && !rules.data) return <section className="esx-card esx-grow"><p className="cbx-hint adx-pad" role="status">Loading policy rules…</p></section>;
  if (rules.error || !catalogue) {
    return (
      <section className="esx-card esx-grow">
        <p className="rrx-error adx-pad" role="alert">Could not load the policy rules: {rules.error || 'the server sent no rule list'}.</p>
        <div className="adx-pad"><button type="button" className="esx-btn-ghost" onClick={rules.reload}>Try again</button></div>
      </section>
    );
  }

  const version = rules.data.ruleset_version || 'not recorded';
  const findings = rule && rule.counts ? findingRows(rule) : [];
  const sevMix = rule && rule.counts ? Object.entries(rule.counts.severities).filter(([s]) => s !== rule.severity) : [];

  return (
    <div className="esx-define ogx-page plx-page rrx-page vpx-page">
      <p className="ogx-cue" role="note">
        Ruleset <b>{version}</b>, {rows.length} rule{rows.length === 1 ? '' : 's'}. Rules, their severities and their references ship with the server release and are read-only here: nothing on this page changes a rule or a finding. {COUNT_UNIT}
      </p>

      {rows.length > 0 && (
        <section className="esx-card plx-filters" aria-label="Find rules">
          <div className="plx-filter-row">
            <label className="esx-field plx-search"><span>Search</span>
              <input type="search" value={f.q} onChange={(e) => set('q', e.target.value)} placeholder="Rule ID, title, reference…" />
            </label>
            <label className="esx-field"><span>Severity</span>
              <select value={f.severity} onChange={(e) => set('severity', e.target.value)}>
                <option value="ALL">All</option>
                {fx.severity.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </label>
            <label className="esx-field"><span>Area</span>
              <select value={f.axis} onChange={(e) => set('axis', e.target.value)}>
                <option value="ALL">All</option>
                {fx.axis.map((a) => <option key={a} value={a}>{axisLabel(a)}</option>)}
              </select>
            </label>
            <label className="esx-field"><span>Applies to evidence</span>
              <select value={f.evidence} onChange={(e) => set('evidence', e.target.value)}>
                <option value="ALL">All</option>
                {fx.evidence.map((e) => <option key={e} value={e}>{evidenceLabel(e)}</option>)}
              </select>
            </label>
            <label className="esx-field"><span>Findings</span>
              <select value={f.findings} onChange={(e) => set('findings', e.target.value)} disabled={!risksOk}>
                {Object.entries(FINDINGS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </select>
            </label>
            <button type="button" className="esx-btn-ghost" disabled={!isFiltered(f)} onClick={() => setF({ ...FILTER_DEFAULTS })}>Clear filters</button>
          </div>
          <p className="cbx-hint" role="status" aria-live="polite">Showing {shown.length} of {rows.length} rules{risks.loading ? '; loading findings…' : ''}.</p>
        </section>
      )}

      {risks.error && (
        <div className="rrx-error plx-banner" role="alert">
          Findings could not be loaded ({risks.error}), so no counts are shown. Rule definitions are unaffected.
          <button type="button" className="esx-btn-ghost" onClick={risks.reload}>Try again</button>
        </div>
      )}

      {rows.length === 0 ? (
        <section className="esx-card"><p className="cbx-hint adx-pad" role="status">The server returned ruleset {version} with no rules, so there is nothing to browse. Findings under rule IDs the scanner records are listed below.</p></section>
      ) : (
        <div className="plx-grid">
          <section className="esx-card plx-list" aria-labelledby="plx-list-title">
            <div className="esx-head"><h2 id="plx-list-title">Rules</h2></div>
            {shown.length === 0 ? (
              <div className="adx-pad">
                <p className="cbx-hint" role="status">No rules match these filters.</p>
                <button type="button" className="esx-btn-ghost" onClick={() => setF({ ...FILTER_DEFAULTS })}>Clear filters</button>
              </div>
            ) : (
              <ul className="plx-rules" ref={listRef}>
                {shown.map((r) => (
                  <li key={r.id}>
                    <button type="button" className={`plx-rule ${rule && rule.id === r.id ? 'is-on' : ''}`} aria-current={rule && rule.id === r.id ? 'true' : undefined} aria-controls="plx-detail" onClick={() => choose(r.id)}>
                      <span className="plx-rule-top"><span className={sevClass(r.severity)}>{r.severity}</span><span className="plx-rule-title">{r.title}</span></span>
                      <span className="plx-rule-meta"><code>{r.id}</code><span>v{r.version || '—'}</span><span>{risks.loading && !risksOk ? 'Loading findings' : countLabel(r.counts)}</span></span>
                    </button>
                  </li>
                ))}
              </ul>
            )}
          </section>

          {rule && (
            <section className="esx-card plx-detail" id="plx-detail" aria-labelledby="plx-detail-title">
              <div className="esx-head">
                <h2 id="plx-detail-title" ref={detailRef} tabIndex={-1}>{rule.title}</h2>
                <span className={sevClass(rule.severity)}>{rule.severity}</span>
              </div>
              <div className="esx-body adx-detail">
                <button type="button" className="rrx-link plx-back" onClick={backToList}>Back to the rule list</button>
                {hidden && <p className="cbx-hint" role="status">This rule is hidden by the current filters; it stays selected.</p>}
                <dl className="adx-kv plx-kv">
                  <div><dt>Rule ID</dt><dd><code>{rule.id}</code></dd></div>
                  <div><dt>Rule version</dt><dd>{rule.version || 'Not recorded'}{rule.version && rule.version !== rules.data.ruleset_version ? ` (ruleset ${version})` : ''}</dd></div>
                  <div><dt>Default severity</dt><dd>{rule.severity}</dd></div>
                  <div><dt>Area</dt><dd>{rule.area}{rule.category ? ` · ${evidenceLabel(rule.category)}` : ''}</dd></div>
                  <div className="plx-kv-wide"><dt>Applies to evidence</dt><dd>{rule.evidence.map(evidenceLabel).join(', ') || 'Not recorded'}</dd></div>
                </dl>

                <h3>Findings in the risk register</h3>
                {risks.loading && !risksOk && <p className="cbx-hint" role="status">Loading findings…</p>}
                {risks.error && <p className="cbx-hint">Not shown: the register could not be loaded.</p>}
                {rule.counts && (
                  <>
                    <Counts c={rule.counts} />
                    {sevMix.length > 0 && <p className="cbx-hint">Some rows carry a different severity than the rule default (scanner severity or an override): {Object.entries(rule.counts.severities).map(([s, n]) => `${s} ${n}`).join(', ')}.</p>}
                    {rule.counts.total === 0 ? (
                      <p className="cbx-hint plx-zero">{zeroNote(rule.counts, registerTotal)}</p>
                    ) : (
                      <div className="arx-table adx-table plx-evidence" role="region" aria-labelledby="plx-ev-cap" tabIndex={0}>
                        <table>
                          <caption id="plx-ev-cap">Evidence: {findings.length} register row{findings.length === 1 ? '' : 's'} for {rule.id}</caption>
                          <thead><tr><th scope="col">Asset</th><th scope="col">Component</th><th scope="col">State</th><th scope="col">Latest scan</th><th scope="col">Severity</th><th scope="col">Last seen</th></tr></thead>
                          <tbody>
                            {findings.map((x) => (
                              <tr key={x.id}><th scope="row">{x.asset || '—'}</th><td>{x.component || '—'}</td><td>{x.state}</td><td>{x.seen}</td><td>{x.severity}</td><td>{x.last_seen ? formatEvidenceUtc(x.last_seen) : '—'}</td></tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                    {rule.counts.total > 0 && ctx.navigate && (
                      <p className="cbx-hint">Treat these in the <button type="button" className="rrx-link" onClick={() => ctx.navigate('risk_register')}>Quantum Risk Register</button>; search for <code>{rule.id}</code> there. This rule stays selected when you come back.</p>
                    )}
                  </>
                )}

                <h3>Why it matters</h3>
                <p>{rule.rationale || 'Not recorded.'}</p>
                <h3>What the rule checks</h3>
                {rule.params.length ? (
                  <ul className="adx-params">{rule.params.map(([k, v]) => <li key={k}><span>{k.replace(/_/g, ' ')}</span><b>{paramText(v)}</b></li>)}</ul>
                ) : <p className="cbx-hint">The rule records no parameters.</p>}
                <h3>What to change</h3>
                <p>{rule.change || 'Not recorded.'}</p>
                <h3>References</h3>
                {rule.sources.length ? (
                  <>
                    <ul className="adx-sources">{rule.sources.map((s, i) => <li key={i}>{sourceText(s)}</li>)}</ul>
                    <p className="cbx-hint">The ruleset records document, version and section but no link.</p>
                  </>
                ) : <p className="cbx-hint">The rule records no reference.</p>}
              </div>
            </section>
          )}
        </div>
      )}

      {risksOk && other.length > 0 && (
        <section className="esx-card" aria-labelledby="plx-other-title">
          <div className="esx-head"><h2 id="plx-other-title">Findings under rule IDs not in this ruleset</h2></div>
          <div className="esx-body">
            <p className="cbx-hint">{other.reduce((n, o) => n + o.counts.total, 0)} register rows under {other.length} rule ID{other.length === 1 ? '' : 's'} recorded by the scanner worker. Ruleset {version} has no definition for them, so only what the rows record is shown.</p>
            <div className="arx-table adx-table plx-evidence" role="region" aria-labelledby="plx-other-cap" tabIndex={0}>
              <table>
                <caption id="plx-other-cap" className="arx-sr">Findings by rule ID not in ruleset {version}</caption>
                <thead><tr><th scope="col">Rule ID</th><th scope="col">Title recorded</th><th scope="col">Unresolved</th><th scope="col">Resolved</th><th scope="col">Other states</th><th scope="col">Assets</th></tr></thead>
                <tbody>
                  {other.map((o) => <tr key={o.id}><th scope="row"><code>{o.id}</code></th><td>{o.title || 'Not recorded'}</td><td>{o.counts.unresolved}</td><td>{o.counts.resolved}</td><td>{o.counts.other}</td><td>{o.counts.assets}</td></tr>)}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}

