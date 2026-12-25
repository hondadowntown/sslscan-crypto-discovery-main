import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import RecordDrawer from '../components/RecordDrawer.jsx';
import { apiFetch } from '../api.js';
import {
  DOMAINS, FILTER_DEFAULTS, REQUIREMENT_FIELDS, RESULTS, RESULT_ORDER,
  baselineRows, drawerRecord, facetCounts, filterRequirements, requirementRows, requirementSummary, sortRequirements,
} from '../utils/requirementsView.js';

// PAGE-020 Target Requirements. Target policy = the stored compliance baselines and their controls
// (canonical IDs, text, version, approval state). Measured compliance = the server's evaluation of
// each control (GET /api/enterprise/compliance). Read-only: baselines are validated and turned on in
// Administration › Compliance Frameworks, which the server authorises and records.

const tabId = (d) => `trx-tab-${d.toLowerCase().replace(/[^a-z]+/g, '-')}`;

function ResultPill({ r }) {
  return <span className={`trx-result trx-result-${r.result_tone}`} title={RESULTS[r.result]?.meaning || ''}>{r.result_label}</span>;
}

// The reference profile shipped with the page. It has no approval record anywhere in the workspace,
// so it is labelled as reference guidance, not as an approved standard.
const REFERENCE_PROFILE = [
  ['Transport protocol', 'TLS 1.3 (RFC 8446)'],
  ['Key exchange (hybrid PQC)', 'X25519MLKEM768 (FIPS 203)'],
  ['Symmetric AEAD cipher', 'AES-256-GCM / ChaCha20-Poly1305'],
  ['Signatures and PKI', 'ECDSA P-384 / RSA-3072 → ML-DSA (FIPS 204)'],
];

export default function TargetRequirementsPage({ onNavigate }) {
  const [state, setState] = useState({ data: null, loading: true, error: '' });
  const [f, setF] = useState(FILTER_DEFAULTS);
  const [selected, setSelected] = useState(null);
  const tabRefs = useRef({});

  const load = useCallback(async () => {
    setState((s) => ({ ...s, loading: true, error: '' }));
    try {
      const data = await apiFetch('/api/enterprise/compliance');
      setState({ data, loading: false, error: '' });
    } catch (err) {
      setState({ data: null, loading: false, error: err.message || 'Request failed' });
    }
  }, []);
  useEffect(() => { load(); }, [load]);

  const ready = !state.loading && !state.error && Boolean(state.data);
  const errorText = state.error ? `Requirements could not be loaded (${state.error}).` : '';
  const baselines = useMemo(() => baselineRows(state.data), [state.data]);
  const all = useMemo(() => sortRequirements(requirementRows(state.data)), [state.data]);
  const sum = useMemo(() => requirementSummary(all, baselines), [all, baselines]);
  const rows = useMemo(() => filterRequirements(all, f), [all, f]);
  const domCounts = useMemo(() => facetCounts(all, f, 'domain'), [all, f]);
  const baseCounts = useMemo(() => facetCounts(all, f, 'baseline'), [all, f]);
  const resCounts = useMemo(() => facetCounts(all, f, 'result'), [all, f]);
  const domains = ['ALL', ...DOMAINS.filter((d) => all.some((r) => r.domain === d))];
  const results = RESULT_ORDER.filter((s) => all.some((r) => r.result === s));
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));
  const filtered = f.domain !== 'ALL' || f.baseline !== 'ALL' || f.result !== 'ALL' || f.q;

  const onTabKey = (e) => {
    const i = domains.indexOf(f.domain);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: domains.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const d = domains[(next + domains.length) % domains.length];
    set('domain', d);
    tabRefs.current[d]?.focus();
  };

  const columns = [
    { key: 'control_id', label: 'Control ID', sticky: true, render: (r) => <code className="trx-id">{r.control_id}</code> },
    { key: 'requirement', label: 'Requirement (target)', render: (r) => (<span className="trx-cell"><span>{r.requirement}</span><small className="cbx-hint">{r.domain}</small></span>) },
    { key: 'baseline', label: 'Source and version', searchValue: (r) => `${r.baseline} ${r.standard} ${r.authority}`, render: (r) => (<span className="trx-cell"><strong>{r.baseline}</strong><small className="cbx-hint">{r.standard}</small></span>) },
    { key: 'approval', label: 'Applicability', render: (r) => (<span className="trx-cell"><span className={`trx-appr trx-appr-${r.approval_key}`}>{r.approval}</span><small className="cbx-hint">{r.jurisdiction}</small></span>) },
    { key: 'evidence_expected', label: 'Evidence expected', render: (r) => <span className="trx-cell trx-evid">{r.evidence_expected}</span> },
    { key: 'result_label', label: 'Measured (server)', sortValue: (r) => r.result_rank, render: (r) => (
      <span className="trx-cell">
        <ResultPill r={r} />
        {r.observations != null && r.observations > 0 && <small className="cbx-hint">{r.observations} observation{r.observations === 1 ? '' : 's'} checked</small>}
        {r.failing_count != null && r.failing_count > 0 && <small className="trx-fail">{r.failing_count} asset{r.failing_count === 1 ? '' : 's'} failing</small>}
        {r.scope_assets.length > 0 && <small className="cbx-hint">Applies to {r.scope_assets.length} asset{r.scope_assets.length === 1 ? '' : 's'}</small>}
      </span>
    ) },
    { key: 'check_type', label: 'Check type', defaultHidden: true },
    { key: 'authority', label: 'Authority', defaultHidden: true },
  ];
  // CSV keeps the previous file name and, where the stored data has them, the previous headers.
  const exportColumns = [
    { key: 'control_id', label: 'Requirement ID' }, { key: 'domain', label: 'Domain' }, { key: 'standard', label: 'Standard' },
    { key: 'requirement', label: 'Requirement' }, { key: 'result_label', label: 'Status' }, { key: 'failing_count', label: 'Impacted Count' },
    { key: 'failing_assets', label: 'Impacted Hosts' }, { key: 'baseline_id', label: 'Baseline ID' }, { key: 'authority', label: 'Authority' },
    { key: 'version', label: 'Version' }, { key: 'approval', label: 'Approval State' }, { key: 'approval_detail', label: 'Approval Record' },
    { key: 'jurisdiction', label: 'Applies To' }, { key: 'evidence_expected', label: 'Evidence Expected' }, { key: 'observations', label: 'Observations' },
    { key: 'server_evidence', label: 'Evidence Used' }, { key: 'gaps', label: 'Gaps' }, { key: 'check_type', label: 'Check Type' },
  ];

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page trx-page">
      <section className="esx-card cbx-intro" aria-labelledby="trx-sum-title">
        <div className="esx-head"><h2 id="trx-sum-title">Target policy and measured compliance</h2><span className="cbx-hint">From the stored compliance baselines and the server's evaluation</span></div>
        <p className="cbx-lead">
          <strong>Target policy</strong> is what each baseline requires, with its source, version and approval state. <strong>Measured compliance</strong> is the server's result from scan evidence, and only for active baselines. A control with no evidence is <em>not assessed</em>, and a control that needs a document is <em>not verified</em>: neither is shown as meeting the target.
        </p>
        {!ready ? (
          <p className="cbx-hint" role={state.error ? 'alert' : 'status'}>
            {state.error ? errorText : 'Loading requirements…'}
            {state.error && <> <button type="button" className="esx-btn-ghost trx-retry" onClick={load}>Try again</button></>}
          </p>
        ) : (
          <dl className="cbx-stats trx-stats">
            <div><dt>Baselines</dt><dd>{sum.baselines}</dd><small>{sum.activeBaselines} active, {sum.baselines - sum.activeBaselines} target policy only</small></div>
            <div><dt>Controls</dt><dd>{sum.controls}</dd><small>{sum.measuredControls} measured, {sum.targetOnly} not measured</small></div>
            <div className="trx-stat-good"><dt>Meets target</dt><dd>{sum.meets}</dd><small>of {sum.measuredControls} measured</small></div>
            <div className="trx-stat-low"><dt>Gaps</dt><dd>{sum.fails + sum.partly}</dd><small>{sum.fails} do not meet, {sum.partly} partly</small></div>
            <div><dt>No result yet</dt><dd>{sum.notAssessed + sum.notVerified + sum.missing}</dd><small>{sum.notAssessed} not assessed · {sum.notVerified} need a document{sum.missing ? ` · ${sum.missing} no server result` : ''}</small></div>
          </dl>
        )}
      </section>

      <section className="esx-card cbx-card" aria-labelledby="trx-base-title">
        <div className="esx-head"><h2 id="trx-base-title">Baselines: source, version and approval</h2><span className="cbx-hint">Stored in this workspace</span></div>
        {!ready ? <p className="cbx-hint trx-pad">{state.error ? errorText : 'Loading…'}</p> : baselines.length === 0 ? (
          <p className="cbx-hint trx-pad">No compliance baseline is stored yet, so there is no target policy to show.</p>
        ) : (
          <ul className="trx-bases">
            {baselines.map((b) => (
              <li key={b.id} className={`trx-base trx-base-${b.approval_key}`}>
                <div className="trx-base-head"><strong>{b.name}</strong><span className={`trx-appr trx-appr-${b.approval_key}`}>{b.approval}</span></div>
                <dl className="trx-kv">
                  <div><dt>Authority</dt><dd>{b.authority || '—'}</dd></div>
                  <div><dt>Document</dt><dd>{b.framework_code || '—'}</dd></div>
                  <div><dt>Version</dt><dd>{b.version || '—'}</dd></div>
                  <div><dt>Applies to</dt><dd>{b.jurisdiction || '—'}</dd></div>
                  <div><dt>Controls</dt><dd>{b.control_count}</dd></div>
                </dl>
                <p className="cbx-hint">{b.approval_detail}</p>
                {b.applicability_notes && <p className="cbx-hint">{b.applicability_notes}</p>}
              </li>
            ))}
          </ul>
        )}
        {onNavigate && <p className="cbx-hint trx-pad">Baselines are validated and turned on in <button type="button" className="trx-link" onClick={() => onNavigate('admin_compliance')}>Administration › Compliance Frameworks</button>. This page does not change them.</p>}
      </section>

      <section className="esx-card cbx-card ivx-card" aria-label="Requirements">
        <div className="alx-toolbar" role="search" aria-label="Filter requirements">
          <label className="ent-field ent-field-search">
            <span>Search requirements</span>
            <input type="search" className="ent-search-input" placeholder="Control ID, requirement, baseline, authority…" value={f.q} onChange={(e) => set('q', e.target.value)} />
          </label>
          <label className="ent-field">
            <span>Baseline</span>
            <select value={f.baseline} onChange={(e) => set('baseline', e.target.value)}>
              <option value="ALL">All baselines ({baseCounts.ALL || 0})</option>
              {baselines.map((b) => <option key={b.id} value={b.id}>{b.name} ({baseCounts[b.id] || 0})</option>)}
            </select>
          </label>
          <label className="ent-field">
            <span>Measured result</span>
            <select value={f.result} onChange={(e) => set('result', e.target.value)}>
              <option value="ALL">Any result ({resCounts.ALL || 0})</option>
              {results.map((s) => <option key={s} value={s}>{RESULTS[s]?.label || s} ({resCounts[s] || 0})</option>)}
            </select>
          </label>
          {filtered && <button type="button" className="esx-btn-ghost" onClick={() => setF(FILTER_DEFAULTS)}>Clear filters</button>}
          <p className="cbx-hint alx-showing" aria-live="polite">{ready ? `${rows.length} of ${all.length} controls shown` : ''}</p>
        </div>
        <div className="ivx-tabbar">
          <div className="ivx-tabs" role="tablist" aria-label="Domain">
            {domains.map((d) => {
              const n = domCounts[d] || 0;
              return (
                <button key={d} ref={(el) => { tabRefs.current[d] = el; }} type="button" role="tab" id={tabId(d)} aria-selected={f.domain === d} aria-controls="trx-panel"
                  tabIndex={f.domain === d ? 0 : -1} className={`${f.domain === d ? 'is-on' : ''} ${ready && n === 0 ? 'is-zero' : ''}`} onClick={() => set('domain', d)} onKeyDown={onTabKey}>
                  {d === 'ALL' ? 'All domains' : d}
                  {ready && <><span aria-hidden="true">{n}</span><span className="arx-sr">, {n} controls</span></>}
                </button>
              );
            })}
          </div>
        </div>
        <div role="tabpanel" id="trx-panel" aria-labelledby={tabId(f.domain)} className="ivx-panel rgx-panel">
          <EnterpriseDataTable
            tableId="target-requirements-v2"
            title={f.domain === 'ALL' ? 'Requirement matrix' : `${f.domain} requirements`}
            subtitle="Gaps first. The requirement text and ID are as stored; the result column is the server's. Select a row for the detail."
            rows={rows}
            columns={columns}
            exportColumns={exportColumns}
            searchable={false}
            loading={state.loading}
            error={errorText}
            emptyTitle={all.length === 0 ? 'No requirements stored yet' : 'No control matches these filters'}
            emptyDescription={all.length === 0 ? 'Requirements appear once a compliance baseline with controls is stored.' : 'Clear the filters to see every control.'}
            onRowClick={setSelected}
            rowLabel={(r) => `${r.control_id} (${r.baseline})`}
            exportFilename="zeno-target-cryptographic-requirements.csv"
          />
        </div>
      </section>

      <section className="esx-card cbx-card" aria-labelledby="trx-ref-title">
        <div className="esx-head"><h2 id="trx-ref-title">Reference target profile</h2><span className="cbx-hint">Shipped with Zeno · not an approved record</span></div>
        <p className="cbx-hint trx-pad">Suggested settings for new deployments and migration planning. No approval of this profile is stored in this workspace; the approved policy is the active baselines above.</p>
        <dl className="trx-ref">
          {REFERENCE_PROFILE.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
        </dl>
      </section>

      {selected && (
        <RecordDrawer row={drawerRecord(selected)} raw={selected.raw} fields={REQUIREMENT_FIELDS} title={selected.control_id} kicker={`${selected.domain} · ${selected.baseline}`} onClose={() => setSelected(null)}>
          {(selected.failing_assets.length > 0 || selected.scope_assets.length > 0) && (
            <section className="cbx-sect" aria-labelledby="trx-assets">
              <h3 id="trx-assets">{selected.failing_assets.length ? `Failing assets (${selected.failing_assets.length})` : `Assets in scope (${selected.scope_assets.length})`}</h3>
              {selected.scope_assets.length > 0 && <p className="cbx-hint">A document check: these assets are in scope, not failing.</p>}
              <ul className="trx-assets">{(selected.failing_assets.length ? selected.failing_assets : selected.scope_assets).map((a) => <li key={a}><code>{a}</code></li>)}</ul>
            </section>
          )}
        </RecordDrawer>
      )}
    </div>
  );
}
