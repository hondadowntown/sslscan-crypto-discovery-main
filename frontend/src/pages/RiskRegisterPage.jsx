import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { apiFetch } from '../api.js';
import ScenarioDialog from '../components/ScenarioDialog.jsx';
import FindingGroups from '../components/FindingGroups.jsx';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import RecordDrawer from '../components/RecordDrawer.jsx';
import TreatmentDialog, { StatePill, useTreatmentFlow } from '../components/TreatmentDialog.jsx';
import { formatEvidenceUtc, sevBadge } from '../utils/uiHelpers.js';
import {
  ACTIONS, FILTER_DEFAULTS, FINDING_CLASSES, MATRIX_BANDS, RISK_FIELDS, TREATMENT_BY_STATE, assetIndex, groupFindings, groupSummary, SCENARIO_FIELDS, SEVERITY_ORDER, STATES,
  actionsFor, drawerRecord, facetCounts, filterRisks, riskRows, scenarioDetails, scenarioDrawerRecord, scenarioRows, scenarioSummary, sortRisks, summary, withScenarios,
} from '../utils/riskRegisterView.js';
import MoreInfo from '../components/MoreInfo.jsx';
import { handOff, takeFocus } from '../utils/focusHandoff.js';
import { planReadiness, scenarioFromFinding } from '../utils/handover.js';
import ActionMenu from '../components/ActionMenu.jsx';
import { ImpactBadge, ImpactPanel, ImpactSummary, RecordVersions } from '../components/ChangeImpact.jsx';
import { impactCounts, impactFromSources, impactOf } from '../utils/changeImpact.js';

// PAGE-019 Quantum Risk Register, in two parts (prompt 11):
//  - Cryptographic findings: GET /api/risk/register. Raised automatically when a rule matches scan
//    evidence; one row per rule, asset and component. A finding is not by itself a business risk.
//  - Risk scenarios: GET /api/risk/scenarios. Written and rated by a person; each links one or more
//    findings, which keep their ids, state and treatment.
// Finding rows come from GET /api/risk/register. A state change goes
// through the existing treatment workflow (App.updateTreatment -> POST /api/risk/treatment), which
// the server authorises (write:assessments) and audits; this page only asks for confirmation first.

const SEV_TABS = ['ALL', ...SEVERITY_ORDER];
const sevTabId = (s) => `rrx-sev-${s.toLowerCase()}`;
const fmt = (v) => formatEvidenceUtc(v) || v || '—';

const VIEWS = [['findings', 'Cryptographic findings'], ['scenarios', 'Risk scenarios']];

const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const CHANNEL_CLASS = { Quantum: 'quantum', Classical: 'conventional' };

export default function RiskRegisterPage({ risks = [], assets = [], loading = false, loadError = false, updateTreatment, onNavigate }) {
  // Contextual navigation (prompt 18): another page may ask to open a risk scenario or a finding.
  const [focus] = useState(() => ({ scenario: takeFocus('scenario'), finding: takeFocus('finding') }));
  const [f, setF] = useState(() => (focus.finding ? { ...FILTER_DEFAULTS, q: focus.finding } : FILTER_DEFAULTS));
  const [selected, setSelected] = useState(null);
  const tabRefs = useRef({});
  const viewRefs = useRef({});
  const [view, setView] = useState(focus.scenario ? 'scenarios' : 'findings');
  const [layout, setLayout] = useState(focus.finding ? 'flat' : 'grouped'); // prompt 12: recurring findings grouped; 'flat' = every finding
  const [scenarios, setScenarios] = useState([]);
  const [scenLoad, setScenLoad] = useState('loading');
  const [picked, setPicked] = useState(() => new Set());
  const [dialog, setDialog] = useState(null); // { scenario, preselected, opener }
  const [openScenario, setOpenScenario] = useState(focus.scenario);
  const [scenStatus, setScenStatus] = useState('');
  const [catalogue, setCatalogue] = useState(null); // rules catalogue, read when a scenario is first opened (threat references)
  const scenStatusRef = useRef(null);

  const loadScenarios = useCallback(async () => {
    try { const d = await apiFetch('/api/risk/scenarios'); setScenarios(Array.isArray(d) ? d : []); setScenLoad('ok'); }
    catch { setScenLoad('error'); }
  }, []);
  useEffect(() => { loadScenarios(); }, [loadScenarios]);

  const ready = !loading && !loadError;
  const errorText = loadError ? 'The findings register could not be loaded. Reload the page to try again.' : '';
  const all = useMemo(() => withScenarios(sortRisks(riskRows(risks)), scenarios), [risks, scenarios]);
  const scen = useMemo(() => scenarioRows(scenarios, all), [scenarios, all]);
  const assetIdx = useMemo(() => assetIndex(assets), [assets]);
  const scenSum = useMemo(() => scenarioSummary(scen, all), [scen, all]);
  const scenD = useMemo(() => scenarioDetails(scen, assetIdx), [scen, assetIdx]);
  const dueCount = scenD.filter((x) => x.reassess).length;
  // Prompt 24: change impact of findings and risk scenarios, from the same sources as DRIVE's reassessment.
  const impact = useMemo(() => impactFromSources({ risks, assets, scenarios, scenariosOk: scenLoad === 'ok' }), [risks, assets, scenarios, scenLoad]);
  const IMP_RANK = { review: 0, awaiting_validation: 1, current: 2 };
  const impactCol = (kind) => ({ key: 'change_impact', label: 'Change impact', sortValue: (x) => IMP_RANK[impactOf(impact.index, kind, x.id).status], exportValue: (x) => impactOf(impact.index, kind, x.id).label, render: (x) => <ImpactBadge impact={impactOf(impact.index, kind, x.id)} /> });
  const impCounts = useMemo(() => impactCounts(impact.index, ['finding', 'scenario'], impact.totals), [impact]);
  // An originating change in this register opens here; any other goes through the handover.
  const impNav = (tab, menu) => {
    if (tab !== 'register') { onNavigate?.(tab, menu); return; }
    const sid = takeFocus('scenario'); const fid = takeFocus('finding');
    if (sid) { setSelected(null); setView('scenarios'); setOpenScenario(sid); return; }
    const row = fid && all.find((x) => x.id === fid);
    if (row) { setOpenScenario(null); setView('findings'); setLayout('flat'); setF({ ...FILTER_DEFAULTS, q: fid }); setSelected(row); }
  };
  const scenOpen = openScenario ? scenD.find((x) => x.id === openScenario) : null;
  useEffect(() => {
    if (!openScenario || catalogue) return;
    apiFetch('/api/enterprise/rules').then((d) => setCatalogue({ ok: true, map: new Map((d?.rules || []).map((r) => [r.rule_id, r])) })).catch(() => setCatalogue({ ok: false, map: new Map() }));
  }, [openScenario, catalogue]);
  const togglePick = (id) => setPicked((p) => { const n = new Set(p); if (n.has(id)) n.delete(id); else n.add(id); return n; });
  const openDialog = (scenario, preselected, opener, reopen = null, reassess = null, draft = null) => setDialog({ scenario, preselected, opener, reopen, reassess, draft });
  // Cancel: back to the drawer the edit started from (it takes focus), or to the button that opened the dialog.
  const closeDialog = () => { const { opener, reopen } = dialog || {}; setDialog(null); if (reopen) setOpenScenario(reopen); else setTimeout(() => opener?.focus?.(), 0); };
  const onSaved = async (id) => {
    const editing = Boolean(dialog?.scenario);
    setDialog(null);
    if (editing) setOpenScenario(id);
    await loadScenarios();
    if (!editing) { setPicked(new Set()); setView('scenarios'); }
    setScenStatus(`Risk scenario ${id} ${dialog?.reassess ? 'reassessed' : editing ? 'saved' : 'created'}. The linked findings keep their state and treatment.`);
    if (!editing) setTimeout(() => scenStatusRef.current?.focus(), 0); // an edit returns to its drawer, which takes focus
  };
  const onViewKey = (e) => {
    const i = VIEWS.findIndex(([k]) => k === view);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: VIEWS.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const k = VIEWS[(next + VIEWS.length) % VIEWS.length][0];
    setView(k); viewRefs.current[k]?.focus();
  };
  const sum = useMemo(() => summary(all), [all]);
  const rows = useMemo(() => filterRisks(all, f), [all, f]);
  const sevCounts = useMemo(() => facetCounts(all, f, 'severity'), [all, f]);
  const stateCounts = useMemo(() => facetCounts(all, f, 'state'), [all, f]);
  const chanCounts = useMemo(() => facetCounts(all, f, 'channel'), [all, f]);
  const seenCounts = useMemo(() => facetCounts(all, f, 'seen'), [all, f]);
  const channels = useMemo(() => [...new Set(all.map((r) => r.channel))].sort(), [all]);
  const sevTabs = SEV_TABS.filter((s) => s === 'ALL' || ['Critical', 'High', 'Medium', 'Low'].includes(s) || all.some((r) => r.severity === s));
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));
  const filtered = f.state !== 'ALL' || f.channel !== 'ALL' || f.seen !== 'ALL' || f.q || f.severity !== 'ALL';

  const groups = useMemo(() => groupFindings(rows, assetIdx), [rows, assetIdx]);
  const gsum = useMemo(() => groupSummary(groupFindings(all, assetIdx)), [all, assetIdx]);
  const flow = useTreatmentFlow({ updateTreatment, rows });
  const { pending, status, statusRef } = flow;

  const onTabKey = (e) => {
    const i = sevTabs.indexOf(f.severity);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: sevTabs.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const t = sevTabs[(next + sevTabs.length) % sevTabs.length];
    set('severity', t);
    tabRefs.current[t]?.focus();
  };

  const columns = [
    { key: 'pick', label: 'Select', sortable: false, exportable: false, render: (r) => (
      <input type="checkbox" className="rsc-pick" checked={picked.has(r.id)} onClick={(e) => e.stopPropagation()} onChange={() => togglePick(r.id)} aria-label={`Select ${r.title} on ${r.asset_id} for a risk scenario`} />
    ) },
    { key: 'severity', label: 'Severity', sticky: true, sortValue: (r) => r.severity_rank, render: (r) => (
      <span className="rrx-sev"><span className={sevBadge(r.severity)}>{r.severity}</span>{r.override && <small className="cbx-hint">Override (automated: {r.automated_severity})</small>}</span>
    ) },
    { key: 'title', label: 'Finding', searchValue: (r) => `${r.title} ${r.rule_id} ${r.channel}`, render: (r) => (
      <span className="rrx-risk"><strong>{r.title}</strong><code>{r.rule_id}</code><small className="cbx-hint">{r.channel === 'Not recorded' ? 'Channel not recorded' : `${r.channel} channel`}{r.channel_derived && r.channel !== 'Not recorded' ? ' (from rule ID)' : ''}</small></span>
    ) },
    { key: 'asset_id', label: 'Affected entity', searchValue: (r) => `${r.asset_id} ${r.component}`, render: (r) => (<span className="rrx-risk"><strong>{r.asset_id}</strong><small className="cbx-hint">{r.component}</small></span>) },
    { key: 'observed', label: 'Evidence', sortValue: (r) => r.last_seen, render: (r) => (
      <span className="rrx-risk"><span className={r.seen === false ? 'rrx-unseen' : ''}>{r.observed}</span><small className="cbx-hint">Last seen {fmt(r.last_seen)}</small></span>
    ) },
    { key: 'channel', label: 'Channel', defaultHidden: true, render: (r) => (<span className="rrx-risk"><span>{r.channel}</span>{r.channel_derived && <small className="cbx-hint">{r.channel_source}</small>}</span>) },
    { key: 'kind', label: 'Type', defaultHidden: true },
    { key: 'scenario_ids', label: 'Risk scenarios', sortValue: (r) => r.scenario_count, render: (r) => (r.scenario_count ? <span className="rsc-ids">{r.scenario_ids.split(', ').map((x) => <code key={x}>{x}</code>)}</span> : <span className="cbx-hint">Not in a scenario</span>) },
    { key: 'owner', label: 'Owner', render: (r) => r.owner || <span className="cbx-hint">Not assigned</span> },
    { key: 'state', label: 'State', render: (r) => <StatePill r={r} /> },
    impactCol('finding'),
    { key: 'actions', label: 'Change state', sortable: false, render: (r) => actionCell(r) },
    { key: 'first_seen', label: 'First seen', defaultHidden: true, render: (r) => fmt(r.first_seen) },
    { key: 'target_date', label: 'Target date', defaultHidden: true, render: (r) => r.target_date || '—' },
    { key: 'id', label: 'Finding ID', defaultHidden: true },
  ];
  // The state change of one finding: the same control in the flat table and inside a group.
  function actionCell(r) {
      const acts = actionsFor(r.state_key);
      if (!acts.length) return <span className="cbx-hint">Not changed here (state “{r.state}”)</span>;
      return (
        <span className="rrx-actions" data-risk-actions={r.id}>
          {acts.length === 1 ? (
            <button type="button" className="esx-btn-ghost rrx-act" aria-haspopup="dialog" aria-label={`${ACTIONS[acts[0]].verb}: ${r.title} on ${r.asset_id}`}
              onClick={(e) => flow.open(r, acts[0], e.currentTarget)}>
              {ACTIONS[acts[0]].label}
            </button>
          ) : (
            <ActionMenu label="Change state" ariaLabel={`Change state: ${r.title} on ${r.asset_id}`}
              items={acts.map((a) => ({ id: a, label: ACTIONS[a].label, dialog: true, onSelect: (trigger) => flow.open(r, a, trigger) }))} />
          )}
        </span>
      );
  }
  // CSV keeps the columns of the previous export, in the same order, then the added ones.
  const exportColumns = [
    { key: 'id', label: 'ID' }, { key: 'asset_id', label: 'Asset' }, { key: 'rule_id', label: 'Rule' }, { key: 'component', label: 'Component' },
    { key: 'channel', label: 'Channel' }, { key: 'automated_severity', label: 'Automated Severity' }, { key: 'severity', label: 'Effective Severity' },
    { key: 'state', label: 'State' }, { key: 'first_seen', label: 'First Seen' }, { key: 'last_seen', label: 'Last Seen' },
    { key: 'title', label: 'Title' }, { key: 'channel_source', label: 'Channel Source' }, { key: 'observed', label: 'Latest Scan' },
    { key: 'owner', label: 'Owner' }, { key: 'target_date', label: 'Target Date' }, { key: 'updated_by', label: 'Last Changed By' }, { key: 'updated_at', label: 'Last Changed' },
    { key: 'override', label: 'Severity Override' },
    { key: 'kind', label: 'Finding Type' }, { key: 'scenario_ids', label: 'Risk Scenarios' },
    { key: 'class', label: 'Finding Class', exportValue: (r) => FINDING_CLASSES[CHANNEL_CLASS[r.channel] || 'unclassified'].label },
    { key: 'group', label: 'Finding Group', exportValue: (r) => { const a = assetIdx.get(r.asset_id); return `${r.rule_id} | ${a?.application || 'Not recorded'} | ${a?.asset_type || 'Not recorded'}`; } },
  ];

  const scenColumns = [
    { key: 'rating', label: 'Rating', sticky: true, sortValue: (x) => x.rating_rank, render: (x) => (<span className="rrx-risk"><span className={sevBadge(x.rating)}>{x.rating}</span>{x.rating_matches === false && <small className="cbx-hint">Matrix: {x.matrix_rating}</small>}</span>) },
    { key: 'title', label: 'Risk scenario', searchValue: (x) => `${x.title} ${x.id} ${x.description}`, render: (x) => (<span className="rrx-risk"><strong>{x.title}</strong><code>{x.id}</code>{x.reassess && <small className="rsc-due">Reassessment due</small>}</span>) },
    { key: 'service_text', label: 'Business service / asset', searchValue: (x) => `${x.service_text} ${x.entities.join(' ')}`, exportValue: (x) => `${x.service_text} | ${x.entities.join('; ')}`, render: (x) => (
      <span className="rrx-risk"><span>{x.services.length ? x.service_text : 'Service not recorded'}</span><small className="cbx-hint">{plural(x.entity_count, 'asset')}{x.entities.length > 0 && `: ${x.entities.slice(0, 2).join(', ')}${x.entities.length > 2 ? ` +${x.entities.length - 2}` : ''}`}</small></span>
    ) },
    { key: 'threat_text', label: 'Threat', render: (x) => (<span className="rrx-risk"><span>{x.threats[0]?.label || 'No linked finding'}</span>{x.threats.length > 1 && <small className="cbx-hint">+{x.threats.length - 1} more</small>}</span>) },
    { key: 'finding_count', label: 'Findings', render: (x) => (
      <span className="rrx-risk"><span>{plural(x.finding_count, 'finding')}</span><small className="cbx-hint">{x.worst_finding ? `Highest: ${x.worst_finding}` : 'None listed'}{x.missing_ids.length ? ` · ${x.missing_ids.length} no longer listed` : ''}</small></span>
    ) },
    { key: 'matrix_score', label: 'Likelihood × impact', sortValue: (x) => x.matrix_score ?? -1, render: (x) => (x.matrix_score == null ? <span className="cbx-hint">Not rated</span> : <span className="rsc-li">{x.likelihood} × {x.impact} = {x.matrix_score}</span>) },
    { key: 'treatment', label: 'Treatment', exportValue: (x) => `${x.treatment} (${x.state})`, render: (x) => (<span className="rrx-risk"><span>{x.treatment}</span><small className="cbx-hint">{x.state}</small></span>) },
    impactCol('scenario'),
    { key: 'owner', label: 'Owner', defaultHidden: true, render: (x) => x.owner || <span className="cbx-hint">Not assigned</span> },
    { key: 'updated_at', label: 'Last changed', defaultHidden: true, render: (x) => (<span className="rrx-risk"><span>{fmt(x.updated_at)}</span>{x.updated_by && <small className="cbx-hint">by {x.updated_by}</small>}</span>) },
    { key: 'reassess', label: 'Reassessment', defaultHidden: true, sortValue: (x) => x.reassess_reasons.length, exportValue: (x) => x.reassess_reasons.join(' '), render: (x) => (x.reassess ? x.reassess_reasons.join(' ') : 'Not due') },
    { key: 'likelihood', label: 'Likelihood', defaultHidden: true },
    { key: 'impact', label: 'Impact', defaultHidden: true },
    { key: 'id', label: 'Scenario ID', defaultHidden: true },
  ];

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page rrx-page">
      <div className="rsc-views" role="tablist" aria-label="Register">
        {VIEWS.map(([k, label]) => (
          <button key={k} ref={(el) => { viewRefs.current[k] = el; }} type="button" role="tab" id={`rsc-view-${k}`} aria-selected={view === k} aria-controls={`rsc-panel-${k}`}
            tabIndex={view === k ? 0 : -1} className={view === k ? 'is-on' : ''} onClick={() => setView(k)} onKeyDown={onViewKey}>
            {label}
            <span className="rsc-n">{k === 'findings' ? (ready ? all.length : '…') : (scenLoad === 'ok' ? scen.length : scenLoad === 'error' ? '!' : '…')}</span>
          </button>
        ))}
      </div>
      <p ref={scenStatusRef} tabIndex={-1} className={scenStatus ? 'rrx-status' : 'arx-sr'} role="status">{scenStatus}</p>
      <ImpactSummary counts={impCounts} kinds={view === 'scenarios' ? ['scenario', 'finding'] : ['finding', 'scenario']} ready={ready && scenLoad !== 'loading'} id="rrx-imp-sum" />

      {view === 'findings' && (
      <div role="tabpanel" id="rsc-panel-findings" aria-labelledby="rsc-view-findings" className="rsc-panel">
      <section className="esx-card cbx-intro" aria-labelledby="rrx-sum-title">
        <div className="esx-head"><h2 id="rrx-sum-title">Findings summary</h2><span className="cbx-hint">Raised automatically when a rule matches scan evidence: one row per rule, asset and component. A finding is not by itself a business risk.</span></div>
        {!ready ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? errorText : 'Loading the findings…'}</p> : (
          <dl className="cbx-stats rrx-stats">
            <div><dt>Findings</dt><dd>{sum.total}</dd><small>{sum.critical} critical · {sum.high} high</small></div>
            <div className="rrx-stat-open"><dt>Open, seen in latest scan</dt><dd>{sum.openSeen}</dd><small>{sum.openUnseen ? `${sum.openUnseen} more open, not seen in latest scan` : 'None open but unseen'}</small></div>
            <div><dt>In progress</dt><dd>{sum.progress}</dd><small>{sum.owned} of {sum.total} have an owner</small></div>
            <div><dt>Resolved</dt><dd>{sum.resolved}</dd><small>{sum.resolvedStillSeen ? `${sum.resolvedStillSeen} still seen in latest scan` : 'None seen again'}</small></div>
            {sum.other > 0 && <div><dt>Other state</dt><dd>{sum.other}</dd><small>Stored states this page does not set</small></div>}
            <div><dt>Finding groups</dt><dd>{gsum.groups}</dd><small>{gsum.findings} findings on {gsum.assets} {gsum.assets === 1 ? 'asset' : 'assets'}; same rule, application and asset type</small></div>
            <div className="fgx-stat-quantum"><dt>{FINDING_CLASSES.quantum.label}</dt><dd>{gsum.classes.quantum.findings}</dd><small>{plural(gsum.classes.quantum.groups, 'group')} · {plural(gsum.classes.quantum.assets, 'asset')}{sum.quantumDerived ? ` · ${sum.quantumDerived} classed by rule ID family` : ''}</small></div>
            <div className="fgx-stat-conventional"><dt>{FINDING_CLASSES.conventional.label}</dt><dd>{gsum.classes.conventional.findings}</dd><small>{plural(gsum.classes.conventional.groups, 'group')} · {plural(gsum.classes.conventional.assets, 'asset')}</small></div>
            {gsum.classes.unclassified.findings > 0 && <div><dt>{FINDING_CLASSES.unclassified.label}</dt><dd>{gsum.classes.unclassified.findings}</dd><small>{FINDING_CLASSES.unclassified.meaning}</small></div>}
            <div><dt>In a risk scenario</dt><dd>{scenLoad === 'ok' ? scenSum.linked : '—'}</dd><small>{scenLoad === 'ok' ? `${scenSum.unlinked} not linked to any scenario` : scenLoad === 'error' ? 'Risk scenarios could not be loaded' : 'Loading…'}</small></div>
          </dl>
        )}
        <MoreInfo id="risk-summary">
          <p className="cbx-lead">
            A <strong>finding</strong> is raised automatically by a rule; it records a rule violation or an observation, the affected entity and the evidence. It is not counted as a business risk on its own: select the findings that together make one, then <strong>Create risk scenario</strong> to write and rate it. A finding is <strong>open</strong> until treatment starts. <strong>Seen in latest scan</strong> means the most recent scan of the asset still found it; <strong>not seen</strong> means that scan did not find it again, so it is not counted as an open, current risk. A state change asks for confirmation, is checked by the server against your role and is written to the audit log.
          </p>
          {ready && onNavigate && <p className="cbx-hint rrx-audit">Every state change is listed in <button type="button" className="rrx-link" onClick={() => onNavigate('audit_logs')}>Audit Logs</button>, with the user and time.</p>}
        </MoreInfo>
      </section>

      <section className="esx-card cbx-card ivx-card" aria-label="Findings">
        <div className="alx-toolbar" role="search" aria-label="Filter findings">
          <label className="ent-field ent-field-search">
            <span>Search findings</span>
            <input type="search" className="ent-search-input" placeholder="Asset, rule, component, title, owner…" value={f.q} onChange={(e) => set('q', e.target.value)} />
          </label>
          <label className="ent-field">
            <span>State</span>
            <select value={f.state} onChange={(e) => set('state', e.target.value)}>
              <option value="ALL">All states ({stateCounts.ALL || 0})</option>
              {Object.keys(STATES).filter((k) => k !== 'other' || sum.other).map((k) => <option key={k} value={k}>{STATES[k].label} ({stateCounts[k] || 0})</option>)}
            </select>
          </label>
          <label className="ent-field">
            <span>Class</span>
            <select value={f.channel} onChange={(e) => set('channel', e.target.value)}>
              <option value="ALL">All classes ({chanCounts.ALL || 0})</option>
              {channels.map((c) => <option key={c} value={c}>{CHANNEL_CLASS[c] ? FINDING_CLASSES[CHANNEL_CLASS[c]].label : c} ({chanCounts[c] || 0})</option>)}
            </select>
          </label>
          <label className="ent-field">
            <span>Latest scan</span>
            <select value={f.seen} onChange={(e) => set('seen', e.target.value)}>
              <option value="ALL">Any ({seenCounts.ALL || 0})</option>
              <option value="true">Seen in latest scan ({seenCounts.true || 0})</option>
              <option value="false">Not seen in latest scan ({seenCounts.false || 0})</option>
            </select>
          </label>
          {filtered && <button type="button" className="esx-btn-ghost" onClick={() => setF(FILTER_DEFAULTS)}>Clear filters</button>}
          <p className="cbx-hint alx-showing" aria-live="polite">{ready ? `${rows.length} of ${all.length} findings shown` : ''}</p>
        </div>
        <div className="rsc-pickbar" aria-live="polite">
          {picked.size > 0 ? (
            <>
              <span><strong>{picked.size}</strong> {picked.size === 1 ? 'finding' : 'findings'} selected</span>
              <button type="button" className="esx-btn-primary" aria-haspopup="dialog" onClick={(e) => openDialog(null, [...picked], e.currentTarget)}>Create risk scenario</button>
              <button type="button" className="esx-btn-ghost" onClick={() => setPicked(new Set())}>Clear selection</button>
            </>
          ) : <span className="cbx-hint">Select the findings that together make one business risk to create a risk scenario.</span>}
        </div>
        <p ref={statusRef} tabIndex={-1} className={status ? 'rrx-status' : 'arx-sr'} role="status">{status}</p>
        <div className="ivx-tabbar">
          <div className="ivx-tabs" role="tablist" aria-label="Severity">
            {sevTabs.map((s) => {
              const n = sevCounts[s === 'ALL' ? 'ALL' : s] || 0;
              return (
                <button key={s} ref={(el) => { tabRefs.current[s] = el; }} type="button" role="tab" id={sevTabId(s)} aria-selected={f.severity === s} aria-controls="rrx-panel"
                  tabIndex={f.severity === s ? 0 : -1} className={`${f.severity === s ? 'is-on' : ''} ${ready && n === 0 ? 'is-zero' : ''}`} onClick={() => set('severity', s)} onKeyDown={onTabKey}>
                  {s === 'ALL' ? 'All severities' : s}
                  {ready && <><span aria-hidden="true">{n}</span><span className="arx-sr">, {n} findings</span></>}
                </button>
              );
            })}
          </div>
        </div>
        <div role="tabpanel" id="rrx-panel" aria-labelledby={sevTabId(f.severity)} className="ivx-panel rgx-panel">
          <div className="fgx-layout" role="group" aria-label="Show findings">
            <button type="button" aria-pressed={layout === 'grouped'} className={layout === 'grouped' ? 'is-on' : ''} onClick={() => setLayout('grouped')}>Grouped{ready ? ` (${groups.length})` : ''}</button>
            <button type="button" aria-pressed={layout === 'flat'} className={layout === 'flat' ? 'is-on' : ''} onClick={() => setLayout('flat')}>Every finding{ready ? ` (${rows.length})` : ''}</button>
            <span className="cbx-hint">{layout === 'grouped' ? 'Same rule, application and asset type in one group; expand a group to see each finding. CSV export is under Every finding.' : 'One row per finding, most severe first.'}</span>
          </div>
          {layout === 'grouped' ? (!ready ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? errorText : 'Loading the findings…'}</p> : (
            <FindingGroups groups={groups} picked={picked} togglePick={togglePick} actionCell={actionCell} onDetails={setSelected} />
          )) : (
          <EnterpriseDataTable
            tableId="risk-register-v2"
            title={f.severity === 'ALL' ? 'All findings' : `${f.severity} findings`}
            subtitle="Most severe first."
            rows={rows}
            columns={columns}
            exportColumns={exportColumns}
            searchable={false}
            loading={loading}
            error={errorText}
            emptyTitle={all.length === 0 ? 'No findings recorded yet' : 'No finding matches these filters'}
            emptyDescription={all.length === 0 ? 'Findings appear after a scan finishes and the rules assess its evidence.' : 'Clear the filters to see every finding.'}
            onRowClick={setSelected}
            rowLabel={(r) => `${r.title} on ${r.asset_id}`}
            exportFilename="zeno-quantum-risk-register.csv"
          />
          )}
        </div>
      </section>
      </div>
      )}

      {view === 'scenarios' && (
      <div role="tabpanel" id="rsc-panel-scenarios" aria-labelledby="rsc-view-scenarios" className="rsc-panel">
        <section className="esx-card cbx-intro" aria-labelledby="rsc-sum-title">
          <div className="esx-head">
            <h2 id="rsc-sum-title">Risk scenarios</h2>
            <span className="cbx-hint">Business risks written and rated by a person. Each links the findings that contribute to it.</span>
            <button type="button" className="esx-btn-primary rsc-new" aria-haspopup="dialog" disabled={!ready || !all.length} onClick={(e) => openDialog(null, [...picked], e.currentTarget)}>New risk scenario</button>
          </div>
          {scenLoad === 'loading' ? <p className="cbx-hint" role="status">Loading risk scenarios…</p> : scenLoad === 'error' ? <p className="cbx-hint" role="alert">Risk scenarios could not be loaded. Reload the page to try again.</p> : (
            <dl className="cbx-stats rrx-stats">
              <div><dt>Risk scenarios</dt><dd>{scenSum.total}</dd><small>{scenSum.critical} critical · {scenSum.high} high</small></div>
              <div><dt>Due for reassessment</dt><dd>{dueCount}</dd><small>{scenSum.draft} draft · rating, findings or evidence changed</small></div>
              <div><dt>Findings in a scenario</dt><dd>{scenSum.linked}</dd><small>of {scenSum.findings} findings</small></div>
              <div><dt>Findings not in a scenario</dt><dd>{scenSum.unlinked}</dd><small>Not every finding is a business risk</small></div>
            </dl>
          )}
        </section>
        {scenLoad === 'ok' && (
          <section className="esx-card cbx-card ivx-card" aria-label="Risk scenario list">
            <EnterpriseDataTable
              tableId="risk-scenarios"
              title="All risk scenarios"
              subtitle="Highest rating first. Open a scenario for its methodology, calculation inputs, threat references and evidence."
              rows={scenD}
              columns={scenColumns}
              emptyTitle="No risk scenario yet"
              emptyDescription="In Cryptographic findings, select the findings that together make one business risk, then Create risk scenario."
              onRowClick={(x) => setOpenScenario(x.id)}
              rowLabel={(x) => x.title}
              exportFilename="zeno-risk-scenarios.csv"
            />
          </section>
        )}
      </div>
      )}

      {selected && (
        <RecordDrawer row={drawerRecord(selected)} raw={selected.raw} fields={RISK_FIELDS} title={selected.title} kicker={`${selected.severity} finding · ${selected.asset_id}`} onClose={() => setSelected(null)}>
          <ImpactPanel impact={impactOf(impact.index, 'finding', selected.id)} navigate={impNav} id="rrx-imp-f" />
          <section className="cbx-sect" aria-labelledby="rsc-in">
            <h3 id="rsc-in">Risk scenarios</h3>
            {selected.scenario_count ? <p>{selected.scenario_count === 1 ? 'Contributes to' : 'Contributes to these'}: {selected.scenario_ids.split(', ').map((sid, k) => <React.Fragment key={sid}>{k ? ', ' : ''}<button type="button" className="rrx-link" onClick={() => { setSelected(null); setView('scenarios'); setOpenScenario(sid); }}>{sid}</button></React.Fragment>)}</p> : <p className="cbx-hint">Not part of a risk scenario.</p>}
            {(() => {
              // Prompt 23: findings → risk scenario, with this finding and its open siblings preselected.
              const h = scenarioFromFinding(selected, all, assetIdx);
              return (
                <p className="rsc-acts">
                  <button type="button" className={selected.scenario_count ? 'esx-btn-ghost' : 'esx-btn-primary'} aria-haspopup="dialog" onClick={(e) => { const opener = e.currentTarget; setSelected(null); openDialog(null, h.ids, opener, null, null, h.draft); }}>
                    {selected.scenario_count ? 'Create another risk scenario' : 'Create risk scenario'} from this finding{h.ids.length > 1 ? ` and ${h.ids.length - 1} like it` : ''}
                  </button>
                </p>
              );
            })()}
          </section>
          <RecordVersions subjects={[selected.id]} navigate={onNavigate} id="rrx-hist" title="Treatment history: versions and decisions" />
        </RecordDrawer>
      )}
      {scenOpen && (
        <RecordDrawer row={scenarioDrawerRecord(scenOpen)} raw={scenarios.find((x) => x.id === scenOpen.id)} fields={SCENARIO_FIELDS} title={scenOpen.title} kicker={`${scenOpen.rating} risk scenario · ${scenOpen.id}`} onClose={() => setOpenScenario(null)}>
          <ImpactPanel impact={impactOf(impact.index, 'scenario', scenOpen.id)} navigate={impNav} id="rsc-imp" />
          <section className="cbx-sect" aria-labelledby="rsc-re">
            <h3 id="rsc-re">Reassessment</h3>
            {scenOpen.reassess ? <ul className="rsc-why">{scenOpen.reassess_reasons.map((r) => <li key={r}>{r}</li>)}</ul> : <p className="cbx-hint">Nothing has changed since the last assessment ({fmt(scenOpen.updated_at)}{scenOpen.updated_by ? `, by ${scenOpen.updated_by}` : ''}).</p>}
            <p className="rsc-acts">
              <button type="button" className="esx-btn-primary" aria-haspopup="dialog" onClick={() => { const sc = { ...scenOpen }; setOpenScenario(null); openDialog(sc, [], null, sc.id, sc.reassess_reasons); }}>Reassess</button>
              <button type="button" className="esx-btn-ghost" aria-haspopup="dialog" onClick={() => { const sc = { ...scenOpen }; setOpenScenario(null); openDialog(sc, [], null, sc.id); }}>Edit scenario</button>
            </p>
          </section>
          {onNavigate && (() => {
            // Prompt 23: an approved treatment goes to migration planning with the scenario id.
            const pr = planReadiness(scenOpen);
            return (
              <section className="cbx-sect" aria-labelledby="rsc-next">
                <h3 id="rsc-next">Next: DESIGN</h3>
                <p className="cbx-hint">{pr.text}</p>
                <p className="rsc-acts"><button type="button" className="esx-btn-primary" disabled={!pr.ok} onClick={() => { handOff('plan', scenOpen.id); onNavigate('roadmap'); }}>Plan migration for {scenOpen.id}</button></p>
              </section>
            );
          })()}
          <RecordVersions subjects={[scenOpen.id]} navigate={onNavigate} id="rsc-ver" />
          <section className="cbx-sect" aria-labelledby="rsc-calc">
            <h3 id="rsc-calc">Calculation inputs</h3>
            <dl className="rsc-calc">
              <div><dt>Likelihood</dt><dd>{scenOpen.likelihood === '' ? 'Not rated' : `${scenOpen.likelihood} of 5`}</dd></div>
              <div><dt>Impact</dt><dd>{scenOpen.impact === '' ? 'Not rated' : `${scenOpen.impact} of 5`}</dd></div>
              <div><dt>Likelihood × impact</dt><dd>{scenOpen.matrix_score ?? '—'}</dd></div>
              <div><dt>Reference matrix rating</dt><dd>{scenOpen.matrix_rating || '—'}</dd></div>
              <div><dt>Assessed rating</dt><dd>{scenOpen.rating}</dd></div>
              <div><dt>Treatment decision</dt><dd>{scenOpen.treatment} <small className="cbx-hint">{scenOpen.treatment_note}</small></dd></div>
            </dl>
          </section>
          <section className="cbx-sect" aria-labelledby="rsc-method">
            <h3 id="rsc-method">Assessment methodology</h3>
            <p>The rating is the assessor’s, not computed from the findings. The reference matrix multiplies likelihood (1–5) by impact (1–5), with the same bands as the risk heat map: {MATRIX_BANDS.map(([min, r], i) => `${r} ${i === 0 ? `${min}–25` : `${min}–${MATRIX_BANDS[i - 1][0] - 1}`}`).join(', ')}. A rating that differs from the matrix is allowed and flagged for reassessment.</p>
            <p>The treatment decision is the scenario state: {Object.entries(TREATMENT_BY_STATE).map(([k, v]) => `${k}: ${v.decision}`).join('; ')}. Business services come from the application recorded on each affected asset; threats from the class and criterion of each linked finding’s rule.</p>
          </section>
          <section className="cbx-sect" aria-labelledby="rsc-threat">
            <h3 id="rsc-threat">Threats and references</h3>
            {scenOpen.threats.length ? <ul className="rsc-flist">{scenOpen.threats.map((t) => <li key={t.id}><strong>{t.label}</strong> <small className="cbx-hint">{plural(t.count, 'finding')}</small><br /><span className="cbx-hint">{t.meaning}</span></li>)}</ul> : <p className="cbx-hint">No linked finding is in the register.</p>}
            <ul className="rsc-flist rsc-refs">
              {scenOpen.rules.map((id) => {
                const rule = catalogue?.map.get(id);
                const fromFinding = scenOpen.findings.find((x) => x.rule_id === id)?.sources;
                const refs = rule ? (rule.authoritative_sources || []).map((a) => [a.authority, a.document, a.version && `(${a.version})`, a.section && `§${a.section}`].filter(Boolean).join(' ')).join('; ') : fromFinding;
                return <li key={id}><code>{id}</code>{rule?.rule_version ? <small className="cbx-hint"> v{rule.rule_version}</small> : null} <span>{refs || (catalogue ? 'Not in the rules catalogue; no source recorded.' : 'Loading references…')}</span></li>;
              })}
            </ul>
            {catalogue && !catalogue.ok && <p className="cbx-hint" role="note">The rules catalogue could not be loaded; references recorded on the findings are shown.</p>}
          </section>
          <section className="cbx-sect" aria-labelledby="rsc-linked">
            <h3 id="rsc-linked">Supporting findings and evidence ({scenOpen.finding_count})</h3>
            <ul className="rsc-flist">
              {scenOpen.findings.map((x) => (
                <li key={x.id}><span className={sevBadge(x.severity)}>{x.severity}</span> <strong>{x.title}</strong> <small className="cbx-hint">{x.asset_id} · {x.id} · {x.state}</small><br /><small className="cbx-hint">{x.component || x.rule_id} · {x.observed}{x.last_seen ? ` · last seen ${fmt(x.last_seen)}` : ''}</small></li>
              ))}
              {scenOpen.missing_ids.map((id) => <li key={id}><code>{id}</code> <small className="cbx-hint">No longer in the findings register</small></li>)}
            </ul>
          </section>
        </RecordDrawer>
      )}
      {dialog && <ScenarioDialog scenario={dialog.scenario} preselected={dialog.preselected} reassess={dialog.reassess} draft={dialog.draft} findings={all} onCancel={closeDialog} onSaved={onSaved} />}
      {pending && <TreatmentDialog row={pending.row} actionKey={pending.actionKey} onCancel={flow.cancel} onConfirm={flow.confirm} />}
    </div>
  );
}
