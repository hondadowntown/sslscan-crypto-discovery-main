import React, { useEffect, useMemo, useRef, useState } from 'react';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import RecordDrawer from '../components/RecordDrawer.jsx';
import TreatmentDialog, { StatePill, useTreatmentFlow } from '../components/TreatmentDialog.jsx';
import { formatEvidenceUtc, sevBadge } from '../utils/uiHelpers.js';
import { ACTIONS, RISK_FIELDS, SEVERITY_ORDER, STATES, actionsFor, drawerRecord, riskRows, scenarioDetails, scenarioRows, sortRisks } from '../utils/riskRegisterView.js';
import { WAVE_IDS, backlogFacets, backlogRows, buildInitiatives, filterBacklog, progressOf, verificationOf, waveById } from '../utils/roadmapView.js';
import { LIFECYCLE, LIFECYCLE_ORDER, REVIEW_MODULES, REVIEW_TRIGGERS, VALIDATION_TONE, changeHistory, executionRows, executionSummary, reassessmentQueue, traceInitiatives } from '../utils/traceView.js';
import useTraceSources from '../components/useTraceSources.js';
import useChangeHistory from '../components/useChangeHistory.js';
import { handOff, takeFocus } from '../utils/focusHandoff.js';
import { encodeTargets, validationTargets } from '../utils/handover.js';
import { ACTIONS_UI_DEFAULT, ACTION_EXPORT_COLUMNS, MILESTONE_STATES, PRIORITY_BASIS, milestones } from '../utils/actionsView.js';
import MoreInfo from '../components/MoreInfo.jsx';
import ActionMenu from '../components/ActionMenu.jsx';
import { ImpactBadge, ImpactPanel, ImpactSummary, openLink } from '../components/ChangeImpact.jsx';
import { impactCounts, impactIndex, impactOf, recordVersions } from '../utils/changeImpact.js';

// PAGE-023 Actions & Milestones. Actions are the risk register's rows (GET /api/risk/register): one
// lifecycle, the treatment state. A milestone is a migration wave; its counts are its actions. A state
// change asks for confirmation and goes through App.updateTreatment -> POST /api/risk/treatment
// (server: write:assessments, audited). "Open Run Scan" only navigates; nothing here starts a scan.
// Prompt 19: the page leads with the execution register, one row per migration activity (initiative),
// most in need of attention first; history, technical records and documentation are in its detail view,
// and the finding-level action queue is one level down.
// Prompt 20: implementation (treatment Resolved, a person's record) and validation (the latest scan no
// longer finds it) are separate states: Planned, In Progress, Implemented, Awaiting Validation,
// Validated, Closed. Nothing is stored for them; they are read from the findings, scans and scenarios.
// Prompt 21: continuous reassessment. Failed validation, an exposure found again and new evidence flag
// the DISCOVER, DIAGNOSE and DESIGN records to review (links only; nothing is changed here). An
// activity's change history is read from the audit log, which keeps previous values and reasons.

const fmt = (v) => formatEvidenceUtc(v) || v || '—';
const stateTabId = (s) => `amx-state-${s.toLowerCase()}`;
const START_NOTE = 'This changes only the action’s treatment state. It does not deploy a fix, change the host or start a scan. The action counts as verified only after a later scan of the host no longer finds the risk.';

const ACTION_FIELDS = [
  { key: 'wave_name', label: 'Wave', group: 'Plan' },
  { key: 'wave_basis', label: 'Why this wave', group: 'Plan' },
  { key: 'verification', label: 'Verification', group: 'Plan' },
  ...RISK_FIELDS,
];
const EXEC_FIELDS = [
  { key: 'title', label: 'Activity', group: 'Activity' },
  { key: 'system', label: 'Affected system', group: 'Activity' },
  { key: 'priority', label: 'Priority', group: 'Activity' },
  { key: 'owner_text', label: 'Owner', group: 'Execution' },
  { key: 'lifecycle_text', label: 'State', group: 'Execution' },
  { key: 'due_text', label: 'Earliest target date', group: 'Execution' },
  { key: 'completion_text', label: 'Implementation', group: 'Execution' },
  { key: 'validation_text', label: 'Validation', group: 'Execution' },
  { key: 'trace_label', label: 'Traced to', group: 'Execution' },
];
const execRecord = (x) => ({
  title: x.title, system: x.system, priority: x.priority, owner_text: x.owner || 'Not assigned', lifecycle_text: `${x.lifecycle_label}: ${LIFECYCLE[x.lifecycle].meaning}`,
  due_text: x.due ? `${x.due}${x.overdue ? ` (${x.overdue} overdue)` : ''}` : 'No target date set',
  completion_text: `${x.completion}% (${x.resolved} of ${x.finding_count} ${x.finding_count === 1 ? 'finding' : 'findings'} marked Resolved)`,
  validation_text: `${x.validated} of ${x.finding_count} validated by scan evidence${x.failed ? `, ${x.failed} still found after the fix` : ''}`, trace_label: x.trace_label,
});
const actionRecord = (r) => ({ ...drawerRecord(r), wave_name: r.wave_name, wave_basis: r.wave_basis, verification: verificationOf(r).label });

export default function ActionsMilestonesPage({ risks = [], assets = [], loading = false, loadError = false, updateTreatment, navigate, ui, setUi }) {
  const [localUi, setLocalUi] = useState(ACTIONS_UI_DEFAULT);
  const f = { ...ACTIONS_UI_DEFAULT, ...(ui || localUi) };
  const setF = setUi || setLocalUi;
  const [selected, setSelected] = useState(null);
  // Prompt 23: an activity handed over from the Migration Roadmap opens at its validation.
  const [handed] = useState(() => takeFocus('activity'));
  const [openAct, setOpenAct] = useState(handed);
  const [queueOpen, setQueueOpen] = useState(false);
  const tabRefs = useRef({});
  const queueRef = useRef(null);

  const ready = !loading && !loadError;
  const errorText = loadError ? 'The risk register could not be loaded, so there are no actions to show. Reload the page to try again.' : '';
  const all = useMemo(() => backlogRows(sortRisks(riskRows(risks))), [risks]);
  const ms = useMemo(() => milestones(all), [all]);
  const src = useTraceSources();
  const initiatives = useMemo(() => buildInitiatives(all, assets), [all, assets]);
  const scD = useMemo(() => scenarioDetails(scenarioRows(src.scenarios, all), assets), [src.scenarios, all, assets]);
  const trace = useMemo(() => traceInitiatives(initiatives, scD, src.catalogue, src.scenariosOk), [initiatives, scD, src.catalogue, src.scenariosOk]);
  const exec = useMemo(() => executionRows(initiatives, trace, new Date(), assets), [initiatives, trace, assets]);
  const xSum = useMemo(() => executionSummary(exec), [exec]);
  const xById = useMemo(() => new Map(exec.map((x) => [x.id, x])), [exec]);
  const act = openAct ? xById.get(openAct) : null;
  const actReady = Boolean(act);
  useEffect(() => {
    if (!handed || !actReady) return undefined;
    const t = setTimeout(() => document.getElementById('amx-val')?.scrollIntoView({ block: 'start' }), 50);
    return () => clearTimeout(t);
  }, [handed, actReady]);
  const validateIn = (x) => { handOff('validate', encodeTargets(validationTargets(x, assets))); navigate?.('start'); };
  const queue = useMemo(() => reassessmentQueue(exec, all, scD, assets), [exec, all, scD, assets]);
  const [queueMore, setQueueMore] = useState(false);
  // Prompt 24: one change-impact status per record, the same as in DISCOVER, DIAGNOSE and DESIGN.
  const impact = useMemo(() => impactIndex(queue, exec), [queue, exec]);
  const impCounts = useMemo(() => impactCounts(impact, ['activity', 'finding'], { activity: exec.length, finding: all.length }), [impact, exec.length, all.length]);
  const impNav = (tab, menu) => { if (tab === 'treatment') { const id = takeFocus('activity'); if (id) setOpenAct(id); return; } navigate?.(tab, menu); };
  const histSubjects = useMemo(() => (act ? [...act.finding_ids, ...act.trace.scenarios.map((sc) => sc.id)] : []), [act]);
  const hist = useChangeHistory(histSubjects, Boolean(act));
  const histRows = useMemo(() => recordVersions(changeHistory(hist.entries)), [hist.entries]);
  const go = (tab, target, id) => { if (target) handOff(target, id); navigate?.(tab); };
  const overall = useMemo(() => progressOf(all), [all]);
  const owned = all.filter((r) => r.owner).length;
  const rows = useMemo(() => { const r = filterBacklog(all, f); const ids = f.activity ? new Set(xById.get(f.activity)?.finding_ids || []) : null; return ids ? r.filter((x) => ids.has(x.id)) : r; }, [all, f, xById]);
  const stateCounts = useMemo(() => backlogFacets(all, f, 'state'), [all, f]);
  const sevCounts = useMemo(() => backlogFacets(all, f, 'severity'), [all, f]);
  const seenCounts = useMemo(() => backlogFacets(all, f, 'seen'), [all, f]);
  const waveCounts = useMemo(() => {
    const base = filterBacklog(all, { ...f, wave: 'ALL' });
    const out = { ALL: base.length };
    for (const r of base) out[r.wave] = (out[r.wave] || 0) + 1;
    return out;
  }, [all, f]);
  const stateTabs = ['ALL', 'open', 'progress', 'resolved', ...(overall.other ? ['other'] : [])];
  const set = (k, v) => setF((x) => ({ ...ACTIONS_UI_DEFAULT, ...x, [k]: v }));
  const filtered = f.state !== 'ALL' || f.seen !== 'ALL' || f.severity !== 'ALL' || f.q || f.wave !== 'ALL' || f.activity;

  const flow = useTreatmentFlow({ updateTreatment, rows });
  const { pending, status, statusRef } = flow;

  const onTabKey = (e) => {
    const i = stateTabs.indexOf(f.state);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: stateTabs.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const t = stateTabs[(next + stateTabs.length) % stateTabs.length];
    set('state', t);
    tabRefs.current[t]?.focus();
  };
  const showWave = (id) => {
    setQueueOpen(true);
    setF((x) => ({ ...ACTIONS_UI_DEFAULT, ...x, wave: id, state: 'ALL', activity: '' }));
    setTimeout(() => queueRef.current?.focus(), 0);
  };

  const showActivityActions = (x) => {
    setOpenAct(null);
    setQueueOpen(true);
    setF({ ...ACTIONS_UI_DEFAULT, activity: x.id });
    setTimeout(() => queueRef.current?.focus(), 0);
  };
  const execColumns = [
    { key: 'reasons', label: 'Attention', sticky: true, sortValue: (x) => x.attention_rank, searchValue: (x) => x.reasons.map((r) => r.label).join(' '), exportValue: (x) => x.reasons.map((r) => r.label).join('; '), render: (x) => (x.reasons.length ? <span className="amx-reasons">{x.reasons.map((r) => <span key={r.id} className={`amx-reason amx-reason-${r.id}`}>{r.label}</span>)}</span> : <span className="cbx-hint">On track</span>) },
    { key: 'title', label: 'Activity', searchValue: (x) => `${x.title} ${x.system} ${x.rules.join(' ')} ${x.asset_ids.join(' ')}`, render: (x) => (<span className="rrx-risk"><strong>{x.title}</strong><small className="cbx-hint">{x.priority} · {x.system === 'Not recorded' ? 'System not recorded' : x.system}</small></span>) },
    { key: 'owner', label: 'Owner', render: (x) => x.owner || <span className="amx-unowned">Not assigned</span> },
    { key: 'due', label: 'Due', sortValue: (x) => x.due || '9999', render: (x) => (x.due ? <span className="rrx-risk"><span>{x.due}</span>{x.overdue > 0 && <small className="amx-overdue">{x.overdue} overdue</small>}</span> : <span className="cbx-hint">Not set</span>) },
    { key: 'blockers', label: 'Blockers', sortValue: (x) => -x.blockers.length, exportValue: (x) => x.blockers.map((b) => b.text).join(' '), render: (x) => (x.blockers.length ? <span className="rrx-risk"><span>{x.blockers.length} {x.blockers.length === 1 ? 'blocker' : 'blockers'}</span><small className="cbx-hint">{x.blockers[0].kind === 'dependency' ? 'Waits for another activity' : 'Assessment changed'}</small></span> : <span className="cbx-hint">None</span>) },
    { key: 'lifecycle', label: 'State', sortValue: (x) => LIFECYCLE_ORDER.indexOf(x.lifecycle), searchValue: (x) => x.lifecycle_label, exportValue: (x) => x.lifecycle_label, render: (x) => (<span className="rrx-risk"><span className={`vpx-status vpx-status-${LIFECYCLE[x.lifecycle].tone}`} title={LIFECYCLE[x.lifecycle].meaning}>{x.lifecycle_label}</span><small className="cbx-hint">{x.completion}% implemented</small></span>) },
    { key: 'validated', label: 'Validation', sortValue: (x) => x.validation_pct, exportValue: (x) => `${x.validated} of ${x.finding_count}`, render: (x) => (<span className="rrx-risk"><span>{x.validated} of {x.finding_count} validated</span>{x.failed > 0 ? <small className="amx-overdue">{x.failed} still found</small> : x.awaiting > 0 ? <small className="cbx-hint">{x.awaiting} awaiting a scan</small> : null}</span>) },
    { key: 'trace_label', label: 'Traced to', defaultHidden: true },
    { key: 'finding_count', label: 'Findings', defaultHidden: true },
  ];
  const columns = [
    { key: 'severity', label: 'Severity', sticky: true, sortValue: (r) => r.severity_rank, render: (r) => <span className={sevBadge(r.severity)}>{r.severity}</span> },
    { key: 'title', label: 'Action', searchValue: (r) => `${r.title} ${r.rule_id}`, render: (r) => <span className="rrx-risk"><strong>{r.title}</strong><code>{r.rule_id}</code></span> },
    { key: 'asset_id', label: 'Affected entity', searchValue: (r) => `${r.asset_id} ${r.component}`, render: (r) => <span className="rrx-risk"><strong>{r.asset_id}</strong><small className="cbx-hint">{r.component}</small></span> },
    { key: 'wave_name', label: 'Wave', sortValue: (r) => WAVE_IDS.indexOf(r.wave), render: (r) => <span title={r.wave_basis}>{waveById(r.wave).short}</span> },
    { key: 'owner', label: 'Owner & target', render: (r) => (
      <span className="rrx-risk">{r.owner ? <span>{r.owner}</span> : <span className="amx-unowned">Not assigned</span>}<small className="cbx-hint">Target: {r.target_date || 'not set'}</small></span>
    ) },
    { key: 'state', label: 'State & verification', sortValue: (r) => `${r.state_key} ${verificationOf(r).key}`, render: (r) => {
      const v = verificationOf(r);
      return <span className="rrx-risk amx-sv"><StatePill r={r} /><span className={`mrx-ver mrx-ver-${v.key}`}>{v.label}</span><small className="cbx-hint">Last seen {fmt(r.last_seen)}</small></span>;
    } },
    { key: 'actions', label: 'Change treatment', sortable: false, render: (r) => {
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
            <ActionMenu label="Change treatment" ariaLabel={`Change treatment: ${r.title} on ${r.asset_id}`}
              items={acts.map((a) => ({ id: a, label: ACTIONS[a].label, dialog: true, onSelect: (trigger) => flow.open(r, a, trigger) }))} />
          )}
        </span>
      );
    } },
    { key: 'id', label: 'Action ID', defaultHidden: true },
  ];

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page rrx-page mrx-page amx-page">
      <section className="esx-card cbx-intro" aria-labelledby="amx-sum-title">
        <div className="esx-head"><h2 id="amx-sum-title">Execution status</h2><span className="cbx-hint">Migration activities, their milestones and actions, from the risk register</span></div>
        {!ready ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? errorText : 'Loading the risk register…'}</p> : (
          <dl className="cbx-stats">
            <div><dt>Needs attention</dt><dd>{xSum.attention}</dd><small>of {xSum.total} migration activities</small></div>
            <div><dt>Overdue</dt><dd>{xSum.overdue}</dd><small>{xSum.overdueFindings} {xSum.overdueFindings === 1 ? 'action' : 'actions'} past target · {xSum.blocked} blocked</small></div>
            <div><dt>Awaiting validation</dt><dd>{xSum.validation}</dd><small>implemented, not yet validated{xSum.failed ? ` · ${xSum.failed} failed a scan` : ''} · {xSum.verified} validated</small></div>
            <div><dt>Owner assigned</dt><dd>{owned} of {overall.total}</dd><small>{xSum.unowned} {xSum.unowned === 1 ? 'activity' : 'activities'} without an owner · {overall.critical} critical {overall.critical === 1 ? 'action' : 'actions'}</small></div>
          </dl>
        )}
        {ready && exec.length > 0 && (
          <ol className="amx-life" aria-label="Migration activities by state">
            {LIFECYCLE_ORDER.map((k) => <li key={k} title={LIFECYCLE[k].meaning}><span className={`vpx-status vpx-status-${LIFECYCLE[k].tone}`}>{LIFECYCLE[k].label}</span> <strong>{xSum.lifecycle[k]}</strong></li>)}
          </ol>
        )}
        {navigate && (
          <div className="vpx-cta amx-cta">
            <button type="button" className="esx-btn-primary" onClick={() => navigate('start')}>Open Run Scan to verify fixes</button>
            <p className="cbx-hint">Nothing is queued from this page. Run Scan starts a saved scope if your role allows it; verification updates when that scan finishes.</p>
          </div>
        )}
        <MoreInfo id="actions-summary">
          <p className="cbx-lead">
            An action is <strong>completed</strong> when its treatment state is Resolved, a person's record. It is <strong>verified</strong> only when the latest scan of the host no longer finds it. A milestone is complete only when every action in its wave is verified. Its totals are exactly the actions listed below for that wave.
          </p>
          <ul className="cbx-lead amx-life-list">
            {LIFECYCLE_ORDER.map((k) => <li key={k}><strong>{LIFECYCLE[k].label}:</strong> {LIFECYCLE[k].meaning}</li>)}
          </ul>
          <p className="cbx-lead">Marking actions Resolved never makes an activity Validated. Validation needs scan evidence for every action; a scan that runs after the fix was recorded and still finds the weakness is shown as a failed validation.</p>
        </MoreInfo>
      </section>

      {ready && (
        <section className="esx-card cbx-card amx-ms-card" aria-labelledby="amx-ms-title">
          <div className="esx-head"><h2 id="amx-ms-title">Milestones</h2><span className="cbx-hint">One per migration wave; complete only when every action is verified by a later scan.</span></div>
          <ol className="amx-ms">
            {ms.map((m) => {
              const st = MILESTONE_STATES[m.state];
              const late = exec.filter((x) => x.wave === m.id && x.flags.overdue).length;
              return (
                <li key={m.id} className="amx-ms-row">
                  <span className="mrx-tl-no" aria-hidden="true">{m.order ?? '?'}</span>
                  <span className="amx-ms-name"><strong id={`amx-m-${m.id}`}>{m.short}</strong><span className={`vpx-status vpx-status-${st.tone}`} title={st.note}>{st.label}</span></span>
                  <span className="amx-ms-facts">{m.resolved} of {m.total} resolved · {m.verified} verified{late ? <> · <span className="amx-overdue">{late} overdue {late === 1 ? 'activity' : 'activities'}</span></> : ''}{m.stillSeen ? ` · ${m.stillSeen} still seen` : ''}</span>
                  <button type="button" className="esx-btn-ghost mrx-show" disabled={!m.total} onClick={() => showWave(m.id)} aria-describedby={`amx-m-${m.id}`}>
                    Show {m.total} actions
                  </button>
                </li>
              );
            })}
          </ol>
        </section>
      )}

      <section className="esx-card cbx-card ivx-card" aria-labelledby="amx-x-title">
        <div className="esx-head"><h2 id="amx-x-title">Execution register</h2><span className="cbx-hint">One row per migration activity, most in need of attention first. Open one for its history, records and documentation.</span></div>
        <EnterpriseDataTable
          tableId="execution-register"
          title="Migration activities"
          rows={exec}
          columns={execColumns}
          searchable
          loading={loading}
          error={errorText}
          emptyTitle="No migration activity yet"
          emptyDescription="Activities appear when the rules raise findings from a finished scan."
          onRowClick={(x) => setOpenAct(x.id)}
          rowLabel={(x) => `${x.title} on ${x.system}`}
          exportFilename="zeno-execution-register.csv"
        />
      </section>

      <ImpactSummary counts={impCounts} kinds={['activity', 'finding']} ready={ready && src.state !== 'loading'} id="amx-imp-sum" />
      {ready && (
        <section className="esx-card cbx-card amx-rq-card" aria-labelledby="amx-rq-title">
          <div className="esx-head"><h2 id="amx-rq-title">Reassessment</h2><span className="cbx-hint">Records in earlier modules to review because a validation failed, an exposure came back or new evidence arrived. Nothing changes until a person reviews the record; a change to a decided record needs a reason and keeps the previous values.</span></div>
          {queue.length === 0 ? (
            <p className="cbx-hint amx-rq-empty">Nothing to reassess: no failed validation, no exposure found again and no new evidence on an assessed risk scenario.</p>
          ) : (
            <>
              <p className="amx-rq-sum">{Object.keys(REVIEW_TRIGGERS).map((t) => { const n = queue.filter((it) => it.reasons.some((r) => r.trigger === t)).length; return n ? <span key={t} className={`amx-trig amx-trig-${t}`}>{REVIEW_TRIGGERS[t]}: {n}</span> : null; })}</p>
              {REVIEW_MODULES.map(([m, what]) => {
                const list = queue.filter((it) => it.module === m);
                if (!list.length) return null;
                const shown = queueMore ? list : list.slice(0, 6);
                return (
                  <div key={m} className="amx-rq-mod">
                    <h3 id={`amx-rq-${m}`}>{m} <small className="cbx-hint">{what} · {list.length} to review</small></h3>
                    <ul className="amx-rq" aria-labelledby={`amx-rq-${m}`}>
                      {shown.map((it) => (
                        <li key={it.key}>
                          <span className="amx-rq-head"><ImpactBadge status="review" /><button type="button" className="rrx-link" onClick={() => go(...it.link)}>{it.label}</button>{[...new Set(it.reasons.map((r) => r.trigger))].map((t) => <span key={t} className={`amx-trig amx-trig-${t}`}>{REVIEW_TRIGGERS[t]}</span>)}</span>
                          <ul className="amx-rq-why">{it.reasons.slice(0, 3).map((r) => <li key={r.text}>{r.text}{r.origin && <small className="cix-origin"> Originating change: <button type="button" className="rrx-link" onClick={() => openLink(navigate, r.origin.link)}>{r.origin.label}</button></small>}</li>)}{it.reasons.length > 3 && <li className="cbx-hint">{it.reasons.length - 3} more {it.reasons.length - 3 === 1 ? 'reason' : 'reasons'}.</li>}</ul>
                        </li>
                      ))}
                    </ul>
                    {list.length > shown.length && <button type="button" className="esx-btn-ghost" onClick={() => setQueueMore(true)}>Show all {list.length}</button>}
                  </div>
                );
              })}
            </>
          )}
        </section>
      )}

      <details className="mrx-drill amx-drill" open={queueOpen} onToggle={(e) => setQueueOpen(e.currentTarget.open)}>
        <summary>Finding-level actions{ready ? ` (${all.length})` : ''}</summary>

      <section className="esx-card cbx-card ivx-card" aria-labelledby="amx-q-title">
        <div className="esx-head"><h2 id="amx-q-title" ref={queueRef} tabIndex={-1}>Action queue</h2>
          {navigate && <span className="cbx-hint">The same risks as the <button type="button" className="rrx-link" onClick={() => navigate('register')}>Quantum Risk Register</button>; waves as in the <button type="button" className="rrx-link" onClick={() => navigate('roadmap')}>Migration Roadmap</button></span>}
        </div>
        <div className="alx-toolbar" role="search" aria-label="Filter actions">
          <label className="ent-field ent-field-search">
            <span>Search actions</span>
            <input type="search" className="ent-search-input" placeholder="Asset, rule, component, title, owner…" value={f.q} onChange={(e) => set('q', e.target.value)} />
          </label>
          <label className="ent-field">
            <span>Wave</span>
            <select value={f.wave} onChange={(e) => set('wave', e.target.value)}>
              <option value="ALL">All waves ({waveCounts.ALL || 0})</option>
              {ms.map((m) => <option key={m.id} value={m.id}>{m.short} ({waveCounts[m.id] || 0})</option>)}
            </select>
          </label>
          <label className="ent-field">
            <span>Severity</span>
            <select value={f.severity} onChange={(e) => set('severity', e.target.value)}>
              <option value="ALL">All severities ({sevCounts.ALL || 0})</option>
              {SEVERITY_ORDER.filter((s) => all.some((r) => r.severity === s)).map((s) => <option key={s} value={s}>{s} ({sevCounts[s] || 0})</option>)}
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
          {filtered && <button type="button" className="esx-btn-ghost" onClick={() => setF(ACTIONS_UI_DEFAULT)}>Clear filters</button>}
          <p className="cbx-hint alx-showing" aria-live="polite">{ready ? `${rows.length} of ${all.length} actions shown` : ''}</p>
        </div>
        <p ref={statusRef} tabIndex={-1} className={status ? 'rrx-status' : 'arx-sr'} role="status">{status}</p>
        <div className="ivx-tabbar">
          <div className="ivx-tabs" role="tablist" aria-label="Treatment state">
            {stateTabs.map((s) => {
              const n = stateCounts[s] || 0;
              return (
                <button key={s} ref={(el) => { tabRefs.current[s] = el; }} type="button" role="tab" id={stateTabId(s)} aria-selected={f.state === s} aria-controls="amx-panel"
                  tabIndex={f.state === s ? 0 : -1} className={`${f.state === s ? 'is-on' : ''} ${ready && n === 0 ? 'is-zero' : ''}`} onClick={() => set('state', s)} onKeyDown={onTabKey}>
                  {s === 'ALL' ? 'All actions' : STATES[s].label}
                  {ready && <><span aria-hidden="true">{n}</span><span className="arx-sr">, {n} actions</span></>}
                </button>
              );
            })}
          </div>
        </div>
        <div role="tabpanel" id="amx-panel" aria-labelledby={stateTabId(f.state)} className="ivx-panel rgx-panel">
          {f.activity && <p className="rrx-flag mrx-crit">Actions of “{xById.get(f.activity)?.title} on {xById.get(f.activity)?.system}”. <button type="button" className="rrx-link" onClick={() => set('activity', '')}>Show all actions</button></p>}
          {f.wave !== 'ALL' && <p className="cbx-hint mrx-crit"><strong>{waveById(f.wave).name}:</strong> {waveById(f.wave).criteria}</p>}
          <EnterpriseDataTable
            tableId="actions-queue-v2"
            title={f.state === 'ALL' ? 'All actions' : `${STATES[f.state].label} actions`}
            subtitle={`${PRIORITY_BASIS} Change treatment asks before it saves.`}
            rows={rows}
            columns={columns}
            exportColumns={ACTION_EXPORT_COLUMNS}
            searchable={false}
            loading={loading}
            error={errorText}
            emptyTitle={all.length === 0 ? 'No actions yet' : 'No action matches these filters'}
            emptyDescription={all.length === 0 ? 'Actions appear after a scan finishes and the rules raise risks from its evidence.' : 'Clear the filters to see every action.'}
            onRowClick={setSelected}
            rowLabel={(r) => `${r.title} on ${r.asset_id}`}
            exportFilename="zeno-actions-milestones.csv"
          />
        </div>
      </section>
      </details>

      {act && (
        <RecordDrawer row={execRecord(act)} raw={null} fields={EXEC_FIELDS} title={`${act.title} on ${act.system}`} kicker={`${act.priority} migration activity · ${act.lifecycle_label}`} onClose={() => setOpenAct(null)}>
          <ImpactPanel impact={impactOf(impact, 'activity', act.id)} navigate={navigate ? impNav : null} id="amx-imp" />
          <section className="cbx-sect" aria-labelledby="amx-att">
            <h3 id="amx-att">Attention</h3>
            {act.reasons.length ? <ul className="amx-reasons">{act.reasons.map((r) => <li key={r.id} className={`amx-reason amx-reason-${r.id}`}>{r.label}</li>)}</ul> : <p className="cbx-hint">On track.</p>}
            {act.blockers.length > 0 && <ul className="rsc-flist">{act.blockers.map((b) => <li key={b.text}>{b.kind === 'dependency' ? <button type="button" className="rrx-link" onClick={() => setOpenAct(b.id)}>{b.text}</button> : <button type="button" className="rrx-link" onClick={() => go('register', 'scenario', b.id)}>{b.text}</button>}</li>)}</ul>}
            <p className="rsc-acts"><button type="button" className="esx-btn-ghost" onClick={() => showActivityActions(act)}>Show {act.finding_count} {act.finding_count === 1 ? 'action' : 'actions'}</button>{navigate && <button type="button" className="esx-btn-ghost" onClick={() => go('roadmap')}>Open Migration Roadmap</button>}</p>
          </section>
          <section className="cbx-sect" aria-labelledby="amx-val">
            <h3 id="amx-val">Validation</h3>
            <p><span className={`vpx-status vpx-status-${LIFECYCLE[act.lifecycle].tone}`}>{act.lifecycle_label}</span> <span className="cbx-hint">{LIFECYCLE[act.lifecycle].meaning}</span></p>
            <p className="cbx-hint">{act.completion}% implemented · {act.validated} of {act.finding_count} validated by scan evidence{act.failed ? ` · ${act.failed} still found after the fix` : ''}.</p>
            {act.lifecycle === 'validated' && <p className="cbx-hint">{act.trace.scenarios.length ? 'It closes when every linked risk scenario is Closed in DESIGN.' : 'No risk scenario links its findings, so it stays Validated: closing needs a linked risk scenario that is Closed in DESIGN.'}</p>}
            {(act.lifecycle === 'implemented' || act.lifecycle === 'awaiting_validation') && navigate && <p className="rsc-acts"><button type="button" className="esx-btn-ghost" onClick={() => validateIn(act)}>Open Run Scan to validate</button></p>}
            <ul className="rsc-flist amx-evidence">{act.evidence.slice(0, 20).map((v) => (
              <li key={v.finding_id}>
                <span className={`vpx-status vpx-status-${VALIDATION_TONE[v.key]}`}>{v.label}</span>{' '}
                <button type="button" className="rrx-link" onClick={() => go('register', 'finding', v.finding_id)}>{v.title}</button>{' '}
                <small className="cbx-hint">{v.asset_id} · {v.text}{v.scanned_at ? ` Scanned ${fmt(v.scanned_at)}.` : ''}</small>
                <small className="amx-ev-links">Criterion <button type="button" className="rrx-link" onClick={() => go('compatibility', 'criterion', v.rule_id)}>{v.criterion} ({v.rule_id})</button>
                  {v.scenarios.length ? <> · Risk scenario {v.scenarios.map((sc, k) => <React.Fragment key={sc.id}>{k ? ', ' : ''}<button type="button" className="rrx-link" onClick={() => go('register', 'scenario', sc.id)}>{sc.id}</button> ({sc.state})</React.Fragment>)}</> : <> · No risk scenario links it</>}
                </small>
              </li>
            ))}</ul>
            {act.finding_count > 20 && <p className="cbx-hint">{act.finding_count - 20} more in the action list.</p>}
          </section>
          <section className="cbx-sect" aria-labelledby="amx-hist">
            <h3 id="amx-hist">Implementation history</h3>
            <p className="cbx-hint">Every recorded change to its findings and risk scenarios, newest first, from the audit log. A record is never overwritten silently: each change keeps the previous values, and reopening a decision needs a reason.</p>
            {hist.state === 'loading' && <p className="cbx-hint" role="status">Loading the change history…</p>}
            {hist.state === 'ok' && (histRows.length ? (
              <ol className="rsc-flist amx-hist">{histRows.slice(0, 25).map((h) => (
                <li key={h.id} data-status={h.status}>
                  v{h.version} · {fmt(h.at)} · <strong>{h.action.replace(/_/g, ' ')}</strong> <ImpactBadge status={h.status} /> <small className="cbx-hint">{h.subject}{h.actor ? ` · by ${h.actor}` : ''}</small>
                  {h.changes.length > 0 && <span className="amx-hist-ch">{h.changes.map((c) => <span key={c.field}>{c.field}: <del>{String(c.from) || 'empty'}</del> → <ins>{String(c.to) || 'empty'}</ins></span>)}</span>}
                  {h.summary && <small className="cbx-hint"> {h.summary}{h.recorded_before ? ' (recorded before previous values were kept)' : ''}</small>}
                  {h.reason && <span className="amx-hist-why">Reason: {h.reason}</span>}
                  {h.superseded_by && <small className="cix-by">Superseded by the change of {fmt(h.superseded_by.at)}{h.superseded_by.actor ? ` by ${h.superseded_by.actor}` : ''}.</small>}
                </li>
              ))}</ol>
            ) : <p className="cbx-hint">No change recorded for its findings or risk scenarios yet.</p>)}
            {hist.state === 'error' && (
              <>
                <p className="cbx-hint" role="note">The audit log could not be read; showing each action's latest change only.</p>
                {act.history.length ? <ol className="rsc-flist">{act.history.slice(0, 15).map((h) => <li key={h.id}>{fmt(h.at)} · <strong>{h.state}</strong> <small className="cbx-hint">{h.asset} · {h.id}{h.by ? ` · by ${h.by}` : ''}</small></li>)}</ol> : <p className="cbx-hint">No treatment change recorded yet.</p>}
              </>
            )}
            <p className="cbx-hint">All changes are in {navigate ? <button type="button" className="rrx-link" onClick={() => go('audit_logs')}>Audit Logs</button> : 'Audit Logs'}.</p>
          </section>
          <section className="cbx-sect" aria-labelledby="amx-tech">
            <h3 id="amx-tech">Technical records ({act.finding_count})</h3>
            <ul className="rsc-flist">{act.findings.slice(0, 20).map((r) => <li key={r.id}><span className={sevBadge(r.severity)}>{r.severity}</span> <button type="button" className="rrx-link" onClick={() => go('register', 'finding', r.id)}>{r.title}</button> <small className="cbx-hint">{r.asset_id} · {r.component} · {r.state} · {verificationOf(r).label}{r.target_date ? ` · target ${r.target_date}` : ''}</small></li>)}</ul>
            {act.finding_count > 20 && <p className="cbx-hint">{act.finding_count - 20} more in the action list.</p>}
          </section>
          <section className="cbx-sect" aria-labelledby="amx-docs">
            <h3 id="amx-docs">Supporting documentation</h3>
            <p><strong>{act.trace_label}</strong></p>
            {act.trace.requirements.length > 0 && <ul className="rsc-flist">{act.trace.requirements.map((q) => <li key={q.rule_id}><button type="button" className="rrx-link" onClick={() => go('compatibility', 'criterion', q.rule_id)}>{q.rule_id}</button> {q.title}{q.sources.length ? <small className="cbx-hint"> · {q.sources.join('; ')}</small> : null}</li>)}</ul>}
            {act.trace.scenarios.length > 0 && <ul className="rsc-flist">{act.trace.scenarios.map((sc) => <li key={sc.id}><button type="button" className="rrx-link" onClick={() => go('register', 'scenario', sc.id)}>{sc.id}: {sc.title}</button> <small className="cbx-hint">{sc.rating} · {sc.state}</small></li>)}</ul>}
            <ul className="rsc-flist">{act.activities.map((a) => <li key={a.step}>{a.step} <small className="cbx-hint">{a.rules.join(', ')}</small></li>)}</ul>
          </section>
        </RecordDrawer>
      )}

      {selected && (
        <RecordDrawer row={actionRecord(selected)} raw={selected.raw} fields={ACTION_FIELDS} title={selected.title} kicker={`${waveById(selected.wave).short} · ${selected.asset_id}`} onClose={() => setSelected(null)}>
          {navigate && (
            <section className="cbx-sect" aria-labelledby="amx-rel">
              <h3 id="amx-rel">Related</h3>
              <p className="cbx-hint">Risk ID <code>{selected.id}</code> in the <button type="button" className="rrx-link" onClick={() => navigate('register')}>Quantum Risk Register</button>; wave plan in the <button type="button" className="rrx-link" onClick={() => navigate('roadmap')}>Migration Roadmap</button>; earlier treatment changes in <button type="button" className="rrx-link" onClick={() => navigate('audit_logs')}>Audit Logs</button>.</p>
            </section>
          )}
        </RecordDrawer>
      )}
      {pending && <TreatmentDialog row={pending.row} actionKey={pending.actionKey} onCancel={flow.cancel} onConfirm={flow.confirm} note={START_NOTE} />}
    </div>
  );
}
