import React, { useMemo, useRef, useState } from 'react';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import RecordDrawer from '../components/RecordDrawer.jsx';
import TreatmentDialog, { StatePill, useTreatmentFlow } from '../components/TreatmentDialog.jsx';
import { formatEvidenceUtc, sevBadge } from '../utils/uiHelpers.js';
import { exportRowsCsv } from '../utils/tableExport.js';
import {
  ACTIONS, RISK_FIELDS, SEVERITY_ORDER, STATES, actionsFor, drawerRecord, riskRows, scenarioDetails, scenarioRows, sortRisks,
} from '../utils/riskRegisterView.js';
import {
  BACKLOG_FILTERS, EFFORT, INITIATIVE_FIELDS, PRIORITIES, WAVE_EXPORT_COLUMNS, WAVE_IDS, backlogFacets, buildInitiatives, initiativeRecord, initiativeSummary, waveRoadmap, backlogRows, filterBacklog, progressOf, verificationOf as verification, waveById, waveCounts, waveSummaries,
} from '../utils/roadmapView.js';
import MoreInfo from '../components/MoreInfo.jsx';
import useTraceSources from '../components/useTraceSources.js';
import { TRACE, executionRows, reassessmentQueue, traceInitiatives } from '../utils/traceView.js';
import { ImpactBadge, ImpactPanel, ImpactSummary } from '../components/ChangeImpact.jsx';
import { impactCounts, impactIndex, impactOf } from '../utils/changeImpact.js';
import { handOff, takeFocus } from '../utils/focusHandoff.js';
import { initiativesForScenario } from '../utils/handover.js';
import ActionMenu from '../components/ActionMenu.jsx';

// PAGE-021 Migration Roadmap. Prompt 16: planned as migration initiatives (findings that need the same
// change, grouped by treatment objective, technology and affected system; roadmapView.buildInitiatives),
// with the waves and the finding backlog one level down. Overview: one card per wave, counted from the backlog below, so a
// wave's total is the number of its backlog rows. Backlog: the risk register (GET /api/risk/register),
// each risk placed in a wave by the rule in roadmapView.waveOf. A state change goes through the same
// confirmed treatment workflow as the Quantum Risk Register; nothing else on the page sends a request.

const fmt = (v) => formatEvidenceUtc(v) || v || '—';
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const waveTabId = (w) => `mrx-tab-${w}`;
const START_NOTE = 'This changes only the risk’s treatment state in the register. It does not deploy a fix, change the host or start a scan. The fix counts as verified only after a later scan of the host no longer finds the risk.';

const BACKLOG_FIELDS = [
  { key: 'wave_name', label: 'Wave', group: 'Roadmap' },
  { key: 'wave_basis', label: 'Why this wave', group: 'Roadmap' },
  { key: 'verification', label: 'Verification', group: 'Roadmap' },
  ...RISK_FIELDS,
];
const backlogRecord = (r) => ({ ...drawerRecord(r), wave_name: r.wave_name, wave_basis: r.wave_basis, verification: verification(r).label });

function Bar({ value, total, label, tone }) {
  const pct = total ? Math.round((value / total) * 100) : 0;
  return (
    <div className="mrx-bar">
      <span className="mrx-bar-label">{label}<strong>{total ? `${value} of ${total} (${pct}%)` : '—'}</strong></span>
      <span className="mrx-bar-track" aria-hidden="true"><span className={`mrx-bar-fill mrx-bar-${tone}`} style={{ width: `${pct}%` }} /></span>
    </div>
  );
}

export default function MigrationRoadmapPage({ risks = [], assets = [], loading = false, loadError = false, updateTreatment, onNavigate }) {
  const [f, setF] = useState({ ...BACKLOG_FILTERS, initiative: '' });
  const [openInit, setOpenInit] = useState(() => takeFocus('initiative')); // prompt 21: opened from DRIVE reassessment
  const [planFor, setPlanFor] = useState(() => takeFocus('plan') || ''); // prompt 23: a risk scenario handed over from DIAGNOSE
  const [backlogOpen, setBacklogOpen] = useState(false);
  const backlogRef = useRef(null);
  const [selected, setSelected] = useState(null);
  const tabRefs = useRef({});

  const ready = !loading && !loadError;
  const errorText = loadError ? 'The risk register could not be loaded, so the roadmap cannot be built. Reload the page to try again.' : '';
  const all = useMemo(() => {
    const order = Object.fromEntries(WAVE_IDS.map((w, i) => [w, i]));
    return backlogRows(sortRisks(riskRows(risks))).sort((a, b) => order[a.wave] - order[b.wave]);
  }, [risks]);
  const waves = useMemo(() => waveSummaries(all), [all]);
  const initiatives = useMemo(() => buildInitiatives(all, assets), [all, assets]);
  const iSum = useMemo(() => initiativeSummary(initiatives), [initiatives]);
  const roadmap = useMemo(() => waveRoadmap(all, initiatives), [all, initiatives]);
  // Prompt 18: each activity traced to its sources (read, not copied); changed assessments flag it for review.
  const src = useTraceSources();
  const scD = useMemo(() => scenarioDetails(scenarioRows(src.scenarios, all), assets), [src.scenarios, all, assets]);
  const trace = useMemo(() => traceInitiatives(initiatives, scD, src.catalogue, src.scenariosOk), [initiatives, scD, src.catalogue, src.scenariosOk]);
  const planned = useMemo(() => (planFor ? initiativesForScenario(initiatives, trace, planFor) : null), [planFor, initiatives, trace]);
  const planScenario = planFor ? scD.find((x) => x.id === planFor) : null;
  // Prompt 24: change impact of each migration activity, from the same sources as DRIVE.
  const impact = useMemo(() => { const exec = executionRows(initiatives, trace, new Date(), assets); return impactIndex(reassessmentQueue(exec, all, scD, assets), exec); }, [initiatives, trace, assets, all, scD]);
  const impCounts = useMemo(() => impactCounts(impact, ['activity'], { activity: initiatives.length }), [impact, initiatives.length]);
  const impNav = (tab, menu) => { if (tab === 'roadmap') { const id = takeFocus('initiative'); if (id) setOpenInit(id); return; } onNavigate?.(tab, menu); };
  const reviewCount = initiatives.filter((i) => trace.get(i.id)?.review.length).length;
  const untracedCount = initiatives.filter((i) => trace.get(i.id)?.basis === 'untraced').length;
  const hostOf = useMemo(() => new Map((Array.isArray(assets) ? assets : []).map((a) => [a.id, a.host || a.id])), [assets]);
  const openIn = (tab, target, id) => { handOff(target, id); onNavigate?.(tab); };
  const iById = useMemo(() => new Map(initiatives.map((i) => [i.id, i])), [initiatives]);
  const initOpen = openInit ? iById.get(openInit) : null;
  const overall = useMemo(() => progressOf(all), [all]);
  const rows = useMemo(() => { const r = filterBacklog(all, f); const ids = f.initiative ? new Set(iById.get(f.initiative)?.finding_ids || []) : null; return ids ? r.filter((x) => ids.has(x.id)) : r; }, [all, f, iById]);
  const wCounts = useMemo(() => waveCounts(all, f), [all, f]);
  const stateCounts = useMemo(() => backlogFacets(all, f, 'state'), [all, f]);
  const seenCounts = useMemo(() => backlogFacets(all, f, 'seen'), [all, f]);
  const sevCounts = useMemo(() => backlogFacets(all, f, 'severity'), [all, f]);
  const tabs = ['ALL', ...waves.map((w) => w.id)];
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));
  const filtered = f.state !== 'ALL' || f.seen !== 'ALL' || f.severity !== 'ALL' || f.q || f.wave !== 'ALL' || f.initiative;
  const clearFilters = () => setF({ ...BACKLOG_FILTERS, initiative: '' });

  const flow = useTreatmentFlow({ updateTreatment, rows });
  const { pending, status, statusRef } = flow;

  const onTabKey = (e) => {
    const i = tabs.indexOf(f.wave);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const t = tabs[(next + tabs.length) % tabs.length];
    set('wave', t);
    tabRefs.current[t]?.focus();
  };
  const showWave = (id) => {
    setBacklogOpen(true);
    set('wave', id);
    setTimeout(() => tabRefs.current[id]?.focus(), 0);
  };

  const columns = [
    { key: 'severity', label: 'Severity', sticky: true, sortValue: (r) => r.severity_rank, render: (r) => <span className={sevBadge(r.severity)}>{r.severity}</span> },
    { key: 'title', label: 'Risk', searchValue: (r) => `${r.title} ${r.rule_id} ${r.wave_name}`, render: (r) => (
      <span className="rrx-risk"><strong>{r.title}</strong><code>{r.rule_id}</code></span>
    ) },
    { key: 'wave_name', label: 'Wave', sortValue: (r) => WAVE_IDS.indexOf(r.wave), render: (r) => <span title={r.wave_basis}>{waveById(r.wave).short}</span> },
    { key: 'asset_id', label: 'Affected entity', searchValue: (r) => `${r.asset_id} ${r.component}`, render: (r) => (<span className="rrx-risk"><strong>{r.asset_id}</strong><small className="cbx-hint">{r.component}</small></span>) },
    { key: 'state', label: 'Treatment', render: (r) => <StatePill r={r} /> },
    { key: 'verification', label: 'Verification', sortValue: (r) => verification(r).key, render: (r) => {
      const v = verification(r);
      return <span className="rrx-risk"><span className={`mrx-ver mrx-ver-${v.key}`}>{v.label}</span><small className="cbx-hint">Last seen {fmt(r.last_seen)}</small></span>;
    } },
    { key: 'owner', label: 'Owner', defaultHidden: true, render: (r) => r.owner || <span className="cbx-hint">Not assigned</span> },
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
    { key: 'id', label: 'Risk ID', defaultHidden: true },
  ];
  const showInitiativeFindings = (i) => {
    setOpenInit(null);
    setF({ ...BACKLOG_FILTERS, initiative: i.id });
    setBacklogOpen(true);
    setTimeout(() => backlogRef.current?.focus(), 0);
  };
  const initColumns = [
    { key: 'priority', label: 'Priority', sticky: true, sortValue: (i) => Number(i.priority.slice(1)), render: (i) => <span className={`mrx-pri mrx-pri-${i.priority.toLowerCase()}`} title={i.priority_basis}>{i.priority}</span> },
    { key: 'title', label: 'Initiative', searchValue: (i) => `${i.title} ${i.objective} ${i.system} ${i.rules.join(' ')}`, render: (i) => (<span className="rrx-risk"><strong>{i.title}</strong><small className="cbx-hint">{i.objective}</small></span>) },
    { key: 'trace', label: 'Traced to', sortValue: (i) => (trace.get(i.id)?.review.length ? 0 : 1), exportValue: (i) => `${trace.get(i.id)?.label || ''}${trace.get(i.id)?.review.length ? ' | review' : ''}`, render: (i) => { const t = trace.get(i.id); if (!t || src.state === 'loading') return <span className="cbx-hint">Checking…</span>; return (<span className="rrx-risk"><span className={t.basis === 'untraced' ? 'amx-unowned' : ''}>{t.label}</span>{t.review.length > 0 && <small className="mrx-review">Review: assessment changed</small>}</span>); } },
    { key: 'change_impact', label: 'Change impact', defaultHidden: true, sortValue: (i) => ({ review: 0, awaiting_validation: 1 }[impactOf(impact, 'activity', i.id).status] ?? 2), exportValue: (i) => impactOf(impact, 'activity', i.id).label, render: (i) => (src.state === 'loading' ? <span className="cbx-hint">Checking…</span> : <ImpactBadge impact={impactOf(impact, 'activity', i.id)} />) },
    { key: 'system', label: 'Affected systems', searchValue: (i) => `${i.system} ${i.asset_ids.join(' ')}`, exportValue: (i) => `${i.system} | ${i.asset_ids.join('; ')}`, render: (i) => (<span className="rrx-risk"><span>{i.system === 'Not recorded' ? 'System not recorded' : i.system}</span><small className="cbx-hint">{i.asset_count} {i.asset_count === 1 ? 'asset' : 'assets'}</small></span>) },
    { key: 'owner', label: 'Owner', render: (i) => i.owner || <span className="cbx-hint">Not assigned</span> },
    { key: 'dependency_text', label: 'Dependencies', sortValue: (i) => i.depends_on.length, render: (i) => (i.depends_on.length ? <span className="rrx-risk"><span>Needs {i.depends_on.length} first</span><small className="cbx-hint">Protocol upgrade</small></span> : i.dependency_text === 'None recorded.' ? <span className="cbx-hint">None recorded</span> : <span className="cbx-hint">External prerequisite</span>) },
    { key: 'effort', label: 'Effort', sortValue: (i) => 'SML'.indexOf(i.effort), render: (i) => <span title={i.effort_basis}>{i.effort}</span> },
    { key: 'status_label', label: 'Status', sortValue: (i) => ['not_started', 'in_progress', 'done', 'verified'].indexOf(i.status), render: (i) => (<span className="rrx-risk"><span className={`mrx-st mrx-st-${i.status}`}>{i.status_label}</span><small className="cbx-hint">{i.resolved} of {i.finding_count} {i.finding_count === 1 ? 'finding' : 'findings'} resolved</small>{src.state !== 'loading' && impactOf(impact, 'activity', i.id).status !== 'current' && <ImpactBadge impact={impactOf(impact, 'activity', i.id)} />}</span>) },
    { key: 'finding_count', label: 'Findings', defaultHidden: true },
    { key: 'technology', label: 'Technology', defaultHidden: true },
    { key: 'wave_name', label: 'Wave', defaultHidden: true },
  ];
  const exportColumns = [
    { key: 'wave_name', label: 'Wave' }, { key: 'wave_basis', label: 'Wave Basis' }, { key: 'id', label: 'Risk ID' },
    { key: 'title', label: 'Title' }, { key: 'rule_id', label: 'Rule' }, { key: 'severity', label: 'Effective Severity' },
    { key: 'asset_id', label: 'Asset' }, { key: 'component', label: 'Component' }, { key: 'state', label: 'State' },
    { key: 'verification', label: 'Verification', exportValue: (r) => verification(r).label }, { key: 'observed', label: 'Latest Scan' },
    { key: 'last_seen', label: 'Last Seen' }, { key: 'owner', label: 'Owner' }, { key: 'target_date', label: 'Target Date' },
  ];

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page rrx-page mrx-page">
      <section className="esx-card cbx-intro" aria-labelledby="mrx-sum-title">
        <div className="esx-head"><h2 id="mrx-sum-title">Roadmap overview</h2><span className="cbx-hint">Migration initiatives built from the risk register</span></div>
        {!ready ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? errorText : 'Loading the risk register…'}</p> : (
          <dl className="cbx-stats">
            <div><dt>Migration initiatives</dt><dd>{iSum.total}</dd><small>{iSum.systems} {iSum.systems === 1 ? 'system' : 'systems'} · from {overall.total} findings</small></div>
            <div><dt>Priority P1</dt><dd>{iSum.p1}</dd><small>{iSum.p2} P2 · {iSum.p3} P3</small></div>
            <div><dt>In progress</dt><dd>{iSum.in_progress}</dd><small>{iSum.not_started} not started · {iSum.unowned} without an owner</small></div>
            <div><dt>Verified by latest scan</dt><dd>{iSum.verified}</dd><small>{iSum.done} done, awaiting a later scan</small></div>
          </dl>
        )}
        {ready && (
          <div className="mrx-overview-foot">
            <button type="button" className="ent-btn-secondary" disabled={!all.length} onClick={() => exportRowsCsv('zeno-pqc-migration-roadmap.csv', WAVE_EXPORT_COLUMNS, waves)}>
              Export wave summary CSV ({waves.length} waves)
            </button>
          </div>
        )}
        <MoreInfo id="roadmap-summary">
          <p className="cbx-lead">
            An <strong>initiative</strong> groups the findings that need the same change: same treatment objective (wave), same technology (the criterion the rule checks) and same affected system (the application recorded on the asset). Priority, dependencies, effort and status are worked out from those findings; effort is a relative size from the scope (S, M, L), not a time estimate. Each risk is placed in one of the three migration waves the task builder uses, by its channel and rule ID (the rule is on each wave and each row). A wave's total is the number of its backlog items below. Progress has two bases: <strong>treated</strong> is the state people set in the register; <strong>verified</strong> counts only resolved risks that the latest scan of the host no longer finds. Looking at this page or filtering it changes nothing and starts no scan.
          </p>
          <p className="cbx-hint">The server also keeps migration tasks (owner, dependencies, validation tests), but no API sends them to this page yet, so the waves here are worked out from the register with the same rule.</p>
        </MoreInfo>
      </section>
      <ImpactSummary counts={impCounts} kinds={['activity']} ready={ready && src.state !== 'loading'} id="mrx-imp-sum" />

      {ready && roadmap.length > 0 && (
        <section className="esx-card cbx-card mrx-tl-card" aria-labelledby="mrx-tl-title">
          <div className="esx-head"><h2 id="mrx-tl-title">Migration waves</h2><span className="cbx-hint">In order. Expand one wave at a time for its milestones, dependencies and activities.</span></div>
          <ol className="mrx-tl" aria-label="Migration waves">
            {roadmap.map((w, n) => (
              <li key={w.id} className={`mrx-tl-item mrx-tl-${w.id}`}>
                <span className="mrx-tl-no" aria-hidden="true">{w.id === 'unassigned' ? '?' : n + 1}</span>
                <details className="mrx-tl-wave" name="mrx-wave">
                  <summary>
                    <span className="mrx-tl-head"><strong id={`mrx-w-${w.id}`}>{w.name}</strong>{w.priority && <span className={`mrx-pri mrx-pri-${w.priority.toLowerCase()}`} title="Highest priority of its initiatives">{w.priority}</span>}</span>
                    <span className="mrx-tl-obj">{w.objective}</span>
                    <span className="mrx-tl-facts">
                      <span><b>Scope</b> {plural(w.initiatives.length, 'initiative')} · {plural(w.total, 'finding')} · {plural(w.systems.length, 'system')}</span>
                      <span><b>Risk reduction</b> {w.reduction.open ? `removes ${w.reduction.open} open (${w.reduction.critical} critical, ${w.reduction.high} high), ${w.reduction.share}% of open findings` : 'no open finding left'}</span>
                      <span><b>Dependencies</b> {w.dependency_line}</span>
                      <span><b>Verified</b> {w.verified} of {w.total}</span>
                    </span>
                  </summary>
                  <div className="mrx-tl-body">
                    <div className="mrx-tl-grid">
                      <section aria-labelledby={`mrx-ms-${w.id}`}>
                        <h3 id={`mrx-ms-${w.id}`}>Key milestones</h3>
                        {w.milestones.map((m) => <Bar key={m.id} value={m.done} total={m.total} label={m.label} tone={m.id === 'verified' ? 'verified' : 'treated'} />)}
                        {w.stillSeen > 0 && <p className="rrx-flag mrx-still">{w.stillSeen} resolved but still seen in latest scan</p>}
                        <p className="cbx-hint">Milestones are evidence gates, not dates: no date is recorded for a wave.</p>
                      </section>
                      <section aria-labelledby={`mrx-dp-${w.id}`}>
                        <h3 id={`mrx-dp-${w.id}`}>Dependencies and priority</h3>
                        <p>{w.dependency_line}</p>
                        <p className="cbx-hint">Initiatives: {w.priority_mix.P1} P1 · {w.priority_mix.P2} P2 · {w.priority_mix.P3} P3</p>
                        <MoreInfo id={`roadmap-wave-${w.id}`} summary="Criteria and dependencies" className="mrx-wave-more">
                          <dl className="mrx-wave-dl">
                            <div><dt>Criteria</dt><dd>{w.criteria}</dd></div>
                            <div><dt>Dependencies</dt><dd>{w.dependencies}</dd></div>
                          </dl>
                        </MoreInfo>
                      </section>
                    </div>
                    <h3 className="mrx-acts-h">Activities ({w.initiatives.length})</h3>
                    <ul className="mrx-acts-list">
                      {w.initiatives.map((i) => (
                        <li key={i.id}>
                          <details className="mrx-act">
                            <summary><span className={`mrx-pri mrx-pri-${i.priority.toLowerCase()}`}>{i.priority}</span> <strong>{i.title}</strong> <span className="cbx-hint">{i.system === 'Not recorded' ? 'System not recorded' : i.system} · {i.status_label}</span></summary>
                            <div className="mrx-act-body">
                              <div><h4>Technical requirements</h4><ul>{i.activities.map((a) => <li key={a.step}>{a.step} <small className="cbx-hint">{a.rules.join(', ')} · {plural(a.assets, 'asset')}</small></li>)}</ul></div>
                              <div><h4>Risk treatment</h4><p>{i.open} open · {i.findings.filter((r) => r.state_key === 'progress').length} in progress · {i.resolved} resolved · {i.verified} verified by a later scan.</p><p className="cbx-hint">Owner: {i.owner || 'not assigned'}</p></div>
                              <div><h4>Implementation dependencies</h4><p>{i.dependency_text}</p></div>
                              <div><h4>Traced to</h4><p>{trace.get(i.id)?.label || 'Checking…'}</p>{trace.get(i.id)?.review.length > 0 && <p className="mrx-review">Review: assessment changed</p>}</div>
                            </div>
                            <p className="mrx-act-acts">
                              <button type="button" className="esx-btn-ghost" onClick={() => setOpenInit(i.id)}>Open initiative</button>
                              <button type="button" className="esx-btn-ghost" onClick={() => showInitiativeFindings(i)}>Show {plural(i.finding_count, 'finding')} in backlog</button>
                            </p>
                          </details>
                        </li>
                      ))}
                    </ul>
                    <button type="button" className="esx-btn-ghost mrx-show" disabled={!w.total} onClick={() => showWave(w.id)} aria-controls="mrx-panel">
                      Show {w.total} in backlog
                    </button>
                  </div>
                </details>
              </li>
            ))}
          </ol>
        </section>
      )}

      <section className="esx-card cbx-card ivx-card" aria-labelledby="mrx-in-title">
        <div className="esx-head"><h2 id="mrx-in-title">Migration initiatives</h2><span className="cbx-hint">Highest priority first. Open an initiative for its activities, dependencies and findings.{src.state !== 'loading' && (reviewCount || untracedCount) ? ` ${reviewCount} to review after an assessment change; ${untracedCount} not traced.` : ''}</span></div>
        {planFor && (
          <div className="rrx-flag mrx-crit mrx-planfor" role="status">
            {src.state === 'loading' ? <>Loading the activities of risk scenario {planFor}…</> : <>
              Migration activities that treat risk scenario <strong>{planFor}</strong>{planScenario ? ` (${planScenario.title}, ${planScenario.state})` : ''}: {planned.length}. {planned.length === 0 ? 'None of its findings is in an open migration activity yet.' : 'Open one to see its activities, dependencies and findings.'}
            </>}
            {' '}<button type="button" className="rrx-link" onClick={() => setPlanFor('')}>Show all initiatives</button>
            {onNavigate && <> · <button type="button" className="rrx-link" onClick={() => openIn('register', 'scenario', planFor)}>Back to {planFor}</button></>}
          </div>
        )}
        <EnterpriseDataTable
          tableId="migration-initiatives"
          title={planFor ? `Initiatives for ${planFor}` : 'All initiatives'}
          rows={planFor && planned ? planned : initiatives}
          columns={initColumns}
          loading={loading}
          error={errorText}
          emptyTitle="No migration initiative yet"
          emptyDescription="Initiatives appear when the rules raise findings from a finished scan."
          onRowClick={(i) => setOpenInit(i.id)}
          rowLabel={(i) => `${i.title} on ${i.system}`}
          exportFilename="zeno-pqc-migration-initiatives.csv"
        />
      </section>

      <details className="mrx-drill" open={backlogOpen} onToggle={(e) => setBacklogOpen(e.currentTarget.open)}>
        <summary>Associated findings backlog{ready ? ` (${all.length} findings)` : ''}</summary>

      <section className="esx-card cbx-card ivx-card" aria-labelledby="mrx-bl-title">
        <div className="esx-head"><h2 id="mrx-bl-title" ref={backlogRef} tabIndex={-1}>Findings backlog</h2>
          {onNavigate && <span className="cbx-hint">The same risks as the <button type="button" className="rrx-link" onClick={() => onNavigate('register')}>Quantum Risk Register</button></span>}
        </div>
        <div className="alx-toolbar" role="search" aria-label="Filter backlog">
          <label className="ent-field ent-field-search">
            <span>Search backlog</span>
            <input type="search" className="ent-search-input" placeholder="Asset, rule, component, title, owner…" value={f.q} onChange={(e) => set('q', e.target.value)} />
          </label>
          <label className="ent-field">
            <span>Severity</span>
            <select value={f.severity} onChange={(e) => set('severity', e.target.value)}>
              <option value="ALL">All severities ({sevCounts.ALL || 0})</option>
              {SEVERITY_ORDER.filter((s) => all.some((r) => r.severity === s)).map((s) => <option key={s} value={s}>{s} ({sevCounts[s] || 0})</option>)}
            </select>
          </label>
          <label className="ent-field">
            <span>Treatment</span>
            <select value={f.state} onChange={(e) => set('state', e.target.value)}>
              <option value="ALL">All states ({stateCounts.ALL || 0})</option>
              {Object.keys(STATES).filter((k) => k !== 'other' || overall.other).map((k) => <option key={k} value={k}>{STATES[k].label} ({stateCounts[k] || 0})</option>)}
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
          {filtered && <button type="button" className="esx-btn-ghost" onClick={clearFilters}>Clear filters</button>}
          <p className="cbx-hint alx-showing" aria-live="polite">{ready ? `${rows.length} of ${all.length} backlog items shown` : ''}</p>
        </div>
        <p ref={statusRef} tabIndex={-1} className={status ? 'rrx-status' : 'arx-sr'} role="status">{status}</p>
        <div className="ivx-tabbar">
          <div className="ivx-tabs" role="tablist" aria-label="Wave">
            {tabs.map((t) => {
              const n = wCounts[t] || 0;
              return (
                <button key={t} ref={(el) => { tabRefs.current[t] = el; }} type="button" role="tab" id={waveTabId(t)} aria-selected={f.wave === t} aria-controls="mrx-panel"
                  tabIndex={f.wave === t ? 0 : -1} className={`${f.wave === t ? 'is-on' : ''} ${ready && n === 0 ? 'is-zero' : ''}`} onClick={() => set('wave', t)} onKeyDown={onTabKey}>
                  {t === 'ALL' ? 'All waves' : waveById(t).short}
                  {ready && <><span aria-hidden="true">{n}</span><span className="arx-sr">, {n} backlog items</span></>}
                </button>
              );
            })}
          </div>
        </div>
        <div role="tabpanel" id="mrx-panel" aria-labelledby={waveTabId(f.wave)} className="ivx-panel rgx-panel">
          {f.initiative && <p className="rrx-flag mrx-crit">Findings of initiative “{iById.get(f.initiative)?.title} on {iById.get(f.initiative)?.system}”. <button type="button" className="rrx-link" onClick={() => set('initiative', '')}>Show all findings</button></p>}
          {f.wave !== 'ALL' && <p className="cbx-hint mrx-crit"><strong>{waveById(f.wave).name}:</strong> {waveById(f.wave).criteria}</p>}
          <EnterpriseDataTable
            tableId="migration-backlog-v2"
            title={f.wave === 'ALL' ? 'All backlog items' : waveById(f.wave).name}
            subtitle="By wave, then most severe first."
            rows={rows}
            columns={columns}
            exportColumns={exportColumns}
            searchable={false}
            loading={loading}
            error={errorText}
            emptyTitle={all.length === 0 ? 'No backlog yet' : 'No backlog item matches these filters'}
            emptyDescription={all.length === 0 ? 'Backlog items appear after a scan finishes and the rules raise risks from its evidence.' : 'Clear the filters to see every backlog item.'}
            onRowClick={setSelected}
            rowLabel={(r) => `${r.title} on ${r.asset_id}`}
            exportFilename="zeno-pqc-migration-backlog.csv"
          />
        </div>
      </section>
      </details>

      {initOpen && (
        <RecordDrawer row={initiativeRecord(initOpen)} raw={null} fields={INITIATIVE_FIELDS} title={`${initOpen.title} on ${initOpen.system}`} kicker={`${initOpen.priority} migration initiative · ${initOpen.status_label}`} onClose={() => setOpenInit(null)}>
          <ImpactPanel impact={impactOf(impact, 'activity', initOpen.id)} navigate={onNavigate ? impNav : null} id="mrx-imp" />
          {onNavigate && (
            <section className="cbx-sect" aria-labelledby="mrx-next">
              <h3 id="mrx-next">Next: DRIVE</h3>
              <p className="cbx-hint">Track its implementation and validate it against scan evidence; the activity and the active context go with it.</p>
              <p className="rsc-acts"><button type="button" className="esx-btn-primary" onClick={() => openIn('treatment', 'activity', initOpen.id)}>Track implementation and validation</button></p>
            </section>
          )}
          {(() => { const t = trace.get(initOpen.id); return (
          <section className="cbx-sect" aria-labelledby="mrx-trace">
            <h3 id="mrx-trace">Traceability</h3>
            {!t || src.state === 'loading' ? <p className="cbx-hint">Loading risk scenarios and the rules catalogue…</p> : (
              <>
                <p><strong>{t.label}.</strong> <span className="cbx-hint">{TRACE[t.basis].meaning}</span></p>
                {t.review.length > 0 && <ul className="rsc-flist">{t.review.map((r) => <li key={r.text} className="rrx-flag">Review: {r.text}</li>)}</ul>}
                <h4 className="mrx-h4">Risk scenarios ({t.scenarios.length})</h4>
                {t.scenarios.length ? <ul className="rsc-flist">{t.scenarios.map((sc) => <li key={sc.id}><button type="button" className="rrx-link" onClick={() => openIn('register', 'scenario', sc.id)}>{sc.id}: {sc.title}</button> <small className="cbx-hint">{sc.rating} · {sc.state}</small></li>)}</ul> : <p className="cbx-hint">No risk scenario links these findings.</p>}
                <h4 className="mrx-h4">Compatibility requirements ({t.requirements.length})</h4>
                {t.requirements.length ? <ul className="rsc-flist">{t.requirements.map((q) => <li key={q.rule_id}><button type="button" className="rrx-link" onClick={() => openIn('compatibility', 'criterion', q.rule_id)}>{q.rule_id}</button>{q.version ? <small className="cbx-hint"> v{q.version}</small> : null} {q.title} <small className="cbx-hint">{q.criterion}{q.sources.length ? ` · ${q.sources.join('; ')}` : ''}</small></li>)}</ul> : <p className="cbx-hint">{src.catalogue ? 'Its rules are not in the compatibility catalogue.' : 'The rules catalogue could not be loaded.'}</p>}
                <h4 className="mrx-h4">Affected assets ({initOpen.asset_count})</h4>
                <ul className="mrx-chips">{initOpen.asset_ids.map((a) => <li key={a}><button type="button" className="rrx-link" onClick={() => openIn('analytics', 'host', hostOf.get(a) || a)} title="Open its coverage evidence">{hostOf.get(a) || a}</button></li>)}</ul>
              </>
            )}
          </section>
          ); })()}
          <section className="cbx-sect" aria-labelledby="mrx-acts">
            <h3 id="mrx-acts">Activities ({initOpen.activities.length})</h3>
            <ol className="rsc-flist mrx-acts">
              {initOpen.activities.map((a) => <li key={a.step}><strong>{a.step}</strong><br /><small className="cbx-hint">{a.findings} {a.findings === 1 ? 'finding' : 'findings'} on {a.assets} {a.assets === 1 ? 'asset' : 'assets'} · {a.rules.join(', ')}</small></li>)}
            </ol>
          </section>
          <section className="cbx-sect" aria-labelledby="mrx-deps">
            <h3 id="mrx-deps">Dependencies</h3>
            <p>{initOpen.dependency_text}</p>
            {initOpen.depends_on.length > 0 && <ul className="rsc-flist">{initOpen.depends_on.map((d) => { const j = iById.get(d); return <li key={d}><button type="button" className="rrx-link" onClick={() => setOpenInit(d)}>{j.priority} · {j.title} on {j.system}</button> <small className="cbx-hint">{j.status_label}</small></li>; })}</ul>}
          </section>
          <section className="cbx-sect" aria-labelledby="mrx-sizing">
            <h3 id="mrx-sizing">How priority and effort are worked out</h3>
            <ul className="rsc-flist">{Object.entries(PRIORITIES).map(([k, v]) => <li key={k}><strong>{k}</strong> {v}</li>)}{Object.entries(EFFORT).map(([k, v]) => <li key={k}><strong>{k}</strong> {v}</li>)}</ul>
          </section>
          <section className="cbx-sect" aria-labelledby="mrx-assoc">
            <h3 id="mrx-assoc">Associated findings ({initOpen.finding_count})</h3>
            <ul className="rsc-flist">
              {initOpen.findings.slice(0, 20).map((r) => <li key={r.id}><span className={sevBadge(r.severity)}>{r.severity}</span> <button type="button" className="rrx-link" onClick={() => openIn('register', 'finding', r.id)} title="Open the finding and its evidence">{r.title}</button> <small className="cbx-hint">{r.asset_id} · {r.state} · {verification(r).label} · last seen {fmt(r.last_seen)}</small></li>)}
            </ul>
            {initOpen.finding_count > 20 && <p className="cbx-hint">{initOpen.finding_count - 20} more in the backlog.</p>}
            <p><button type="button" className="esx-btn-ghost" onClick={() => showInitiativeFindings(initOpen)}>Show these findings in the backlog</button></p>
          </section>
        </RecordDrawer>
      )}

      {selected && (
        <RecordDrawer row={backlogRecord(selected)} raw={selected.raw} fields={BACKLOG_FIELDS} title={selected.title} kicker={`${waveById(selected.wave).short} · ${selected.asset_id}`} onClose={() => setSelected(null)}>
          {onNavigate && (
            <section className="cbx-sect" aria-labelledby="mrx-rel">
              <h3 id="mrx-rel">Related risk</h3>
              <p className="cbx-hint">Risk ID <code>{selected.id}</code> in the <button type="button" className="rrx-link" onClick={() => onNavigate('register')}>Quantum Risk Register</button>. Earlier treatment changes are in <button type="button" className="rrx-link" onClick={() => onNavigate('audit_logs')}>Audit Logs</button>.</p>
            </section>
          )}
        </RecordDrawer>
      )}
      {pending && <TreatmentDialog row={pending.row} actionKey={pending.actionKey} onCancel={flow.cancel} onConfirm={flow.confirm} note={START_NOTE} />}
    </div>
  );
}
