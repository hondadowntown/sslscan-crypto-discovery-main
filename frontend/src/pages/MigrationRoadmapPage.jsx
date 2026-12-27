import React, { useMemo, useRef, useState } from 'react';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import RecordDrawer from '../components/RecordDrawer.jsx';
import TreatmentDialog, { StatePill, useTreatmentFlow } from '../components/TreatmentDialog.jsx';
import { formatEvidenceUtc, sevBadge } from '../utils/uiHelpers.js';
import { exportRowsCsv } from '../utils/tableExport.js';
import {
  ACTIONS, RISK_FIELDS, SEVERITY_ORDER, STATES, actionsFor, drawerRecord, riskRows, sortRisks,
} from '../utils/riskRegisterView.js';
import {
  BACKLOG_FILTERS, WAVE_EXPORT_COLUMNS, WAVE_IDS, backlogFacets, backlogRows, filterBacklog, progressOf, verificationOf as verification, waveById, waveCounts, waveSummaries,
} from '../utils/roadmapView.js';
import MoreInfo from '../components/MoreInfo.jsx';
import ActionMenu from '../components/ActionMenu.jsx';

// PAGE-021 Migration Roadmap. Overview: one card per wave, counted from the backlog below, so a
// wave's total is the number of its backlog rows. Backlog: the risk register (GET /api/risk/register),
// each risk placed in a wave by the rule in roadmapView.waveOf. A state change goes through the same
// confirmed treatment workflow as the Quantum Risk Register; nothing else on the page sends a request.

const fmt = (v) => formatEvidenceUtc(v) || v || '—';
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

export default function MigrationRoadmapPage({ risks = [], loading = false, loadError = false, updateTreatment, onNavigate }) {
  const [f, setF] = useState(BACKLOG_FILTERS);
  const [selected, setSelected] = useState(null);
  const tabRefs = useRef({});

  const ready = !loading && !loadError;
  const errorText = loadError ? 'The risk register could not be loaded, so the roadmap cannot be built. Reload the page to try again.' : '';
  const all = useMemo(() => {
    const order = Object.fromEntries(WAVE_IDS.map((w, i) => [w, i]));
    return backlogRows(sortRisks(riskRows(risks))).sort((a, b) => order[a.wave] - order[b.wave]);
  }, [risks]);
  const waves = useMemo(() => waveSummaries(all), [all]);
  const overall = useMemo(() => progressOf(all), [all]);
  const rows = useMemo(() => filterBacklog(all, f), [all, f]);
  const wCounts = useMemo(() => waveCounts(all, f), [all, f]);
  const stateCounts = useMemo(() => backlogFacets(all, f, 'state'), [all, f]);
  const seenCounts = useMemo(() => backlogFacets(all, f, 'seen'), [all, f]);
  const sevCounts = useMemo(() => backlogFacets(all, f, 'severity'), [all, f]);
  const tabs = ['ALL', ...waves.map((w) => w.id)];
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));
  const filtered = f.state !== 'ALL' || f.seen !== 'ALL' || f.severity !== 'ALL' || f.q || f.wave !== 'ALL';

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
        <div className="esx-head"><h2 id="mrx-sum-title">Roadmap overview</h2><span className="cbx-hint">Built from the risk register: one backlog item per risk</span></div>
        {!ready ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? errorText : 'Loading the risk register…'}</p> : (
          <dl className="cbx-stats">
            <div><dt>Backlog items</dt><dd>{overall.total}</dd><small>{overall.assets} hosts · {overall.critical} critical</small></div>
            <div><dt>Open</dt><dd>{overall.open}</dd><small>{overall.progress} in progress</small></div>
            <div><dt>Treated (resolved)</dt><dd>{overall.treatedPct === null ? '—' : `${overall.treatedPct}%`}</dd><small>{overall.resolved} of {overall.total}</small></div>
            <div><dt>Verified by latest scan</dt><dd>{overall.verifiedPct === null ? '—' : `${overall.verifiedPct}%`}</dd><small>{overall.stillSeen ? `${overall.stillSeen} resolved but still seen` : `${overall.verified} of ${overall.total}`}</small></div>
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
            Each risk is placed in one of the three migration waves the task builder uses, by its channel and rule ID (the rule is on each wave and each row). A wave's total is the number of its backlog items below. Progress has two bases: <strong>treated</strong> is the state people set in the register; <strong>verified</strong> counts only resolved risks that the latest scan of the host no longer finds. Looking at this page or filtering it changes nothing and starts no scan.
          </p>
          <p className="cbx-hint">The server also keeps migration tasks (owner, dependencies, validation tests), but no API sends them to this page yet, so the waves here are worked out from the register with the same rule.</p>
        </MoreInfo>
      </section>

      {ready && (
        <section className="mrx-waves" aria-label="Migration waves">
          <ol className="mrx-wave-list">
            {waves.map((w, i) => (
              <li key={w.id} className={`esx-card mrx-wave mrx-wave-${w.id}`}>
                <div className="mrx-wave-head">
                  <span className="mrx-wave-no" aria-hidden="true">{w.id === 'unassigned' ? '?' : i + 1}</span>
                  <h3 id={`mrx-w-${w.id}`}>{w.name}</h3>
                </div>
                <p className="mrx-wave-count"><strong>{w.total}</strong> backlog items · {w.assets} hosts{w.critical ? ` · ${w.critical} critical` : ''}</p>
                <MoreInfo id={`roadmap-wave-${w.id}`} summary="Criteria and dependencies" className="mrx-wave-more">
                  <dl className="mrx-wave-dl">
                    <div><dt>Criteria</dt><dd>{w.criteria}</dd></div>
                    <div><dt>Dependencies</dt><dd>{w.dependencies}</dd></div>
                  </dl>
                </MoreInfo>
                <Bar value={w.resolved} total={w.total} label="Treated" tone="treated" />
                <Bar value={w.verified} total={w.total} label="Verified by latest scan" tone="verified" />
                {w.stillSeen > 0 && <p className="rrx-flag mrx-still">{w.stillSeen} resolved but still seen in latest scan</p>}
                <button type="button" className="esx-btn-ghost mrx-show" disabled={!w.total} onClick={() => showWave(w.id)} aria-controls="mrx-panel">
                  Show {w.total} in backlog
                </button>
              </li>
            ))}
          </ol>
        </section>
      )}

      <section className="esx-card cbx-card ivx-card" aria-labelledby="mrx-bl-title">
        <div className="esx-head"><h2 id="mrx-bl-title">Actionable backlog</h2>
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
          {filtered && <button type="button" className="esx-btn-ghost" onClick={() => setF(BACKLOG_FILTERS)}>Clear filters</button>}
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
