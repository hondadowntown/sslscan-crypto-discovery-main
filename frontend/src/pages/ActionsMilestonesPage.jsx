import React, { useMemo, useRef, useState } from 'react';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import RecordDrawer from '../components/RecordDrawer.jsx';
import TreatmentDialog, { StatePill, useTreatmentFlow } from '../components/TreatmentDialog.jsx';
import { formatEvidenceUtc, sevBadge } from '../utils/uiHelpers.js';
import { ACTIONS, RISK_FIELDS, SEVERITY_ORDER, STATES, actionsFor, drawerRecord, riskRows, sortRisks } from '../utils/riskRegisterView.js';
import { WAVE_IDS, backlogFacets, backlogRows, filterBacklog, progressOf, verificationOf, waveById } from '../utils/roadmapView.js';
import { ACTIONS_UI_DEFAULT, ACTION_EXPORT_COLUMNS, MILESTONE_STATES, PRIORITY_BASIS, milestones } from '../utils/actionsView.js';
import MoreInfo from '../components/MoreInfo.jsx';
import ActionMenu from '../components/ActionMenu.jsx';

// PAGE-023 Actions & Milestones. Actions are the risk register's rows (GET /api/risk/register): one
// lifecycle, the treatment state. A milestone is a migration wave; its counts are its actions. A state
// change asks for confirmation and goes through App.updateTreatment -> POST /api/risk/treatment
// (server: write:assessments, audited). "Open Run Scan" only navigates; nothing here starts a scan.

const fmt = (v) => formatEvidenceUtc(v) || v || '—';
const stateTabId = (s) => `amx-state-${s.toLowerCase()}`;
const START_NOTE = 'This changes only the action’s treatment state. It does not deploy a fix, change the host or start a scan. The action counts as verified only after a later scan of the host no longer finds the risk.';

const ACTION_FIELDS = [
  { key: 'wave_name', label: 'Wave', group: 'Plan' },
  { key: 'wave_basis', label: 'Why this wave', group: 'Plan' },
  { key: 'verification', label: 'Verification', group: 'Plan' },
  ...RISK_FIELDS,
];
const actionRecord = (r) => ({ ...drawerRecord(r), wave_name: r.wave_name, wave_basis: r.wave_basis, verification: verificationOf(r).label });

function Bar({ value, total, label, tone }) {
  const pct = total ? Math.round((value / total) * 100) : 0;
  return (
    <div className="mrx-bar">
      <span className="mrx-bar-label">{label}<strong>{total ? `${value} of ${total} (${pct}%)` : '—'}</strong></span>
      <span className="mrx-bar-track" aria-hidden="true"><span className={`mrx-bar-fill mrx-bar-${tone}`} style={{ width: `${pct}%` }} /></span>
    </div>
  );
}

export default function ActionsMilestonesPage({ risks = [], loading = false, loadError = false, updateTreatment, navigate, ui, setUi }) {
  const [localUi, setLocalUi] = useState(ACTIONS_UI_DEFAULT);
  const f = { ...ACTIONS_UI_DEFAULT, ...(ui || localUi) };
  const setF = setUi || setLocalUi;
  const [selected, setSelected] = useState(null);
  const tabRefs = useRef({});
  const queueRef = useRef(null);

  const ready = !loading && !loadError;
  const errorText = loadError ? 'The risk register could not be loaded, so there are no actions to show. Reload the page to try again.' : '';
  const all = useMemo(() => backlogRows(sortRisks(riskRows(risks))), [risks]);
  const ms = useMemo(() => milestones(all), [all]);
  const overall = useMemo(() => progressOf(all), [all]);
  const owned = all.filter((r) => r.owner).length;
  const rows = useMemo(() => filterBacklog(all, f), [all, f]);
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
  const filtered = f.state !== 'ALL' || f.seen !== 'ALL' || f.severity !== 'ALL' || f.q || f.wave !== 'ALL';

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
    setF((x) => ({ ...ACTIONS_UI_DEFAULT, ...x, wave: id, state: 'ALL' }));
    setTimeout(() => queueRef.current?.focus(), 0);
  };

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
        <div className="esx-head"><h2 id="amx-sum-title">Milestone completion</h2><span className="cbx-hint">One action per risk in the register; one milestone per migration wave</span></div>
        {!ready ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? errorText : 'Loading the risk register…'}</p> : (
          <dl className="cbx-stats">
            <div><dt>Actions</dt><dd>{overall.total}</dd><small>{overall.open} open · {overall.progress} in progress{overall.other ? ` · ${overall.other} other state` : ''}</small></div>
            <div><dt>Completed (resolved)</dt><dd>{overall.treatedPct === null ? '—' : `${overall.treatedPct}%`}</dd><small>{overall.resolved} of {overall.total}</small></div>
            <div><dt>Verified by latest scan</dt><dd>{overall.verifiedPct === null ? '—' : `${overall.verifiedPct}%`}</dd><small>{overall.stillSeen ? `${overall.stillSeen} resolved but still seen` : `${overall.verified} of ${overall.total}`}</small></div>
            <div><dt>Owner assigned</dt><dd>{owned} of {overall.total}</dd><small>{overall.critical} critical actions</small></div>
          </dl>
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
        </MoreInfo>
      </section>

      {ready && (
        <section className="mrx-waves" aria-label="Milestones">
          <ol className="mrx-wave-list">
            {ms.map((m) => {
              const st = MILESTONE_STATES[m.state];
              return (
                <li key={m.id} className={`esx-card mrx-wave mrx-wave-${m.id}`}>
                  <div className="mrx-wave-head">
                    <span className="mrx-wave-no" aria-hidden="true">{m.order ?? '?'}</span>
                    <h3 id={`amx-m-${m.id}`}>{m.name}</h3>
                  </div>
                  <p className="amx-ms-state"><span className={`vpx-status vpx-status-${st.tone}`}>{st.label}</span><span className="cbx-hint">{st.note}</span></p>
                  <p className="mrx-wave-count"><strong>{m.total}</strong> actions · {m.open} open · {m.progress} in progress{m.other ? ` · ${m.other} other state` : ''}</p>
                  <Bar value={m.resolved} total={m.total} label="Completed (resolved)" tone="treated" />
                  <Bar value={m.verified} total={m.total} label="Verified by latest scan" tone="verified" />
                  <dl className="mrx-wave-dl">
                    <div><dt>Priority now</dt><dd>{m.critical ? `${m.critical} critical not resolved` : 'No critical action left'}</dd></div>
                    <div><dt>Owners</dt><dd>{m.owners.length ? m.owners.join(', ') : 'None recorded'}{m.unowned ? ` · ${m.unowned} open without owner` : ''}</dd></div>
                  </dl>
                  {m.stillSeen > 0 && <p className="rrx-flag mrx-still">{m.stillSeen} resolved but still seen in latest scan</p>}
                  <button type="button" className="esx-btn-ghost mrx-show" disabled={!m.total} onClick={() => showWave(m.id)} aria-describedby={`amx-m-${m.id}`}>
                    Show {m.total} actions
                  </button>
                </li>
              );
            })}
          </ol>
        </section>
      )}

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
