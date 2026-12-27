import React, { useMemo, useRef, useState } from 'react';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import RecordDrawer from '../components/RecordDrawer.jsx';
import TreatmentDialog, { StatePill, useTreatmentFlow } from '../components/TreatmentDialog.jsx';
import { formatEvidenceUtc, sevBadge } from '../utils/uiHelpers.js';
import {
  ACTIONS, FILTER_DEFAULTS, RISK_FIELDS, SEVERITY_ORDER, STATES,
  actionsFor, drawerRecord, facetCounts, filterRisks, riskRows, sortRisks, summary,
} from '../utils/riskRegisterView.js';
import MoreInfo from '../components/MoreInfo.jsx';
import ActionMenu from '../components/ActionMenu.jsx';

// PAGE-019 Quantum Risk Register. Rows come from GET /api/risk/register. A state change goes
// through the existing treatment workflow (App.updateTreatment -> POST /api/risk/treatment), which
// the server authorises (write:assessments) and audits; this page only asks for confirmation first.

const SEV_TABS = ['ALL', ...SEVERITY_ORDER];
const sevTabId = (s) => `rrx-sev-${s.toLowerCase()}`;
const fmt = (v) => formatEvidenceUtc(v) || v || '—';

export default function RiskRegisterPage({ risks = [], loading = false, loadError = false, updateTreatment, onNavigate }) {
  const [f, setF] = useState(FILTER_DEFAULTS);
  const [selected, setSelected] = useState(null);
  const tabRefs = useRef({});

  const ready = !loading && !loadError;
  const errorText = loadError ? 'The risk register could not be loaded. Reload the page to try again.' : '';
  const all = useMemo(() => sortRisks(riskRows(risks)), [risks]);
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
    { key: 'severity', label: 'Severity', sticky: true, sortValue: (r) => r.severity_rank, render: (r) => (
      <span className="rrx-sev"><span className={sevBadge(r.severity)}>{r.severity}</span>{r.override && <small className="cbx-hint">Override (automated: {r.automated_severity})</small>}</span>
    ) },
    { key: 'title', label: 'Risk', searchValue: (r) => `${r.title} ${r.rule_id} ${r.channel}`, render: (r) => (
      <span className="rrx-risk"><strong>{r.title}</strong><code>{r.rule_id}</code><small className="cbx-hint">{r.channel === 'Not recorded' ? 'Channel not recorded' : `${r.channel} channel`}{r.channel_derived && r.channel !== 'Not recorded' ? ' (from rule ID)' : ''}</small></span>
    ) },
    { key: 'asset_id', label: 'Affected entity', searchValue: (r) => `${r.asset_id} ${r.component}`, render: (r) => (<span className="rrx-risk"><strong>{r.asset_id}</strong><small className="cbx-hint">{r.component}</small></span>) },
    { key: 'observed', label: 'Evidence', sortValue: (r) => r.last_seen, render: (r) => (
      <span className="rrx-risk"><span className={r.seen === false ? 'rrx-unseen' : ''}>{r.observed}</span><small className="cbx-hint">Last seen {fmt(r.last_seen)}</small></span>
    ) },
    { key: 'channel', label: 'Channel', defaultHidden: true, render: (r) => (<span className="rrx-risk"><span>{r.channel}</span>{r.channel_derived && <small className="cbx-hint">{r.channel_source}</small>}</span>) },
    { key: 'owner', label: 'Owner', render: (r) => r.owner || <span className="cbx-hint">Not assigned</span> },
    { key: 'state', label: 'State', render: (r) => <StatePill r={r} /> },
    { key: 'actions', label: 'Change state', sortable: false, render: (r) => {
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
    } },
    { key: 'first_seen', label: 'First seen', defaultHidden: true, render: (r) => fmt(r.first_seen) },
    { key: 'target_date', label: 'Target date', defaultHidden: true, render: (r) => r.target_date || '—' },
    { key: 'id', label: 'Risk ID', defaultHidden: true },
  ];
  // CSV keeps the columns of the previous export, in the same order, then the added ones.
  const exportColumns = [
    { key: 'id', label: 'ID' }, { key: 'asset_id', label: 'Asset' }, { key: 'rule_id', label: 'Rule' }, { key: 'component', label: 'Component' },
    { key: 'channel', label: 'Channel' }, { key: 'automated_severity', label: 'Automated Severity' }, { key: 'severity', label: 'Effective Severity' },
    { key: 'state', label: 'State' }, { key: 'first_seen', label: 'First Seen' }, { key: 'last_seen', label: 'Last Seen' },
    { key: 'title', label: 'Title' }, { key: 'channel_source', label: 'Channel Source' }, { key: 'observed', label: 'Latest Scan' },
    { key: 'owner', label: 'Owner' }, { key: 'target_date', label: 'Target Date' }, { key: 'updated_by', label: 'Last Changed By' }, { key: 'updated_at', label: 'Last Changed' },
    { key: 'override', label: 'Severity Override' },
  ];

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page rrx-page">
      <section className="esx-card cbx-intro" aria-labelledby="rrx-sum-title">
        <div className="esx-head"><h2 id="rrx-sum-title">Register summary</h2><span className="cbx-hint">One row per finding the rules raised on an asset</span></div>
        {!ready ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? errorText : 'Loading the risk register…'}</p> : (
          <dl className="cbx-stats rrx-stats">
            <div><dt>Risks</dt><dd>{sum.total}</dd><small>{sum.critical} critical · {sum.high} high</small></div>
            <div className="rrx-stat-open"><dt>Open, seen in latest scan</dt><dd>{sum.openSeen}</dd><small>{sum.openUnseen ? `${sum.openUnseen} more open, not seen in latest scan` : 'None open but unseen'}</small></div>
            <div><dt>In progress</dt><dd>{sum.progress}</dd><small>{sum.owned} of {sum.total} have an owner</small></div>
            <div><dt>Resolved</dt><dd>{sum.resolved}</dd><small>{sum.resolvedStillSeen ? `${sum.resolvedStillSeen} still seen in latest scan` : 'None seen again'}</small></div>
            {sum.other > 0 && <div><dt>Other state</dt><dd>{sum.other}</dd><small>Stored states this page does not set</small></div>}
            <div><dt>Quantum channel</dt><dd>{sum.quantum}</dd><small>{sum.quantumDerived ? `${sum.quantumDerived} from the rule ID family` : 'All recorded by the rule'}</small></div>
          </dl>
        )}
        <MoreInfo id="risk-summary">
          <p className="cbx-lead">
            A risk is <strong>open</strong> until treatment starts. <strong>Seen in latest scan</strong> means the most recent scan of the asset still found it; <strong>not seen</strong> means that scan did not find it again, so it is not counted as an open, current risk. A state change asks for confirmation, is checked by the server against your role and is written to the audit log.
          </p>
          {ready && onNavigate && <p className="cbx-hint rrx-audit">Every state change is listed in <button type="button" className="rrx-link" onClick={() => onNavigate('audit_logs')}>Audit Logs</button>, with the user and time.</p>}
        </MoreInfo>
      </section>

      <section className="esx-card cbx-card ivx-card" aria-label="Risks">
        <div className="alx-toolbar" role="search" aria-label="Filter risks">
          <label className="ent-field ent-field-search">
            <span>Search risks</span>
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
            <span>Channel</span>
            <select value={f.channel} onChange={(e) => set('channel', e.target.value)}>
              <option value="ALL">All channels ({chanCounts.ALL || 0})</option>
              {channels.map((c) => <option key={c} value={c}>{c} ({chanCounts[c] || 0})</option>)}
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
          <p className="cbx-hint alx-showing" aria-live="polite">{ready ? `${rows.length} of ${all.length} risks shown` : ''}</p>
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
                  {ready && <><span aria-hidden="true">{n}</span><span className="arx-sr">, {n} risks</span></>}
                </button>
              );
            })}
          </div>
        </div>
        <div role="tabpanel" id="rrx-panel" aria-labelledby={sevTabId(f.severity)} className="ivx-panel rgx-panel">
          <EnterpriseDataTable
            tableId="risk-register-v2"
            title={f.severity === 'ALL' ? 'All risks' : `${f.severity} risks`}
            subtitle="Most severe first."
            rows={rows}
            columns={columns}
            exportColumns={exportColumns}
            searchable={false}
            loading={loading}
            error={errorText}
            emptyTitle={all.length === 0 ? 'No risks recorded yet' : 'No risk matches these filters'}
            emptyDescription={all.length === 0 ? 'Risks appear after a scan finishes and the rules assess its evidence.' : 'Clear the filters to see every risk.'}
            onRowClick={setSelected}
            rowLabel={(r) => `${r.title} on ${r.asset_id}`}
            exportFilename="zeno-quantum-risk-register.csv"
          />
        </div>
      </section>

      {selected && (
        <RecordDrawer row={drawerRecord(selected)} raw={selected.raw} fields={RISK_FIELDS} title={selected.title} kicker={`${selected.severity} risk · ${selected.asset_id}`} onClose={() => setSelected(null)}>
          <section className="cbx-sect" aria-labelledby="rrx-hist">
            <h3 id="rrx-hist">Treatment history</h3>
            <p className="cbx-hint">The risk stores only its latest change (above). Earlier changes are in the audit log.</p>
          </section>
        </RecordDrawer>
      )}
      {pending && <TreatmentDialog row={pending.row} actionKey={pending.actionKey} onCancel={flow.cancel} onConfirm={flow.confirm} />}
    </div>
  );
}
