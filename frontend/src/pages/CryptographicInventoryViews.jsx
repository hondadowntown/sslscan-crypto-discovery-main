import React, { useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import EnterpriseDataTable, { SemanticBadge } from '../components/EnterpriseDataTable.jsx';
import '../enterprise-drawer.css';
import RecordDrawer from '../components/RecordDrawer.jsx';
import {
  IMPLEMENTATION_DEFAULT_COLUMNS, IMPLEMENTATION_FIELDS, fieldsFromColumns, formatValue, isEmptyValue, registerStats,
} from '../utils/registerView.js';
import {
  ALGORITHM_DEFAULT_COLUMNS, ALGORITHM_FIELDS, EVIDENCE_TYPE_LABELS, algorithmStats, countByGroup, evidenceFor, filterAlgorithms, groupsOf, rowsInGroup, valueOptions, zeroGroupNote,
} from '../utils/algorithmView.js';
import {
  BASIS, CERT_DEFAULT_COLUMNS, CERT_FIELDS, DATE_STATES, basisChanges, certRows, certSummary, chainOf, dateState, daysText, invalidDateReason, revocationDetail, revocationOf, trustOf, utcDate,
} from '../utils/certificateView.js';
import {
  KEY_MATERIAL_DEFAULT_COLUMNS, KEY_MATERIAL_FIELDS, PUBLIC_KEY_DEFAULT_COLUMNS, PUBLIC_KEY_FIELDS, ROLE_NOTES, keyMaterialRows, keySummary, publicKeyRows, shortFp,
} from '../utils/keysView.js';
import {
  NODE_COLORS, edgeRows, evidenceState, filterGraph, graphSummary, inferredReason, layoutGraph, nextNode, nodeAttributes, relLabel, typeLabel, viewBoxFor, scopeGraph, scopeOptions, zoomAt,
} from '../utils/depsView.js';
import MoreInfo from '../components/MoreInfo.jsx';

// ============================================================================
// Cryptographic Asset Register (PAGE-012): one summary, four views, task columns first,
// every record field available under Columns and in row Details.
// ============================================================================
const REG_VIEWS = [
  { id: 'implementations', label: 'Implementations' },
  { id: 'unique_components', label: 'Unique components' },
  { id: 'algorithm_summaries', label: 'Algorithm summaries' },
  { id: 'affected_assets', label: 'Affected assets' },
  { id: 'endpoint_observations', label: 'Endpoint observations' },
];
const BADGE_KEYS = new Set(['classical_security', 'quantum_classification', 'pqc_status', 'compliance_status', 'migration_priority', 'claim_type']);
const CODE_KEYS = new Set(['component_id', 'implementation_id', 'observation_id', 'asset_id', 'service_id', 'endpoint']);
const regPlural = (n, w, many = `${w}s`) => `${n} ${n === 1 ? w : many}`;

function implementationColumns() {
  return IMPLEMENTATION_FIELDS.map((f) => {
    const col = { key: f.key, label: f.label, defaultHidden: !IMPLEMENTATION_DEFAULT_COLUMNS.includes(f.key) };
    if (f.key === 'asset_name') {
      return { ...col, sticky: true, render: (r) => (<><strong>{r.asset_name || '—'}</strong><small className="rgx-sub"><code>{r.endpoint}</code></small></>) };
    }
    if (f.key === 'algorithm') col.render = (r) => <strong>{r.algorithm}</strong>;
    else if (BADGE_KEYS.has(f.key)) col.render = (r) => <SemanticBadge status={r[f.key]}>{r[f.key]}</SemanticBadge>;
    else if (CODE_KEYS.has(f.key)) col.render = (r) => (isEmptyValue(r[f.key]) ? '—' : <code>{r[f.key]}</code>);
    else col.render = (r) => formatValue(f.key, r[f.key]) || '—';
    if (f.key === 'evidence') col.sortable = false;
    return col;
  });
}

export function CryptoRegisterView({ enterpriseData, loading, loadError = false }) {
  const [subView, setSubView] = useState('implementations');
  const [selected, setSelected] = useState(null); // { row, view }
  const tabRefs = React.useRef({});
  const reg = enterpriseData?.crypto_register || {};
  const stats = useMemo(() => registerStats(reg), [reg]);
  const errorText = loadError ? 'The evidence register could not be loaded. Reload the page to try again.' : '';

  const implCols = useMemo(implementationColumns, []);
  const uniqueCompCols = [
    { key: 'algorithm', label: 'Algorithm', sticky: true, render: (r) => <strong>{r.algorithm}</strong> },
    { key: 'family', label: 'Family' },
    { key: 'purpose', label: 'Function group' },
    { key: 'parameter_set', label: 'Parameters' },
    { key: 'classical_security', label: 'Classical security', render: (r) => <SemanticBadge status={r.classical_security}>{r.classical_security}</SemanticBadge> },
    { key: 'quantum_classification', label: 'Quantum classification', render: (r) => <SemanticBadge status={r.quantum_classification}>{r.quantum_classification}</SemanticBadge> },
    { key: 'pqc_status', label: 'PQC status', render: (r) => <SemanticBadge status={r.pqc_status}>{r.pqc_status}</SemanticBadge> },
    { key: 'migration_priority', label: 'Migration priority', render: (r) => <SemanticBadge status={r.migration_priority}>{r.migration_priority}</SemanticBadge> },
    { key: 'implementation_count', label: 'Implementations' },
    { key: 'affected_assets_count', label: 'Affected assets' },
    { key: 'affected_applications_count', label: 'Affected apps' },
    { key: 'component_id', label: 'Component ID', defaultHidden: true, render: (r) => <code>{r.component_id}</code> },
  ];
  const algSummaryCols = [
    { key: 'name', label: 'Algorithm', sticky: true, render: (r) => <strong>{r.name}</strong> },
    { key: 'function_group', label: 'Function group' },
    { key: 'parameter_set', label: 'Parameter set' },
    { key: 'classical_status', label: 'Classical status', render: (r) => <SemanticBadge status={r.classical_status}>{r.classical_status}</SemanticBadge> },
    { key: 'quantum_status', label: 'Quantum status', render: (r) => <SemanticBadge status={r.quantum_status}>{r.quantum_status}</SemanticBadge> },
    { key: 'affected_applications_count', label: 'Apps' },
    { key: 'affected_assets_count', label: 'Assets' },
    { key: 'affected_services_count', label: 'Services' },
    { key: 'observation_count', label: 'Observations' },
    { key: 'migration_direction', label: 'Migration direction' },
  ];
  const affectedAssetsCols = [
    { key: 'display_name', label: 'Asset', sticky: true, render: (r) => (<><strong>{r.display_name}</strong><small className="rgx-sub"><code>{r.host}</code></small></>) },
    { key: 'application', label: 'Application' },
    { key: 'environment', label: 'Environment' },
    { key: 'implementation_count', label: 'Implementations' },
    { key: 'classical_weakness_count', label: 'Classical weaknesses' },
    { key: 'shor_vulnerable_count', label: 'Shor-vulnerable' },
    { key: 'hybrid_pqc_count', label: 'Hybrid PQC' },
    { key: 'quantum_exposure', label: 'Quantum exposure', render: (r) => <SemanticBadge status={r.quantum_exposure}>{r.quantum_exposure}</SemanticBadge> },
    { key: 'host', label: 'IP / FQDN', defaultHidden: true, render: (r) => <code>{r.host}</code> },
  ];

  // The endpoint observation list is shown only when it holds records of its own.
  const views = REG_VIEWS.filter((v) => v.id !== 'endpoint_observations' || !stats.sameAsImplementations);
  const counts = { implementations: stats.rows, unique_components: stats.components, algorithm_summaries: stats.algorithms, affected_assets: stats.assets, endpoint_observations: stats.observations };

  const onTabKey = (e) => {
    const i = views.findIndex((v) => v.id === subView);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: views.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const v = views[(next + views.length) % views.length];
    setSubView(v.id);
    tabRefs.current[v.id]?.focus();
  };

  const tableProps = { loading, error: errorText, emptyTitle: 'No register records yet', emptyDescription: 'Records appear after a scan finishes and the evidence is processed.' };
  const open = (view) => (row) => setSelected({ row, view });
  const detail = selected && {
    implementations: { fields: IMPLEMENTATION_FIELDS, title: `${selected.row.algorithm || 'Implementation'} on ${selected.row.endpoint || selected.row.asset_name || ''}`, kicker: `Implementation · ${selected.row.application || 'Unassigned'}` },
    endpoint_observations: { fields: IMPLEMENTATION_FIELDS, title: `${selected.row.algorithm || 'Observation'} on ${selected.row.endpoint || ''}`, kicker: 'Endpoint observation' },
    unique_components: { fields: fieldsFromColumns(uniqueCompCols), title: selected.row.algorithm, kicker: 'Unique component' },
    algorithm_summaries: { fields: fieldsFromColumns(algSummaryCols), title: selected.row.name, kicker: 'Algorithm summary' },
    affected_assets: { fields: fieldsFromColumns(affectedAssetsCols), title: selected.row.display_name || selected.row.host, kicker: 'Affected asset' },
  }[selected.view];

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page">
      <section className="esx-card cbx-intro" aria-labelledby="rgx-sum-title">
        <div className="esx-head"><h2 id="rgx-sum-title">Register summary</h2></div>
        {loading || loadError ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? errorText : 'Loading the evidence register…'}</p> : (
          <>
            <dl className="cbx-stats">
              <div><dt>Implementations</dt><dd>{stats.rows}</dd><small>{stats.repeated > 0 ? `${stats.distinct} distinct; ${regPlural(stats.repeated, 'row')} repeat an ID already listed` : 'Each with its own ID'}</small></div>
              <div><dt>Unique components</dt><dd>{stats.components}</dd><small>Distinct algorithm + parameters</small></div>
              <div><dt>Algorithm summaries</dt><dd>{stats.algorithms}</dd><small>Grouped by function group</small></div>
              <div><dt>Affected assets</dt><dd>{stats.assets}</dd><small>Hosts with observed cryptography</small></div>
            </dl>
          </>
        )}
        <MoreInfo id="register-summary">
          <p className="cbx-lead">
            An <strong>implementation</strong> is one algorithm used on one endpoint, as seen in the latest scan of the asset.
            {stats.fields > 0 && <> Each implementation record has {stats.fields} fields: the table starts with {IMPLEMENTATION_DEFAULT_COLUMNS.length} of them, Columns adds any other, and Details lists all of them.</>}
          </p>
          {stats.sameAsImplementations && stats.rows > 0 && (
            <p className="cbx-hint">
              Endpoint observations: the API returns the same {stats.rows} records as the implementation list (one observation per implementation, from its latest scan; earlier observations are not kept), so they are not repeated as a separate view. Each implementation&apos;s observation ID and time are in its Details.
            </p>
          )}
        </MoreInfo>
      </section>

      <section className="esx-card cbx-card ivx-card" aria-label="Register views">
        <div className="ivx-tabbar">
          <div className="ivx-tabs" role="tablist" aria-label="Register view">
            {views.map((v) => (
              <button
                key={v.id}
                ref={(el) => { tabRefs.current[v.id] = el; }}
                type="button"
                role="tab"
                id={`rgx-tab-${v.id}`}
                aria-selected={subView === v.id}
                aria-controls={`rgx-panel-${v.id}`}
                tabIndex={subView === v.id ? 0 : -1}
                className={subView === v.id ? 'is-on' : ''}
                onClick={() => setSubView(v.id)}
                onKeyDown={onTabKey}
              >
                {v.label}{!loading && !loadError && <><span aria-hidden="true">{counts[v.id]}</span><span className="arx-sr">, {counts[v.id]} records</span></>}
              </button>
            ))}
          </div>
        </div>

        <div role="tabpanel" id={`rgx-panel-${subView}`} aria-labelledby={`rgx-tab-${subView}`} className="ivx-panel rgx-panel">
          {(subView === 'implementations' || subView === 'endpoint_observations') && (
            <EnterpriseDataTable
              key={subView}
              tableId={`crypto-reg-${subView}-v2`}
              title={subView === 'implementations' ? 'Implementations' : 'Endpoint observations'}
              subtitle="One row per algorithm on an endpoint."
              rows={subView === 'implementations' ? (reg.implementations || []) : (reg.endpoint_observations || [])}
              columns={implCols}
              filters={[
                { key: 'application', label: 'Application' },
                { key: 'purpose', label: 'Purpose' },
                { key: 'classical_security', label: 'Classical' },
                { key: 'quantum_classification', label: 'Quantum' },
                { key: 'migration_priority', label: 'Priority' },
              ]}
              onRowClick={open(subView)}
              rowLabel={(r) => `${r.algorithm} on ${r.endpoint}`}
              exportFilename={`zeno-crypto-${subView}.csv`}
              {...tableProps}
            />
          )}
          {subView === 'unique_components' && (
            <EnterpriseDataTable
              tableId="crypto-reg-unique-comps"
              title="Unique components"
              subtitle="Each distinct algorithm and parameter set once, with how often it is used."
              rows={reg.unique_components || []}
              columns={uniqueCompCols}
              filters={[{ key: 'purpose', label: 'Function' }, { key: 'quantum_classification', label: 'Quantum status' }]}
              onRowClick={open('unique_components')}
              rowLabel={(r) => r.algorithm}
              exportFilename="zeno-unique-crypto-components.csv"
              {...tableProps}
            />
          )}
          {subView === 'algorithm_summaries' && (
            <EnterpriseDataTable
              tableId="crypto-reg-alg-summaries"
              title="Algorithm summaries"
              rows={reg.algorithm_summaries || []}
              columns={algSummaryCols}
              filters={[{ key: 'function_group', label: 'Group' }, { key: 'quantum_status', label: 'Quantum status' }]}
              onRowClick={open('algorithm_summaries')}
              rowLabel={(r) => r.name}
              exportFilename="zeno-algorithm-summaries.csv"
              {...tableProps}
            />
          )}
          {subView === 'affected_assets' && (
            <EnterpriseDataTable
              tableId="crypto-reg-affected-assets"
              title="Affected assets"
              subtitle="Details lists every recorded field of the asset, including ownership, hosting and assessment state."
              rows={reg.affected_assets || []}
              columns={affectedAssetsCols}
              filters={[{ key: 'quantum_exposure', label: 'Exposure' }, { key: 'application', label: 'Application' }]}
              onRowClick={open('affected_assets')}
              rowLabel={(r) => r.display_name || r.host}
              exportFilename="zeno-affected-crypto-assets.csv"
              {...tableProps}
            />
          )}
        </div>
      </section>

      {selected && detail && (
        <RecordDrawer row={selected.row} fields={detail.fields} title={detail.title} kicker={detail.kicker} onClose={() => setSelected(null)} />
      )}
    </div>
  );
}

// ============================================================================
// SECTION 10: Algorithm Inventory (PAGE-013): function groups with counts that match the filters,
// task columns first, every field under Columns and in Details, with the register records behind it.
// ============================================================================
const EVIDENCE_PREVIEW = 20;

function AlgorithmEvidence({ alg, register }) {
  const [showAll, setShowAll] = useState(false);
  const recs = useMemo(() => evidenceFor(alg, register), [alg, register]);
  const shown = showAll ? recs : recs.slice(0, EVIDENCE_PREVIEW);
  return (
    <section className="cbx-sect alx-evidence" aria-labelledby="alx-ev-title">
      <h3 id="alx-ev-title">Evidence records ({recs.length})</h3>
      {recs.length === 0 ? (
        <p className="cbx-hint">No implementation record in the register matches this entry.</p>
      ) : (
        <>
          <p className="cbx-hint">
            Implementations in the Cryptographic Asset Register with this algorithm, parameter set and function group
            {recs.length !== alg.observation_count && ` (the entry counts ${alg.observation_count} observations)`}.
          </p>
          <ul className="alx-ev-list">
            {shown.map((r, i) => (
              <li key={`${r.implementation_id}#${i}`}>
                <strong>{r.asset_name || r.asset_id}</strong> <code>{r.endpoint}</code>
                <small>{[r.protocol_version, r.algorithm !== alg.name ? r.algorithm : null, EVIDENCE_TYPE_LABELS[r.claim_type] || r.claim_type, r.observed_at ? formatValue('observed_at', r.observed_at) : null].filter(Boolean).join(' · ')}</small>
              </li>
            ))}
          </ul>
          {recs.length > EVIDENCE_PREVIEW && (
            <button type="button" className="esx-btn-ghost" aria-expanded={showAll} onClick={() => setShowAll((v) => !v)}>
              {showAll ? `Show first ${EVIDENCE_PREVIEW}` : `Show all ${recs.length}`}
            </button>
          )}
        </>
      )}
    </section>
  );
}

function algorithmColumns() {
  return ALGORITHM_FIELDS.map((f) => {
    const col = { key: f.key, label: f.label, defaultHidden: !ALGORITHM_DEFAULT_COLUMNS.includes(f.key) };
    if (f.key === 'name') {
      return { ...col, sticky: true, render: (r) => (<><strong>{r.name}</strong>{!isEmptyValue(r.parameter_set) && r.parameter_set !== r.name && <small className="rgx-sub">{r.parameter_set}</small>}</>) };
    }
    if (['classical_status', 'quantum_status', 'pqc_status', 'migration_priority'].includes(f.key)) {
      col.render = (r) => <SemanticBadge status={r[f.key]}>{r[f.key]}</SemanticBadge>;
    } else if (f.key === 'key_length') {
      col.render = (r) => formatValue('key_length', r.key_length) || '—';
    } else if (f.key === 'endpoints') {
      col.sortable = false;
      col.render = (r) => `${(r.endpoints || []).length}`;
      col.exportValue = (r) => (r.endpoints || []).join('; ');
      col.searchValue = (r) => (r.endpoints || []).join(' ');
    } else if (f.key === 'evidence_types') {
      col.sortable = false;
      col.render = (r) => (r.evidence_types || []).map((t) => EVIDENCE_TYPE_LABELS[t] || t).join(', ') || '—';
    } else if (f.key === 'id') {
      col.render = (r) => <code>{r.id}</code>;
    }
    return col;
  });
}

export function AlgorithmInventoryView({ enterpriseData, loading, loadError = false }) {
  const [group, setGroup] = useState('ALL');
  const [q, setQ] = useState('');
  const [classical, setClassical] = useState('');
  const [quantum, setQuantum] = useState('');
  const [selected, setSelected] = useState(null);
  const tabRefs = React.useRef({});
  const inv = enterpriseData?.algorithm_inventory || { groups: {}, all: [] };
  const register = enterpriseData?.crypto_register || null;
  const all = inv.all || [];
  const groups = useMemo(() => groupsOf(inv), [inv]);
  const stats = useMemo(() => algorithmStats(inv), [inv]);
  const filtered = useMemo(() => filterAlgorithms(all, { q, classical, quantum }), [all, q, classical, quantum]);
  const counts = useMemo(() => countByGroup(filtered, groups), [filtered, groups]);
  const rows = useMemo(() => rowsInGroup(filtered, group, groups), [filtered, group, groups]);
  const cols = useMemo(algorithmColumns, []);
  const filtering = Boolean(q.trim() || classical || quantum);
  const ready = !loading && !loadError;
  const tabs = ['ALL', ...groups];
  const tabCount = (g) => (g === 'ALL' ? filtered.length : counts[g]);
  const totalOf = (g) => (g === 'ALL' ? stats.entries : stats.perGroup[g]);
  const errorText = loadError ? 'The algorithm inventory could not be loaded. Reload the page to try again.' : '';
  const clear = () => { setQ(''); setClassical(''); setQuantum(''); };

  const onTabKey = (e) => {
    const i = tabs.indexOf(group);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const g = tabs[(next + tabs.length) % tabs.length];
    setGroup(g);
    tabRefs.current[g]?.focus();
  };
  const tabId = (g) => `alx-tab-${g.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`;
  const label = (g) => (g === 'ALL' ? 'All groups' : g);
  const zeroNote = group !== 'ALL' && ready && stats.perGroup[group] === 0 ? zeroGroupNote(group, all) : null;

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page alx-page">
      <section className="esx-card cbx-intro" aria-labelledby="alx-sum-title">
        <div className="esx-head"><h2 id="alx-sum-title">Algorithm summary</h2></div>
        {!ready ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? errorText : 'Loading the algorithm inventory…'}</p> : (
          <>
            <dl className="cbx-stats">
              <div><dt>Algorithm entries</dt><dd>{stats.entries}</dd><small>Name + parameter set + group</small></div>
              <div><dt>Distinct algorithms</dt><dd>{stats.names}</dd><small>By name, across groups</small></div>
              <div><dt>Implementations behind them</dt><dd>{stats.observations}</dd><small>Records in the asset register</small></div>
              <div><dt>Groups with entries</dt><dd>{groups.length - stats.emptyGroups.length} of {groups.length}</dd><small>{stats.emptyGroups.length ? `Empty: ${stats.emptyGroups.join(', ')}` : 'None empty'}</small></div>
            </dl>
            {stats.groupSum !== stats.entries && (
              <p className="cbx-hint rgx-note" role="note">The group lists hold {stats.groupSum} entries but All holds {stats.entries}; the API data does not add up.</p>
            )}
          </>
        )}
        <MoreInfo id="algorithm-summary">
          <p className="cbx-lead">
            Each row is one <strong>algorithm entry</strong>: an algorithm with one parameter set, in one function group. Counts on this page are entries, not implementations; open Details to see the implementation records behind an entry.
          </p>
          {ready && stats.multiGroup.length > 0 && (
            <p className="cbx-hint">
              Used for more than one job, so listed in more than one group (one entry per use): {stats.multiGroup.map((m) => `${m.name} (${m.groups.join(', ')})`).join('; ')}.
            </p>
          )}
        </MoreInfo>
      </section>

      <section className="esx-card cbx-card ivx-card" aria-label="Algorithms by function group">
        <div className="alx-toolbar" role="search" aria-label="Filter algorithms">
          <label className="ent-field ent-field-search">
            <span>Search</span>
            <input type="search" className="ent-search-input" placeholder="Algorithm, parameters, purpose, endpoint…" value={q} onChange={(e) => setQ(e.target.value)} />
          </label>
          <label className="ent-field">
            <span>Classical status</span>
            <select className="ent-filter-select" value={classical} onChange={(e) => setClassical(e.target.value)}>
              <option value="">All</option>
              {valueOptions(all, 'classical_status').map((o) => <option key={o.value} value={o.value}>{o.value} ({o.count})</option>)}
            </select>
          </label>
          <label className="ent-field">
            <span>Quantum status</span>
            <select className="ent-filter-select" value={quantum} onChange={(e) => setQuantum(e.target.value)}>
              <option value="">All</option>
              {valueOptions(all, 'quantum_status').map((o) => <option key={o.value} value={o.value}>{o.value} ({o.count})</option>)}
            </select>
          </label>
          {filtering && <button type="button" className="esx-btn-ghost" onClick={clear}>Clear filters</button>}
          <p className="cbx-hint alx-showing" aria-live="polite">{ready ? (filtering ? `${filtered.length} of ${stats.entries} entries match` : `${stats.entries} entries`) : ''}</p>
        </div>

        <div className="ivx-tabbar">
          <div className="ivx-tabs alx-tabs" role="tablist" aria-label="Function group">
            {tabs.map((g) => {
              const n = tabCount(g);
              return (
                <button
                  key={g}
                  ref={(el) => { tabRefs.current[g] = el; }}
                  type="button"
                  role="tab"
                  id={tabId(g)}
                  aria-selected={group === g}
                  aria-controls="alx-panel"
                  tabIndex={group === g ? 0 : -1}
                  className={`${group === g ? 'is-on' : ''} ${ready && n === 0 ? 'is-zero' : ''}`}
                  onClick={() => setGroup(g)}
                  onKeyDown={onTabKey}
                >
                  {label(g)}
                  {ready && <><span aria-hidden="true">{filtering && n !== totalOf(g) ? `${n}/${totalOf(g)}` : n}</span><span className="arx-sr">, {filtering ? `${n} of ${totalOf(g)}` : n} entries</span></>}
                </button>
              );
            })}
          </div>
        </div>

        <div role="tabpanel" id="alx-panel" aria-labelledby={tabId(group)} className="ivx-panel rgx-panel">
          {zeroNote ? (
            <div className="arx-empty alx-zero" role="status">
              <strong>No {group} algorithm in the evidence</strong>
              <p>The scans so far recorded no algorithm that the classification rules place in this group. Zero means none was recorded, not that none is in use: this inventory shows only what TLS/SSH handshakes and certificates reveal.</p>
              {zeroNote.length > 0 && (
                <p>Related entries are listed under another group: {zeroNote.map((z) => `${z.names.join(', ')} in ${z.group}`).join('; ')}.</p>
              )}
            </div>
          ) : ready && rows.length === 0 && filtering ? (
            <div className="arx-empty alx-zero" role="status">
              <strong>No {label(group)} entry matches the filters</strong>
              <p>{totalOf(group)} {totalOf(group) === 1 ? 'entry is' : 'entries are'} in {label(group)} without filters.</p>
              <button type="button" className="esx-btn-ghost" onClick={clear}>Clear filters</button>
            </div>
          ) : (
            <EnterpriseDataTable
              tableId="alg-inventory-v2"
              title={label(group)}
              subtitle={group === 'ALL' ? undefined : `Algorithm entries classified as ${group}.`}
              rows={rows}
              columns={cols}
              searchable={false}
              loading={loading}
              error={errorText}
              emptyTitle="No algorithms recorded yet"
              emptyDescription="Entries appear after a scan finishes and the evidence is processed."
              onRowClick={setSelected}
              rowLabel={(r) => `${r.name}${!isEmptyValue(r.parameter_set) && r.parameter_set !== r.name ? ` ${r.parameter_set}` : ''}`}
              exportFilename="zeno-algorithm-inventory.csv"
            />
          )}
        </div>
      </section>

      {selected && (
        <RecordDrawer row={selected} fields={ALGORITHM_FIELDS} title={!isEmptyValue(selected.parameter_set) && selected.parameter_set !== selected.name ? `${selected.name} · ${selected.parameter_set}` : selected.name} kicker={`Algorithm entry · ${selected.function_group}`} onClose={() => setSelected(null)}>
          <AlgorithmEvidence alg={selected} register={register} />
        </RecordDrawer>
      )}
    </div>
  );
}

// ============================================================================
// SECTION 11: Certificate Inventory (PAGE-014): date basis explained at the control, explicit date and
// trust states, fields grouped as identity / trust / validity / key, chain in Details.
// ============================================================================
function certColumns() {
  const shown = new Set(CERT_DEFAULT_COLUMNS);
  const custom = {
    subject: { sticky: true, render: (r) => (<><strong>{r.subject}</strong><small className="rgx-sub">Issuer: {r.issuer}</small></>) },
    date_state: {
      label: 'Date status',
      render: (r) => {
        const st = DATE_STATES[dateState(r)];
        return (<><SemanticBadge status={st.tone}>{st.label}</SemanticBadge><small className="rgx-sub">{dateState(r) === 'invalid_dates' ? invalidDateReason(r) : daysText(r)}</small></>);
      },
      searchValue: (r) => `${r.date_state} ${daysText(r)}`,
    },
    not_valid_after_iso: { render: (r) => utcDate(r.not_valid_after_iso) || r.raw_not_valid_after || '—', exportValue: (r) => r.not_valid_after_iso || '' },
    not_valid_before_iso: { render: (r) => utcDate(r.not_valid_before_iso) || r.raw_not_valid_before || '—', exportValue: (r) => r.not_valid_before_iso || '' },
    date_basis_iso: { render: (r) => utcDate(r.date_basis_iso) },
    trust_label: {
      label: 'Trust',
      render: (r) => (<><SemanticBadge status={trustOf(r).tone} title={trustOf(r).note}>{r.trust_label}</SemanticBadge>{r.chain_verify_error && <small className="rgx-sub">{r.chain_verify_error}</small>}</>),
    },
    revocation_label: {
      label: 'Revocation',
      render: (r) => <SemanticBadge status={revocationOf(r).tone} title={revocationDetail(r) || revocationOf(r).note}>{r.revocation_label}</SemanticBadge>,
    },
    quantum_status: { render: (r) => <SemanticBadge status={r.quantum_status}>{r.quantum_status}</SemanticBadge> },
    classical_status: { render: (r) => <SemanticBadge status={r.classical_status}>{r.classical_status}</SemanticBadge> },
    der_sha256: { render: (r) => (r.der_sha256 ? <code title={r.der_sha256}>{r.der_sha256.slice(0, 16)}…</code> : '—') },
    spki_sha256: { render: (r) => (r.spki_sha256 ? <code title={r.spki_sha256}>{r.spki_sha256.slice(0, 16)}…</code> : '—') },
    fingerprint_verified: { render: (r) => (r.fingerprint_verified ? 'Yes' : 'No') },
    self_signed: { render: (r) => (r.self_signed ? 'Yes' : 'No') },
    public_key_reused: { render: (r) => (r.public_key_reused ? `Yes (${r.public_key_reuse_endpoints})` : 'No') },
    chain_peers: { sortable: false, render: (r) => `${(r.chain_peers || []).length}`, exportValue: (r) => (r.chain_peers || []).map((p) => `${p.role}: ${p.subject}`).join(' > ') },
  };
  return CERT_FIELDS.map((f) => {
    const col = { key: f.key, label: f.label, defaultHidden: !shown.has(f.key), ...(custom[f.key] || {}) };
    if (!custom[f.key] && /^associated_(endpoints|assets|services|applications)$|^sans$|^suspicious_flags$/.test(f.key)) {
      col.sortable = false;
      col.render = (r) => (Array.isArray(r[f.key]) && r[f.key].length ? r[f.key].join(', ') : '—');
    }
    return col;
  });
}

function CertificateChain({ cert }) {
  const chain = chainOf(cert);
  return (
    <section className="cbx-sect cex-chain" aria-labelledby="cex-chain-title">
      <h3 id="cex-chain-title">Captured chain ({chain.length})</h3>
      <p className="cbx-hint">As the endpoint sent it, leaf first. The chain is shown as captured; it was not validated against a trust store.</p>
      <ol className="cex-chain-list">
        {chain.map((p, i) => (
          <li key={`${p.id}#${i}`} style={{ marginLeft: `${Math.min(i, 4) * 14}px` }}>
            <SemanticBadge status="info">{String(p.role || 'certificate')}</SemanticBadge> <strong>{p.subject || 'Unnamed certificate'}</strong>
            {p.self && <small className="rgx-sub">The same certificate as the leaf: it is self-signed, so it is its own root.</small>}
            <small className="rgx-sub">Issuer: {p.issuer || 'Unknown'} · Key: {p.pk || '?'} · Signature: {p.sig || '?'}</small>
          </li>
        ))}
      </ol>
    </section>
  );
}

export function CertificateInventoryView({ enterpriseData, loading, loadError = false }) {
  const base = enterpriseData?.certificates || null;
  const [basis, setBasis] = useState('report'); // the basis asked for
  const [obsPayload, setObsPayload] = useState(null);
  const [pending, setPending] = useState(false);
  const [switchError, setSwitchError] = useState('');
  const [selectedId, setSelectedId] = useState(null);

  // A new dashboard load makes the observation copy stale.
  useEffect(() => { setObsPayload(null); }, [base]);
  useEffect(() => {
    if (basis !== 'observation' || obsPayload) return undefined;
    let live = true;
    setPending(true);
    setSwitchError('');
    apiFetch('/api/enterprise/certificates?date_basis=observation')
      .then((p) => {
        if (!live) return;
        setPending(false);
        if (p && Array.isArray(p.items)) setObsPayload(p);
        else { setSwitchError('The scan observation view came back without certificates. Still showing the report date.'); setBasis('report'); }
      })
      .catch(() => {
        if (!live) return;
        setPending(false);
        setSwitchError('The scan observation view could not be loaded. Still showing the report date.');
        setBasis('report');
      });
    return () => { live = false; setPending(false); };
  }, [basis, obsPayload]);

  // What is on screen is the payload that arrived, never the one only asked for.
  const data = basis === 'observation' && obsPayload ? obsPayload : base;
  const shownBasis = data?.date_basis === 'observation' ? 'observation' : 'report';
  const rows = useMemo(() => certRows(data?.items || []), [data]);
  const stats = useMemo(() => certSummary(data?.items || []), [data]);
  const changed = useMemo(() => (obsPayload && base ? basisChanges(base.items, obsPayload.items) : null), [base, obsPayload]);
  const cols = useMemo(certColumns, []);
  const selected = selectedId ? rows.find((r) => r.id === selectedId) : null;
  const ready = !loading && !loadError && Boolean(base);
  const errorText = loadError ? 'The certificate inventory could not be loaded. Reload the page to try again.' : '';
  const obsTimes = shownBasis === 'observation' ? [...new Set(rows.map((r) => r.date_basis_iso).filter(Boolean))].sort() : [];
  const reusedKeys = (data?.spki_key_reuse || []).filter((k) => k.reused).length;
  const d = stats.dates;

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page cex-page">
      <section className="esx-card cbx-intro" aria-labelledby="cex-sum-title">
        <div className="esx-head"><h2 id="cex-sum-title">Certificate summary</h2><span className="cbx-hint">X.509 certificates captured from TLS endpoints</span></div>
        {!ready ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? errorText : 'Loading the certificate inventory…'}</p> : (
          <dl className="cbx-stats">
            <div><dt>Certificates</dt><dd>{stats.total}</dd><small>{stats.verified} with a verified DER fingerprint</small></div>
            <div><dt>Expired or invalid dates</dt><dd>{(d.expired || 0) + (d.invalid_dates || 0)}</dd><small>{d.expired || 0} expired · {d.invalid_dates || 0} invalid dates{d.not_yet_valid ? ` · ${d.not_yet_valid} not yet valid` : ''}</small></div>
            <div><dt>Expiring soon</dt><dd>{d.expiring || 0}</dd><small>{d.in_validity || 0} within validity · {d.dates_unknown || 0} dates unknown</small></div>
            <div><dt>Self-signed</dt><dd>{stats.trust.self_signed || 0}</dd><small>{[
              stats.trust.trusted_chain ? `${stats.trust.trusted_chain} trusted chain` : '',
              stats.trust.untrusted_chain ? `${stats.trust.untrusted_chain} not trusted` : '',
              `${stats.trust.ca_issued_observed || 0} CA-issued (chain not validated)`,
              `${stats.trust.unverified_chain || 0} unknown`,
              reusedKeys ? `${reusedKeys} public key reused` : '',
            ].filter(Boolean).join(' · ')}</small></div>
          </dl>
        )}
      </section>

      <section className="esx-card cbx-card ivx-card" aria-label="Certificates">
        <fieldset className="cex-basis" disabled={!ready}>
          <legend>Validity date basis</legend>
          <div className="cex-basis-opts">
            {['report', 'observation'].map((b) => (
              <label key={b} className={`cex-basis-opt ${basis === b ? 'is-on' : ''}`}>
                <input type="radio" name="cex-basis" value={b} checked={basis === b} onChange={() => { setSwitchError(''); setBasis(b); }} aria-describedby="cex-basis-explain" />
                <span>{BASIS[b].label}</span>
              </label>
            ))}
          </div>
          <div id="cex-basis-explain" className="cex-basis-explain" aria-live="polite">
            {pending ? <p role="status">Loading scan observation dates… the table still shows the {BASIS[shownBasis].label.toLowerCase()}.</p> : (
              <>
                <p><strong>Showing: {BASIS[shownBasis].label}.</strong> {BASIS[shownBasis].explain}</p>
                {ready && shownBasis === 'report' && data?.date_basis_iso && <p>Reference time: {utcDate(data.date_basis_iso)}.</p>}
                {ready && shownBasis === 'observation' && obsTimes.length > 0 && (
                  <p>Reference times: {obsTimes.length === 1 ? utcDate(obsTimes[0]) : `${obsTimes.length} different times, ${utcDate(obsTimes[0])} to ${utcDate(obsTimes[obsTimes.length - 1])}`}; each certificate&apos;s own time is in its Details.</p>
                )}
                {ready && changed !== null && <p>Switching basis changes the date status of {changed} of {stats.total} certificates; the days left change with the reference time.</p>}
              </>
            )}
            {switchError && <p role="alert" className="cex-error">{switchError}</p>}
          </div>
        </fieldset>

        <div className="ivx-panel rgx-panel">
          <EnterpriseDataTable
            tableId="cert-inventory-v2"
            title="Certificates"
            subtitle="Date status and days left use the basis above."
            rows={rows}
            columns={cols}
            loading={loading}
            error={errorText}
            emptyTitle="No certificates captured yet"
            emptyDescription="Certificates appear after a scan completes a TLS handshake with an endpoint."
            filters={[
              { key: 'date_state', label: 'Date status' },
              { key: 'trust_label', label: 'Trust' },
              { key: 'revocation_label', label: 'Revocation' },
              { key: 'key_label', label: 'Public key' },
            ]}
            onRowClick={(r) => setSelectedId(r.id)}
            rowLabel={(r) => r.subject}
            exportFilename={`zeno-certificate-inventory-${shownBasis}-basis.csv`}
          />
        </div>
      </section>

      {selected && (
        <RecordDrawer row={selected} fields={CERT_FIELDS} title={selected.subject} kicker={`Certificate · ${DATE_STATES[dateState(selected)].label} (${BASIS[shownBasis].label.toLowerCase()})`} onClose={() => setSelectedId(null)}>
          <section className="cbx-sect" aria-labelledby="cex-why-title">
            <h3 id="cex-why-title">How the date status was set</h3>
            <p className="cbx-hint">
              {dateState(selected) === 'invalid_dates' ? invalidDateReason(selected) : dateState(selected) === 'dates_unknown' ? 'No usable end date was captured, so validity cannot be judged.' : `${daysText(selected)} (${utcDate(selected.date_basis_iso)}).`}
              {' '}Trust: {trustOf(selected).note}{selected.chain_verify_error ? ` (${selected.chain_verify_error})` : ''}
              {' '}Revocation: {revocationOf(selected).note}{revocationDetail(selected) ? ` ${revocationDetail(selected)}.` : ''}
            </p>
          </section>
          <CertificateChain cert={selected} />
        </RecordDrawer>
      )}
    </div>
  );
}

// ============================================================================
// SECTION 13: Cryptographic Keys (PAGE-015): two catalogs with their own purpose, filters and export;
// reuse traced to certificates and endpoints; only public fingerprints and key types are shown.
// ============================================================================
const KEY_TABS = [
  { id: 'public', label: 'Certificate public keys' },
  { id: 'material', label: 'Observed key material' },
];

function keyColumns(fields, defaults, custom) {
  return fields.map((f) => ({ key: f.key, label: f.label, defaultHidden: !defaults.includes(f.key), ...(custom[f.key] || {}) }));
}
const listCell = (key) => ({ sortable: false, render: (r) => (Array.isArray(r[key]) && r[key].length ? r[key].join(', ') : '—') });

export function CryptographicKeysView({ enterpriseData, loading, loadError = false }) {
  const [tab, setTab] = useState('public');
  const [selected, setSelected] = useState(null); // { row, tab }
  const tabRefs = React.useRef({});
  const certs = enterpriseData?.certificates;
  const keys = useMemo(() => publicKeyRows(certs?.spki_key_reuse, certs?.items), [certs]);
  const material = useMemo(() => keyMaterialRows(enterpriseData?.crypto_register?.implementations), [enterpriseData]);
  const stats = useMemo(() => keySummary(certs?.spki_key_reuse, certs?.items), [certs]);
  const records = material.reduce((n, r) => n + r.record_count, 0);
  const ready = !loading && !loadError && Boolean(enterpriseData);
  const errorText = loadError ? 'The key catalogs could not be loaded. Reload the page to try again.' : '';
  const counts = { public: keys.length, material: material.length };

  const publicCols = useMemo(() => keyColumns(PUBLIC_KEY_FIELDS, PUBLIC_KEY_DEFAULT_COLUMNS, {
    spki_sha256: { sticky: true, render: (r) => <code title={r.spki_sha256}>{shortFp(r.spki_sha256)}</code> },
    key_type: { render: (r) => <strong>{r.key_type}</strong> },
    reuse_text: { render: (r) => <SemanticBadge status={r.reused ? 'warning' : 'valid'}>{r.reuse_text}</SemanticBadge> },
    reused: { render: (r) => (r.reused ? 'Yes' : 'No') },
    endpoints: listCell('endpoints'),
    certificate_subjects: listCell('certificate_subjects'),
    certificate_ids: listCell('certificate_ids'),
  }), []);
  const materialCols = useMemo(() => keyColumns(KEY_MATERIAL_FIELDS, KEY_MATERIAL_DEFAULT_COLUMNS, {
    endpoint: { sticky: true, render: (r) => (<><code>{r.endpoint}</code>{r.asset_name && <small className="rgx-sub">{r.asset_name}</small>}</>) },
    algorithm: { render: (r) => <strong>{r.algorithm}</strong> },
    key_role: { render: (r) => <span title={ROLE_NOTES[r.key_role]}>{r.key_role}</span> },
    confidence_label: { sortValue: (r) => r.confidence ?? -1 },
    classical_security: { render: (r) => <SemanticBadge status={r.classical_security}>{r.classical_security}</SemanticBadge> },
    quantum_classification: { render: (r) => <SemanticBadge status={r.quantum_classification}>{r.quantum_classification}</SemanticBadge> },
    migration_priority: { render: (r) => <SemanticBadge status={r.migration_priority}>{r.migration_priority}</SemanticBadge> },
    last_observed: { render: (r) => utcDate(r.last_observed) || '—' },
    implementation_ids: { ...listCell('implementation_ids'), render: (r) => `${(r.implementation_ids || []).length}` },
  }), []);

  const onTabKey = (e) => {
    const i = KEY_TABS.findIndex((t) => t.id === tab);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: KEY_TABS.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const t = KEY_TABS[(next + KEY_TABS.length) % KEY_TABS.length];
    setTab(t.id);
    tabRefs.current[t.id]?.focus();
  };
  const tableProps = { loading, error: errorText };

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page kex-page">
      <section className="esx-card cbx-intro" aria-labelledby="kex-sum-title">
        <div className="esx-head"><h2 id="kex-sum-title">Key summary</h2><span className="cbx-hint">Public key information only</span></div>
        {!ready ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? errorText : 'Loading the key catalogs…'}</p> : (
          <dl className="cbx-stats">
            <div><dt>Certificate public keys</dt><dd>{stats.keys}</dd><small>From {stats.certificates} certificates{stats.withoutFingerprint ? `; ${stats.withoutFingerprint} without a fingerprint are not listed` : ''}</small></div>
            <div><dt>Reused public keys</dt><dd>{stats.reused}</dd><small>{stats.reused ? `Seen on ${stats.reusedEndpoints} endpoints in all` : stats.keys ? 'Each key is on one endpoint and one certificate' : 'No public keys captured yet'}</small></div>
            <div><dt>Observed key types</dt><dd>{material.length}</dd><small>Endpoint + algorithm + size, from {records} register records</small></div>
            <div><dt>Evidence confidence</dt><dd>{material.length ? `${Math.round(Math.min(...material.map((m) => m.confidence ?? 1)) * 100)}–${Math.round(Math.max(...material.map((m) => m.confidence ?? 0)) * 100)}%` : '—'}</dd><small>Set by evidence type: 95% negotiated or in a certificate, 85% offered</small></div>
          </dl>
        )}
        <MoreInfo id="keys-summary">
          <p className="cbx-lead">
            Two catalogs: <strong>certificate public keys</strong> are identified by their SPKI SHA-256 fingerprint, so the same key on several endpoints or certificates shows as reuse. <strong>Observed key material</strong> lists the key types seen in handshakes; no fingerprint is captured for those, so they cannot show reuse. The API sends no private keys or credentials, and this page shows only public fingerprints, algorithms and sizes.
          </p>
        </MoreInfo>
      </section>

      <section className="esx-card cbx-card ivx-card" aria-label="Key catalogs">
        <div className="ivx-tabbar">
          <div className="ivx-tabs" role="tablist" aria-label="Key catalog">
            {KEY_TABS.map((t) => (
              <button key={t.id} ref={(el) => { tabRefs.current[t.id] = el; }} type="button" role="tab" id={`kex-tab-${t.id}`} aria-selected={tab === t.id} aria-controls={`kex-panel-${t.id}`}
                tabIndex={tab === t.id ? 0 : -1} className={tab === t.id ? 'is-on' : ''} onClick={() => setTab(t.id)} onKeyDown={onTabKey}>
                {t.label}{ready && <><span aria-hidden="true">{counts[t.id]}</span><span className="arx-sr">, {counts[t.id]} rows</span></>}
              </button>
            ))}
          </div>
        </div>
        {/* Both catalogs stay mounted, so each keeps its own search, filters, sort and page. */}
        <div role="tabpanel" id="kex-panel-public" aria-labelledby="kex-tab-public" className="ivx-panel rgx-panel" hidden={tab !== 'public'}>
              <p className="cbx-hint kex-purpose">
                <strong>Purpose:</strong> find reused public keys (the same SPKI SHA-256 on more than one endpoint or certificate). Search, filters and export apply to this catalog only.
              </p>
              <EnterpriseDataTable
                tableId="spki-key-clusters-v2"
                title="Certificate public keys"
                rows={keys}
                columns={publicCols}
                filters={[{ key: 'reuse_label', label: 'Reuse' }, { key: 'key_type', label: 'Key type' }]}
                emptyTitle="No certificate public keys yet"
                emptyDescription="Keys appear when a scan captures a certificate with a fingerprint (SPKI SHA-256)."
                onRowClick={(row) => setSelected({ row, tab: 'public' })}
                rowLabel={(r) => `${r.key_type} key ${shortFp(r.spki_sha256)}`}
                exportFilename="zeno-spki-public-keys.csv"
                {...tableProps}
              />
        </div>
        <div role="tabpanel" id="kex-panel-material" aria-labelledby="kex-tab-material" className="ivx-panel rgx-panel" hidden={tab !== 'material'}>
              <p className="cbx-hint kex-purpose">
                <strong>Purpose:</strong> key exchange, RSA key transport and host keys per endpoint. Rows are key types with no fingerprint, so reuse cannot be judged here. Search, filters and export apply to this catalog only.
              </p>
              <EnterpriseDataTable
                tableId="key-material-observations-v2"
                title="Observed key material"
                rows={material}
                columns={materialCols}
                filters={[{ key: 'key_role', label: 'Key role' }, { key: 'evidence', label: 'Evidence' }, { key: 'quantum_classification', label: 'Quantum' }]}
                emptyTitle="No key material observed yet"
                emptyDescription="Key exchange and host keys appear after a scan completes a TLS or SSH handshake."
                onRowClick={(row) => setSelected({ row, tab: 'material' })}
                rowLabel={(r) => `${r.algorithm} on ${r.endpoint}`}
                exportFilename="zeno-key-material.csv"
                {...tableProps}
              />
        </div>
      </section>

      {selected && (
        <RecordDrawer
          row={selected.row}
          fields={selected.tab === 'public' ? PUBLIC_KEY_FIELDS : KEY_MATERIAL_FIELDS}
          title={selected.tab === 'public' ? `${selected.row.key_type} key ${shortFp(selected.row.spki_sha256)}` : `${selected.row.algorithm} on ${selected.row.endpoint}`}
          kicker={selected.tab === 'public' ? 'Certificate public key' : `Observed key material · ${selected.row.key_role}`}
          onClose={() => setSelected(null)}
        >
          <section className="cbx-sect" aria-labelledby="kex-why-title">
            <h3 id="kex-why-title">{selected.tab === 'public' ? 'Why this is or is not reuse' : 'What this row is'}</h3>
            <p className="cbx-hint">
              {selected.tab === 'public'
                ? `${selected.row.reuse_text}. The fingerprint is the SHA-256 of the public key (SubjectPublicKeyInfo), so the same value means the same key. Found on: ${(selected.row.endpoints || []).join(', ') || 'no endpoint recorded'}${(selected.row.certificate_subjects || []).length ? `; in certificate ${selected.row.certificate_subjects.join(', ')}` : ''}.`
                : `${ROLE_NOTES[selected.row.key_role] || ''} Evidence: ${selected.row.evidence} (confidence ${selected.row.confidence_label}), from ${selected.row.record_count} register ${selected.row.record_count === 1 ? 'record' : 'records'}.`}
            </p>
          </section>
        </RecordDrawer>
      )}
    </div>
  );
}

// ============================================================================
// SECTION 14: Dependencies (PAGE-016): one filter drives a fitted, deterministic graph and an equivalent
// relationship table; legend, keyboard navigation, selected node/edge detail and migration impact.
// ============================================================================
const ZOOM_MAX = 20;

// One dropdown, several choices: the scopes (applications) to show.
function ScopeMulti({ options, value, onChange }) {
  const ref = React.useRef(null);
  useEffect(() => {
    const close = (e) => {
      const el = ref.current;
      if (!el?.open) return;
      if (e.type === 'keydown') { if (e.key === 'Escape') { el.open = false; el.querySelector('summary').focus(); } } else if (!el.contains(e.target)) el.open = false;
    };
    document.addEventListener('pointerdown', close);
    document.addEventListener('keydown', close);
    return () => { document.removeEventListener('pointerdown', close); document.removeEventListener('keydown', close); };
  }, []);
  const chosen = options.filter((o) => value.includes(o.id));
  const text = !chosen.length ? 'All scopes' : chosen.length === 1 ? chosen[0].label : `${chosen.length} scopes selected`;
  const toggle = (id) => onChange(value.includes(id) ? value.filter((x) => x !== id) : [...value, id]);
  return (
    <div className="ent-field dgx-scope">
      <span id="dgx-scope-label">Scope</span>
      <details ref={ref}>
        <summary aria-labelledby="dgx-scope-label dgx-scope-value"><span id="dgx-scope-value">{text}</span></summary>
        <div className="dgx-scope-menu" role="group" aria-labelledby="dgx-scope-label">
          {options.length === 0 && <p className="cbx-hint">No scope in the graph yet.</p>}
          {options.map((o) => (
            <label key={o.id}><input type="checkbox" checked={value.includes(o.id)} onChange={() => toggle(o.id)} /> {o.label}</label>
          ))}
          {chosen.length > 0 && <button type="button" className="esx-btn-ghost" onClick={() => onChange([])}>Show all scopes</button>}
        </div>
      </details>
    </div>
  );
}

function DepDetail({ sel, graph, onSelect, impact }) {
  const nodesById = useMemo(() => new Map((graph.nodes || []).map((n) => [n.id, n])), [graph]);
  if (!sel) return <p className="cbx-hint">Select a node or relationship to see its evidence.</p>;
  if (sel.kind === 'edge') {
    const e = (graph.edges || []).find((x) => x.id === sel.id);
    if (!e) return <p className="cbx-hint">This relationship is no longer in the data.</p>;
    const s = nodesById.get(e.source); const t = nodesById.get(e.target); const st = evidenceState(e);
    return (
      <div>
        <h3 className="dgx-detail-title">Relationship</h3>
        <p className="dgx-rel">
          <button type="button" className="dgx-link" onClick={() => onSelect({ kind: 'node', id: e.source })}>{s?.label || e.source}</button>
          {' '}<em>{relLabel(e.relationship)}</em>{' '}
          <button type="button" className="dgx-link" onClick={() => onSelect({ kind: 'node', id: e.target })}>{t?.label || e.target}</button>
        </p>
        <dl className="rgx-dl">
          <div><dt>Evidence status</dt><dd><SemanticBadge status={st === 'confirmed' ? 'valid' : 'warning'}>{st === 'confirmed' ? 'Confirmed' : 'Inferred (not confirmed)'}</SemanticBadge></dd></div>
          <div><dt>Why</dt><dd>{inferredReason(e)}</dd></div>
          <div><dt>Evidence</dt><dd>{e.evidence || 'Not recorded'}</dd></div>
          <div><dt>From</dt><dd>{typeLabel(s?.type)}: {s?.label}</dd></div>
          <div><dt>To</dt><dd>{typeLabel(t?.type)}: {t?.label}</dd></div>
          <div><dt>Relationship ID</dt><dd><code>{e.id}</code></dd></div>
        </dl>
      </div>
    );
  }
  const n = nodesById.get(sel.id);
  if (!n) return <p className="cbx-hint">This node is no longer in the data.</p>;
  const rels = (graph.edges || []).filter((e) => e.source === n.id || e.target === n.id);
  const inf = rels.filter((e) => evidenceState(e) === 'inferred').length;
  return (
    <div>
      <h3 className="dgx-detail-title">{typeLabel(n.type)}: {n.label}</h3>
      <p className="cbx-hint">{rels.length} direct {rels.length === 1 ? 'relationship' : 'relationships'} ({rels.length - inf} confirmed, {inf} inferred).</p>
      {nodeAttributes(n).length > 0 && (
        <dl className="rgx-dl">{nodeAttributes(n).map((a) => <div key={a.key}><dt>{a.label}</dt><dd>{a.value}</dd></div>)}</dl>
      )}
      <h4 className="dgx-sub">Direct relationships</h4>
      <ul className="dgx-rel-list">
        {rels.slice(0, 40).map((e) => {
          const other = nodesById.get(e.source === n.id ? e.target : e.source);
          return (
            <li key={e.id}>
              <button type="button" className="dgx-link" onClick={() => onSelect({ kind: 'edge', id: e.id })}>
                {e.source === n.id ? '→' : '←'} {relLabel(e.relationship)} {other?.label}
              </button>{' '}
              <span className={`dgx-ev dgx-ev-${evidenceState(e)}`}>{evidenceState(e) === 'confirmed' ? 'confirmed' : 'inferred'}</span>
            </li>
          );
        })}
      </ul>
      {rels.length > 40 && <p className="cbx-hint">{rels.length - 40} more are in the relationship table (search for this node).</p>}
      <h4 className="dgx-sub">Migration impact</h4>
      {impact.status === 'loading' && <p className="cbx-hint" role="status">Calculating what depends on this node…</p>}
      {impact.status === 'error' && <p className="cbx-hint" role="alert">The impact could not be calculated. Select the node again to retry.</p>}
      {impact.status === 'ok' && impact.data?.target && (
        <p className="cbx-hint">
          {impact.data.impacted_count === 1 ? '1 node depends' : `${impact.data.impacted_count} nodes depend`} on it, directly or through others: {impact.data.confirmed_impacted_count} through confirmed relationships only, {impact.data.inferred_impacted_count} through at least one inferred relationship.
          {Object.keys(impact.data.by_type || {}).length > 0 && ` By type: ${Object.entries(impact.data.by_type).map(([k, v]) => `${v} ${typeLabel(k).toLowerCase()}`).join(', ')}.`}
        </p>
      )}
    </div>
  );
}

export function DependencyGraphView({ enterpriseData, loading = false, loadError = false }) {
  const graph = enterpriseData?.dependency_graph || { nodes: [], edges: [] };
  const [q, setQ] = useState('');
  const [rel, setRel] = useState('ALL');
  const [scopeIds, setScopeIds] = useState([]);
  const [ev, setEv] = useState('ALL');
  const [onlySelected, setOnlySelected] = useState(false);
  const [sel, setSel] = useState(null); // { kind: 'node' | 'edge', id }
  const [focusId, setFocusId] = useState('');
  const [view, setView] = useState(null); // { scale, cx, cy }
  const [impact, setImpact] = useState({ status: 'idle', data: null });
  const nodeRefs = React.useRef({});
  const svgRef = React.useRef(null);
  const [labelPx, setLabelPx] = useState(12);
  const selNode = sel?.kind === 'node' ? sel.id : '';

  const stats = useMemo(() => graphSummary(graph), [graph]);
  const scopes = useMemo(() => scopeOptions(graph), [graph]);
  const scoped = useMemo(() => scopeGraph(graph, scopeIds), [graph, scopeIds]);
  const filtered = useMemo(() => filterGraph(scoped, { q, rel, ev, focus: onlySelected ? selNode : '' }), [scoped, q, rel, ev, onlySelected, selNode]);
  const layout = useMemo(() => layoutGraph(filtered.nodes), [filtered]);
  const rows = useMemo(() => edgeRows(filtered.edges, graph.nodes), [filtered, graph]);
  const relTypes = useMemo(() => [...new Set((graph.edges || []).map((e) => e.relationship))].sort(), [graph]);
  const types = useMemo(() => [...new Set(filtered.nodes.map((n) => n.type))], [filtered]);
  const fit = useMemo(() => ({ scale: 1, cx: layout.width / 2, cy: layout.height / 2 }), [layout]);
  const v = view || fit;
  const vb = viewBoxFor(layout, v, { free: true });
  const ready = !loading && !loadError;
  const filtering = Boolean(q.trim() || scopeIds.length || rel !== 'ALL' || ev !== 'ALL' || (onlySelected && selNode));

  useEffect(() => { setView(null); }, [layout]); // a new drawing is fitted again
  useEffect(() => { // how large a 12-unit label is on screen, to say when zooming is needed to read it
    const el = svgRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return undefined;
    const measure = () => { const r = el.getBoundingClientRect(); if (r.width) setLabelPx(+(12 * Math.min(r.width / vb.w, r.height / vb.h)).toFixed(1)); };
    measure();
    const ro = new ResizeObserver(measure); ro.observe(el);
    return () => ro.disconnect();
  }, [vb.w, vb.h, ready, filtered.nodes.length]);
  useEffect(() => {
    if (!selNode) { setImpact({ status: 'idle', data: null }); setOnlySelected(false); return undefined; }
    let live = true;
    setImpact({ status: 'loading', data: null });
    apiFetch(`/api/enterprise/dependency-graph?impact_node=${encodeURIComponent(selNode)}`)
      .then((res) => { if (live) setImpact({ status: 'ok', data: res?.impact || null }); })
      .catch(() => { if (live) setImpact({ status: 'error', data: null }); });
    return () => { live = false; };
  }, [selNode]);

  const zoomBy = (f) => setView({ ...v, scale: Math.min(ZOOM_MAX, Math.max(1, +(v.scale * f).toFixed(2))) });

  // Mouse: wheel zooms at the pointer (sideways wheel moves), drag moves, double-click fits.
  // Touch: one finger drags, two fingers zoom.
  const canvasRef = React.useRef(null);
  const pointers = React.useRef(new Map());
  const dragged = React.useRef(false);
  const toDrawing = (x, y) => {
    const m = svgRef.current?.getScreenCTM?.();
    return m ? { x: (x - m.e) / m.a, y: (y - m.f) / m.d, unit: m.a } : null;
  };
  const moveBy = (dxPx, dyPx) => {
    const unit = svgRef.current?.getScreenCTM?.()?.a;
    if (!unit) return;
    setView((old) => {
      const now = old || fit;
      const box = viewBoxFor(layout, now, { free: true });
      return { scale: now.scale, cx: box.x + box.w / 2 - dxPx / unit, cy: box.y + box.h / 2 - dyPx / unit };
    });
  };
  const hasDrawing = ready && filtered.nodes.length > 0;
  useEffect(() => { // not a React onWheel: it must be able to stop the page from scrolling
    const el = canvasRef.current;
    if (!el) return undefined;
    const onWheel = (e) => {
      e.preventDefault();
      if (e.shiftKey || Math.abs(e.deltaX) > Math.abs(e.deltaY)) { moveBy(-(e.deltaX || e.deltaY), 0); return; }
      const p = toDrawing(e.clientX, e.clientY);
      if (p) setView((old) => zoomAt(layout, old || fit, Math.exp(-e.deltaY * (e.deltaMode === 1 ? 0.05 : 0.0015)), p, ZOOM_MAX));
    };
    el.addEventListener('wheel', onWheel, { passive: false });
    return () => el.removeEventListener('wheel', onWheel);
  }, [hasDrawing, layout, fit]);
  const onPointerDown = (e) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    if (!pointers.current.size) dragged.current = false;
    pointers.current.set(e.pointerId, { x: e.clientX, y: e.clientY });
  };
  const onPointerMove = (e) => {
    const last = pointers.current.get(e.pointerId);
    if (!last) return;
    const dx = e.clientX - last.x; const dy = e.clientY - last.y;
    const other = [...pointers.current].find(([id]) => id !== e.pointerId)?.[1];
    if (!dragged.current && !other && Math.hypot(dx, dy) < 4) return; // still a click
    if (!dragged.current) { dragged.current = true; canvasRef.current.setPointerCapture?.(e.pointerId); }
    pointers.current.set(e.pointerId, { x: e.clientX, y: e.clientY });
    if (!other) { moveBy(dx, dy); return; }
    const before = Math.hypot(last.x - other.x, last.y - other.y);
    const after = Math.hypot(e.clientX - other.x, e.clientY - other.y);
    const p = toDrawing((e.clientX + other.x) / 2, (e.clientY + other.y) / 2);
    if (p && before > 0) setView((old) => zoomAt(layout, old || fit, after / before, p, ZOOM_MAX));
  };
  const onPointerEnd = (e) => { pointers.current.delete(e.pointerId); };
  const onClickCapture = (e) => { if (dragged.current) { e.stopPropagation(); dragged.current = false; } }; // a drag does not select
  const onDoubleClick = (e) => { if (!e.target.closest('.dgx-node, .dgx-e')) setView(null); };
  const neighbours = useMemo(() => {
    if (!sel) return null;
    if (sel.kind === 'edge') { const e = filtered.edges.find((x) => x.id === sel.id); return e ? new Set([e.source, e.target]) : null; }
    const set = new Set([sel.id]);
    for (const e of filtered.edges) if (e.source === sel.id || e.target === sel.id) { set.add(e.source); set.add(e.target); }
    return set;
  }, [sel, filtered]);
  const focusable = layout.pos.has(focusId) ? focusId : (layout.columns[0]?.[0] || '');

  const moveFocus = (id) => {
    if (!id) return;
    setFocusId(id);
    const p = layout.pos.get(id);
    if (p && v.scale > 1 && (p.x < vb.x || p.x > vb.x + vb.w || p.y < vb.y || p.y > vb.y + vb.h)) setView({ ...v, cx: p.x, cy: p.y });
    requestAnimationFrame(() => nodeRefs.current[id]?.focus());
  };
  const onNodeKey = (e, id) => {
    if (['ArrowUp', 'ArrowDown', 'ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(e.key)) { e.preventDefault(); moveFocus(nextNode(layout, id, e.key)); }
    else if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setSel(selNode === id ? null : { kind: 'node', id }); }
    else if (e.key === '+' || e.key === '=') { e.preventDefault(); zoomBy(1.5); }
    else if (e.key === '-') { e.preventDefault(); zoomBy(1 / 1.5); }
    else if (e.key === '0') { e.preventDefault(); setView(null); }
    else if (e.key === 'Escape') setSel(null);
  };
  const clear = () => { setQ(''); setScopeIds([]); setRel('ALL'); setEv('ALL'); setOnlySelected(false); };
  const short = (s) => (String(s).length > 24 ? `${String(s).slice(0, 23)}…` : String(s));

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page dgx-page">
      <section className="esx-card cbx-intro" aria-labelledby="dgx-sum-title">
        <div className="esx-head"><h2 id="dgx-sum-title">Dependency summary</h2><span className="cbx-hint">How applications, assets, services, certificates and algorithms connect</span></div>
        {!ready ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? 'The dependency graph could not be loaded. Reload the page to try again.' : 'Loading the dependency graph…'}</p> : (
          <dl className="cbx-stats">
            <div><dt>Nodes</dt><dd>{stats.nodes}</dd><small>{!stats.nodes ? 'None yet' : stats.isolated ? `${stats.isolated} without any relationship` : 'All have relationships'}</small></div>
            <div><dt>Relationships</dt><dd>{stats.edges}</dd><small>{relTypes.length} kinds</small></div>
            <div><dt>Confirmed</dt><dd>{stats.confirmed}</dd><small>Direct scan or configuration evidence</small></div>
            <div><dt>Inferred</dt><dd>{stats.inferred}</dd><small>{Object.entries(stats.inferredBy).map(([k, n]) => `${n} ${relLabel(k)}`).join(' · ') || 'None'}</small></div>
          </dl>
        )}
        <MoreInfo id="dependency-summary">
          <p className="cbx-lead">
            Each relationship is <strong>confirmed</strong> by direct scan evidence or <strong>inferred</strong> (for example, an asset linked to an application only because it is in the application&apos;s subnet). Inferred relationships are dashed and labelled, never drawn like confirmed ones. There is no numeric score: the evidence text of each relationship is in its details.
          </p>
        </MoreInfo>
      </section>

      <section className="esx-card cbx-card dgx-card" aria-labelledby="dgx-graph-title">
        <div className="alx-toolbar" role="search" aria-label="Filter dependencies">
          <label className="ent-field ent-field-search"><span>Search nodes</span>
            <input type="search" className="ent-search-input" placeholder="Name or type, e.g. RSA, TLS 1.3, a host…" value={q} onChange={(e) => setQ(e.target.value)} />
          </label>
          <ScopeMulti options={scopes} value={scopeIds} onChange={(ids) => { setScopeIds(ids); setSel(null); }} />
          <label className="ent-field"><span>Relationship</span>
            <select className="ent-filter-select" value={rel} onChange={(e) => setRel(e.target.value)}>
              <option value="ALL">All</option>
              {relTypes.map((r) => <option key={r} value={r}>{relLabel(r)}</option>)}
            </select>
          </label>
          <label className="ent-field"><span>Evidence</span>
            <select className="ent-filter-select" value={ev} onChange={(e) => setEv(e.target.value)}>
              <option value="ALL">Confirmed and inferred</option>
              <option value="confirmed">Confirmed only</option>
              <option value="inferred">Inferred only (not confirmed)</option>
            </select>
          </label>
          <label className="dgx-check"><input type="checkbox" checked={onlySelected} disabled={!selNode} onChange={(e) => setOnlySelected(e.target.checked)} /> Only the selected node&apos;s relationships</label>
          {filtering && <button type="button" className="esx-btn-ghost" onClick={clear}>Clear filters</button>}
          <p className="cbx-hint alx-showing" aria-live="polite">{ready ? `Showing ${filtered.nodes.length} of ${stats.nodes} nodes and ${filtered.edges.length} of ${stats.edges} relationships, in the graph and the table` : ''}</p>
        </div>

        <div className="dgx-head">
          <h2 id="dgx-graph-title" className="dgx-h">Graph</h2>
          <ul className="dgx-legend" aria-label="Legend">
            <li><svg width="30" height="8" aria-hidden="true"><line x1="0" y1="4" x2="30" y2="4" className="dgx-edge-confirmed" /></svg> Confirmed</li>
            <li><svg width="30" height="8" aria-hidden="true"><line x1="0" y1="4" x2="30" y2="4" className="dgx-edge-inferred" /></svg> Inferred (not confirmed)</li>
            {types.map((t) => <li key={t}><span className="dgx-dot" style={{ background: NODE_COLORS[t] || '#64748b' }} aria-hidden="true" /> {typeLabel(t)}</li>)}
          </ul>
          <div className="dgx-controls" role="group" aria-label="Graph view">
            <span className="cbx-hint">Scroll to zoom · drag to move · double-click to fit</span>
            <button type="button" className="esx-btn-ghost" onClick={() => setView(null)} disabled={!view}>Fit to view</button>
            <span className="cbx-hint" aria-live="polite">{Math.round(v.scale * 100)}%</span>
          </div>
        </div>

        <div className="dgx-body">
          {!ready || filtered.nodes.length === 0 ? (
            <div className="arx-empty dgx-empty" role="status">
              {!ready ? (loadError ? 'No graph to draw.' : 'Loading…') : stats.nodes === 0
                ? 'No dependencies yet. They appear after a scan finishes and its evidence is processed.'
                : <>No node matches the filters. <button type="button" className="esx-btn-ghost" onClick={clear}>Clear filters</button></>}
            </div>
          ) : (
            <div ref={canvasRef} className="dgx-canvas" onPointerDown={onPointerDown} onPointerMove={onPointerMove} onPointerUp={onPointerEnd} onPointerCancel={onPointerEnd} onClickCapture={onClickCapture} onDoubleClick={onDoubleClick} role="group" aria-label={`Dependency graph with ${filtered.nodes.length} nodes and ${filtered.edges.length} relationships`} aria-describedby="dgx-keys">
              <svg ref={svgRef} viewBox={`${vb.x} ${vb.y} ${vb.w} ${vb.h}`} preserveAspectRatio="xMidYMid meet" role="presentation" style={{ aspectRatio: `${layout.width} / ${layout.height}` }}>
                {filtered.edges.map((e) => {
                  const s = layout.pos.get(e.source); const t = layout.pos.get(e.target);
                  if (!s || !t) return null;
                  const st = evidenceState(e);
                  const on = sel?.kind === 'edge' ? sel.id === e.id : neighbours ? neighbours.has(e.source) && neighbours.has(e.target) && (e.source === sel.id || e.target === sel.id) : false;
                  const dim = sel && !on;
                  return (
                    <g key={e.id} className={`dgx-e ${on ? 'is-on' : ''} ${dim ? 'is-dim' : ''}`} onClick={() => setSel({ kind: 'edge', id: e.id })} data-edge={e.id} data-ev={st}>
                      <line x1={s.x} y1={s.y} x2={t.x} y2={t.y} className="dgx-hit" />
                      <line x1={s.x} y1={s.y} x2={t.x} y2={t.y} className={st === 'confirmed' ? 'dgx-edge-confirmed' : 'dgx-edge-inferred'} />
                      <title>{`${relLabel(e.relationship)} — ${st === 'confirmed' ? 'confirmed' : 'inferred, not confirmed'}: ${e.evidence || ''}`}</title>
                    </g>
                  );
                })}
                {filtered.nodes.map((n) => {
                  const p = layout.pos.get(n.id);
                  const isSel = selNode === n.id;
                  const dim = neighbours && !neighbours.has(n.id);
                  return (
                    <g
                      key={n.id}
                      ref={(el) => { nodeRefs.current[n.id] = el; }}
                      className={`dgx-node ${isSel ? 'is-sel' : ''} ${dim ? 'is-dim' : ''}`}
                      transform={`translate(${p.x}, ${p.y})`}
                      role="button"
                      tabIndex={n.id === focusable ? 0 : -1}
                      aria-pressed={isSel}
                      aria-label={`${typeLabel(n.type)}: ${n.label}`}
                      data-node={n.id}
                      onFocus={() => setFocusId(n.id)}
                      onClick={() => { setFocusId(n.id); setSel(isSel ? null : { kind: 'node', id: n.id }); }}
                      onKeyDown={(e) => onNodeKey(e, n.id)}
                    >
                      <circle r={isSel ? 9 : 7} fill={NODE_COLORS[n.type] || '#64748b'} />
                      <text x={12} y={4}>{short(n.label)}</text>
                      <title>{`${typeLabel(n.type)}: ${n.label}`}</title>
                    </g>
                  );
                })}
              </svg>
            </div>
          )}
          {ready && filtered.nodes.length > 0 && labelPx < 9 && (
            <p className="cbx-hint dgx-small" role="note">All {filtered.nodes.length} nodes are fitted into view, so labels are small. Zoom in, filter, or use the relationship table below to read them.</p>
          )}
          <aside className="dgx-detail" aria-label="Selected item" aria-live="polite">
            <DepDetail sel={sel} graph={graph} onSelect={setSel} impact={impact} />
            {sel && <button type="button" className="esx-btn-ghost dgx-clear" onClick={() => setSel(null)}>Clear selection</button>}
          </aside>
        </div>
        <MoreInfo id="dependency-keys" summary="Keyboard shortcuts" className="dgx-keys-more">
          <p id="dgx-keys" className="cbx-hint dgx-keys">Tab to the graph, arrow keys to move between nodes (up/down in a column, left/right to the next column), Enter to select, + and − to zoom, 0 to fit, Escape to clear. Every relationship drawn is also in the table below.</p>
        </MoreInfo>
      </section>

      <section className="esx-card cbx-card ivx-card" aria-label="Relationships">
        <div className="ivx-panel rgx-panel">
          <EnterpriseDataTable
            tableId="dependency-relationships"
            title="Relationships"
            subtitle="Same filters as the graph; a selected row is highlighted there."
            rows={rows}
            columns={[
              { key: 'from_label', label: 'From', sticky: true, render: (r) => (<><strong>{r.from_label}</strong><small className="rgx-sub">{r.from_type}</small></>) },
              { key: 'relationship', label: 'Relationship' },
              { key: 'to_label', label: 'To', render: (r) => (<><strong>{r.to_label}</strong><small className="rgx-sub">{r.to_type}</small></>) },
              { key: 'evidence_state', label: 'Evidence status', render: (r) => <SemanticBadge status={r.evidence_state === 'Confirmed' ? 'valid' : 'warning'}>{r.evidence_state}</SemanticBadge> },
              { key: 'evidence', label: 'Evidence' },
              { key: 'reason', label: 'Why', defaultHidden: true },
              { key: 'from_type', label: 'From type', defaultHidden: true },
              { key: 'to_type', label: 'To type', defaultHidden: true },
              { key: 'confidence_type', label: 'Confidence (API value)', defaultHidden: true },
              { key: 'id', label: 'Relationship ID', defaultHidden: true },
            ]}
            searchable={false}
            loading={loading}
            error={loadError ? 'The dependency graph could not be loaded. Reload the page to try again.' : ''}
            emptyTitle={stats.edges ? 'No relationship matches the filters' : 'No relationships yet'}
            emptyDescription={stats.edges ? 'Clear the filters above to see all relationships.' : 'Relationships appear after a scan finishes and its evidence is processed.'}
            onRowClick={(r) => setSel({ kind: 'edge', id: r.id })}
            rowLabel={(r) => `${r.from_label} ${r.relationship} ${r.to_label}`}
            exportFilename="zeno-dependency-relationships.csv"
          />
        </div>
      </section>
    </div>
  );
}

// ============================================================================
// SECTION 15: CycloneDX 1.7 CBOM Lifecycle, Validation, Consolidation & Diff
// ============================================================================
export function CbomLifecycleView({ enterpriseData }) {
  const [level, setLevel] = useState('organization');
  const [scopeRef, setScopeRef] = useState('');
  const [specVer, setSpecVer] = useState('1.7');
  const [consolidated, setConsolidated] = useState(null);
  const [snapshots, setSnapshots] = useState([]);
  const [ingestOpen, setIngestOpen] = useState(false);
  const [ingestJson, setIngestJson] = useState('');
  const [ingestLabel, setIngestLabel] = useState('');
  const [ingestResult, setIngestResult] = useState(null);
  const [ingestError, setIngestError] = useState('');
  const [diffLeft, setDiffLeft] = useState('');
  const [diffRight, setDiffRight] = useState('');
  const [diffOut, setDiffOut] = useState(null);

  const loadCbomData = async () => {
    try {
      const [cons, snaps] = await Promise.all([
        apiFetch(`/api/cbom/consolidate?level=${level}&ref=${encodeURIComponent(scopeRef)}&version=${specVer}`),
        apiFetch('/api/cbom/snapshots'),
      ]);
      setConsolidated(cons);
      setSnapshots(snaps);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadCbomData();
  }, [level, scopeRef, specVer, enterpriseData]);

  const handleIngest = async (e) => {
    e.preventDefault();
    setIngestError('');
    setIngestResult(null);
    try {
      const parsed = JSON.parse(ingestJson);
      const res = await apiFetch('/api/cbom/ingest', {
        method: 'POST',
        body: JSON.stringify({
          cbom: parsed,
          scope_level: level,
          scope_ref: scopeRef || 'imported',
          label: ingestLabel.trim() || 'Imported CycloneDX CBOM',
        }),
      });
      setIngestResult(res);
      await loadCbomData();
    } catch (err) {
      setIngestError(err.message);
    }
  };

  const handleCompareSnapshots = async () => {
    if (!diffLeft || !diffRight) return;
    const res = await apiFetch(`/api/cbom/compare?left=${encodeURIComponent(diffLeft)}&right=${encodeURIComponent(diffRight)}`);
    setDiffOut(res);
  };

  const downloadConsolidatedJson = () => {
    if (!consolidated?.cbom) return;
    const blob = new Blob([JSON.stringify(consolidated.cbom, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `zeno-cbom-${specVer}-${level}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const components = consolidated?.cbom?.components || [];
  const val = consolidated?.validation || {};

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>CycloneDX 1.7 CBOM Lifecycle, Schema Validation & Consolidation</h1>
          <p>
            Official CycloneDX 1.7 / 1.6 ingestion & export, reference/dependency integrity verification, document-local <code>bom-ref</code> reconciliation, multi-level consolidation, and snapshot comparison. Schema validity is strictly separated from completeness.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button type="button" className="ent-btn-secondary" onClick={() => setIngestOpen((v) => !v)}>
            {ingestOpen ? 'Close Import' : '↑ Ingest CycloneDX CBOM'}
          </button>
          <button type="button" className="ent-btn-primary" onClick={downloadConsolidatedJson}>
            ↓ Export CycloneDX {specVer} JSON
          </button>
        </div>
      </div>

      {ingestOpen && (
        <form onSubmit={handleIngest} className="ent-table-card">
          <h3>Ingest & Reconcile External CycloneDX 1.7 / 1.6 CBOM</h3>
          <p className="ent-table-subtitle" style={{ marginBottom: 10 }}>
            Validates against official CycloneDX 1.7 JSON schema + semantic reference checks, reconciles document-local <code>bom-ref</code>s into canonical deduplicated Zeno IDs, and preserves endpoint occurrences.
          </p>
          <div className="ent-field" style={{ maxWidth: 420, marginBottom: 10 }}>
            <label>Snapshot Label</label>
            <input value={ingestLabel} onChange={(e) => setIngestLabel(e.target.value)} placeholder="e.g. Payment Gateway Container CBOM v1.7" />
          </div>
          <div className="ent-field">
            <label>Paste CycloneDX JSON Document</label>
            <textarea rows={6} value={ingestJson} onChange={(e) => setIngestJson(e.target.value)} placeholder='{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[...]}' />
          </div>
          <button type="submit" className="ent-btn-primary" style={{ marginTop: 10 }}>Validate, Reconcile & Store Snapshot</button>
          {ingestError && <div className="ent-state-box ent-state-error" style={{ marginTop: 10 }}>{ingestError}</div>}
          {ingestResult && (
            <div style={{ marginTop: 12, fontSize: 13 }}>
              <SemanticBadge status={ingestResult.reconciled_validation.schema_valid ? 'valid' : 'critical'}>
                Schema Valid: {String(ingestResult.reconciled_validation.schema_valid)}
              </SemanticBadge>{' '}
              <SemanticBadge status={ingestResult.reconciled_validation.semantic_valid ? 'valid' : 'warning'}>
                Semantic Integrity: {String(ingestResult.reconciled_validation.semantic_valid)}
              </SemanticBadge>{' '}
              <SemanticBadge status="info">Completeness: {ingestResult.reconciled_validation.completeness_pct}%</SemanticBadge> — Reconciled {ingestResult.reconciled_ref_count} refs into {ingestResult.deduplicated_component_count} canonical components.
            </div>
          )}
        </form>
      )}

      <div className="ent-table-card">
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', marginBottom: 12 }}>
          <select className="ent-filter-select" value={level} onChange={(e) => setLevel(e.target.value)}>
            <option value="organization">Consolidation: Organization</option>
            <option value="application">Consolidation: Application</option>
            <option value="environment">Consolidation: Environment</option>
          </select>
          {level !== 'organization' && (
            <input className="ent-search-input" placeholder={`Enter ${level} name...`} value={scopeRef} onChange={(e) => setScopeRef(e.target.value)} />
          )}
          <select className="ent-filter-select" value={specVer} onChange={(e) => setSpecVer(e.target.value)}>
            <option value="1.7">CycloneDX 1.7</option>
            <option value="1.6">CycloneDX 1.6</option>
          </select>

          <SemanticBadge status={val.schema_valid ? 'valid' : 'critical'}>
            Official Schema Valid: {val.schema_valid ? 'Yes' : 'No'}
          </SemanticBadge>
          <SemanticBadge status={val.semantic_valid ? 'valid' : 'warning'}>
            Ref/Dependency Integrity: {val.semantic_valid ? 'Verified' : 'Issues'}
          </SemanticBadge>
          <SemanticBadge status={val.completeness_pct >= 80 ? 'info' : 'warning'}>
            Evidence Completeness: {val.completeness_pct ?? 0}% (Separate from Schema Validity)
          </SemanticBadge>
        </div>

        {(val.completeness_notes || []).length > 0 && (
          <div style={{ fontSize: 12, color: 'var(--text-muted)', marginBottom: 8 }}>
            Completeness Notes: {(val.completeness_notes || []).join(' • ')}
          </div>
        )}
      </div>

      <EnterpriseDataTable
        tableId="cbom-components-table"
        title={`Consolidated CycloneDX ${specVer} Cryptographic Components (${components.length})`}
        subtitle="Includes deduplicated Algorithms, Protocols (with cipherSuites), Certificates, and Related Cryptographic Material."
        rows={components.map((c) => ({
          id: c['bom-ref'],
          bom_ref: c['bom-ref'],
          name: c.name,
          asset_type: c.cryptoProperties?.assetType || c.type,
          primitive_or_format:
            c.cryptoProperties?.algorithmProperties?.primitive ||
            c.cryptoProperties?.protocolProperties?.version ||
            c.cryptoProperties?.certificateProperties?.certificateFormat ||
            c.cryptoProperties?.relatedCryptoMaterialProperties?.type ||
            '—',
          occurrences: (c.evidence?.occurrences || []).map((o) => o.location).join(', ') || '—',
        }))}
        columns={[
          { key: 'bom_ref', label: 'Canonical bom-ref', render: (r) => <code>{r.bom_ref}</code> },
          { key: 'name', label: 'Component Name', render: (r) => <strong>{r.name}</strong> },
          { key: 'asset_type', label: 'CycloneDX cryptoProperties.assetType', render: (r) => <SemanticBadge status="info">{r.asset_type}</SemanticBadge> },
          { key: 'primitive_or_format', label: 'Primitive / Version / Format' },
          { key: 'occurrences', label: 'Observed Service Endpoints' },
        ]}
        filters={[{ key: 'asset_type', label: 'Asset Type' }]}
        exportFilename="zeno-cbom-components.csv"
      />

      <div className="ent-table-card">
        <h3>Historical CBOM Snapshots & Diff Comparison ({snapshots.length})</h3>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 8, marginBottom: 12 }}>
          <select className="ent-filter-select" value={diffLeft} onChange={(e) => setDiffLeft(e.target.value)}>
            <option value="">Baseline Snapshot…</option>
            {snapshots.map((s) => <option key={s.id} value={s.id}>{s.label} ({s.component_count} comps)</option>)}
          </select>
          <select className="ent-filter-select" value={diffRight} onChange={(e) => setDiffRight(e.target.value)}>
            <option value="">Target Snapshot…</option>
            {snapshots.map((s) => <option key={s.id} value={s.id}>{s.label} ({s.component_count} comps)</option>)}
          </select>
          <button type="button" className="ent-btn-secondary" disabled={!diffLeft || !diffRight} onClick={handleCompareSnapshots}>
            Compare Snapshots
          </button>
        </div>
        {diffOut && (
          <div style={{ fontSize: 13 }}>
            Added: <strong>{diffOut.diff.added_count}</strong> • Removed: <strong>{diffOut.diff.removed_count}</strong> • Unchanged: <strong>{diffOut.diff.unchanged_count}</strong>
          </div>
        )}
      </div>
    </div>
  );
}
