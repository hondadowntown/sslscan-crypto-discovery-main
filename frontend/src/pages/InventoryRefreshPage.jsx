import React, { useMemo, useRef, useState } from 'react';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import ConfirmDialog from '../components/ConfirmDialog.jsx';
import { formatEvidenceUtc, isScannerOnline } from '../utils/uiHelpers.js';
import {
  ASSET_EXPORT_COLUMNS, FILTER_DEFAULTS, FRESHNESS, FRESHNESS_ORDER, SCOPE_STATES, THRESHOLD_DAYS,
  assetRows, filterAssets, freshnessCounts, refreshSummary, scopeRows, sortAssets,
} from '../utils/refreshView.js';
import MoreInfo from '../components/MoreInfo.jsx';

// PAGE-024 Inventory Refresh. Two different things, kept apart:
//  - "Reload data" re-reads assets, scans and scopes from the server (GET only). It starts no scan.
//  - "Start scan…" queues scans for a saved scope (POST /api/scopes/start). It asks first; the server
//    checks write:scans and starts a scope only once, and only when its authorization is recorded.
// Freshness comes from the last successful scan of each asset (refreshView.freshnessOf).

const fmt = (v) => formatEvidenceUtc(v) || '—';
const freshTabId = (k) => `irx-fresh-${k.toLowerCase()}`;
const TABS = ['ALL', ...FRESHNESS_ORDER];

function Pill({ tone, children }) {
  return <span className={`vpx-status vpx-status-${tone}`}>{children}</span>;
}

export default function InventoryRefreshPage({
  assets = [], assetsLoad = 'ok', savedScopes = [], scopesLoad = 'ok', scans = [], scansLoad = 'ok', workers = [],
  startingScopes = false, handleStartSavedScopes, onRefresh, inspectScan, navigate,
}) {
  const [f, setF] = useState(FILTER_DEFAULTS);
  const [confirmScope, setConfirmScope] = useState(null); // { row, opener }
  const [reload, setReload] = useState({ busy: false, at: null });
  const tabRefs = useRef({});

  const rows = useMemo(() => sortAssets(assetRows(assets, scans)), [assets, scans]);
  const scopes = useMemo(() => scopeRows(savedScopes, scans), [savedScopes, scans]);
  const sum = useMemo(() => refreshSummary(rows, scopes), [rows, scopes]);
  const shown = useMemo(() => filterAssets(rows, f), [rows, f]);
  const counts = useMemo(() => freshnessCounts(rows, f), [rows, f]);
  const online = (workers || []).filter((w) => isScannerOnline(w)).length;
  const assetsLoading = assetsLoad === 'loading';
  const assetsError = assetsLoad === 'error' ? 'Assets could not be loaded. Use Reload data to try again.' : '';
  const tabs = TABS.filter((k) => k === 'ALL' || k !== 'unknown' || sum.unknown);
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));

  const doReload = async () => {
    if (!onRefresh || reload.busy) return;
    setReload((r) => ({ ...r, busy: true }));
    try { await onRefresh(); } finally { setReload({ busy: false, at: new Date().toISOString() }); }
  };
  const startScope = () => {
    const { row } = confirmScope;
    setConfirmScope(null);
    handleStartSavedScopes?.([row.id]);
  };
  const cancelStart = () => {
    const opener = confirmScope?.opener;
    setConfirmScope(null);
    setTimeout(() => { if (opener?.isConnected) opener.focus(); }, 0);
  };
  const onTabKey = (e) => {
    const i = tabs.indexOf(f.freshness);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const t = tabs[(next + tabs.length) % tabs.length];
    set('freshness', t);
    tabRefs.current[t]?.focus();
  };

  const scopeColumns = [
    { key: 'name', label: 'Scope', sticky: true, render: (s) => <span className="vpx-cell"><strong>{s.name}</strong><code>{s.id}</code><small className="cbx-hint">{s.environment}</small></span> },
    { key: 'targets', label: 'Targets', sortValue: (s) => s.target_count, exportValue: (s) => s.targets.join('; ') || String(s.target_count), render: (s) => <span className="vpx-cell"><span>{s.target_count} target{s.target_count === 1 ? '' : 's'}</span><small className="cbx-hint">{s.targets.slice(0, 3).join(', ')}{s.targets.length > 3 ? ` +${s.targets.length - 3}` : ''}</small></span> },
    { key: 'state', label: 'Status', exportValue: (s) => `${SCOPE_STATES[s.state].label} (${s.raw_status || 'none'})`, render: (s) => <span className="vpx-cell"><Pill tone={SCOPE_STATES[s.state].tone}>{SCOPE_STATES[s.state].label}</Pill><small className="cbx-hint">Stored status: {s.raw_status || 'none'}</small></span> },
    { key: 'last_scan_status', label: 'Latest run', exportValue: (s) => (s.last_scan_id ? `${s.last_scan_status} ${s.last_scan_done || ''}`.trim() : 'Never started'), render: (s) => (s.last_scan_id
      ? <span className="vpx-cell"><span>{s.last_scan_status}</span><small className="cbx-hint">{s.last_scan_done ? `Finished ${fmt(s.last_scan_done)}` : s.active ? `${s.active} scan${s.active === 1 ? '' : 's'} in progress` : 'Not finished'}{s.failed ? ` · ${s.failed} failed` : ''}</small></span>
      : <span className="cbx-hint">{s.last_started_at ? `Started ${fmt(s.last_started_at)}; its scans are not in the loaded list` : 'Never started'}</span>) },
    { key: 'action', label: 'Scan', sortable: false, exportValue: (s) => (s.state === 'ready' ? 'Can be started' : SCOPE_STATES[s.state].note), render: (s) => (s.state === 'ready'
      ? <button type="button" className="esx-btn-ghost rrx-act" aria-haspopup="dialog" disabled={startingScopes || !handleStartSavedScopes} onClick={(e) => setConfirmScope({ row: s, opener: e.currentTarget })} aria-label={`Start scan of ${s.name}`}>{startingScopes ? 'Queuing…' : 'Start scan…'}</button>
      : <span className="cbx-hint irx-why">{SCOPE_STATES[s.state].note}</span>) },
  ];
  const assetColumns = [
    { key: 'name', label: 'Asset', sticky: true, searchValue: (r) => `${r.name} ${r.id}`, render: (r) => <span className="vpx-cell"><strong>{r.name}</strong><code>{r.id}</code>{r.host_count > 0 && <small className="cbx-hint">{r.host_count} hosts found</small>}</span> },
    { key: 'application', label: 'Application', render: (r) => <span className="vpx-cell"><span>{r.application}</span><small className="cbx-hint">{r.environment} · {r.hosting}</small></span> },
    { key: 'freshness', label: 'Freshness', sortValue: (r) => FRESHNESS_ORDER.indexOf(r.freshness), render: (r) => <span className="vpx-cell"><Pill tone={FRESHNESS[r.freshness].tone}>{FRESHNESS[r.freshness].label}</Pill><small className="cbx-hint">{r.freshness === 'never' || r.freshness === 'unknown' ? FRESHNESS[r.freshness].rule : r.age}</small></span> },
    { key: 'last_success', label: 'Last successful scan', sortValue: (r) => r.last_success || '', render: (r) => (r.last_success ? fmt(r.last_success) : <span className="cbx-hint">None stored</span>) },
    { key: 'attempt', label: 'Latest attempt', render: (r) => (r.pending_count
      ? <span className="vpx-cell"><Pill tone="part">{`Scan ${r.pending_status.toLowerCase()}`}</Pill><small className="cbx-hint">Freshness updates when it finishes</small></span>
      : r.failed_scan_id
        ? <span className="vpx-cell"><Pill tone="fail">Last attempt failed</Pill><small className="cbx-hint">{fmt(r.failed_at)}{r.failed_message ? ` · ${r.failed_message}` : ''}</small></span>
        : <span className="cbx-hint">No newer attempt in the loaded scans</span>) },
    { key: 'evidence', label: 'Evidence', sortable: false, render: (r) => (r.latest_scan_id && inspectScan
      ? <button type="button" className="esx-btn-ghost rrx-act" onClick={() => inspectScan(r.latest_scan_id)} aria-label={`Open scan ${r.latest_scan_id} of ${r.name}`}>Open scan</button>
      : r.failed_scan_id && inspectScan
        ? <button type="button" className="esx-btn-ghost rrx-act" onClick={() => inspectScan(r.failed_scan_id)} aria-label={`Open failed scan ${r.failed_scan_id} of ${r.name}`}>Open failed scan</button>
        : <span className="cbx-hint">No scan</span>) },
  ];

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page rrx-page vpx-page irx-page">
      <section className="esx-card cbx-intro" aria-labelledby="irx-sum-title">
        <div className="esx-head"><h2 id="irx-sum-title">Inventory freshness</h2><span className="cbx-hint">Age of each asset's last successful scan, measured now in UTC</span></div>
        {assetsLoading ? <p className="cbx-hint" role="status">Loading assets…</p> : assetsError ? <p className="rrx-error vpx-pad" role="alert">{assetsError}</p> : (
          <dl className="cbx-stats">
            <div><dt>Assets</dt><dd>{sum.total}</dd><small>{sum.pending ? `${sum.pending} with a scan in progress` : 'No scan in progress'}</small></div>
            <div><dt>Fresh</dt><dd>{sum.fresh}</dd><small>scanned in the last {THRESHOLD_DAYS.fresh} days</small></div>
            <div><dt>Aging</dt><dd>{sum.aging}</dd><small>{THRESHOLD_DAYS.fresh}–{THRESHOLD_DAYS.aging} days</small></div>
            <div><dt>Stale</dt><dd>{sum.stale}</dd><small>over {THRESHOLD_DAYS.aging} days</small></div>
            <div><dt>Never scanned</dt><dd>{sum.never}</dd><small>{sum.failed ? `${sum.failed} with a failed latest attempt` : 'no stored result'}</small></div>
          </dl>
        )}
        <div className="vpx-cta irx-cta">
          {onRefresh && <button type="button" className="ent-btn-secondary" onClick={doReload} disabled={reload.busy} aria-describedby="irx-reload-hint">{reload.busy ? 'Reloading…' : 'Reload data'}</button>}
          <p id="irx-reload-hint" className="cbx-hint" role="status">
            {reload.busy ? 'Reading assets, scans and scopes from the server…' : reload.at ? `Reloaded ${fmt(reload.at)}. ` : ''}
            Reload data only reads from the server; it starts no scan. {online} collector{online === 1 ? '' : 's'} online.
          </p>
        </div>
        <MoreInfo id="refresh-summary">
          <p className="cbx-lead">
            <strong>Fresh</strong>: {THRESHOLD_DAYS.fresh} days or less. <strong>Aging</strong>: more than {THRESHOLD_DAYS.fresh} and up to {THRESHOLD_DAYS.aging} days. <strong>Stale</strong>: more than {THRESHOLD_DAYS.aging} days. <strong>Never scanned</strong>: no result stored yet, counted apart from stale. These limits are fixed in Zeno; they are not a setting.
          </p>
        </MoreInfo>
      </section>

      <section className="esx-card cbx-card ivx-card" aria-labelledby="irx-sc-title">
        <div className="esx-head"><h2 id="irx-sc-title">Saved scopes</h2>
          {navigate && <span className="cbx-hint">Scopes are created and authorized on <button type="button" className="rrx-link" onClick={() => navigate('start')}>Run Scan</button> and <button type="button" className="rrx-link" onClick={() => navigate('priorities')}>Business Priorities</button></span>}
        </div>
        <MoreInfo id="refresh-scopes" summary="How starting a scope works">
          <p className="cbx-hint">Start scan queues real scans on a collector and asks before it does. The server checks your role (write:scans) and starts a scope only once: a scope that was already scanned cannot be started again here, and Zeno has no other re-scan control for it on this page.</p>
        </MoreInfo>
        <EnterpriseDataTable
          tableId="refresh-scopes-v2"
          title="Scopes"
          rows={scopes}
          columns={scopeColumns}
          searchable={false}
          loading={scopesLoad === 'loading'}
          error={scopesLoad === 'error' ? 'Saved scopes could not be loaded. Use Reload data to try again.' : ''}
          emptyTitle="No saved scopes"
          emptyDescription="Create a scope on Run Scan to scan a set of targets."
          exportFilename="zeno-refresh-scopes.csv"
        />
      </section>

      <section className="esx-card cbx-card ivx-card" aria-labelledby="irx-as-title">
        <div className="esx-head"><h2 id="irx-as-title">Freshness watchlist</h2><span className="cbx-hint">Never scanned and stale first</span></div>
        <div className="alx-toolbar" role="search" aria-label="Filter assets">
          <label className="ent-field ent-field-search">
            <span>Search assets</span>
            <input type="search" className="ent-search-input" placeholder="Asset, name, application, environment…" value={f.q} onChange={(e) => set('q', e.target.value)} />
          </label>
          {(f.q || f.freshness !== 'ALL') && <button type="button" className="esx-btn-ghost" onClick={() => setF(FILTER_DEFAULTS)}>Clear filters</button>}
          <p className="cbx-hint alx-showing" aria-live="polite">{assetsLoading ? '' : `${shown.length} of ${rows.length} assets shown`}</p>
        </div>
        <div className="ivx-tabbar">
          <div className="ivx-tabs" role="tablist" aria-label="Freshness">
            {tabs.map((k) => {
              const n = counts[k] || 0;
              return (
                <button key={k} ref={(el) => { tabRefs.current[k] = el; }} type="button" role="tab" id={freshTabId(k)} aria-selected={f.freshness === k} aria-controls="irx-panel"
                  tabIndex={f.freshness === k ? 0 : -1} className={`${f.freshness === k ? 'is-on' : ''} ${!assetsLoading && n === 0 ? 'is-zero' : ''}`} onClick={() => set('freshness', k)} onKeyDown={onTabKey}>
                  {k === 'ALL' ? 'All assets' : FRESHNESS[k].label}
                  {!assetsLoading && <><span aria-hidden="true">{n}</span><span className="arx-sr">, {n} asset{n === 1 ? '' : 's'}</span></>}
                </button>
              );
            })}
          </div>
        </div>
        <div role="tabpanel" id="irx-panel" aria-labelledby={freshTabId(f.freshness)} className="ivx-panel rgx-panel">
          {f.freshness !== 'ALL' && <p className="cbx-hint mrx-crit"><strong>{FRESHNESS[f.freshness].label}:</strong> {FRESHNESS[f.freshness].rule}.</p>}
          <EnterpriseDataTable
            tableId="refresh-assets-v2"
            title={f.freshness === 'ALL' ? 'All assets' : `${FRESHNESS[f.freshness].label} assets`}
            subtitle="Opening a scan starts nothing."
            rows={shown}
            columns={assetColumns}
            exportColumns={ASSET_EXPORT_COLUMNS}
            searchable={false}
            loading={assetsLoading}
            error={assetsError}
            emptyTitle={rows.length === 0 ? 'No assets yet' : 'No asset matches these filters'}
            emptyDescription={rows.length === 0 ? 'Assets appear after a scan finishes.' : 'Clear the filters to see every asset.'}
            exportFilename="zeno-inventory-freshness.csv"
          />
        </div>
      </section>

      {confirmScope && (
        <ConfirmDialog title={`Start scan of ${confirmScope.row.name}?`} confirmLabel={`Queue ${confirmScope.row.target_count} scan${confirmScope.row.target_count === 1 ? '' : 's'}`} onCancel={cancelStart} onConfirm={startScope}>
          <dl className="rrx-dlg-dl">
            <div><dt>Scope</dt><dd>{confirmScope.row.name} <code>{confirmScope.row.id}</code></dd></div>
            <div><dt>Targets</dt><dd>{confirmScope.row.targets.join(', ') || `${confirmScope.row.target_count} target(s)`}</dd></div>
            <div><dt>Authorization</dt><dd>Recorded (status {confirmScope.row.raw_status})</dd></div>
            <div><dt>Collectors online</dt><dd>{online}{online > 1 ? ' — you choose one next' : ''}</dd></div>
          </dl>
          <p className="rrx-info" role="note">This queues real network scans of these targets. The server checks that your role may start scans (write:scans) and starts the scope only once. Freshness changes when the scans finish.</p>
        </ConfirmDialog>
      )}
    </div>
  );
}
