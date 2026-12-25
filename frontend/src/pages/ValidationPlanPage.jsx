import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import RecordDrawer from '../components/RecordDrawer.jsx';
import { apiFetch } from '../api.js';
import { formatEvidenceUtc } from '../utils/uiHelpers.js';
import {
  CATEGORIES, FILTER_DEFAULTS, GATE_EXPORT_COLUMNS, RESCAN_ROLES, STATUS, STATUS_ORDER,
  evaluateGates, filterGates, gateFacets, gateSummary, signOffSteps,
} from '../utils/validationView.js';

// PAGE-022 Validation Plan. Gate results come from the latest scan of each host (GET /api/assets),
// the stored CBOM validations (GET /api/cbom/snapshots) and collector heartbeats (GET /api/workers).
// The page only reads: "Open Run Scan" navigates; scans are queued on that page, for saved scopes,
// and the server checks the role (write:scans). Zeno stores no sign-off, so none is shown as done.

const fmt = (v) => formatEvidenceUtc(v) || '—';
const catTabId = (c) => `vpx-cat-${c.toLowerCase()}`;
const TABS = ['ALL', ...CATEGORIES];

const GATE_FIELDS = [
  { key: 'id', label: 'Gate ID', group: 'Gate' },
  { key: 'category', label: 'Category', group: 'Gate' },
  { key: 'criteria', label: 'Acceptance criteria', group: 'Gate' },
  { key: 'status_label', label: 'Status', group: 'Result' },
  { key: 'status_note', label: 'What the result means', group: 'Result' },
  { key: 'coverage', label: 'Coverage', group: 'Result' },
  { key: 'result_at', label: 'Newest evidence', group: 'Result', format: fmt },
  { key: 'scope', label: 'Scope', group: 'Evidence' },
  { key: 'evidence', label: 'Required evidence', group: 'Evidence' },
  { key: 'role', label: 'Responsible role', group: 'Ownership' },
  { key: 'sign_off', label: 'Sign-off', group: 'Ownership' },
  { key: 'tool', label: 'Tool', group: 'Manual re-check' },
  { key: 'command', label: 'Command', group: 'Manual re-check' },
];
const coverage = (g) => (g.scope_count ? `${g.tested_count} of ${g.scope_count} tested · ${g.failing_count} failing${g.untested_count ? ` · ${g.untested_count} without evidence` : ''}` : 'Nothing in scope');
const drawerRecord = (g) => Object.fromEntries(GATE_FIELDS.map((f) => [f.key, {
  status_label: STATUS[g.status].label, status_note: STATUS[g.status].note, coverage: coverage(g),
}[f.key] ?? g[f.key]]));

function StatusPill({ status }) {
  const s = STATUS[status];
  return <span className={`vpx-status vpx-status-${s.tone}`}>{s.label}</span>;
}

export default function ValidationPlanPage({ assets = [], assetsLoad = 'ok', scans = [], scansLoad = 'ok', workers = [], workersLoad = 'ok', navigate, inspectScan }) {
  const [snap, setSnap] = useState({ data: null, loading: true, error: '' });
  const [f, setF] = useState(FILTER_DEFAULTS);
  const [selected, setSelected] = useState(null);
  const tabRefs = useRef({});

  const loadSnapshots = useCallback(async () => {
    setSnap((s) => ({ ...s, loading: true, error: '' }));
    try {
      const data = await apiFetch('/api/cbom/snapshots');
      setSnap({ data: Array.isArray(data) ? data : [], loading: false, error: '' });
    } catch (err) {
      setSnap({ data: null, loading: false, error: err.message || 'Request failed' });
    }
  }, []);
  useEffect(() => { loadSnapshots(); }, [loadSnapshots]);

  const loading = assetsLoad === 'loading' || snap.loading || workersLoad === 'loading';
  const assetsErr = assetsLoad === 'error';
  const gates = useMemo(() => evaluateGates({
    assets: assetsErr ? null : assets,
    snapshots: snap.error ? null : snap.data || [],
    workers: workersLoad === 'error' ? null : workers,
  }), [assets, assetsErr, snap, workers, workersLoad]);
  const sum = useMemo(() => gateSummary(gates, assetsErr ? null : assets), [gates, assets, assetsErr]);
  const steps = useMemo(() => signOffSteps({ snapshots: snap.error ? null : snap.data || [], scans: scansLoad === 'error' ? null : scans }), [snap, scans, scansLoad]);
  const rows = useMemo(() => filterGates(gates, f), [gates, f]);
  const catCounts = useMemo(() => gateFacets(gates, f, 'category'), [gates, f]);
  const statCounts = useMemo(() => gateFacets(gates, f, 'status'), [gates, f]);
  const set = (k, v) => setF((x) => ({ ...x, [k]: v }));
  const filtered = f.category !== 'ALL' || f.status !== 'ALL' || f.q;
  const loadProblems = [
    assetsErr && 'scan results (GET /api/assets)',
    snap.error && 'CBOM validations (GET /api/cbom/snapshots)',
    workersLoad === 'error' && 'collector heartbeats (GET /api/workers)',
  ].filter(Boolean);

  const onTabKey = (e) => {
    const i = TABS.indexOf(f.category);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: TABS.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const t = TABS[(next + TABS.length) % TABS.length];
    set('category', t);
    tabRefs.current[t]?.focus();
  };

  const columns = [
    { key: 'id', label: 'Gate', sticky: true, render: (g) => <span className="vpx-cell"><code>{g.id}</code><small className="cbx-hint">{g.category}</small></span> },
    { key: 'title', label: 'Verification check', searchValue: (g) => `${g.title} ${g.criteria}`, render: (g) => <span className="vpx-cell"><strong>{g.title}</strong><small className="cbx-hint">{g.criteria}</small></span> },
    { key: 'status', label: 'Result', sortValue: (g) => STATUS_ORDER.indexOf(g.status), render: (g) => <span className="vpx-cell"><StatusPill status={g.status} /><small className="cbx-hint">{coverage(g)}</small></span> },
    { key: 'scope', label: 'Scope & required evidence', render: (g) => <span className="vpx-cell"><span>{g.scope}</span><small className="cbx-hint">{g.evidence}</small></span> },
    { key: 'result_at', label: 'Newest evidence', sortValue: (g) => g.result_at || '', render: (g) => (g.result_at ? fmt(g.result_at) : <span className="cbx-hint">No evidence</span>) },
    { key: 'failing_count', label: 'Failing', sortValue: (g) => g.failing_count, render: (g) => (g.failing_count ? <strong className="vpx-fail">{g.failing_count}</strong> : <span className="cbx-hint">{g.tested_count ? '0' : '—'}</span>) },
    { key: 'role', label: 'Responsible role', defaultHidden: true },
    { key: 'tool', label: 'Tool', defaultHidden: true },
  ];

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page vpx-page">
      <section className="esx-card cbx-intro" aria-labelledby="vpx-sum-title">
        <div className="esx-head"><h2 id="vpx-sum-title">Verification summary</h2><span className="cbx-hint">From the latest scan of each host, stored CBOM validations and collector heartbeats</span></div>
        <p className="cbx-lead">
          A gate is <strong>Passed</strong> only when every host in its scope was tested and none failed. A host whose latest scan lacks the evidence a gate needs is counted as <strong>not tested</strong>, never as passing. Results change only when a new scan finishes.
        </p>
        {loading ? <p className="cbx-hint" role="status">Loading scan results, CBOM validations and collector heartbeats…</p> : (
          <dl className="cbx-stats vpx-stats">
            <div className="vpx-stat-pass"><dt>Passed</dt><dd>{sum.passed} of {sum.total}</dd><small>gates with full evidence and no failure</small></div>
            <div className="vpx-stat-fail"><dt>Failed</dt><dd>{sum.failed}</dd><small>at least one tested host fails</small></div>
            <div><dt>Partly tested</dt><dd>{sum.partial}</dd><small>no failure yet, evidence incomplete</small></div>
            <div><dt>Not tested</dt><dd>{sum.untested}</dd><small>no evidence, nothing in scope or not loaded</small></div>
            <div><dt>Hosts under test</dt><dd>{sum.hosts}</dd><small>{sum.tlsHosts} TLS endpoints{sum.notScanned ? ` · ${sum.notScanned} assets never scanned` : ''}</small></div>
            <div><dt>Newest scan evidence</dt><dd className="vpx-dd-time">{sum.latestEvidence ? fmt(sum.latestEvidence) : '—'}</dd><small>latest scan of any host</small></div>
          </dl>
        )}
        {loadProblems.length > 0 && (
          <p className="rrx-error vpx-pad" role="alert">
            Could not load {loadProblems.join(', ')}; the gates that need it show “Unknown”.
            {snap.error && <button type="button" className="esx-btn-ghost vpx-retry" onClick={loadSnapshots}>Try again</button>}
          </p>
        )}
        {navigate && (
          <div className="vpx-cta">
            <button type="button" className="esx-btn-primary" onClick={() => navigate('start')}>Open Run Scan to re-verify</button>
            <p className="cbx-hint">Nothing is queued from this page. On Run Scan you choose a saved scope; the server lets only {RESCAN_ROLES} queue it. Gates update after that scan finishes.</p>
          </div>
        )}
      </section>

      <section className="esx-card cbx-card ivx-card" aria-labelledby="vpx-gates-title">
        <div className="esx-head"><h2 id="vpx-gates-title">Verification gates</h2><span className="cbx-hint">Select a gate for each host's result and its scan</span></div>
        <div className="alx-toolbar" role="search" aria-label="Filter gates">
          <label className="ent-field ent-field-search">
            <span>Search gates</span>
            <input type="search" className="ent-search-input" placeholder="Gate, check, tool, failing host…" value={f.q} onChange={(e) => set('q', e.target.value)} />
          </label>
          <label className="ent-field">
            <span>Result</span>
            <select value={f.status} onChange={(e) => set('status', e.target.value)}>
              <option value="ALL">All results ({statCounts.ALL || 0})</option>
              {STATUS_ORDER.filter((s) => gates.some((g) => g.status === s)).map((s) => <option key={s} value={s}>{STATUS[s].label} ({statCounts[s] || 0})</option>)}
            </select>
          </label>
          {filtered && <button type="button" className="esx-btn-ghost" onClick={() => setF(FILTER_DEFAULTS)}>Clear filters</button>}
          <p className="cbx-hint alx-showing" aria-live="polite">{loading ? '' : `${rows.length} of ${gates.length} gates shown`}</p>
        </div>
        <div className="ivx-tabbar">
          <div className="ivx-tabs" role="tablist" aria-label="Gate category">
            {TABS.map((c) => {
              const n = catCounts[c] || 0;
              return (
                <button key={c} ref={(el) => { tabRefs.current[c] = el; }} type="button" role="tab" id={catTabId(c)} aria-selected={f.category === c} aria-controls="vpx-panel"
                  tabIndex={f.category === c ? 0 : -1} className={`${f.category === c ? 'is-on' : ''} ${!loading && n === 0 ? 'is-zero' : ''}`} onClick={() => set('category', c)} onKeyDown={onTabKey}>
                  {c === 'ALL' ? 'All gates' : c}
                  {!loading && <><span aria-hidden="true">{n}</span><span className="arx-sr">, {n} gates</span></>}
                </button>
              );
            })}
          </div>
        </div>
        <div role="tabpanel" id="vpx-panel" aria-labelledby={catTabId(f.category)} className="ivx-panel rgx-panel">
          <EnterpriseDataTable
            tableId="validation-gates-v2"
            title={f.category === 'ALL' ? 'All gates' : `${f.category} gates`}
            subtitle="Failed and incomplete gates first."
            rows={[...rows].sort((a, b) => STATUS_ORDER.indexOf(a.status) - STATUS_ORDER.indexOf(b.status) || a.id.localeCompare(b.id))}
            columns={columns}
            exportColumns={GATE_EXPORT_COLUMNS}
            searchable={false}
            loading={loading}
            error=""
            emptyTitle="No gate matches these filters"
            emptyDescription="Clear the filters to see every gate."
            onRowClick={setSelected}
            rowLabel={(g) => `${g.id} ${g.title}`}
            exportFilename="zeno-validation-plan.csv"
          />
        </div>
      </section>

      <section className="esx-card cbx-card" aria-labelledby="vpx-sign-title">
        <div className="esx-head"><h2 id="vpx-sign-title">Migration sign-off</h2><span className="cbx-hint">Steps before closing a migration wave, with the evidence Zeno holds for each</span></div>
        <ol className="vpx-steps">
          {steps.map((s) => (
            <li key={s.id} className={`vpx-step vpx-step-${s.id}`}>
              <h3>{s.title}</h3>
              <p>{s.action}</p>
              <p className="cbx-hint"><strong>Evidence:</strong> {s.evidence}{s.at ? ` ${fmt(s.at)}.` : ''}</p>
              {navigate && s.link === 'history' && <button type="button" className="rrx-link" onClick={() => navigate('history')}>Open Scan History</button>}
              {navigate && s.link === 'audit_logs' && <button type="button" className="rrx-link" onClick={() => navigate('audit_logs')}>Open Audit Logs</button>}
            </li>
          ))}
        </ol>
        <p className="cbx-hint vpx-pad"><strong>No sign-off is recorded.</strong> Zeno has no sign-off record or gate owner, so no wave is shown as signed off.</p>
      </section>

      {selected && (
        <RecordDrawer row={drawerRecord(selected)} raw={null} fields={GATE_FIELDS} title={selected.title} kicker={`${selected.id} · ${STATUS[selected.status].label}`} onClose={() => setSelected(null)}>
          <section className="cbx-sect" aria-labelledby="vpx-res">
            <h3 id="vpx-res">Results in scope ({selected.results.length})</h3>
            {selected.results.length === 0 ? <p className="cbx-hint">{STATUS[selected.status].note}</p> : (
              <div className="vpx-res-wrap" tabIndex={0} role="region" aria-label={`Results for ${selected.id}`}>
                <table className="vpx-res">
                  <thead><tr><th scope="col">Host or scope</th><th scope="col">Result</th><th scope="col">Evidence</th><th scope="col">Time</th></tr></thead>
                  <tbody>
                    {[...selected.results].sort((a, b) => (b.fail - a.fail) || (a.tested - b.tested) || String(a.host).localeCompare(String(b.host))).map((r) => (
                      <tr key={r.host}>
                        <th scope="row">{r.host}{r.scan_id && inspectScan && <><br /><button type="button" className="rrx-link" onClick={() => inspectScan(r.scan_id)}>Scan {r.scan_id}</button></>}</th>
                        <td><span className={`vpx-status vpx-status-${r.tested ? (r.fail ? 'fail' : 'pass') : 'none'}`}>{r.tested ? (r.fail ? 'Fails' : 'Meets') : 'Not tested'}</span></td>
                        <td>{r.detail}</td>
                        <td>{fmt(r.observed_at)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </RecordDrawer>
      )}
    </div>
  );
}
