// PQC Readiness (PAGE-018). Shows the backend's readiness model as it is: the score only when the
// methodology's evidence gates are met, each area scored or "not scored" with its reason, the data
// sources and score version, and where the evidence and the roadmap for each state are.
import React, { useMemo, useRef, useState } from 'react';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import RecordDrawer from '../components/RecordDrawer.jsx';
import {
  IMPLEMENTATION_STATUSES, TABS, applicationRows, areaRows, eligibility, exposureDistribution, implementationStatus, lifetimePrerequisite, loadTab, priorityDistribution, readinessSummary, saveTab, sourceLine,
} from '../utils/pqcReadinessView.js';
import MoreInfo from '../components/MoreInfo.jsx';

const ss = typeof sessionStorage === 'undefined' ? null : sessionStorage;
const GATE_MARK = { true: ['✓', 'met'], false: ['✗', 'not met'], null: ['?', 'cannot be checked'] };
const APP_FIELDS = [
  { key: 'application', label: 'Application', group: 'Application' },
  { key: 'criticality', label: 'Criticality', group: 'Application' },
  { key: 'confidentiality_lifetime', label: 'Data confidentiality lifetime', group: 'Application' },
  { key: 'readiness_state', label: 'Readiness state', group: 'Readiness' },
  { key: 'state_meaning', label: 'What the state is based on', group: 'Readiness' },
  { key: 'next_step', label: 'Next step', group: 'Readiness' },
  { key: 'assessed_text', label: 'Assets assessed', group: 'Evidence' },
  { key: 'coverage_text', label: 'Crypto coverage', group: 'Evidence' },
  { key: 'crypto_services_verified', label: 'Crypto services verified', group: 'Evidence' },
  { key: 'crypto_services_total', label: 'Crypto-capable services', group: 'Evidence' },
  { key: 'implementation_count', label: 'Implementations observed', group: 'Evidence' },
  { key: 'vulnerable_count', label: 'Quantum-vulnerable implementations', group: 'Evidence' },
  { key: 'pqc_hybrid_count', label: 'Hybrid / PQC implementations', group: 'Evidence' },
  { key: 'asset_count', label: 'Assets', group: 'Evidence' },
  { key: 'assessed_count', label: 'Assessed assets', group: 'Evidence' },
  { key: 'coverage_pct', label: 'Crypto coverage (%)', group: 'Evidence' },
  { key: 'asset_coverage_pct', label: 'Asset coverage (%)', group: 'Evidence' },
];
const ALG_COLS = [
  { key: 'name', label: 'Algorithm', sticky: true, render: (r) => <strong>{r.name}</strong> },
  { key: 'function_group', label: 'Function' },
  { key: 'quantum_status', label: 'Quantum status' },
  { key: 'migration_priority', label: 'Migration priority' },
  { key: 'migration_direction', label: 'Migration direction' },
  { key: 'affected_assets_count', label: 'Assets' },
  { key: 'observation_count', label: 'Implementations' },
  { key: 'classical_status', label: 'Classical status', defaultHidden: true },
  { key: 'parameter_set', label: 'Parameter set', defaultHidden: true },
  { key: 'pqc_status', label: 'PQC status', defaultHidden: true },
];

function Distribution({ id, title, unit, rows, total, caption }) {
  // A bar for the eye and a table with the same numbers for everyone (the table is the text alternative).
  return (
    <figure className="pqx-dist" aria-labelledby={`${id}-cap`}>
      <figcaption id={`${id}-cap`}><strong>{title}</strong> <span className="cbx-hint">{caption}</span></figcaption>
      {total > 0 && (
        <div className="pqx-stack" aria-hidden="true">
          {rows.filter((r) => r.count > 0).map((r) => <span key={r.key} className={`pqx-seg pqx-seg-${r.tone}`} style={{ width: `${(r.count / total) * 100}%` }} title={`${r.label}: ${r.count}`} />)}
        </div>
      )}
      <div className="pqx-table-wrap" tabIndex={0} role="region" aria-label={`${title} table`}>
        <table className="pqx-table">
          <thead><tr><th scope="col">{unit === 'implementations' ? 'Group' : 'Priority'}</th><th scope="col" className="num">Implementations</th><th scope="col" className="num">Share</th><th scope="col">Recorded as</th></tr></thead>
          <tbody>
            {rows.map((r) => (
              <tr key={r.key} className={r.count === 0 ? 'is-zero' : ''}>
                <th scope="row"><span className={`pqx-key pqx-seg-${r.tone}`} aria-hidden="true" />{r.label}</th>
                <td className="num">{r.count}</td>
                <td className="num">{total ? `${r.pct}%` : '—'}</td>
                <td className="pqx-raw">{r.raw || '—'}</td>
              </tr>
            ))}
          </tbody>
          <tfoot><tr><th scope="row">Total</th><td className="num">{total}</td><td className="num">{total ? '100%' : '—'}</td><td /></tr></tfoot>
        </table>
      </div>
    </figure>
  );
}

const EXPOSURE_TONE = { broken: 'crit', shor: 'low', grover_weak: 'mid', adequate: 'good', hybrid: 'pqc', pqc: 'pqc2', unknown: 'none' };
const priorityTone = (label) => (/^P1/i.test(label) ? 'crit' : /^P2/i.test(label) ? 'low' : /^P3/i.test(label) ? 'mid' : /^P4/i.test(label) ? 'mid2' : /^Retain/i.test(label) ? 'good' : 'none');

export default function QuantumReadinessPage({ enterpriseData, loading = false, loadError = false, onNavigate }) {
  const [tab, setTabState] = useState(() => loadTab(ss));
  const [selectedApp, setSelectedApp] = useState(null);
  const tabRefs = useRef({});
  const setTab = (t) => { setTabState(t); saveTab(ss, t); };

  const ready = !loading && !loadError && Boolean(enterpriseData);
  const errorText = loadError ? 'Readiness data could not be loaded. Reload the page to try again.' : '';
  const elig = useMemo(() => eligibility(enterpriseData), [enterpriseData]);
  const areas = useMemo(() => areaRows(enterpriseData?.readiness), [enterpriseData]);
  const life = useMemo(() => lifetimePrerequisite(enterpriseData), [enterpriseData]);
  const src = useMemo(() => sourceLine(enterpriseData), [enterpriseData]);
  const apps = useMemo(() => applicationRows(enterpriseData?.readiness), [enterpriseData]);
  const impls = enterpriseData?.crypto_register?.implementations;
  const exposure = useMemo(() => exposureDistribution(impls), [impls]);
  const priority = useMemo(() => priorityDistribution(impls), [impls]);
  const algs = Array.isArray(enterpriseData?.algorithm_inventory?.all) ? enterpriseData.algorithm_inventory.all : [];
  const funnel = enterpriseData?.pqc_discovery?.funnel || null;
  const unknownApps = apps.filter((a) => a.unknown).length;
  const migration = areas.find((a) => a.id === 'migration_execution');
  const p1 = enterpriseData?.kpis?.p1_migration_items?.value;
  const status = useMemo(() => implementationStatus(enterpriseData), [enterpriseData]);
  const sum = useMemo(() => readinessSummary(enterpriseData), [enterpriseData]);
  const plural = (n, one, many) => `${n} ${n === 1 ? one : many}`;

  const go = (t) => onNavigate?.(t);
  const onTabKey = (e) => {
    const ids = TABS.map((t) => t.id);
    const i = ids.indexOf(tab);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: ids.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const t = ids[(next + ids.length) % ids.length];
    setTab(t);
    tabRefs.current[t]?.focus();
  };
  const tabCount = { applications: apps.length, exposure: exposure.total, roadmap: priority.total };

  const appCols = [
    { key: 'application', label: 'Application', sticky: true, render: (a) => <strong>{a.application}</strong> },
    { key: 'readiness_state', label: 'Readiness state', render: (a) => <span className={`pqx-state pqx-tone-${a.state_tone}`}>{a.readiness_state}</span> },
    { key: 'state_meaning', label: 'Based on', sortable: false, render: (a) => <span className="pqx-meaning">{a.state_meaning}</span> },
    { key: 'assessed_text', label: 'Assets assessed', sortValue: (a) => a.assessed_count ?? 0 },
    { key: 'coverage_text', label: 'Crypto coverage', sortValue: (a) => (Number.isFinite(a.coverage_pct) ? a.coverage_pct : -1) },
    { key: 'vulnerable_count', label: 'Vulnerable impl.' },
    { key: 'pqc_hybrid_count', label: 'Hybrid / PQC impl.' },
    { key: 'next_step', label: 'Next step', sortable: false, render: (a) => <span className="pqx-meaning">{a.next_step}</span> },
    { key: 'implementation_count', label: 'Implementations', defaultHidden: true },
    { key: 'criticality', label: 'Criticality', defaultHidden: true },
    { key: 'confidentiality_lifetime', label: 'Data lifetime', defaultHidden: true },
  ];

  const exposureRows = exposure.groups.map((g) => ({ key: g.id, label: g.label, count: g.count, pct: g.pct, tone: EXPOSURE_TONE[g.id], raw: g.labels.map((l) => `${l.label} (${l.count})`).join('; ') }));
  const priorityRows = priority.rows.map((r) => ({ key: r.label, label: r.label, count: r.count, pct: r.pct, tone: priorityTone(r.label) }));

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page pqx-page">
      <section className="esx-card cbx-intro" aria-labelledby="pqx-sum-title">
        <div className="esx-head"><h2 id="pqx-sum-title">Readiness summary</h2><span className="cbx-hint">From the analysed results of all scans</span></div>
        {!ready ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? errorText : 'Loading readiness…'}</p> : (
          <>
            <div className="pqx-sum">
              <div className="pqx-q">
                <h3 className="pqx-h3">Compatibility posture</h3>
                <div className={`pqx-score pqx-tone-${elig.eligible ? (elig.score >= 75 ? 'good' : elig.score >= 45 ? 'mid' : 'low') : 'none'}`}>
                  <span className="pqx-score-k">Overall readiness</span>
                  {elig.eligible ? <strong>{elig.score}<small> / 100</small></strong> : <strong className="pqx-ns">Not scored</strong>}
                </div>
                <p className="cbx-hint">{sum.posture.services ? `Verified quantum-safe on ${sum.posture.safe} of ${plural(sum.posture.services, 'crypto-capable service', 'crypto-capable services')}; hybrid on ${sum.posture.hybrid}.` : 'No crypto-capable services in the results yet.'}</p>
              </div>
              <div className="pqx-q">
                <h3 className="pqx-h3">Assessment coverage</h3>
                <p className="pqx-big">{sum.coverage.assessed ?? '—'}<small>{sum.coverage.assets != null ? ` of ${sum.coverage.assets} assets assessed` : ' assets assessed'}</small></p>
                <p className="cbx-hint">Crypto coverage {sum.coverage.crypto == null ? 'not recorded' : `${sum.coverage.crypto}%`}.</p>
                <button type="button" className="esx-btn-ghost" onClick={() => go('analytics')}>Coverage &amp; Evidence</button>
              </div>
              <div className="pqx-q">
                <h3 className="pqx-h3">Significant deficiencies</h3>
                <p className="pqx-big">{sum.deficiencies.broken + sum.deficiencies.shor}<small> {sum.deficiencies.broken + sum.deficiencies.shor === 1 ? 'implementation' : 'implementations'} to replace</small></p>
                <p className="cbx-hint">{sum.deficiencies.broken} classically broken, {sum.deficiencies.shor} quantum-vulnerable (Shor){Number.isFinite(sum.deficiencies.p1) ? `; ${sum.deficiencies.p1} P1 immediate` : ''}.</p>
                <button type="button" className="esx-btn-ghost" onClick={() => go('compatibility')}>Criteria results</button>
              </div>
              <div className="pqx-q">
                <h3 className="pqx-h3">Evidence confidence</h3>
                <p className={`pqx-big pqx-conf is-${sum.confidence.level.toLowerCase()}`}>{sum.confidence.level}</p>
                <p className="cbx-hint">{sum.confidence.met} of {sum.confidence.gates} score gates met{sum.confidence.completeness != null ? `; evidence completeness ${sum.confidence.completeness}%` : ''}{sum.confidence.pqcChecks != null ? `; PQC checks ${sum.confidence.pqcChecks}% complete` : ''}.</p>
              </div>
            </div>

            <figure className="pqx-dist pqx-impl" aria-labelledby="pqx-impl-cap">
              <figcaption id="pqx-impl-cap"><strong>Implementation status</strong> <span className="cbx-hint">{plural(status.total, 'crypto-capable service', 'crypto-capable services')}, one status each</span></figcaption>
              {status.total > 0 && (
                <div className="pqx-stack" aria-hidden="true">
                  {status.counts.filter((r) => r.count > 0).map((r) => <span key={r.id} className={`pqx-seg pqx-seg-${r.tone}`} style={{ width: `${(r.count / status.total) * 100}%` }} title={`${r.label}: ${r.count}`} />)}
                </div>
              )}
              <div className="pqx-table-wrap" tabIndex={0} role="region" aria-label="Implementation status table">
                <table className="pqx-table">
                  <thead><tr><th scope="col">Status</th><th scope="col" className="num">Services</th><th scope="col" className="num">Share</th><th scope="col">What it means</th></tr></thead>
                  <tbody>
                    {status.counts.map((r) => (
                      <tr key={r.id} className={r.count === 0 ? 'is-zero' : ''}>
                        <th scope="row"><span className={`pqx-key pqx-seg-${r.tone}`} aria-hidden="true" />{r.label}</th>
                        <td className="num">{r.count}</td>
                        <td className="num">{status.total ? `${r.pct}%` : '—'}</td>
                        <td className="pqx-raw">{r.meaning}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              <p className="cbx-hint pqx-note" role="note">Support for a post-quantum algorithm is not quantum safety. Hybrid and PQC capability are not counted as quantum-safe.</p>
            </figure>
            {status.total > 0 && (
              <details className="pqx-drill">
                <summary>Status of each service ({status.total})</summary>
                <div className="pqx-table-wrap" tabIndex={0} role="region" aria-label="Status of each service">
                  <table className="pqx-table pqx-svc">
                    <thead><tr><th scope="col">Service</th><th scope="col">Status</th><th scope="col">Evidence</th></tr></thead>
                    <tbody>
                      {status.rows.map((r) => (
                        <tr key={r.id}><th scope="row"><code>{r.endpoint}</code>{r.protocol ? <span className="cbx-hint"> {r.protocol}</span> : null}</th><td>{r.status_label}</td><td className="pqx-raw">{r.reason}</td></tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </details>
            )}

            <details className="pqx-drill">
              <summary>How the score is calculated</summary>
              <p className="cbx-hint">{elig.eligible ? `Average of the ${elig.scored} of ${elig.total} areas with enough evidence. Not-scored areas are left out, not counted as 0.` : 'The evidence gates below are not all met, so no overall score is shown. This is not a score of 0.'}</p>
              <div className="pqx-gates">
                <h3 className="pqx-h3">Score eligibility</h3>
                <ul>
                  {elig.gates.map((g) => (
                    <li key={g.id} className={`pqx-gate is-${String(g.met)}`}>
                      <span className="pqx-gate-mark" aria-hidden="true">{GATE_MARK[String(g.met)][0]}</span>
                      <span>{g.label}<span className="arx-sr">: {GATE_MARK[String(g.met)][1]}</span></span>
                      <span className="pqx-gate-act">{g.actual}</span>
                    </li>
                  ))}
                </ul>
                {elig.reasons.length > 0 && <p className="cbx-hint" role="note">Server reasons: {elig.reasons.join(' ')}</p>}
              </div>
              <div className="pqx-prereq">
                <div>
                  <h3 className="pqx-h3">Data lifetime (needed for long-term data protection)</h3>
                  <p>
                    {life.state === 'none' ? 'No assets yet.' : `Set on ${life.withLifetime} of ${life.total} assets.`}{' '}
                    {life.state === 'unknown' && `Until it is set, harvest-now-decrypt-later exposure cannot be scored (Mosca: lifetime + migration time > ${life.horizon ?? '—'}-year quantum horizon).`}
                    {life.state === 'partial' && `${life.total - life.withLifetime} assets are not scored for long-term data protection.`}
                    {life.state === 'scored' && `${life.exposed} ${life.exposed === 1 ? 'asset breaches' : 'assets breach'} the ${life.horizon ?? '—'}-year horizon.`}
                  </p>
                  {life.state !== 'scored' && life.state !== 'none' && <button type="button" className="esx-btn-ghost" onClick={() => go('priorities')}>Set data lifetime in Business Priorities</button>}
                </div>
                <div>
                  <h3 className="pqx-h3">PQC capability checks</h3>
                  {funnel ? (
                    <p>{funnel.completed} completed of {funnel.requested} requested ({funnel.attempted} attempted, {funnel.unsupported} not supported by the service, {funnel.unknown} with an unknown result).{elig.pqcProbeCompletion != null && ` Completion ${elig.pqcProbeCompletion}%.`}</p>
                  ) : <p className="cbx-hint">No PQC check data in the results.</p>}
                </div>
              </div>
            </details>
            <MoreInfo id="readiness-sources" summary="Methodology and data sources" className="pqx-source-more">
              <dl className="pqx-source" aria-label="Data sources and score version">
                <div><dt>Methodology</dt><dd>{src.version || 'Not recorded'}</dd></div>
                <div><dt>Rules version</dt><dd>{src.ruleset || 'Not recorded'}</dd></div>
                <div><dt>Latest evidence</dt><dd>{src.evidenceAt || 'None yet'}</dd></div>
                <div><dt>Date basis</dt><dd>{src.basis === 'observation' ? 'Observation date' : src.basis === 'report' ? `Report date (${src.reportAt || '—'})` : 'Not recorded'}</dd></div>
                <div><dt>Sources</dt><dd>TLS/SSH scans, certificates, PQC checks, application settings, risk register</dd></div>
              </dl>
            </MoreInfo>
          </>
        )}
      </section>

      <section className="esx-card cbx-card ivx-card" aria-label="Readiness details">
        <div className="ivx-tabbar">
          <div className="ivx-tabs" role="tablist" aria-label="Readiness details">
            {TABS.map((t) => (
              <button key={t.id} ref={(el) => { tabRefs.current[t.id] = el; }} type="button" role="tab" id={`pqx-tab-${t.id}`} aria-selected={tab === t.id} aria-controls={`pqx-panel-${t.id}`}
                tabIndex={tab === t.id ? 0 : -1} className={tab === t.id ? 'is-on' : ''} onClick={() => setTab(t.id)} onKeyDown={onTabKey}>
                {t.label}
                {ready && tabCount[t.id] != null && <><span aria-hidden="true">{tabCount[t.id]}</span><span className="arx-sr">, {tabCount[t.id]} {t.id === 'applications' ? 'applications' : 'implementations'}</span></>}
              </button>
            ))}
          </div>
        </div>

        <div role="tabpanel" id="pqx-panel-overview" aria-labelledby="pqx-tab-overview" className="ivx-panel" hidden={tab !== 'overview'}>
          <p className="cbx-hint pqx-purpose">Each area is scored 0–100 only with enough evidence. Worst first; unscored areas come last, with the reason.</p>
          {!ready ? <p className="cbx-hint">{loadError ? errorText : 'Loading…'}</p> : areas.length === 0 ? <p className="arx-empty" role="status">No readiness areas in the results yet. They appear after a scan finishes and its evidence is processed.</p> : (
            <ul className="pqx-areas">
              {areas.map((a) => (
                <li key={a.id} className={`pqx-area ${a.scored ? '' : 'is-ns'}`}>
                  <div className="pqx-area-head">
                    <h3>{a.name}</h3>
                    {a.scored ? <span className={`pqx-val pqx-tone-${a.tone}`}>{a.score}<small> / 100</small></span> : <span className="pqx-val pqx-tone-none">Not scored</span>}
                  </div>
                  <div className="pqx-bar" aria-hidden="true">{a.scored && <span className={`pqx-fill pqx-fill-${a.tone}`} style={{ width: `${Math.max(a.score, 1)}%` }} />}</div>
                  <p className="pqx-finding">{a.scored ? a.finding : <><strong>Why not scored:</strong> {a.finding}</>}</p>
                  <p className="cbx-hint pqx-cov">Coverage {a.coverage == null ? '—' : `${a.coverage}%`} · Evidence completeness {a.completeness == null ? '—' : `${a.completeness}%`}</p>
                  {a.route && <button type="button" className="esx-btn-ghost pqx-ev" onClick={() => go(a.route.tab)}>Evidence: {a.route.label}<span className="arx-sr"> for {a.name}</span></button>}
                </li>
              ))}
            </ul>
          )}
        </div>

        <div role="tabpanel" id="pqx-panel-applications" aria-labelledby="pqx-tab-applications" className="ivx-panel rgx-panel" hidden={tab !== 'applications'}>
          <p className="cbx-hint pqx-purpose">The readiness state of each application, what evidence it rests on, and the next step. {ready && unknownApps > 0 && `${unknownApps} of ${apps.length} are unknown: not enough evidence, which is not the same as ready or not ready.`}</p>
          <EnterpriseDataTable
            tableId="pqc-readiness-apps"
            title="Applications"
            rows={apps}
            columns={appCols}
            searchable
            loading={loading}
            error={errorText}
            emptyTitle="No applications yet"
            emptyDescription="Applications appear once a scope is defined and scanned."
            onRowClick={setSelectedApp}
            rowLabel={(a) => a.application}
            exportFilename="zeno-pqc-readiness-applications.csv"
          />
        </div>

        <div role="tabpanel" id="pqx-panel-exposure" aria-labelledby="pqx-tab-exposure" className="ivx-panel rgx-panel" hidden={tab !== 'exposure'}>
          <p className="cbx-hint pqx-purpose">Observed cryptographic implementations by quantum classification. One unit throughout: implementation records from the asset register.</p>
          {ready && <Distribution id="pqx-exp" title="Quantum vulnerability distribution" caption={`${exposure.total} implementations`} unit="implementations" rows={exposureRows} total={exposure.total} />}
          <EnterpriseDataTable
            tableId="pqc-readiness-algorithms"
            title="Algorithms and their migration targets"
            rows={algs}
            columns={ALG_COLS}
            searchable
            loading={loading}
            error={errorText}
            emptyTitle="No algorithms recorded yet"
            emptyDescription="Algorithms appear after a scan finishes and its evidence is processed."
            rowLabel={(r) => r.name}
            exportFilename="zeno-pqc-readiness-algorithms.csv"
          />
        </div>

        <div role="tabpanel" id="pqx-panel-roadmap" aria-labelledby="pqx-tab-roadmap" className="ivx-panel" hidden={tab !== 'roadmap'}>
          <p className="cbx-hint pqx-purpose">The migration priority the rules gave each observed implementation. Waves, owners and dates are planned on the Migration Roadmap page; open risks are in the risk register.</p>
          {ready && (
            <>
              <p className="pqx-roadmap-status">
                {Number.isFinite(p1) ? <><strong>{p1}</strong> P1 immediate {p1 === 1 ? 'item' : 'items'} open. </> : null}
                {migration ? (migration.scored ? `Remediation progress ${migration.score}/100: ${migration.summary}` : `Remediation progress not scored: ${migration.finding}`) : ''}
              </p>
              <div className="pqx-actions">
                <button type="button" className="esx-btn-primary" onClick={() => go('roadmap')}>Open Migration Roadmap</button>
                <button type="button" className="esx-btn-ghost" onClick={() => go('register')}>Open Quantum Risk Register</button>
              </div>
              <Distribution id="pqx-pri" title="Implementations by migration priority" caption={`${priority.total} implementations`} unit="priority" rows={priorityRows} total={priority.total} />
            </>
          )}
          {!ready && <p className="cbx-hint">{loadError ? errorText : 'Loading…'}</p>}
        </div>
      </section>

      {selectedApp && (
        <RecordDrawer row={Object.fromEntries(APP_FIELDS.map((f) => [f.key, selectedApp[f.key]]))} fields={APP_FIELDS} title={selectedApp.application} kicker={`Application · ${selectedApp.readiness_state}`} onClose={() => setSelectedApp(null)} />
      )}
    </div>
  );
}
