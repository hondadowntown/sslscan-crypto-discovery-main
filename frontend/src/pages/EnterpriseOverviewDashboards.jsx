import React, { useEffect, useMemo, useState } from 'react';
import { toast } from 'sonner';
import { apiFetch } from '../api.js';
import {
  Loading,
  Meter,
  PageHeader,
  Panel,
  Segmented,
  StatTile,
  Tag,
  isPqcGroup,
  isSsh,
  isTls,
  keyExchangeGroups,
  lastScanLabel,
  pct,
  shortDate,
  uncheckedReason,
  portBucket,
  portPopulation,
} from './dashboardShared.jsx';
import { takeCoverageList } from '../utils/portPopulation.js';
import {
  appCounts,
  appState,
  belongsToApp,
  hndlCoverage,
  isPqcCertificate,
  kexStatus,
  loadView,
  saveView,
  scoredDimensionCount,
  sortDimensions,
  DIMENSION_NAMES,
} from '../utils/readinessView.js';
import { coverageMath, reasonGroups, rescanError, rescanPayload, share } from '../utils/coverageView.js';
import { priorityOf } from '../utils/executiveOverviewView.js';
import '../stitch-dashboards.css';
import '../live-dashboards.css';

const cn = (subject) => {
  const m = String(subject || '').match(/CN=([^/,]+)/);
  return m ? m[1] : subject || '—';
};

/* ========================================================================== */
/* Quantum Readiness                                                          */
/* ========================================================================== */


const DIMENSION_LINKS = {
  discovery_coverage: 'assessment_coverage',
  exposure: 'quantum_vulnerabilities',
  pqc_capability_negotiation: 'pqc_discovery',
  hybrid_implementation: 'pqc_discovery',
  crypto_agility: 'services_protocols',
  vendor_readiness: 'cbom',
  hndl_risk: 'hndl_assessment',
  migration_execution: 'remediation',
  governance_compliance: 'compliance',
};

const scoreToneOf = (s) => (s == null ? 'muted' : s >= 75 ? 'success' : s >= 45 ? 'warning' : 'error');

const KEX_FILTER_LABEL = { pqc: 'offer PQC key exchange', classical: 'offer only classical key exchange', unknown: 'did not report key exchange' };

function hndlTile(h) {
  if (h.state === 'none') return { value: '—', unit: undefined, tone: undefined, foot: 'No hosts yet' };
  if (h.state === 'unknown') {
    return { value: 'Not scored', unit: undefined, tone: undefined, foot: `Data lifetime set on 0 of ${h.total} hosts. Set it in Business Priorities.` };
  }
  return {
    value: h.exposed,
    unit: `/ ${h.withLifetime} hosts scored`,
    of: h.withLifetime,
    tone: h.exposed > 0 ? 'error' : 'success',
    foot: h.state === 'partial'
      ? `Data lifetime set on ${h.withLifetime} of ${h.total} hosts; the other ${h.total - h.withLifetime} are not scored`
      : 'Data that must stay secret beyond the quantum horizon',
  };
}

export function QuantumReadinessDashboardView({ enterpriseData, scans = [], loading, onNavigate }) {
  const [view, setView] = useState(() => loadView(typeof sessionStorage === 'undefined' ? null : sessionStorage));
  const svcFilter = view.filter;
  const appFilter = view.app;
  const updateView = (next) => setView((prev) => {
    const v = { ...prev, ...next };
    saveView(typeof sessionStorage === 'undefined' ? null : sessionStorage, v);
    return v;
  });

  const k = enterpriseData?.kpis || {};
  const readiness = enterpriseData?.readiness || {};
  const dims = Array.isArray(readiness.dimensions) ? readiness.dimensions : [];
  const apps = Array.isArray(readiness.application_comparison) ? readiness.application_comparison : [];
  const assets = Array.isArray(enterpriseData?.assets) ? enterpriseData.assets : [];
  // Same service population as the Executive and Coverage dashboards.
  const pop = useMemo(() => portPopulation(enterpriseData?.services), [enterpriseData]);
  const certs = Array.isArray(enterpriseData?.certificates?.items) ? enterpriseData.certificates.items : [];

  const certByEndpoint = useMemo(() => {
    const m = new Map();
    for (const c of certs) {
      if (c.chain_role && c.chain_role !== 'leaf') continue;
      for (const ep of c.associated_endpoints || []) if (!m.has(ep)) m.set(ep, c);
    }
    return m;
  }, [certs]);

  const ORDER = { pqc: 0, classical: 1, unknown: 2 };
  const rows = useMemo(
    () =>
      [...pop.tls, ...pop.ssh]
        .map((s) => ({
          svc: s,
          // PQC groups first: they are the evidence for the status, so they must not hide behind "+N more".
          groups: [...keyExchangeGroups(s)].sort((x, y) => Number(isPqcGroup(y)) - Number(isPqcGroup(x))),
          tls13: (s.tls_ssh_versions || []).includes('TLS 1.3'),
          cert: certByEndpoint.get(s.endpoint),
          status: kexStatus(s),
        }))
        .sort((a, b) => ORDER[a.status] - ORDER[b.status] || a.svc.endpoint.localeCompare(b.svc.endpoint)),
    [pop, certByEndpoint]
  );

  const tlsCount = pop.tls.length;
  const count = (status, list = rows) => list.filter((r) => r.status === status).length;
  const tls13Count = rows.filter((r) => r.tls13).length;
  const hndl = hndlCoverage(assets, k.hndl_exposed_assets?.value);
  const hTile = hndlTile(hndl);

  const score = readiness.overall_suppressed ? null : readiness.overall_score;
  const scored = scoredDimensionCount(dims);
  const sortedDims = sortDimensions(dims);

  const appRows = appFilter ? rows.filter((r) => belongsToApp(r.svc, appFilter)) : rows;
  const visible = svcFilter === 'all' ? appRows : appRows.filter((r) => r.status === svcFilter);

  const leafCerts = certs.filter((c) => !c.chain_role || c.chain_role === 'leaf');
  const pqcCerts = leafCerts.filter(isPqcCertificate).length;

  const showApp = (app) => {
    updateView({ app, filter: 'all' });
    document.getElementById('zd-qr-services')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  if (loading && !enterpriseData) return <Loading />;

  return (
    <div className="z-dash zl">
      <PageHeader
        subtitle={<>Can your encrypted services resist future quantum attacks? · Results as of <span className="zd-mono">{lastScanLabel(enterpriseData, scans)}</span></>}
      >
        <button type="button" className="zd-btn-secondary" onClick={() => onNavigate?.('pqc_discovery')}>PQC details</button>
        <button type="button" className="zd-btn-primary" onClick={() => onNavigate?.('migration_roadmap')}>Migration roadmap</button>
      </PageHeader>

      <section className="zd-kpi-grid" aria-label="Summary">
        <StatTile
          label="Readiness score"
          value={score ?? '—'}
          unit={score != null ? '/ 100' : undefined}
          of={score != null ? 100 : undefined}
          tone={scoreToneOf(score) === 'muted' ? undefined : scoreToneOf(score)}
          foot={score != null
            ? `Average of the ${scored} of ${dims.length} areas with enough evidence`
            : 'Not enough scan data yet'}
        />
        <StatTile
          label="PQC key exchange offered"
          value={count('pqc')}
          unit={`/ ${rows.length} encrypted services`}
          of={rows.length}
          tone={count('pqc') === 0 ? 'error' : count('pqc') < rows.length ? 'warning' : 'success'}
          foot="Hybrid or pure ML-KEM seen in the handshake"
          onClick={() => updateView({ filter: 'pqc', app: null })}
        />
        <StatTile
          label="TLS 1.3 support"
          value={tls13Count}
          unit={`/ ${tlsCount} TLS services`}
          of={tlsCount}
          tone={tls13Count < tlsCount ? 'warning' : 'success'}
          foot="Required before PQC key exchange can be used"
          onClick={() => onNavigate?.('executive_dashboard')}
        />
        <StatTile
          label="Long-term data at risk"
          value={hTile.value}
          unit={hTile.unit}
          tone={hTile.tone}
          of={hTile.of}
          foot={hTile.foot}
          onClick={() => onNavigate?.('hndl_assessment')}
        />
      </section>
      <p className="zd-panel-hint zd-pop-note">
        PQC key exchange protects session keys against "harvest now, decrypt later". It is not a full
        migration: {pqcCerts} of {leafCerts.length} server certificates use a post-quantum key, and
        signatures, stored keys and software elsewhere still need checking.
      </p>

      <div id="zd-qr-services">
        <Panel
          title="Encrypted services"
          hint="Classical key exchange (x25519, secp256r1, RSA) can be broken by a quantum computer. ML-KEM groups, alone or in a hybrid, are quantum-safe."
          right={
            <Segmented
              value={svcFilter}
              onChange={(v) => updateView({ filter: v })}
              options={[
                ['all', `All ${appRows.length}`],
                ['pqc', `PQC key exchange ${count('pqc', appRows)}`],
                ['classical', `Classical only ${count('classical', appRows)}`],
                ['unknown', `Not reported ${count('unknown', appRows)}`],
              ]}
            />
          }
        >
          {(appFilter || svcFilter !== 'all') && (
            <p className="zd-focus-bar" role="status">
              <span>
                {`Showing ${visible.length} encrypted service${visible.length === 1 ? '' : 's'}`}
                {appFilter && <> of <strong>{appFilter}</strong></>}
                {`${svcFilter !== 'all' ? ` that ${KEX_FILTER_LABEL[svcFilter]}` : ''}.`}
              </span>
              <button type="button" className="zd-link-btn" onClick={() => updateView({ filter: 'all', app: null })}>Show all</button>
            </p>
          )}
          <div className="zd-table-scroll" tabIndex={0} role="region" aria-label="Encrypted services and their key exchange">
            <table className="zd-table">
              <thead>
                <tr>
                  <th scope="col">Endpoint</th>
                  <th scope="col" className="zd-center">TLS 1.3</th>
                  <th scope="col">Key exchange offered</th>
                  <th scope="col">Certificate key</th>
                  <th scope="col">Key exchange</th>
                </tr>
              </thead>
              <tbody>
                {visible.length === 0 ? (
                  <tr><td colSpan={5} className="zd-empty">{rows.length ? 'Nothing in this filter.' : 'No encrypted services found yet.'}</td></tr>
                ) : (
                  visible.map((r) => (
                    <tr key={r.svc.id || r.svc.endpoint}>
                      <td>
                        <p className="zd-mono zd-strong">{r.svc.endpoint}</p>
                        <p className="zd-cell-sub">{r.svc.application_name || '—'}</p>
                      </td>
                      <td className="zd-center">
                        {isSsh(r.svc) ? <span className="zd-cell-sub">SSH</span> : r.tls13 ? <Tag tone="good">Yes</Tag> : <Tag tone="warn">No</Tag>}
                      </td>
                      <td>
                        {r.groups.length ? (
                          <div className="zd-tag-wrap">
                            {r.groups.slice(0, 4).map((g) => (
                              <Tag key={g} tone={isPqcGroup(g) ? 'good' : 'neutral'}>{g}</Tag>
                            ))}
                            {r.groups.length > 4 && <span className="zd-cell-sub">+{r.groups.length - 4} more</span>}
                          </div>
                        ) : (
                          <span className="zd-cell-sub">{isTls(r.svc) && !r.tls13 ? 'No PQC possible without TLS 1.3' : 'Not reported by scanner'}</span>
                        )}
                      </td>
                      <td>
                        {r.cert ? (
                          <span className="zd-mono">
                            {r.cert.pk_algorithm}{r.cert.pk_bits ? ` ${r.cert.pk_bits}` : ''}
                          </span>
                        ) : (
                          <span className="zd-cell-sub">—</span>
                        )}
                      </td>
                      <td>
                        {r.status === 'pqc' && <span className="zd-pill zd-pill-success">PQC offered</span>}
                        {r.status === 'classical' && <span className="zd-pill zd-pill-error">Classical only</span>}
                        {r.status === 'unknown' && <span className="zd-pill zd-pill-neutral">Not reported</span>}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>

      <section className="zd-split-12">
        <article className="zd-card-lg zd-col-7 zd-card-compact">
          <header className="zd-card-head">
            <h2 className="zd-h2">By application</h2>
          </header>
          <div className="zd-table-scroll" tabIndex={0} role="region" aria-label="Key exchange by application">
            <table className="zd-table zd-table-flat">
              <thead>
                <tr>
                  <th scope="col">Application</th>
                  <th scope="col">Criticality</th>
                  <th scope="col">Data lifetime</th>
                  <th scope="col" className="zd-center">PQC key exchange</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                {apps.length === 0 ? (
                  <tr><td colSpan={5} className="zd-empty">No applications yet.</td></tr>
                ) : (
                  apps.map((a) => {
                    const c = appCounts(rows, a.application);
                    const [tone, label] = appState(c);
                    const life = a.confidentiality_lifetime && a.confidentiality_lifetime !== 'Unknown' ? a.confidentiality_lifetime : null;
                    return (
                      <tr key={a.application} className={appFilter === a.application ? 'zd-row-selected' : undefined}>
                        <td className="zd-strong">
                          {c.encrypted > 0 ? (
                            <button type="button" className="zd-link-btn" aria-pressed={appFilter === a.application} onClick={() => showApp(a.application)}>
                              {a.application}
                            </button>
                          ) : a.application}
                        </td>
                        <td>{a.criticality && a.criticality !== 'Unknown' ? a.criticality : <span className="zd-cell-sub">Not set</span>}</td>
                        <td>{life || <span className="zd-cell-sub">Not set</span>}</td>
                        <td className="zd-center zd-tabular">{c.encrypted ? `${c.pqc} / ${c.encrypted}` : '—'}</td>
                        <td><Tag tone={tone}>{label}</Tag></td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
          <p className="zd-panel-hint">Click an application to list its services above. Counts: encrypted services that offer PQC key exchange / all its encrypted services.</p>
        </article>

        <article className="zd-card-lg zd-col-5 zd-card-compact" id="zd-qr-areas" tabIndex={-1} aria-labelledby="zd-qr-areas-title">
          <header className="zd-card-head">
            <h2 className="zd-h2" id="zd-qr-areas-title">Score by area</h2>
            <span className="zd-panel-hint">Lowest first</span>
          </header>
          {dims.length === 0 ? (
            <p className="zd-empty-text">Run a scan to calculate the score.</p>
          ) : (
            <ul className="zd-dim-list">
              {sortedDims.map((d) => {
                const s = d.suppressed ? null : d.score;
                const tone = scoreToneOf(s);
                const evidence = d.suppressed ? d.suppression_reason : d.summary;
                return (
                  <li key={d.id}>
                    <button
                      type="button"
                      className="zd-dim"
                      onClick={() => onNavigate?.(DIMENSION_LINKS[d.id] || 'quantum_readiness')}
                      title={evidence || undefined}
                      aria-describedby={evidence ? `zd-dim-ev-${d.id}` : undefined}
                    >
                      <span className="zd-dim-name">{DIMENSION_NAMES[d.id] || d.title}</span>
                      <span className={`zd-dim-score zd-tone-${tone}`}>
                        {s ?? 'Not scored'}
                        {s != null && <small className="zd-dim-pri">{priorityOf(s).label}</small>}
                      </span>
                      <Meter value={s ?? 0} tone={tone} />
                      {evidence && <span className="zd-dim-ev" id={`zd-dim-ev-${d.id}`}>{evidence}</span>}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </article>
      </section>

      <Panel
        title="Certificates"
        hint={`RSA and ECC certificate keys are not quantum-safe; ML-DSA and SLH-DSA keys are (${pqcCerts} of ${leafCerts.length} here). RSA below 2048 bits is already weak today.`}
      >
        <div className="zd-table-scroll" tabIndex={0} role="region" aria-label="Server certificates">
          <table className="zd-table">
            <thead>
              <tr>
                <th scope="col">Common name</th>
                <th scope="col">Used on</th>
                <th scope="col">Key</th>
                <th scope="col">Signature</th>
                <th scope="col">Expires</th>
                <th scope="col">Note</th>
              </tr>
            </thead>
            <tbody>
              {leafCerts.length === 0 ? (
                <tr><td colSpan={6} className="zd-empty">No certificates collected yet.</td></tr>
              ) : (
                leafCerts.map((c) => {
                  const weakKey = /RSA/i.test(c.pk_algorithm) && c.pk_bits && c.pk_bits < 2048;
                  const badDates = (c.suspicious_flags || []).length > 0;
                  const days = c.days_remaining;
                  return (
                    <tr key={c.id}>
                      <td className="zd-strong" title={c.subject}>{cn(c.subject)}</td>
                      <td className="zd-mono">{(c.associated_endpoints || []).join(', ') || '—'}</td>
                      <td className="zd-mono">{c.pk_algorithm}{c.pk_bits ? ` ${c.pk_bits}` : ''}</td>
                      <td className="zd-mono">{c.signature_algorithm || '—'}</td>
                      <td className="zd-tabular">
                        {badDates ? '—' : c.validity_status === 'expired' ? <Tag tone="bad">Expired</Tag> : days != null ? `${days} days` : '—'}
                      </td>
                      <td>
                        {weakKey && <Tag tone="bad">Weak key</Tag>}
                        {badDates && <Tag tone="warn" title={(c.suspicious_flags || []).join(', ')}>Invalid dates</Tag>}
                        {!weakKey && !badDates && days != null && days <= 30 && c.validity_status !== 'expired' && <Tag tone="warn">Expiring</Tag>}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </Panel>
    </div>
  );
}

/* ========================================================================== */
/* Assessment Coverage                                                        */
/* ========================================================================== */

// Same buckets and population as the Executive Dashboard (utils/portPopulation.js).
const STATUS_BUCKET = portBucket;

const BUCKET_TONE = { checked: 'good', plain: 'warn', unchecked: 'neutral' };

function SegmentBar({ label, total, segments }) {
  const shown = segments.filter((s) => s.n > 0);
  return (
    <figure className="zd-seg-figure">
      <figcaption className="zd-sr-only">{`${label}: ${segments.map((s) => `${s.label} ${s.n}`).join(', ')}, total ${total}.`}</figcaption>
      <div className="zd-stack-bar" aria-hidden="true">
        {shown.map((s) => <div key={s.label} style={{ width: share(s.n, total), background: s.color }} title={`${s.label}: ${s.n} of ${total}`} />)}
      </div>
      <div className="zd-seg-counts" aria-hidden="true">
        {segments.map((s) => (
          <span key={s.label} className="zd-seg-count">
            <b style={{ color: s.color }}>{s.n}</b>
            <span><i style={{ background: s.color }} />{s.label}</span>
            <small>of {total}</small>
          </span>
        ))}
      </div>
    </figure>
  );
}

export function AssessmentCoverageDashboardView({ enterpriseData, scans = [], loading, onNavigate }) {
  const [hostQuery, setHostQuery] = useState('');
  // A link from another dashboard (e.g. a key finding) can ask for one list.
  const [requestedList] = useState(() => takeCoverageList());
  const [gapFilter, setGapFilter] = useState(requestedList || 'unchecked');
  const [reasonFilter, setReasonFilter] = useState(null);
  const [confirming, setConfirming] = useState(null);
  const [busy, setBusy] = useState({});
  const [queued, setQueued] = useState({});

  const k = enterpriseData?.kpis || {};
  const assets = Array.isArray(enterpriseData?.assets) ? enterpriseData.assets : [];
  const services = Array.isArray(enterpriseData?.services) ? enterpriseData.services : [];

  const servicesByAsset = useMemo(() => {
    const m = new Map();
    for (const s of services) {
      if (!m.has(s.asset_id)) m.set(s.asset_id, []);
      m.get(s.asset_id).push(s);
    }
    return m;
  }, [services]);

  // Per-application rows use every record; page totals count each endpoint once.
  const pop = useMemo(() => portPopulation(services), [services]);
  const { checked, plain, unchecked } = pop;
  const cov = coverageMath(pop);

  useEffect(() => {
    if (requestedList) document.getElementById('zd-coverage-gaps')?.scrollIntoView({ block: 'start' });
  }, [requestedList]);

  const hostsTotal = k.discovered_assets?.value ?? assets.length;
  const hostsScanned = k.assessed_assets?.value ?? assets.filter((a) => a.is_assessed).length;

  const byApp = useMemo(() => {
    const m = new Map();
    for (const a of assets) {
      const key = a.application || 'Unassigned';
      if (!m.has(key)) m.set(key, { app: key, hosts: 0, scanned: 0, checked: 0, plain: 0, unchecked: 0 });
      const row = m.get(key);
      row.hosts += 1;
      if (a.is_assessed) row.scanned += 1;
      for (const s of servicesByAsset.get(a.id) || []) {
        if (s.port === 0) continue;
        row[STATUS_BUCKET(s)] += 1;
      }
    }
    return [...m.values()].sort((x, y) => y.hosts - x.hosts);
  }, [assets, servicesByAsset]);

  const hostRows = useMemo(() => {
    const q = hostQuery.trim().toLowerCase();
    return assets
      .filter((a) => !q || `${a.host} ${a.application} ${a.environment}`.toLowerCase().includes(q))
      .sort((x, y) => String(x.host).localeCompare(String(y.host), undefined, { numeric: true }));
  }, [assets, hostQuery]);

  const listAll = gapFilter === 'plain' ? plain : unchecked;
  const groups = reasonGroups(listAll, uncheckedReason);
  const gaps = reasonFilter ? listAll.filter((s) => uncheckedReason(s) === reasonFilter) : listAll;
  const pickList = (v) => { setGapFilter(v); setReasonFilter(null); setConfirming(null); };

  // Re-scan queues a real scan, so it takes two clicks: "Re-scan…" then "Queue scan".
  const rescan = async (s) => {
    setConfirming(null);
    setBusy((b) => ({ ...b, [s.endpoint]: true }));
    try {
      const res = await apiFetch('/api/enterprise/reassess', { method: 'POST', body: JSON.stringify(rescanPayload(s)) });
      setQueued((q) => ({ ...q, [s.endpoint]: res.scan_id }));
      toast.success(`Re-scan queued for ${s.endpoint} (job ${res.scan_id}).`);
    } catch (err) {
      toast.error(`Could not queue re-scan for ${s.endpoint}: ${rescanError(err)}`);
    } finally {
      setBusy((b) => ({ ...b, [s.endpoint]: false }));
    }
  };

  if (loading && !enterpriseData) return <Loading />;

  const C = { ok: 'var(--zd-success)', plain: 'var(--zd-warning)', none: 'var(--zd-outline)' };

  return (
    <div className="z-dash zl">
      <PageHeader
        subtitle={<>What was scanned and what still needs checking · Results as of <span className="zd-mono">{lastScanLabel(enterpriseData, scans)}</span></>}
      >
        <button type="button" className="zd-btn-secondary" onClick={() => onNavigate?.('scan_history')}>Scan history</button>
        <button type="button" className="zd-btn-primary" onClick={() => onNavigate?.('scan_jobs')}>Run scan</button>
      </PageHeader>

      <section className="zd-kpi-grid zd-kpi-grid-5" aria-label="Summary">
        <StatTile label="Hosts scanned" value={hostsScanned} unit={`/ ${hostsTotal} hosts`} of={hostsTotal} foot={`${hostsTotal - hostsScanned} not scanned yet`} />
        <StatTile label="Open ports" value={cov.all} foot={`On scanned hosts; each host:port once`} />
        <StatTile label="Encryption verified" value={cov.verified} unit={`/ ${cov.eligible} ports`} of={cov.eligible} tone="success" foot="TLS / SSH read, of ports that use or should use it" />
        <StatTile label="Plain HTTP" value={cov.plain} unit={`/ ${cov.all} open ports`} of={cov.all} tone={cov.plain ? 'warning' : undefined} foot="Answered without encryption" onClick={() => pickList('plain')} />
        <StatTile label="Could not check" value={cov.unchecked} unit={`/ ${cov.eligible} ports`} of={cov.eligible} tone={cov.unchecked ? 'error' : undefined} foot="Reason listed below" onClick={() => pickList('unchecked')} />
      </section>

      <section className="zd-split-12">
        <article className="zd-card-lg zd-col-6 zd-card-compact">
          <header className="zd-card-head">
            <div>
              <h2 className="zd-h2">Encryption coverage {cov.pct == null ? '—' : `${cov.pct}%`}</h2>
              <p className="zd-panel-hint">
                {cov.eligible === 0
                  ? 'No ports that use or should use encryption yet.'
                  : `${cov.verified} of ${cov.eligible} ports that use or should use encryption were verified. The ${cov.plain} plain HTTP ports are not part of this figure.`}
              </p>
            </div>
          </header>
          <SegmentBar
            label="Encryption coverage"
            total={cov.eligible}
            segments={[
              { label: 'Verified', n: cov.verified, color: C.ok },
              { label: 'Could not check', n: cov.unchecked, color: C.none },
            ]}
          />
        </article>

        <article className="zd-card-lg zd-col-6 zd-card-compact">
          <header className="zd-card-head">
            <div>
              <h2 className="zd-h2">All {cov.all} open ports</h2>
              <p className="zd-panel-hint">How every open port answered. Adds up to {cov.all}.</p>
            </div>
          </header>
          <SegmentBar
            label="All open ports"
            total={cov.all}
            segments={[
              { label: 'Verified', n: cov.verified, color: C.ok },
              { label: 'Plain HTTP', n: cov.plain, color: C.plain },
              { label: 'Could not check', n: cov.unchecked, color: C.none },
            ]}
          />
        </article>
      </section>

      <div id="zd-coverage-gaps">
      <Panel
        title="Ports that need attention"
        hint="Grouped by reason. Re-scan asks for confirmation and queues one new scan; choosing a list or reason never starts a scan."
        right={
          <Segmented
            value={gapFilter}
            onChange={pickList}
            options={[
              ['unchecked', `Could not check ${unchecked.length}`],
              ['plain', `Plain HTTP ${plain.length}`],
            ]}
          />
        }
      >
        {groups.length > 0 && (
          <div className="zd-reason-row" role="group" aria-label="Filter by reason">
            <button type="button" className={`zd-reason ${reasonFilter ? '' : 'is-active'}`} aria-pressed={!reasonFilter} onClick={() => setReasonFilter(null)}>
              All reasons <b>{listAll.length}</b>
            </button>
            {groups.map((g) => (
              <button key={g.reason} type="button" className={`zd-reason ${reasonFilter === g.reason ? 'is-active' : ''}`} aria-pressed={reasonFilter === g.reason} onClick={() => setReasonFilter(g.reason)}>
                {g.reason} <b>{g.count}</b>
              </button>
            ))}
          </div>
        )}
        <div className="zd-table-scroll" tabIndex={0} role="region" aria-label="Ports that need attention">
          <table className="zd-table zd-gap-table">
            <thead>
              <tr>
                <th scope="col">Endpoint</th>
                <th scope="col">Application</th>
                <th scope="col">Service</th>
                <th scope="col">Reason</th>
                <th scope="col">Last seen</th>
                <th scope="col" style={{ textAlign: 'right' }}>Follow-up</th>
              </tr>
            </thead>
            <tbody>
              {gaps.length === 0 ? (
                <tr><td colSpan={6} className="zd-empty">{listAll.length ? 'Nothing for this reason.' : gapFilter === 'plain' ? 'No plain HTTP ports.' : 'Every port that should be encrypted was checked.'}</td></tr>
              ) : (
                gaps.map((s) => (
                  <tr key={s.id || s.endpoint}>
                    <td className="zd-mono zd-strong">{s.endpoint}</td>
                    <td>{s.application_name || '—'}</td>
                    <td className="zd-mono">{s.detected_protocol || '—'}</td>
                    <td>
                      {uncheckedReason(s)}
                      {s.limitations && <p className="zd-cell-sub">{s.limitations}</p>}
                    </td>
                    <td className="zd-mono">
                      {shortDate(s.last_observed)}
                      {s.scan_id && <p className="zd-cell-sub">{s.scan_id}</p>}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      {queued[s.endpoint] ? (
                        <span className="zd-cell-sub" role="status">Queued as {queued[s.endpoint]}</span>
                      ) : confirming === s.endpoint ? (
                        <span className="zd-confirm" role="group" aria-label={`Confirm re-scan of ${s.endpoint}`}>
                          <span className="zd-cell-sub">Queue a new scan of {s.endpoint}?</span>
                          <button type="button" className="zd-link-btn" onClick={() => rescan(s)}>Queue scan</button>
                          <button type="button" className="zd-link-btn zd-link-muted" onClick={() => setConfirming(null)}>Cancel</button>
                        </span>
                      ) : (
                        <button type="button" className="zd-link-btn" disabled={busy[s.endpoint]} onClick={() => setConfirming(s.endpoint)}>
                          {busy[s.endpoint] ? 'Queuing…' : 'Re-scan…'}
                        </button>
                      )}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Panel>
      </div>

      <Panel title="By application" hint="Coverage per application = verified / (verified + could not check), counted on that application's own ports.">
        <div className="zd-table-scroll" tabIndex={0} role="region" aria-label="Coverage by application">
          <table className="zd-table">
            <thead>
              <tr>
                <th scope="col">Application</th>
                <th scope="col" className="zd-center">Hosts scanned</th>
                <th scope="col" className="zd-center">Verified</th>
                <th scope="col" className="zd-center">Plain HTTP</th>
                <th scope="col" className="zd-center">Could not check</th>
                <th scope="col" style={{ width: 220 }}>Coverage</th>
              </tr>
            </thead>
            <tbody>
              {byApp.length === 0 ? (
                <tr><td colSpan={6} className="zd-empty">No hosts yet.</td></tr>
              ) : (
                byApp.map((r) => {
                  const p = pct(r.checked, r.checked + r.unchecked);
                  const none = r.checked + r.unchecked === 0;
                  return (
                    <tr key={r.app}>
                      <td className="zd-strong">{r.app}</td>
                      <td className="zd-center zd-tabular">{r.scanned}/{r.hosts}</td>
                      <td className="zd-center zd-tabular">{r.checked}</td>
                      <td className="zd-center zd-tabular">{r.plain}</td>
                      <td className="zd-center zd-tabular">{r.unchecked}</td>
                      <td>
                        {none ? (
                          <span className="zd-cell-sub">No ports that use encryption</span>
                        ) : (
                          <div className="zd-meter-row">
                            <Meter value={p} tone={p >= 80 ? 'success' : p >= 50 ? 'warning' : 'error'} />
                            <span className="zd-tabular">{p}% <span className="zd-cell-sub">({r.checked}/{r.checked + r.unchecked})</span></span>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel
        title="Hosts"
        right={
          <input
            type="search"
            className="zd-search"
            placeholder="Search host, application…"
            aria-label="Search hosts"
            value={hostQuery}
            onChange={(e) => setHostQuery(e.target.value)}
          />
        }
      >
        <div className="zd-table-scroll" tabIndex={0} role="region" aria-label="Hosts">
          <table className="zd-table">
            <thead>
              <tr>
                <th scope="col">Host</th>
                <th scope="col">Application</th>
                <th scope="col">Environment</th>
                <th scope="col">Open ports</th>
                <th scope="col">Last scanned</th>
              </tr>
            </thead>
            <tbody>
              {hostRows.length === 0 ? (
                <tr><td colSpan={5} className="zd-empty">No hosts match.</td></tr>
              ) : (
                hostRows.map((a) => {
                  const svcs = (servicesByAsset.get(a.id) || []).filter((s) => s.port !== 0);
                  return (
                    <tr key={a.id}>
                      <td className="zd-mono zd-strong">{a.host}</td>
                      <td>{a.application || '—'}</td>
                      <td>{a.environment || '—'}</td>
                      <td>
                        {svcs.length === 0 ? (
                          <span className="zd-cell-sub">{a.last_scan_error ? `Scan failed: ${a.last_scan_error}` : a.is_assessed ? 'No open ports' : 'Not scanned'}</span>
                        ) : (
                          <div className="zd-tag-wrap">
                            {svcs.map((s) => (
                              <Tag key={s.port} tone={BUCKET_TONE[STATUS_BUCKET(s)]} title={`${s.detected_protocol} · ${STATUS_BUCKET(s) === 'checked' ? (s.tls_ssh_versions || []).join(', ') || 'Encrypted' : uncheckedReason(s)}`}>
                                {s.port}
                              </Tag>
                            ))}
                          </div>
                        )}
                      </td>
                      <td className="zd-mono">{shortDate(a.last_assessed)}</td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
        <div className="zd-table-foot zd-legend" style={{ justifyContent: 'flex-start' }}>
          <span><i style={{ background: 'var(--zd-success)' }} />Encrypted</span>
          <span><i style={{ background: 'var(--zd-warning)' }} />Plain HTTP</span>
          <span><i style={{ background: 'var(--zd-outline)' }} />Not checked</span>
        </div>
      </Panel>
    </div>
  );
}
