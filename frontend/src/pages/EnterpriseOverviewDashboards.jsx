import React, { useMemo, useState } from 'react';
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
  hasPqc,
  isPqcGroup,
  isSsh,
  isTls,
  keyExchangeGroups,
  lastScanLabel,
  pct,
  shortDate,
  uncheckedReason,
  uniqueEndpoints,
} from './dashboardShared.jsx';
import ScanPicker from '../components/ScanPicker.jsx';
import { useScanScope } from '../utils/useScanScope.js';
import '../stitch-dashboards.css';

const cn = (subject) => {
  const m = String(subject || '').match(/CN=([^/,]+)/);
  return m ? m[1] : subject || '—';
};

/* ========================================================================== */
/* Quantum Readiness                                                          */
/* ========================================================================== */

// Plain names for the backend's readiness dimensions.
const DIMENSION_NAMES = {
  discovery_coverage: 'Scan coverage',
  exposure: 'Quantum-vulnerable algorithms',
  pqc_capability_negotiation: 'PQC support',
  hybrid_implementation: 'Hybrid key exchange in use',
  crypto_agility: 'TLS 1.3 adoption',
  vendor_readiness: 'Vendor / software readiness',
  hndl_risk: 'Long-term data protection',
  migration_execution: 'Remediation progress',
  governance_compliance: 'Policy compliance',
};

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

function appStatus(app, pqcServices) {
  const st = String(app.readiness_state || '');
  if ((app.crypto_services_total ?? 0) === 0 || st.startsWith('Unknown')) return ['neutral', 'No encrypted services'];
  if (st === 'Verified Hybrid/PQC') return ['good', 'Ready'];
  if (pqcServices > 0 || st.includes('Transitioning')) return ['warn', 'Partly ready'];
  return ['bad', 'Not ready'];
}

export function QuantumReadinessDashboardView({ enterpriseData: allData, scans = [], loading, onNavigate, inspectScan }) {
  const scope = useScanScope(allData, scans);
  const enterpriseData = scope.data;
  const [svcFilter, setSvcFilter] = useState('all');

  const k = enterpriseData?.kpis || {};
  const readiness = enterpriseData?.readiness || {};
  const dims = Array.isArray(readiness.dimensions) ? readiness.dimensions : [];
  const allApps = Array.isArray(readiness.application_comparison) ? readiness.application_comparison : [];
  const scoped = Boolean(enterpriseData?.scoped_scan);
  const services = useMemo(() => uniqueEndpoints(enterpriseData?.services), [enterpriseData]);
  const certs = Array.isArray(enterpriseData?.certificates?.items) ? enterpriseData.certificates.items : [];

  const certByEndpoint = useMemo(() => {
    const m = new Map();
    for (const c of certs) {
      if (c.chain_role && c.chain_role !== 'leaf') continue;
      for (const ep of c.associated_endpoints || []) if (!m.has(ep)) m.set(ep, c);
    }
    return m;
  }, [certs]);

  const rows = useMemo(
    () =>
      services
        .filter((s) => isTls(s) || isSsh(s))
        .map((s) => {
          const groups = keyExchangeGroups(s);
          const tls13 = (s.tls_ssh_versions || []).includes('TLS 1.3');
          let status = 'bad';
          if (hasPqc(s)) status = 'good';
          else if (s.pqc_status === 'unknown') status = 'unknown';
          return { svc: s, groups, tls13, cert: certByEndpoint.get(s.endpoint), status };
        })
        .sort((a, b) => ({ good: 0, bad: 1, unknown: 2 }[a.status] - { good: 0, bad: 1, unknown: 2 }[b.status])),
    [services, certByEndpoint]
  );

  // With a scan selected, list only the applications it found and count their services from it.
  const apps = useMemo(() => {
    if (!scoped) return allApps;
    const byName = new Map(allApps.map((a) => [a.application, a]));
    const names = [...new Set(rows.map((r) => r.svc.application_name || 'Unassigned'))].sort();
    return names.map((n) => {
      const verified = rows.filter((r) => (r.svc.application_name || 'Unassigned') === n).length;
      return { ...(byName.get(n) || { application: n }), application: n, crypto_services_total: verified, crypto_services_verified: verified };
    });
  }, [scoped, allApps, rows]);

  const tlsCount = rows.filter((r) => isTls(r.svc)).length;
  const pqcCount = rows.filter((r) => r.status === 'good').length;
  const tls13Count = rows.filter((r) => r.tls13).length;
  const unknownCount = rows.filter((r) => r.status === 'unknown').length;
  const hndl = k.hndl_exposed_assets?.value ?? 0;

  const score = scoped || readiness.overall_suppressed ? null : readiness.overall_score;

  const visible = svcFilter === 'all' ? rows : rows.filter((r) => r.status === svcFilter);

  const leafCerts = certs.filter((c) => !c.chain_role || c.chain_role === 'leaf');

  if (loading && !allData) return <Loading />;

  return (
    <div className="z-dash">
      <PageHeader
        title="Quantum Readiness"
        subtitle={<>Can your encrypted services resist future quantum attacks? · Last scan <span className="zd-mono">{lastScanLabel(enterpriseData, scans)}</span></>}
      >
        <button type="button" className="zd-btn-secondary" onClick={() => onNavigate?.('pqc_discovery')}>PQC details</button>
        <button type="button" className="zd-btn-primary" onClick={() => onNavigate?.('migration_roadmap')}>Migration roadmap</button>
      </PageHeader>

      <ScanPicker groups={scope.groups} value={scope.scanId} onChange={scope.setScanId} unit="host" inspectScan={inspectScan} />

      <section className="zd-kpi-grid" aria-label="Summary">
        <StatTile
          label="Readiness score"
          value={score ?? '—'}
          unit={score != null ? '/ 100' : undefined}
          tone={scoreToneOf(score) === 'muted' ? undefined : scoreToneOf(score)}
          foot={scoped ? 'Calculated for All Scans only' : score != null ? 'Average of the areas below' : 'Not enough scan data yet'}
        />
        <StatTile
          label="Quantum-safe key exchange"
          value={pqcCount}
          unit={`/ ${rows.length}`}
          tone={pqcCount === 0 ? 'error' : pqcCount < rows.length ? 'warning' : 'success'}
          foot="Services offering post-quantum key exchange"
          onClick={() => setSvcFilter('good')}
        />
        <StatTile
          label="TLS 1.3 support"
          value={tls13Count}
          unit={`/ ${tlsCount}`}
          tone={tls13Count < tlsCount ? 'warning' : 'success'}
          foot="Required before PQC can be used"
          onClick={() => onNavigate?.('executive_dashboard')}
        />
        <StatTile
          label="Long-term data at risk"
          value={hndl}
          unit={hndl === 1 ? 'host' : 'hosts'}
          tone={hndl > 0 ? 'error' : undefined}
          foot="Data that must stay secret beyond the quantum horizon"
          onClick={() => onNavigate?.('hndl_assessment')}
        />
      </section>

      <Panel
        title="Encrypted services"
        hint="Classical key exchange (x25519, secp256r1, RSA) can be broken by a quantum computer. ML-KEM groups, alone or in a hybrid, are quantum-safe."
        right={
          <Segmented
            value={svcFilter}
            onChange={setSvcFilter}
            options={[
              ['all', `All ${rows.length}`],
              ['good', `Quantum-safe ${pqcCount}`],
              ['bad', `Vulnerable ${rows.filter((r) => r.status === 'bad').length}`],
              ['unknown', `Not reported ${unknownCount}`],
            ]}
          />
        }
      >
        <div className="zd-table-scroll">
          <table className="zd-table">
            <thead>
              <tr>
                <th scope="col">Endpoint</th>
                <th scope="col" className="zd-center">TLS 1.3</th>
                <th scope="col">Key exchange offered</th>
                <th scope="col">Certificate key</th>
                <th scope="col">Status</th>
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
                      {r.status === 'good' && <span className="zd-pill zd-pill-success">Quantum-safe</span>}
                      {r.status === 'bad' && <span className="zd-pill zd-pill-error">Vulnerable</span>}
                      {r.status === 'unknown' && <span className="zd-pill zd-pill-neutral">Not reported</span>}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Panel>

      <section className="zd-split-12">
        <article className="zd-card-lg zd-col-7">
          <header className="zd-card-head">
            <h2 className="zd-h2">By application</h2>
          </header>
          <div className="zd-table-scroll">
            <table className="zd-table zd-table-flat">
              <thead>
                <tr>
                  <th scope="col">Application</th>
                  <th scope="col">Criticality</th>
                  <th scope="col" className="zd-center">Encrypted services</th>
                  <th scope="col" className="zd-center">Quantum-safe</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                {apps.length === 0 ? (
                  <tr><td colSpan={5} className="zd-empty">No applications yet.</td></tr>
                ) : (
                  apps.map((a) => {
                    const appPqc = rows.filter((r) => r.svc.application_name === a.application && r.status === 'good').length;
                    const [tone, label] = appStatus(a, appPqc);
                    return (
                      <tr key={a.application}>
                        <td className="zd-strong">{a.application}</td>
                        <td>{a.criticality && a.criticality !== 'Unknown' ? a.criticality : '—'}</td>
                        <td className="zd-center zd-tabular">{a.crypto_services_verified ?? 0}</td>
                        <td className="zd-center zd-tabular">{appPqc}</td>
                        <td><Tag tone={tone}>{label}</Tag></td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </article>

        <article className="zd-card-lg zd-col-5">
          <header className="zd-card-head">
            <h2 className="zd-h2">Score by area</h2>
          </header>
          {scoped ? (
            <p className="zd-empty-text">The readiness score covers all scans. Select All Scans to see it by area.</p>
          ) : dims.length === 0 ? (
            <p className="zd-empty-text">Run a scan to calculate the score.</p>
          ) : (
            <ul className="zd-dim-list">
              {dims.map((d) => {
                const s = d.suppressed ? null : d.score;
                const tone = scoreToneOf(s);
                return (
                  <li key={d.id}>
                    <button type="button" className="zd-dim" onClick={() => onNavigate?.(DIMENSION_LINKS[d.id] || 'quantum_readiness')} title={d.suppressed ? d.suppression_reason : d.summary}>
                      <span className="zd-dim-name">{DIMENSION_NAMES[d.id] || d.title}</span>
                      <span className={`zd-dim-score zd-tone-${tone}`}>{s ?? 'No data'}</span>
                      <Meter value={s ?? 0} tone={tone} />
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
        hint="RSA and ECC certificate keys are not quantum-safe; ML-DSA and SLH-DSA keys are. RSA below 2048 bits is already weak today."
      >
        <div className="zd-table-scroll">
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

const STATUS_BUCKET = (s) => {
  if (s.crypto_status === 'confirmed_tls' || s.crypto_status === 'confirmed_ssh') return 'checked';
  if (s.crypto_status === 'identified_service' || s.crypto_status === 'confirmed_plaintext') return 'plain';
  return 'unchecked';
};

const BUCKET_TONE = { checked: 'good', plain: 'warn', unchecked: 'neutral' };

export function AssessmentCoverageDashboardView({ enterpriseData: allData, scans = [], loading, onNavigate, inspectScan }) {
  const scope = useScanScope(allData, scans);
  const enterpriseData = scope.data;
  const [hostQuery, setHostQuery] = useState('');
  const [gapFilter, setGapFilter] = useState('unchecked');
  const [busy, setBusy] = useState({});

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
  const endpoints = useMemo(() => uniqueEndpoints(services), [services]);
  const checked = endpoints.filter((s) => STATUS_BUCKET(s) === 'checked');
  const plain = endpoints.filter((s) => STATUS_BUCKET(s) === 'plain');
  const unchecked = endpoints.filter((s) => STATUS_BUCKET(s) === 'unchecked' && s.port !== 0);

  const hostsTotal = k.discovered_assets?.value ?? assets.length;
  const hostsScanned = k.assessed_assets?.value ?? assets.filter((a) => a.is_assessed).length;
  const coverageDenom = checked.length + unchecked.length;
  const coveragePct = pct(checked.length, coverageDenom);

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

  const gaps = gapFilter === 'plain' ? plain : unchecked;

  const rescan = async (s) => {
    setBusy((b) => ({ ...b, [s.endpoint]: true }));
    try {
      const res = await apiFetch('/api/enterprise/reassess', {
        method: 'POST',
        body: JSON.stringify({ host: s.address, port: s.port, application: s.application_name }),
      });
      toast.success(`Re-scan queued for ${s.endpoint} (job ${res.scan_id}).`);
    } catch (err) {
      toast.error(`Could not queue re-scan for ${s.endpoint}: ${err.message}`);
    } finally {
      setBusy((b) => ({ ...b, [s.endpoint]: false }));
    }
  };

  if (loading && !allData) return <Loading />;

  const bar = (n) => `${services.length ? (n / services.length) * 100 : 0}%`;

  return (
    <div className="z-dash">
      <PageHeader
        title="Assessment Coverage"
        subtitle={<>What was scanned and what still needs checking · Last scan <span className="zd-mono">{lastScanLabel(enterpriseData, scans)}</span></>}
      >
        <button type="button" className="zd-btn-secondary" onClick={() => onNavigate?.('scan_history')}>Scan history</button>
        <button type="button" className="zd-btn-primary" onClick={() => onNavigate?.('scan_jobs')}>Run scan</button>
      </PageHeader>

      <ScanPicker groups={scope.groups} value={scope.scanId} onChange={scope.setScanId} unit="host" inspectScan={inspectScan} />

      <section className="zd-kpi-grid zd-kpi-grid-5" aria-label="Summary">
        <StatTile label="Hosts scanned" value={hostsScanned} unit={`/ ${hostsTotal}`} foot={`${hostsTotal - hostsScanned} not scanned yet`} />
        <StatTile label="Open ports" value={endpoints.filter((s) => s.port !== 0).length} foot="Found on scanned hosts" />
        <StatTile label="Encryption checked" value={checked.length} tone="success" foot="TLS / SSH verified" />
        <StatTile label="Plain HTTP" value={plain.length} tone={plain.length ? 'warning' : undefined} foot="No encryption on port" onClick={() => setGapFilter('plain')} />
        <StatTile label="Could not check" value={unchecked.length} tone={unchecked.length ? 'error' : undefined} foot="Needs follow-up" onClick={() => setGapFilter('unchecked')} />
      </section>

      <article className="zd-card-lg">
        <header className="zd-card-head">
          <div>
            <h2 className="zd-h2">Encryption coverage {coveragePct}%</h2>
            <p className="zd-panel-hint">
              {checked.length} of {coverageDenom} ports that should be encrypted were checked. Plain HTTP ports are listed separately.
            </p>
          </div>
        </header>
        <div className="zd-stack-bar">
          {checked.length > 0 && <div style={{ width: bar(checked.length), background: 'var(--zd-success)' }} title={`Checked: ${checked.length}`} />}
          {plain.length > 0 && <div style={{ width: bar(plain.length), background: 'var(--zd-warning)' }} title={`Plain HTTP: ${plain.length}`} />}
          {unchecked.length > 0 && <div style={{ width: bar(unchecked.length), background: 'var(--zd-outline)' }} title={`Could not check: ${unchecked.length}`} />}
        </div>
        <div className="zd-legend">
          <span><i style={{ background: 'var(--zd-success)' }} />Checked ({checked.length})</span>
          <span><i style={{ background: 'var(--zd-warning)' }} />Plain HTTP ({plain.length})</span>
          <span><i style={{ background: 'var(--zd-outline)' }} />Could not check ({unchecked.length})</span>
        </div>
      </article>

      <Panel
        title="Ports that need attention"
        right={
          <Segmented
            value={gapFilter}
            onChange={setGapFilter}
            options={[
              ['unchecked', `Could not check ${unchecked.length}`],
              ['plain', `Plain HTTP ${plain.length}`],
            ]}
          />
        }
      >
        <div className="zd-table-scroll">
          <table className="zd-table">
            <thead>
              <tr>
                <th scope="col">Endpoint</th>
                <th scope="col">Application</th>
                <th scope="col">Service</th>
                <th scope="col">Reason</th>
                <th scope="col" style={{ textAlign: 'right' }}>Action</th>
              </tr>
            </thead>
            <tbody>
              {gaps.length === 0 ? (
                <tr><td colSpan={5} className="zd-empty">Nothing here.</td></tr>
              ) : (
                gaps.map((s) => (
                  <tr key={s.id || s.endpoint}>
                    <td className="zd-mono zd-strong">{s.endpoint}</td>
                    <td>{s.application_name || '—'}</td>
                    <td className="zd-mono">{s.detected_protocol || '—'}</td>
                    <td title={s.limitations || ''}>{uncheckedReason(s)}</td>
                    <td style={{ textAlign: 'right' }}>
                      <button type="button" className="zd-link-btn" disabled={busy[s.endpoint]} onClick={() => rescan(s)}>
                        {busy[s.endpoint] ? 'Queuing…' : 'Re-scan'}
                      </button>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </Panel>

      <Panel title="By application">
        <div className="zd-table-scroll">
          <table className="zd-table">
            <thead>
              <tr>
                <th scope="col">Application</th>
                <th scope="col" className="zd-center">Hosts scanned</th>
                <th scope="col" className="zd-center">Checked</th>
                <th scope="col" className="zd-center">Plain HTTP</th>
                <th scope="col" className="zd-center">Could not check</th>
                <th scope="col" style={{ width: 200 }}>Coverage</th>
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
                          <span className="zd-cell-sub">No encrypted ports</span>
                        ) : (
                          <div className="zd-meter-row">
                            <Meter value={p} tone={p >= 80 ? 'success' : p >= 50 ? 'warning' : 'error'} />
                            <span className="zd-tabular">{p}%</span>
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
            value={hostQuery}
            onChange={(e) => setHostQuery(e.target.value)}
          />
        }
      >
        <div className="zd-table-scroll">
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
