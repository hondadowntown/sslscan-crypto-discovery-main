import React, { useMemo, useState } from 'react';
import { apiDownload } from '../api.js';
import {
  Loading,
  PageHeader,
  Panel,
  ProtocolCell,
  RESULT_ORDER,
  ResultPill,
  Segmented,
  StatTile,
  TLS_PROTOCOLS,
  Tag,
  checkSsh,
  uniqueEndpoints,
  checkTls,
  hasPqc,
  isOnline,
  isSsh,
  isTls,
  lastScanLabel,
} from './dashboardShared.jsx';
import ScanPicker from '../components/ScanPicker.jsx';
import { useScanScope } from '../utils/useScanScope.js';
import '../stitch-dashboards.css';

const ROW_LIMIT = 10;

function buildFindings({ tlsRows, sshRows, plainHttp, unchecked, certs, k }) {
  const list = [];
  const oldProto = tlsRows.filter((r) => r.weak.length > 0);
  if (oldProto.length) {
    list.push({
      tone: 'bad',
      text: `${oldProto.length} of ${tlsRows.length} TLS services still allow old protocols (SSL / TLS 1.0 / TLS 1.1).`,
      action: ['Show', 'protocols'],
    });
  }
  const weakCipher = tlsRows.filter((r) => r.ciphers.length > 0);
  if (weakCipher.length) {
    const names = [...new Set(weakCipher.flatMap((r) => r.ciphers))].join(', ');
    list.push({
      tone: 'bad',
      text: `${weakCipher.length} TLS services accept weak ciphers (${names}).`,
      action: ['Show', 'protocols'],
    });
  }
  const weakKeys = certs.filter((c) => /RSA/i.test(c.pk_algorithm) && c.pk_bits && c.pk_bits < 2048);
  if (weakKeys.length) {
    list.push({
      tone: 'bad',
      text: `${weakKeys.length} certificates use RSA keys shorter than 2048 bits.`,
      action: ['Certificates', 'certificate_inventory'],
    });
  }
  const expired = k.expired_certificates?.value ?? 0;
  const expiring = k.expiring_certificates?.value ?? 0;
  if (expired || expiring) {
    list.push({
      tone: expired ? 'bad' : 'warn',
      text: `${expired} expired and ${expiring} expiring certificates (30 days).`,
      action: ['Certificates', 'certificate_inventory'],
    });
  }
  const noTls13 = tlsRows.filter((r) => !r.enabled.has('TLS 1.3'));
  if (noTls13.length) {
    list.push({
      tone: 'warn',
      text: `${noTls13.length} of ${tlsRows.length} TLS services do not support TLS 1.3.`,
      action: ['Show', 'protocols'],
    });
  }
  if (plainHttp.length) {
    list.push({
      tone: 'warn',
      text: `${plainHttp.length} ports serve plain HTTP without encryption.`,
      action: ['Details', 'assessment_coverage'],
    });
  }
  if (unchecked.length) {
    list.push({
      tone: 'neutral',
      text: `${unchecked.length} open ports could not be checked.`,
      action: ['Details', 'assessment_coverage'],
    });
  }
  const pqc = tlsRows.filter((r) => hasPqc(r.svc)).length + sshRows.filter((r) => hasPqc(r.svc)).length;
  list.push({
    tone: pqc > 0 ? 'good' : 'warn',
    text: `${pqc} of ${tlsRows.length + sshRows.length} encrypted services offer quantum-safe (post-quantum) key exchange.`,
    action: ['Quantum', 'quantum_readiness'],
  });
  return list;
}

export default function ExecutiveDashboardNewView({
  enterpriseData: allData,
  workers = [],
  scans = [],
  loading = false,
  onNavigate,
  inspectScan,
}) {
  const scope = useScanScope(allData, scans);
  const enterpriseData = scope.data;
  const [filter, setFilter] = useState('all');
  const [showAll, setShowAll] = useState(false);

  const k = enterpriseData?.kpis || {};
  const assets = Array.isArray(enterpriseData?.assets) ? enterpriseData.assets : [];
  const services = useMemo(() => uniqueEndpoints(enterpriseData?.services), [enterpriseData]);
  const certs = Array.isArray(enterpriseData?.certificates?.items) ? enterpriseData.certificates.items : [];

  const onlineWorkers = (workers || []).filter(isOnline).length;
  const hostsTotal = k.discovered_assets?.value ?? assets.length;
  const hostsScanned = k.assessed_assets?.value ?? assets.filter((a) => a.is_assessed).length;

  const tlsRows = useMemo(
    () =>
      services
        .filter(isTls)
        .map((s) => ({ svc: s, ...checkTls(s) }))
        .sort((a, b) => RESULT_ORDER[a.result] - RESULT_ORDER[b.result] || a.svc.endpoint.localeCompare(b.svc.endpoint)),
    [services]
  );
  const sshRows = useMemo(
    () => services.filter(isSsh).map((s) => ({ svc: s, ...checkSsh(s) })),
    [services]
  );
  const plainHttp = services.filter((s) => ['identified_service', 'confirmed_plaintext'].includes(s.crypto_status));
  const unchecked = services.filter((s) =>
    ['failed_handshake', 'unsupported_protocol', 'open_port_only', 'not_assessed'].includes(s.crypto_status)
  );

  const protocolCounts = TLS_PROTOCOLS.map((p) => ({ ...p, count: tlsRows.filter((r) => r.enabled.has(p.label)).length }));
  const counts = {
    fail: tlsRows.filter((r) => r.result === 'fail').length + sshRows.filter((r) => r.result === 'fail').length,
    warn: tlsRows.filter((r) => r.result === 'warn').length + sshRows.filter((r) => r.result === 'warn').length,
    pass: tlsRows.filter((r) => r.result === 'pass').length + sshRows.filter((r) => r.result === 'pass').length,
  };

  const findings = buildFindings({ tlsRows, sshRows, plainHttp, unchecked, certs, k });

  const visibleTls = filter === 'all' ? tlsRows : tlsRows.filter((r) => r.result === filter);
  const shownTls = showAll ? visibleTls : visibleTls.slice(0, ROW_LIMIT);

  const goToProtocols = () => {
    setFilter('fail');
    document.getElementById('zd-protocols')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  const handleDownload = () => {
    apiDownload(
      '/api/enterprise/reports/generate?type=executive_readiness&format=pdf',
      'zeno-summary-report.pdf'
    ).catch(() => onNavigate?.('reports_exports'));
  };

  if (loading && !allData) return <Loading />;

  return (
    <div className="z-dash">
      <PageHeader
        title="Executive Dashboard"
        subtitle={
          <>
            Last scan <span className="zd-mono">{lastScanLabel(enterpriseData, scans)}</span>
            <span className="zd-dot-sep" />
            <span className={`zd-status-dot ${onlineWorkers > 0 ? 'is-on' : 'is-off'}`} />
            {onlineWorkers}/{workers.length} scanner{workers.length === 1 ? '' : 's'} online
          </>
        }
      >
        <button type="button" className="zd-btn-secondary" onClick={handleDownload}>Download report</button>
        <button type="button" className="zd-btn-primary" onClick={() => onNavigate?.('scan_jobs')}>Run scan</button>
      </PageHeader>

      <ScanPicker groups={scope.groups} value={scope.scanId} onChange={scope.setScanId} unit="host" inspectScan={inspectScan} />

      <section className="zd-kpi-grid" aria-label="Summary">
        <StatTile
          label="Hosts scanned"
          value={hostsScanned}
          unit={`/ ${hostsTotal}`}
          foot={`${services.length} open ports found`}
          onClick={() => onNavigate?.('assessment_coverage')}
        />
        <StatTile
          label="Encrypted services"
          value={tlsRows.length + sshRows.length}
          foot={`${tlsRows.length} TLS · ${sshRows.length} SSH · ${plainHttp.length} plain HTTP`}
          onClick={() => onNavigate?.('assessment_coverage')}
        />
        <StatTile
          label="Insecure services"
          value={counts.fail}
          unit={`/ ${tlsRows.length + sshRows.length}`}
          tone={counts.fail > 0 ? 'error' : 'success'}
          foot={counts.fail > 0 ? 'Old protocols, weak ciphers or small DH keys' : 'All services securely configured'}
          onClick={goToProtocols}
        />
        <StatTile
          label="Quantum-safe services"
          value={tlsRows.filter((r) => hasPqc(r.svc)).length + sshRows.filter((r) => hasPqc(r.svc)).length}
          unit={`/ ${tlsRows.length + sshRows.length}`}
          foot="Offer hybrid ML-KEM key exchange"
          onClick={() => onNavigate?.('quantum_readiness')}
        />
      </section>

      <section className="zd-split-12">
        <article className="zd-card-lg zd-col-7">
          <header className="zd-card-head">
            <h2 className="zd-h2">Key findings</h2>
          </header>
          {tlsRows.length + sshRows.length + services.length === 0 ? (
            <p className="zd-empty-text">No scan results yet. Connect a scanner and run your first scan.</p>
          ) : (
            <ul className="zd-findings">
              {findings.map((f) => (
                <li key={f.text} className="zd-finding">
                  <span className={`zd-sev zd-sev-${f.tone}`} aria-hidden="true" />
                  <span className="zd-finding-text">{f.text}</span>
                  <button
                    type="button"
                    className="zd-link-btn"
                    onClick={() => (f.action[1] === 'protocols' ? goToProtocols() : onNavigate?.(f.action[1]))}
                  >
                    {f.action[0]} →
                  </button>
                </li>
              ))}
            </ul>
          )}
        </article>

        <article className="zd-card-lg zd-col-5">
          <header className="zd-card-head">
            <h2 className="zd-h2">Protocols in use</h2>
            <span className="zd-panel-hint">{tlsRows.length} TLS services</span>
          </header>
          <div className="zd-bars">
            {protocolCounts.map((p) => {
              const tone = p.deprecated ? (p.count > 0 ? 'error' : 'muted') : 'success';
              return (
                <div key={p.label} className="zd-bar-row">
                  <span className="zd-bar-label">{p.label}</span>
                  <div className="zd-meter">
                    <div
                      className={`zd-meter-fill zd-meter-${tone}`}
                      style={{ width: `${tlsRows.length ? (p.count / tlsRows.length) * 100 : 0}%` }}
                    />
                  </div>
                  <span className={`zd-bar-val ${p.deprecated && p.count > 0 ? 'zd-tone-error' : ''}`}>{p.count}</span>
                </div>
              );
            })}
          </div>
          <p className="zd-panel-hint">Red = outdated protocol that should be disabled.</p>
        </article>
      </section>

      <div id="zd-protocols">
        <Panel
          title="TLS security check"
          hint="Per service: SSL 2.0 – TLS 1.1 should be Off, TLS 1.3 should be On, no weak ciphers."
          right={
            <Segmented
              value={filter}
              onChange={(v) => { setFilter(v); setShowAll(false); }}
              options={[
                ['all', `All ${tlsRows.length}`],
                ['fail', `Insecure ${tlsRows.filter((r) => r.result === 'fail').length}`],
                ['warn', `Needs update ${counts.warn}`],
                ['pass', `Secure ${tlsRows.filter((r) => r.result === 'pass').length}`],
              ]}
            />
          }
          footer={
            visibleTls.length > ROW_LIMIT && (
              <button type="button" className="zd-link-btn" onClick={() => setShowAll((v) => !v)}>
                {showAll ? 'Show less' : `Show all ${visibleTls.length}`}
              </button>
            )
          }
        >
          <div className="zd-table-scroll">
            <table className="zd-table">
              <thead>
                <tr>
                  <th scope="col">Endpoint</th>
                  {TLS_PROTOCOLS.map((p) => (
                    <th key={p.label} scope="col" className="zd-center">{p.label}</th>
                  ))}
                  <th scope="col">Weak ciphers</th>
                  <th scope="col" className="zd-center">PQC</th>
                  <th scope="col">Result</th>
                </tr>
              </thead>
              <tbody>
                {shownTls.length === 0 ? (
                  <tr>
                    <td colSpan={TLS_PROTOCOLS.length + 4} className="zd-empty">
                      {tlsRows.length === 0 ? 'No TLS services found yet. Run a scan to check protocols.' : 'Nothing in this filter.'}
                    </td>
                  </tr>
                ) : (
                  shownTls.map((r) => (
                    <tr key={r.svc.id || r.svc.endpoint}>
                      <td>
                        <p className="zd-mono zd-strong">{r.svc.endpoint}</p>
                        {r.svc.application_name && r.svc.application_name !== 'Unassigned' && (
                          <p className="zd-cell-sub">{r.svc.application_name}</p>
                        )}
                      </td>
                      {TLS_PROTOCOLS.map((p) => (
                        <td key={p.label} className="zd-center">
                          <ProtocolCell on={r.enabled.has(p.label)} deprecated={p.deprecated} preferred={p.preferred} />
                        </td>
                      ))}
                      <td>
                        {r.ciphers.length ? (
                          <div className="zd-tag-wrap" title={r.ciphers.join(', ')}>
                            {r.ciphers.slice(0, 3).map((c) => <Tag key={c} tone="bad">{c}</Tag>)}
                            {r.ciphers.length > 3 && <span className="zd-cell-sub">+{r.ciphers.length - 3} more</span>}
                          </div>
                        ) : (
                          <span className="zd-cell-sub">None</span>
                        )}
                      </td>
                      <td className="zd-center">
                        {hasPqc(r.svc) ? <Tag tone="good">Yes</Tag> : <Tag>No</Tag>}
                      </td>
                      <td>
                        <ResultPill result={r.result} />
                        {r.result !== 'pass' && <p className="zd-cell-sub">{r.reason}</p>}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </Panel>
      </div>

      {sshRows.length > 0 && (
        <Panel title="SSH check">
          <div className="zd-table-scroll">
            <table className="zd-table">
              <thead>
                <tr>
                  <th scope="col">Endpoint</th>
                  <th scope="col">Version</th>
                  <th scope="col">Software</th>
                  <th scope="col">Weak algorithms</th>
                  <th scope="col" className="zd-center">PQC</th>
                  <th scope="col">Result</th>
                </tr>
              </thead>
              <tbody>
                {sshRows.map((r) => (
                  <tr key={r.svc.id || r.svc.endpoint}>
                    <td className="zd-mono zd-strong">{r.svc.endpoint}</td>
                    <td className="zd-mono">{r.version}</td>
                    <td>{[r.svc.product_name, r.svc.product_version].filter(Boolean).join(' ') || '—'}</td>
                    <td>
                      {r.weak.length ? (
                        <div className="zd-tag-wrap">{r.weak.map((a) => <Tag key={a} tone="bad">{a}</Tag>)}</div>
                      ) : (
                        <span className="zd-cell-sub">{r.result === 'pass' ? 'None' : '—'}</span>
                      )}
                    </td>
                    <td className="zd-center">{hasPqc(r.svc) ? <Tag tone="good">Yes</Tag> : <Tag>No</Tag>}</td>
                    <td>
                      <ResultPill result={r.result} />
                      {r.result !== 'pass' && <p className="zd-cell-sub">{r.reason}</p>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Panel>
      )}
    </div>
  );
}
