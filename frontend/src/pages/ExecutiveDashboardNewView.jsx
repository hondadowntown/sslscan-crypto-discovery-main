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
  checkTls,
  hasPqc,
  isOnline,
  lastScanLabel,
  portPopulation,
} from './dashboardShared.jsx';
import { requestCoverageList } from '../utils/portPopulation.js';
import ExecutiveOverview from '../components/ExecutiveOverview.jsx';
import { TickBar } from './dashVisuals.jsx';
import '../stitch-dashboards.css';
import '../live-dashboards.css';

const ROW_LIMIT = 10;

// Each finding that opens the TLS table names the exact rows it counted, so the table shows
// the same services as the number in the finding.
const TLS_FOCUS = {
  old_protocols: { label: 'allow SSL / TLS 1.0 / TLS 1.1', test: (r) => r.weak.length > 0 },
  weak_ciphers: { label: 'accept weak ciphers', test: (r) => r.ciphers.length > 0 },
  no_tls13: { label: 'do not support TLS 1.3', test: (r) => !r.enabled.has('TLS 1.3') },
  failed: { label: 'failed the check', test: (r) => r.result === 'fail' },
};

function buildFindings({ tlsRows, sshRows, plain, unchecked, certs, k }) {
  const list = [];
  const n = (key) => tlsRows.filter(TLS_FOCUS[key].test).length;
  if (n('old_protocols')) {
    list.push({
      tone: 'bad',
      text: `${n('old_protocols')} of ${tlsRows.length} TLS services still allow old protocols (SSL / TLS 1.0 / TLS 1.1).`,
      action: { label: `Show ${n('old_protocols')}`, focus: 'old_protocols' },
    });
  }
  const weakCipher = tlsRows.filter(TLS_FOCUS.weak_ciphers.test);
  if (weakCipher.length) {
    const names = [...new Set(weakCipher.flatMap((r) => r.ciphers))].join(', ');
    list.push({
      tone: 'bad',
      text: `${weakCipher.length} of ${tlsRows.length} TLS services accept weak ciphers (${names}).`,
      action: { label: `Show ${weakCipher.length}`, focus: 'weak_ciphers' },
    });
  }
  const weakKeys = certs.filter((c) => /RSA/i.test(c.pk_algorithm) && c.pk_bits && c.pk_bits < 2048);
  if (weakKeys.length) {
    list.push({
      tone: 'bad',
      text: `${weakKeys.length} certificates use RSA keys shorter than 2048 bits.`,
      action: { label: 'Certificates', tab: 'certificate_inventory' },
    });
  }
  const expired = k.expired_certificates?.value ?? 0;
  const expiring = k.expiring_certificates?.value ?? 0;
  if (expired || expiring) {
    list.push({
      tone: expired ? 'bad' : 'warn',
      text: `${expired} expired and ${expiring} expiring certificates (30 days).`,
      action: { label: 'Certificates', tab: 'certificate_inventory' },
    });
  }
  if (n('no_tls13')) {
    list.push({
      tone: 'warn',
      text: `${n('no_tls13')} of ${tlsRows.length} TLS services do not support TLS 1.3.`,
      action: { label: `Show ${n('no_tls13')}`, focus: 'no_tls13' },
    });
  }
  if (plain.length) {
    list.push({
      tone: 'warn',
      text: `${plain.length} open ports answer without encryption (plain HTTP or no TLS).`,
      action: { label: `Show ${plain.length}`, coverage: 'plain' },
    });
  }
  if (unchecked.length) {
    list.push({
      tone: 'neutral',
      text: `${unchecked.length} open ports could not be checked.`,
      action: { label: `Show ${unchecked.length}`, coverage: 'unchecked' },
    });
  }
  const encrypted = tlsRows.length + sshRows.length;
  const pqc = tlsRows.filter((r) => hasPqc(r.svc)).length + sshRows.filter((r) => hasPqc(r.svc)).length;
  list.push({
    tone: pqc > 0 ? 'good' : 'warn',
    text: `${pqc} of ${encrypted} encrypted services offer quantum-safe (post-quantum) key exchange.`,
    action: { label: 'Quantum', tab: 'quantum_readiness' },
  });
  return list;
}

export default function ExecutiveDashboardNewView({
  enterpriseData,
  workers = [],
  scans = [],
  loading = false,
  onNavigate,
}) {
  const [filter, setFilter] = useState('all');
  const [focus, setFocus] = useState(null);
  const [showAll, setShowAll] = useState(false);

  const k = enterpriseData?.kpis || {};
  const assets = Array.isArray(enterpriseData?.assets) ? enterpriseData.assets : [];
  // Same population as the Assessment Coverage page: each host:port once, hosts not scanned yet excluded.
  const pop = useMemo(() => portPopulation(enterpriseData?.services), [enterpriseData]);
  const certs = Array.isArray(enterpriseData?.certificates?.items) ? enterpriseData.certificates.items : [];

  const onlineWorkers = (workers || []).filter(isOnline).length;
  const hostsTotal = k.discovered_assets?.value ?? assets.length;
  const hostsScanned = k.assessed_assets?.value ?? assets.filter((a) => a.is_assessed).length;

  const tlsRows = useMemo(
    () =>
      pop.tls
        .map((s) => ({ svc: s, ...checkTls(s) }))
        .sort((a, b) => RESULT_ORDER[a.result] - RESULT_ORDER[b.result] || a.svc.endpoint.localeCompare(b.svc.endpoint)),
    [pop]
  );
  const sshRows = useMemo(() => pop.ssh.map((s) => ({ svc: s, ...checkSsh(s) })), [pop]);
  const encrypted = tlsRows.length + sshRows.length;

  const protocolCounts = TLS_PROTOCOLS.map((p) => ({ ...p, count: tlsRows.filter((r) => r.enabled.has(p.label)).length }));
  const tlsCount = (result) => tlsRows.filter((r) => r.result === result).length;
  const sshCount = (result) => sshRows.filter((r) => r.result === result).length;
  const counts = {
    fail: tlsCount('fail') + sshCount('fail'),
    warn: tlsCount('warn') + sshCount('warn'),
    pass: tlsCount('pass') + sshCount('pass'),
  };

  const findings = buildFindings({ tlsRows, sshRows, plain: pop.plain, unchecked: pop.unchecked, certs, k });

  const focused = focus ? TLS_FOCUS[focus] : null;
  const visibleTls = focused
    ? tlsRows.filter(focused.test)
    : filter === 'all' ? tlsRows : tlsRows.filter((r) => r.result === filter);
  const shownTls = showAll ? visibleTls : visibleTls.slice(0, ROW_LIMIT);

  const showTls = (key) => {
    setFocus(key);
    setShowAll(false);
    document.getElementById('zd-protocols')?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };
  const openFinding = (action) => {
    if (action.focus) showTls(action.focus);
    else if (action.coverage) {
      requestCoverageList(action.coverage);
      onNavigate?.('assessment_coverage');
    } else onNavigate?.(action.tab);
  };

  const handleDownload = () => {
    apiDownload(
      '/api/enterprise/reports/generate?type=executive_readiness&format=pdf',
      'zeno-summary-report.pdf'
    ).catch(() => onNavigate?.('reports_exports'));
  };

  if (loading && !enterpriseData) return <Loading />;

  const noData = encrypted + pop.ports.length === 0;

  return (
    <div className="z-dash zl">
      <PageHeader
        subtitle={
          <>
            Results as of <span className="zd-mono">{lastScanLabel(enterpriseData, scans)}</span>
            <span className="zd-dot-sep" />
            <span className={`zd-status-dot ${onlineWorkers > 0 ? 'is-on' : 'is-off'}`} />
            {onlineWorkers}/{workers.length} scanner{workers.length === 1 ? '' : 's'} online
          </>
        }
      >
        <button type="button" className="zd-btn-secondary" onClick={handleDownload}>Download report</button>
        <button type="button" className="zd-btn-primary" onClick={() => onNavigate?.('scan_jobs')}>Run scan</button>
      </PageHeader>

      {/* Readiness overview first; the scan-level results below are unchanged. */}
      <ExecutiveOverview data={enterpriseData} onNavigate={onNavigate} />
      <h2 className="exo-section-h">Scan results</h2>

      <section className="zd-kpi-grid" aria-label="Summary">
        <StatTile
          label="Hosts scanned"
          value={hostsScanned}
          unit={`/ ${hostsTotal} hosts`}
          of={hostsTotal}
          foot={`${pop.ports.length} open ports on scanned hosts`}
          onClick={() => onNavigate?.('assessment_coverage')}
        />
        <StatTile
          label="Encrypted services"
          value={encrypted}
          unit={`/ ${pop.ports.length} open ports`}
          of={pop.ports.length}
          foot={`${tlsRows.length} TLS · ${sshRows.length} SSH · ${pop.plain.length} without encryption`}
          onClick={() => onNavigate?.('assessment_coverage')}
        />
        <StatTile
          label="Failed security checks"
          value={counts.fail}
          unit={`/ ${encrypted} encrypted services`}
          of={encrypted}
          tone={counts.fail > 0 ? 'error' : 'success'}
          foot={counts.fail > 0 ? 'Old protocols or weak ciphers enabled' : 'No outdated protocols or ciphers'}
          onClick={() => showTls('failed')}
        />
        <StatTile
          label="Quantum-safe services"
          value={tlsRows.filter((r) => hasPqc(r.svc)).length + sshRows.filter((r) => hasPqc(r.svc)).length}
          unit={`/ ${encrypted} encrypted services`}
          of={encrypted}
          foot="Offer hybrid or pure ML-KEM key exchange"
          onClick={() => onNavigate?.('quantum_readiness')}
        />
      </section>
      <p className="zd-panel-hint zd-pop-note">
        Each host:port is counted once across all applications, the same as on Assessment Coverage.
        Hosts that have not been scanned yet are counted as hosts, not as open ports.
      </p>

      <section className="zd-split-12">
        <article className="zd-card-lg zd-col-7">
          <header className="zd-card-head">
            <h2 className="zd-h2">Key findings</h2>
          </header>
          {noData ? (
            <p className="zd-empty-text">No scan results yet. Connect a scanner and run your first scan.</p>
          ) : (
            <ul className="zd-findings">
              {findings.map((f) => (
                <li key={f.text} className="zd-finding">
                  <span className={`zd-sev zd-sev-${f.tone}`} aria-hidden="true" />
                  <span className="zd-finding-text">{f.text}</span>
                  <button type="button" className="zd-link-btn" onClick={() => openFinding(f.action)}>
                    {f.action.label} →
                  </button>
                </li>
              ))}
            </ul>
          )}
        </article>

        <article className="zd-card-lg zd-col-5 zd-card-compact" aria-labelledby="zd-proto-title">
          <header className="zd-card-head">
            <h2 className="zd-h2" id="zd-proto-title">Protocols in use</h2>
            <span className="zd-panel-hint">{tlsRows.length} TLS services</span>
          </header>
          {tlsRows.length === 0 ? (
            <p className="zd-empty-text">No TLS services found yet.</p>
          ) : (
            <ul className="zd-bars" aria-label={`TLS versions enabled, out of ${tlsRows.length} TLS services`}>
              {protocolCounts.map((p) => {
                const tone = p.deprecated ? (p.count > 0 ? 'error' : 'muted') : 'success';
                return (
                  <li key={p.label} className="zd-bar-row">
                    <span className="zd-bar-label">{p.label}</span>
                    <div className="zd-meter zd-meter-ticks" aria-hidden="true">
                      <TickBar value={(p.count / tlsRows.length) * 100} tone={{ error: 'bad', muted: 'none', success: 'good' }[tone]} ticks={36} />
                    </div>
                    <span className={`zd-bar-val ${p.deprecated && p.count > 0 ? 'zd-tone-error' : ''}`}>
                      {p.count}
                      <span className="zd-bar-of"> of {tlsRows.length}</span>
                      {p.deprecated && p.count > 0 && <span className="zd-sr-only"> (outdated, should be disabled)</span>}
                    </span>
                  </li>
                );
              })}
            </ul>
          )}
          <p className="zd-panel-hint">
            A service can have several versions on, so the rows do not add up to {tlsRows.length}. Red = outdated version that should be disabled.
          </p>
        </article>
      </section>

      <div id="zd-protocols">
        <Panel
          title="TLS security check"
          hint="Per service: SSL 2.0 – TLS 1.1 should be Off, TLS 1.3 should be On, no weak ciphers."
          right={
            <Segmented
              value={focused ? '' : filter}
              onChange={(v) => { setFocus(null); setFilter(v); setShowAll(false); }}
              options={[
                ['all', `All ${tlsRows.length}`],
                ['fail', `Fail ${tlsCount('fail')}`],
                ['warn', `Warning ${tlsCount('warn')}`],
                ['pass', `Pass ${tlsCount('pass')}`],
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
          {focused && (
            <p className="zd-focus-bar" role="status">
              Showing the {visibleTls.length} TLS service{visibleTls.length === 1 ? '' : 's'} that {focused.label}.
              {focus === 'failed' && sshCount('fail') > 0 && ` ${sshCount('fail')} failed SSH service${sshCount('fail') === 1 ? ' is' : 's are'} in SSH check below.`}
              <button type="button" className="zd-link-btn" onClick={() => setFocus(null)}>Show all</button>
            </p>
          )}
          <div className="zd-table-scroll" tabIndex={0} role="region" aria-label="TLS security check per service (scrolls sideways on small screens)">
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
