// Coverage & Evidence (PAGE-017): what is known about each host's encryption, why, when, and
// what to do next. Host states and port buckets come from utils/hostCoverageView.js, which uses
// the same port definition as the Executive and Assessment Coverage dashboards.
import React, { useMemo, useRef, useState } from 'react';
import { formatEvidenceUtc, sevBadge } from '../utils/uiHelpers.js';
import EnterpriseDataTable from '../components/EnterpriseDataTable.jsx';
import RecordDrawer from '../components/RecordDrawer.jsx';
import { checkSsh, checkTls, isSsh, isTls } from './dashboardShared.jsx';
import {
  HOST_STATES, STATE_ORDER, HOST_FIELDS, buildHosts, drawerRecord, filterHosts, protocolAdoption, shorten, stateCounts,
} from '../utils/hostCoverageView.js';
import MoreInfo from '../components/MoreInfo.jsx';

const STATE_TONE = { assessed: 'checked', plaintext: 'plain', unknown: 'unknown', no_ports: 'none' };
const BUCKET_LABEL = { checked: 'TLS/SSH read', plain: 'plaintext', unchecked: 'not checked' };
const BUCKET_MARK = { checked: '✓', plain: '!', unchecked: '?' };

function certIndex(enterpriseData) {
  const certs = Array.isArray(enterpriseData?.certificates?.items) ? enterpriseData.certificates.items : [];
  const byEp = new Map();
  for (const c of certs) {
    if (c.chain_role && c.chain_role !== 'leaf') continue;
    for (const ep of c.associated_endpoints || []) byEp.set(ep, c);
  }
  return { certs, byEp };
}

// Diagnostics for checked ports, from the shared TLS / SSH checks.
function diagnoser(certsByEndpoint) {
  return (checked) => {
    const diag = new Set();
    for (const s of checked) {
      if (isTls(s)) {
        const c = checkTls(s);
        if (c.weak.length) diag.add(`${c.weak.join('/')} enabled`);
        if (c.ciphers.length) diag.add('Weak ciphers');
        const dh = Number(s.evidence?.min_dh_bits) || 0;
        if (dh > 0 && dh < 2048) diag.add(`DH ${dh}-bit`);
        if (!c.enabled.has('TLS 1.3')) diag.add('No TLS 1.3');
        const cert = certsByEndpoint.get(s.endpoint);
        if (cert) {
          if (/RSA/i.test(cert.pk_algorithm) && cert.pk_bits && cert.pk_bits < 2048) diag.add(`RSA-${cert.pk_bits} certificate`);
          if (cert.validity_status === 'expired') diag.add('Certificate expired');
          if (cert.validity_status === 'suspicious_metadata') diag.add('Certificate dates invalid');
          if (cert.self_signed) diag.add('Self-signed');
        }
      } else if (isSsh(s)) {
        const c = checkSsh(s);
        if (c.result !== 'pass') diag.add(`SSH: ${c.weak.length ? c.weak.join(', ') : c.reason}`);
      }
    }
    return [...diag];
  };
}

function StateBadge({ state }) {
  return <span className={`cvx-state cvx-state-${STATE_TONE[state] || 'unknown'}`}>{HOST_STATES[state]?.label || state}</span>;
}

function ReasonCell({ h }) {
  const s = shorten(h.reason, 110);
  const hasMore = s.cut || Boolean(h.raw_evidence);
  return (
    <div className="cvx-reason">
      <span className="cvx-cause">{h.cause_label}</span>
      <span className="cvx-reason-text">{s.text}</span>
      <span className="cvx-next"><span className="cvx-next-k">Next:</span> {h.next_step}</span>
      {hasMore && (
        <details className="cvx-more" onClick={(e) => e.stopPropagation()}>
          <summary>Full evidence<span className="arx-sr"> for {h.ip}</span></summary>
          <p className="cvx-full">{h.reason}</p>
          {h.raw_evidence && <pre className="cvx-raw">{h.raw_evidence}</pre>}
        </details>
      )}
    </div>
  );
}

function PortEvidence({ host, inspectScan, onInspect }) {
  return (
    <section className="cbx-sect" aria-labelledby="cvx-ports-title">
      <h3 id="cvx-ports-title">Port evidence ({host.ports.length})</h3>
      {host.ports.length === 0 ? (
        <p className="cbx-hint">{host.last_assessed ? 'The last scan found no open TCP port.' : 'No scan result is recorded for this host, so no port is known.'}</p>
      ) : (
        <div className="cvx-port-wrap" tabIndex={0} role="region" aria-label="Port evidence table">
          <table className="cvx-port-table">
            <thead><tr><th scope="col">Port</th><th scope="col">Result</th><th scope="col">Reason and next step</th><th scope="col">Raw evidence</th><th scope="col">Observed</th></tr></thead>
            <tbody>
              {host.ports.map((p) => (
                <tr key={p.port}>
                  <td><code>{p.port}</code>{p.protocol && <small className="rgx-sub">{p.protocol}</small>}</td>
                  <td><span className={`cvx-port cvx-port-${p.bucket}`}>{BUCKET_LABEL[p.bucket]}</span><small className="rgx-sub"><code>{p.code}</code></small></td>
                  <td>{p.reason}<small className="rgx-sub">{p.cause.next}</small></td>
                  <td className="cvx-raw-cell">{p.raw || <span className="cbx-hint">None recorded</span>}</td>
                  <td>{formatEvidenceUtc(p.observed_at) || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {host.scan_id && inspectScan && (
        <p><button type="button" className="esx-btn-ghost" onClick={onInspect}>Open the latest scan evidence ({host.scan_id})</button></p>
      )}
    </section>
  );
}

// Scanner runs behind the coverage: the evidence columns shown, timing under Columns.
const runTarget = (s) => (s.port > 0 ? `${s.host}:${s.port}` : s.host);
const RUN_COLUMNS = [
  { key: 'id', label: 'Scan ID', sticky: true, render: (s) => <code className="hist-id-chip">{s.id}</code> },
  { key: 'host', label: 'Target', sortValue: runTarget, searchValue: runTarget, exportValue: runTarget, render: (s) => <strong className="ov-cell-strong">{runTarget(s)}</strong> },
  { key: 'status', label: 'Status', render: (s) => <span className={sevBadge(s.status)}>{s.status}</span> },
  { key: 'worker_id', label: 'Worker', render: (s) => (s.worker_id ? <span className="hist-worker-chip">{s.worker_id}</span> : <span className="muted">—</span>) },
  { key: 'duration_seconds', label: 'Duration', render: (s) => (s.duration_seconds != null ? <span className="hist-dur-chip">{s.duration_seconds}s</span> : <span className="muted">—</span>) },
  { key: 'created_at', label: 'Created', defaultHidden: true, render: (s) => (s.created_at ? formatEvidenceUtc(s.created_at) : '—') },
  { key: 'completed_at', label: 'Finished', defaultHidden: true, render: (s) => (s.completed_at ? formatEvidenceUtc(s.completed_at) : '—') },
];

export default function AnalyticsPage({ enterpriseData, scans = [], inspectScan, loading = false, loadError = false, via = '' }) {
  const [state, setState] = useState('ALL');
  const [q, setQ] = useState('');
  const [selected, setSelected] = useState(null);
  const tabRefs = useRef({});

  const { certs, byEp } = useMemo(() => certIndex(enterpriseData), [enterpriseData]);
  const hosts = useMemo(() => buildHosts(enterpriseData, diagnoser(byEp)), [enterpriseData, byEp]);
  const counts = useMemo(() => stateCounts(hosts), [hosts]);
  const searched = useMemo(() => filterHosts(hosts, { q }), [hosts, q]);
  const searchedCounts = useMemo(() => stateCounts(searched), [searched]);
  const rows = useMemo(() => (state === 'ALL' ? searched : searched.filter((h) => h.state === state)), [searched, state]);
  const adoption = useMemo(() => protocolAdoption(hosts), [hosts]);
  const ready = !loading && !loadError;
  const errorText = loadError ? 'Coverage data could not be loaded. Reload the page to try again.' : '';
  const plainOnChecked = hosts.filter((h) => h.state === 'assessed' && h.plaintext_ports.length).length;
  const observations = (enterpriseData?.crypto_register?.endpoint_observations || []).length;

  const keySizes = useMemo(() => {
    const m = new Map();
    for (const c of certs) {
      if (c.chain_role && c.chain_role !== 'leaf') continue;
      const k = `${c.pk_algorithm}${c.pk_bits ? `-${c.pk_bits}` : ''}`;
      m.set(k, (m.get(k) || 0) + 1);
    }
    return [...m.entries()].map(([k, n]) => `${k} (${n})`).sort();
  }, [certs]);
  const algs = Array.isArray(enterpriseData?.algorithm_inventory?.all) ? enterpriseData.algorithm_inventory.all : [];
  const namesOf = (group) => [...new Set(algs.filter((a) => a.function_group === group).map((a) => a.name))].sort();
  const checkedHosts = counts.assessed;
  const pqcHosts = hosts.filter((h) => h.pqc).length;

  const tabs = ['ALL', ...STATE_ORDER];
  const tabLabel = (t) => (t === 'ALL' ? 'All hosts' : HOST_STATES[t].label);
  const tabTotal = (t) => (t === 'ALL' ? hosts.length : counts[t]);
  const tabCount = (t) => (t === 'ALL' ? searched.length : searchedCounts[t]);
  const tabId = (t) => `cvx-tab-${t}`;
  const onTabKey = (e) => {
    const i = tabs.indexOf(state);
    const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: tabs.length - 1 }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const t = tabs[(next + tabs.length) % tabs.length];
    setState(t);
    tabRefs.current[t]?.focus();
  };

  const cols = [
    { key: 'ip', label: 'Host', sticky: true, render: (h) => (<><strong>{h.ip}</strong><small className="rgx-sub">{h.name !== h.ip ? `${h.name} · ` : ''}{h.application}</small></>), searchValue: (h) => `${h.ip} ${h.name} ${h.application}` },
    { key: 'state_label', label: 'Coverage state', render: (h) => <StateBadge state={h.state} /> },
    { key: 'reason', label: 'Reason and next step', sortable: false, render: (h) => <ReasonCell h={h} />, exportValue: (h) => `${h.cause_label}: ${h.reason} Next: ${h.next_step}` },
    {
      key: 'open_ports', label: 'Open ports', sortValue: (h) => h.open_ports.length, exportValue: (h) => h.ports.map((p) => `${p.port} (${BUCKET_LABEL[p.bucket]})`).join('; '),
      render: (h) => (h.ports.length ? <span className="cvx-ports">{h.ports.map((p) => <code key={p.port} className={`cvx-port cvx-port-${p.bucket}`} title={BUCKET_LABEL[p.bucket]}><span aria-hidden="true">{BUCKET_MARK[p.bucket]} </span>{p.port}<span className="arx-sr"> {BUCKET_LABEL[p.bucket]}</span></code>)}</span> : <span className="cbx-hint">None known</span>),
    },
    { key: 'protocols', label: 'Protocols read', render: (h) => (h.protocols.length ? h.protocols.join(', ') : '—'), exportValue: (h) => h.protocols.join(', ') },
    { key: 'diag_flags', label: 'Diagnostics', render: (h) => (h.diag_flags.length ? <span className="cbom-weak-chips">{h.diag_flags.map((d) => <span key={d} className="cbom-weak-chip">{d}</span>)}</span> : h.state === 'assessed' ? 'No issues found' : '—'), exportValue: (h) => h.diag_flags.join('; ') },
    { key: 'last_assessed_text', label: 'Last assessed', sortValue: (h) => h.last_assessed || '' },
    { key: 'application', label: 'Application', defaultHidden: true },
    { key: 'cause_code', label: 'Cause code', defaultHidden: true, render: (h) => <code>{h.cause_code}</code> },
    { key: 'plaintext_ports', label: 'Plaintext ports', defaultHidden: true, render: (h) => h.plaintext_ports.join(', ') || '—', exportValue: (h) => h.plaintext_ports.join(', ') },
    { key: 'unchecked_ports', label: 'Not checked ports', defaultHidden: true, render: (h) => h.unchecked_ports.join(', ') || '—', exportValue: (h) => h.unchecked_ports.join(', ') },
    { key: 'raw_evidence', label: 'Raw evidence', defaultHidden: true, sortable: false, render: (h) => (h.raw_evidence ? shorten(h.raw_evidence, 80).text : '—') },
    { key: 'scan_id', label: 'Latest scan', defaultHidden: true, render: (h) => (h.scan_id ? <code>{h.scan_id}</code> : '—') },
  ];

  const openInspect = (scanId) => { setSelected(null); inspectScan?.(scanId); };

  return (
    <div className="esx esx-define arx-page cbx-page ivx-page rgx-page cvx-page">
      {via === 'gaps' && (
        <p className="cbx-hint cvx-via" role="note">
          You opened <strong>Coverage Gaps</strong> from 03 Diagnose. It is this page, 02 Discover › Coverage &amp; Evidence: the gaps are the hosts under <em>Plaintext only</em> and <em>Not assessed (unknown)</em>.
        </p>
      )}
      <section className="esx-card cbx-intro" aria-labelledby="cvx-sum-title">
        <div className="esx-head"><h2 id="cvx-sum-title">Coverage summary</h2><span className="cbx-hint">One row per host, from the latest analysed scan results</span></div>
        {!ready ? <p className="cbx-hint" role={loadError ? 'alert' : 'status'}>{loadError ? errorText : 'Loading coverage…'}</p> : (
          <>
            <dl className="cbx-stats cvx-stats">
              <div><dt>Hosts</dt><dd>{hosts.length}</dd><small>{observations} cryptographic observations behind them</small></div>
              {STATE_ORDER.map((s) => (
                <div key={s} className={`cvx-stat-${STATE_TONE[s]}`}>
                  <dt>{HOST_STATES[s].label}</dt><dd>{counts[s]}</dd>
                  <small>{s === 'assessed' ? (!counts.assessed ? 'None yet' : plainOnChecked ? `${plainOnChecked} of them also have plaintext ports` : 'No plaintext port on them') : s === 'unknown' ? `${hosts.filter((h) => h.state === 'unknown' && h.cause_code === 'not_scanned').length} never scanned` : HOST_STATES[s].meaning.split('.')[0]}</small>
                </div>
              ))}
            </dl>
            {STATE_ORDER.reduce((n, s) => n + counts[s], 0) !== hosts.length && <p className="cbx-hint rgx-note" role="note">The states do not add up to the host total; the data has a host with an unknown state.</p>}
          </>
        )}
        <MoreInfo id="coverage-summary">
          <p className="cbx-lead">
            Each host has one state. <strong>Encryption checked</strong>: TLS or SSH was read. <strong>Plaintext only</strong>: every open port answered without encryption, so it is known to be unencrypted. <strong>Not assessed (unknown)</strong>: nothing could be checked, so the state is unknown, not plaintext. <strong>No open ports found</strong>: scanned, nothing answered.
          </p>
        </MoreInfo>
      </section>

      <section className="esx-card cbx-card ivx-card" aria-label="Per-host coverage">
        <div className="alx-toolbar" role="search" aria-label="Filter hosts">
          <label className="ent-field ent-field-search">
            <span>Search hosts</span>
            <input type="search" className="ent-search-input" placeholder="IP, name, application, port, reason, evidence…" value={q} onChange={(e) => setQ(e.target.value)} />
          </label>
          {q && <button type="button" className="esx-btn-ghost" onClick={() => setQ('')}>Clear search</button>}
          <p className="cbx-hint alx-showing" aria-live="polite">{ready ? (q ? `${searched.length} of ${hosts.length} hosts match` : `${hosts.length} hosts`) : ''}</p>
        </div>
        <div className="ivx-tabbar">
          <div className="ivx-tabs" role="tablist" aria-label="Coverage state">
            {tabs.map((t) => {
              const n = tabCount(t);
              return (
                <button key={t} ref={(el) => { tabRefs.current[t] = el; }} type="button" role="tab" id={tabId(t)} aria-selected={state === t} aria-controls="cvx-panel"
                  tabIndex={state === t ? 0 : -1} className={`${state === t ? 'is-on' : ''} ${ready && n === 0 ? 'is-zero' : ''}`} onClick={() => setState(t)} onKeyDown={onTabKey}>
                  {tabLabel(t)}
                  {ready && <><span aria-hidden="true">{q && n !== tabTotal(t) ? `${n}/${tabTotal(t)}` : n}</span><span className="arx-sr">, {q ? `${n} of ${tabTotal(t)}` : n} hosts</span></>}
                </button>
              );
            })}
          </div>
        </div>
        <div role="tabpanel" id="cvx-panel" aria-labelledby={tabId(state)} className="ivx-panel rgx-panel">
          {state !== 'ALL' && <p className="cbx-hint cvx-meaning">{HOST_STATES[state].meaning}</p>}
          <EnterpriseDataTable
            tableId="coverage-hosts-v2"
            title={tabLabel(state)}
            subtitle="Ports: ✓ TLS/SSH read, ! plaintext, ? not checked."
            rows={rows}
            columns={cols}
            searchable={false}
            loading={loading}
            error={errorText}
            emptyTitle={hosts.length === 0 ? 'No hosts yet' : q ? 'No host matches the search' : `No host is ${tabLabel(state).toLowerCase()}`}
            emptyDescription={hosts.length === 0 ? 'Hosts appear after a scan finishes and its evidence is processed.' : q ? 'Clear the search to see every host in this state.' : 'Zero hosts are in this state in the latest results.'}
            onRowClick={setSelected}
            rowLabel={(h) => h.ip}
            exportFilename="zeno-coverage-hosts.csv"
          />
        </div>
      </section>

      <div className="cvx-grid">
        <section className="esx-card cbx-card" aria-labelledby="cvx-proto-title">
          <div className="esx-head"><h2 id="cvx-proto-title">Protocol adoption</h2><span className="cbx-hint">Share of the {adoption.denominator} checked {adoption.denominator === 1 ? 'host' : 'hosts'}; a host can offer several</span></div>
          {!ready ? <p className="cbx-hint">{loadError ? errorText : 'Loading…'}</p> : adoption.rows.length === 0 ? (
            <p className="cbx-hint">No protocol was read yet: no host has TLS or SSH evidence.</p>
          ) : (
            <ul className="cvx-bars">
              {adoption.rows.map((p) => {
                const pct = Math.round((p.count / adoption.denominator) * 100);
                return (
                  <li key={p.name}>
                    <span className="cvx-bar-name">{p.name}{p.deprecated && <span className="cvx-dep">Deprecated</span>}</span>
                    <span className="cvx-bar-track" aria-hidden="true"><span className={`cvx-bar ${p.deprecated ? 'is-dep' : ''}`} style={{ width: `${pct}%` }} /></span>
                    <span className="cvx-bar-val">{p.count} of {adoption.denominator} ({pct}%)</span>
                  </li>
                );
              })}
            </ul>
          )}
        </section>
        <section className="esx-card cbx-card" aria-labelledby="cvx-assure-title">
          <div className="esx-head"><h2 id="cvx-assure-title">Assurance and primitives</h2><span className="cbx-hint">Only what checked hosts revealed</span></div>
          <dl className="rgx-dl cvx-dl">
            <div><dt>Post-quantum key exchange</dt><dd>{checkedHosts ? (pqcHosts ? `Offered on ${pqcHosts} of ${checkedHosts} checked hosts` : `Not found on the ${checkedHosts} checked hosts`) : 'No host checked yet'}</dd></div>
            <div><dt>Certificate keys</dt><dd>{keySizes.length ? keySizes.join(' · ') : 'None observed'}</dd></div>
            <div><dt>Symmetric algorithms</dt><dd>{namesOf('Symmetric Encryption').join(', ') || 'None observed'}</dd></div>
            <div><dt>Hash algorithms</dt><dd>{namesOf('Hashes').join(', ') || 'None observed'}</dd></div>
          </dl>
          <p className="cbx-hint">Hosts that are plaintext or not assessed reveal no algorithms, so they are not in these lists.</p>
        </section>
      </div>

      {scans.length > 0 && (
        <section className="esx-card cbx-card" aria-labelledby="cvx-runs-title">
          <div className="esx-head"><h2 id="cvx-runs-title">Scan evidence runs</h2><span className="cbx-hint">{scans.length} scanner runs behind the coverage above</span></div>
          <EnterpriseDataTable
            tableId="coverage-scan-runs"
            title="Scan evidence runs"
            rows={scans}
            columns={RUN_COLUMNS}
            filters={[{ key: 'status', label: 'Status' }, { key: 'worker_id', label: 'Worker' }]}
            defaultPageSize={10}
            exportFilename="zeno-scan-evidence-runs.csv"
            onRowClick={inspectScan ? (s) => inspectScan(s.id) : null}
            rowAction={inspectScan ? (s) => <button type="button" className="esx-btn-ghost" onClick={() => inspectScan(s.id)}>View evidence<span className="arx-sr"> for scan {s.id}</span></button> : null}
          />
        </section>
      )}

      {selected && (
        <RecordDrawer row={drawerRecord(selected)} fields={HOST_FIELDS} title={selected.ip} kicker={`Host · ${selected.state_label}`} onClose={() => setSelected(null)}>
          <PortEvidence host={selected} inspectScan={inspectScan} onInspect={() => openInspect(selected.scan_id)} />
        </RecordDrawer>
      )}
    </div>
  );
}
