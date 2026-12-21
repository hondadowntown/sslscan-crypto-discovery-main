import React, { useMemo, useState } from 'react';
import EnterpriseDataTable, { SemanticBadge } from '../components/EnterpriseDataTable.jsx';
import ScanPicker from '../components/ScanPicker.jsx';
import { groupByScanId, scanTarget, shortWhen } from '../utils/scanScope.js';
import { hasPqc, isPqcGroup, isSsh, isTls, keyExchangeGroups, uniqueEndpoints } from './dashboardShared.jsx';

const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

/** Key exchange as the scanner saw it: named groups, else the suite's kex (DHE n-bit, ECDHE, RSA). */
function keyExchangeLabels(svc) {
  const groups = keyExchangeGroups(svc);
  if (groups.length) return groups;
  const dh = Number(svc.evidence?.min_dh_bits) || 0;
  return (svc.algorithms || [])
    .filter((a) => /^(ECDHE|DHE|ECDH|DH|RSA)$/.test(a))
    .map((a) => (a === 'DHE' && dh ? `DHE ${dh}-bit` : a === 'RSA' ? 'RSA key transport' : a));
}

const certKey = (c) => (c ? `${c.pk_algorithm || '?'}${c.pk_bits ? `-${c.pk_bits}` : ''}` : '');
const pqcCert = (c) => /ml-dsa|slh-dsa|dilithium|sphincs|falcon/i.test(`${c?.pk_algorithm} ${c?.signature_algorithm}`);

/**
 * Quantum readiness of a set of services: is key exchange post-quantum (ML-KEM hybrid), is TLS 1.3
 * on (needed for it), and are certificates still RSA / ECDSA (broken by a quantum computer).
 */
function assess(services, certByEp) {
  const endpoints = uniqueEndpoints(services);
  const rows = endpoints
    .filter((s) => isTls(s) || isSsh(s))
    .map((s) => {
      const cert = isTls(s) ? certByEp.get(s.endpoint) : null;
      const tls13 = isSsh(s) || (s.tls_ssh_versions || []).includes('TLS 1.3');
      const kex = hasPqc(s) ? 'safe' : s.pqc_status === 'unknown' ? 'unknown' : 'vulnerable';
      let todo;
      if (kex === 'safe') todo = cert && !pqcCert(cert) ? 'Key exchange done; plan ML-DSA certificates' : 'Nothing to do';
      else if (isSsh(s)) todo = 'Enable mlkem768x25519-sha256 or sntrup761x25519-sha512';
      else if (!tls13) todo = 'Enable TLS 1.3, then hybrid X25519MLKEM768';
      else todo = 'Enable hybrid X25519MLKEM768';
      return {
        svc: s,
        endpoint: s.endpoint,
        scan_id: s.scan_id,
        cert,
        tls13,
        kex,
        todo,
        // Plain text for the table's filters and CSV export.
        quantum: { safe: 'Quantum-safe', unknown: 'Not reported', vulnerable: 'Vulnerable' }[kex],
        kex_groups: keyExchangeLabels(s).join(' '),
        tls13_label: isSsh(s) ? 'n/a' : tls13 ? 'Yes' : 'No',
        cert_key: certKey(cert),
      };
    });
  const tls = rows.filter((r) => isTls(r.svc));
  const certs = [...new Map(tls.filter((r) => r.cert).map((r) => [r.cert.id || r.cert.der_sha256, r.cert])).values()];
  const safe = rows.filter((r) => r.kex === 'safe').length;
  const vulnCerts = certs.filter((c) => !pqcCert(c)).length;
  let verdict = ['neutral', 'No encrypted services'];
  if (rows.length) {
    if (safe === rows.length && vulnCerts === 0) verdict = ['good', 'Ready'];
    else if (safe > 0) verdict = ['warn', 'Partly ready'];
    else verdict = ['bad', 'Not ready'];
  }
  return {
    rows,
    ports: endpoints.length,
    encrypted: rows.length,
    safe,
    unknown: rows.filter((r) => r.kex === 'unknown').length,
    tls: tls.length,
    tls13: tls.filter((r) => r.tls13).length,
    certs: certs.length,
    vulnCerts,
    notEncrypted: endpoints.length - rows.length,
    verdict,
  };
}

const VERDICT_STATUS = { good: 'valid', warn: 'expiring', bad: 'expired', neutral: 'unknown' };

function Meter({ value, total, tone }) {
  const pct = total ? Math.round((value / total) * 100) : 0;
  return (
    <div className="qr-res-meter">
      <span>
        <strong>{value}</strong> / {total}
      </span>
      <div className="qr-res-track">
        <div className={`qr-res-fill qr-res-${tone}`} style={{ width: `${total ? Math.max(4, pct) : 0}%` }} />
      </div>
    </div>
  );
}

export default function QuantumReadinessPage({ enterpriseData, scans = [], inspectScan, assetFilter, loading }) {
  const [scanFilter, setScanFilter] = useState('ALL');

  const scansById = useMemo(() => new Map(scans.map((s) => [s.id, s])), [scans]);
  const allServices = useMemo(
    () => (enterpriseData?.services || []).filter((s) => s.port > 0 && (!assetFilter || s.asset_id === assetFilter)),
    [enterpriseData?.services, assetFilter]
  );
  const certByEp = useMemo(() => {
    const m = new Map();
    for (const c of enterpriseData?.certificates?.items || []) {
      if (c.chain_role && c.chain_role !== 'leaf') continue;
      for (const ep of c.associated_endpoints || []) if (!m.has(ep)) m.set(ep, c);
    }
    return m;
  }, [enterpriseData?.certificates?.items]);

  // One readiness result per scan, newest first, deleted scans last.
  const perScan = useMemo(() => {
    const byScan = new Map();
    for (const s of allServices) {
      const id = s.scan_id || 'NONE';
      if (!byScan.has(id)) byScan.set(id, []);
      byScan.get(id).push(s);
    }
    return groupByScanId(Array.from(byScan.keys()).map((id) => ({ scanId: id })), scansById).map((g) => {
      const r = assess(byScan.get(g.id), certByEp);
      return { ...g, count: r.ports, result: r };
    });
  }, [allServices, scansById, certByEp]);

  const selected = scanFilter === 'ALL' ? null : perScan.find((g) => g.id === scanFilter) || null;
  const all = useMemo(() => assess(allServices, certByEp), [allServices, certByEp]);
  const cur = selected ? selected.result : all;

  const pickScan = (id) => {
    setScanFilter(id);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const ScanLink = ({ id }) =>
    scansById.get(id) ? (
      <button type="button" className="cbom-scan-link" onClick={(e) => { e.stopPropagation(); inspectScan?.(id); }}>{id}</button>
    ) : (
      <span className="cbom-scan-id-gone" title="This scan was deleted">{id}</span>
    );

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              03 DIAGNOSE · QUANTUM READINESS
            </span>
            <h2>Quantum Readiness Assessment</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{plural(cur.encrypted, 'Encrypted Service')}</span>
              <span className={`diw-hero-pill ${cur.safe ? 'diw-hero-pill-live' : 'cbom-pill-warn'}`}>{cur.safe} Quantum-Safe</span>
              <span className="diw-hero-pill">{cur.verdict[1]}</span>
            </div>
          </div>
        </div>
      </section>

      <ScanPicker groups={perScan} value={scanFilter} onChange={setScanFilter} unit="port" inspectScan={inspectScan} />

      <section className="ov-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }} aria-label="Quantum readiness summary">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Encrypted Services</span><span className="ov-kpi-tag">TLS / SSH</span></div>
          <strong className="ov-kpi-val">{cur.encrypted}</strong>
          <small className="ov-kpi-sub">of {plural(cur.ports, 'open port')}; {cur.notEncrypted} not encrypted or not checked</small>
        </div>
        <div className={`ov-kpi-card ${cur.safe ? 'cbom-kpi-emerald' : 'ov-kpi-critical'}`}>
          <div className="ov-kpi-top"><span className="ov-kpi-label">Quantum-Safe Key Exchange</span><span className="ov-kpi-tag">ML-KEM</span></div>
          <strong className="ov-kpi-val">{cur.safe} <small className="qr-kpi-of">/ {cur.encrypted}</small></strong>
          <small className="ov-kpi-sub">{cur.encrypted - cur.safe - cur.unknown} still use only RSA / ECDHE / DHE</small>
        </div>
        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top"><span className="ov-kpi-label">TLS 1.3 Support</span><span className="ov-kpi-tag">Needed first</span></div>
          <strong className="ov-kpi-val">{cur.tls13} <small className="qr-kpi-of">/ {cur.tls}</small></strong>
          <small className="ov-kpi-sub">Hybrid ML-KEM only works over TLS 1.3</small>
        </div>
        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top"><span className="ov-kpi-label">Quantum-Vulnerable Certificates</span><span className="ov-kpi-tag">Shor</span></div>
          <strong className="ov-kpi-val">{cur.vulnCerts} <small className="qr-kpi-of">/ {cur.certs}</small></strong>
          <small className="ov-kpi-sub">RSA / ECDSA keys; replace with ML-DSA when supported</small>
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Results by scan</h3>
            <p>Each scan's result. Ready means quantum-safe key exchange on every service and no RSA / ECDSA certificates.</p>
          </div>
          <span className="eng-count-pill">{plural(perScan.length, 'scan')}</span>
        </div>
        {perScan.length === 0 ? (
          <div className="ov-empty-state">
            <strong>{loading ? 'Loading…' : 'No scan results yet'}</strong>
            <p>Run a scan to see its quantum readiness.</p>
          </div>
        ) : (
          <div className="table cbom-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Scan</th>
                  <th>Encrypted</th>
                  <th>Quantum-safe key exchange</th>
                  <th>TLS 1.3</th>
                  <th>Vulnerable certificates</th>
                  <th>Result</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {perScan.map((g) => {
                  const r = g.result;
                  const active = g.id === scanFilter;
                  return (
                    <tr key={g.id} className={active ? 'qr-res-active' : undefined}>
                      <td>
                        <div className="cbom-scan-cell">
                          <ScanLink id={g.id} />
                          <small>
                            {g.scan ? `${scanTarget(g.scan)} · ${shortWhen(g.scan.completed_at || g.scan.created_at)}` : 'Deleted; results kept'}
                          </small>
                        </div>
                      </td>
                      <td>
                        <strong>{r.encrypted}</strong> <span className="muted">/ {plural(r.ports, 'port')}</span>
                      </td>
                      <td><Meter value={r.safe} total={r.encrypted} tone={r.safe === r.encrypted && r.encrypted ? 'good' : r.safe ? 'warn' : 'bad'} /></td>
                      <td><Meter value={r.tls13} total={r.tls} tone={r.tls13 === r.tls ? 'good' : r.tls13 ? 'warn' : 'bad'} /></td>
                      <td>
                        {r.certs ? (
                          <><strong className={r.vulnCerts ? 'qr-res-bad-text' : ''}>{r.vulnCerts}</strong> <span className="muted">/ {r.certs}</span></>
                        ) : (
                          <span className="muted">—</span>
                        )}
                      </td>
                      <td><SemanticBadge status={VERDICT_STATUS[r.verdict[0]]}>{r.verdict[1]}</SemanticBadge></td>
                      <td>
                        <button type="button" className="cbom-act-btn" onClick={() => pickScan(active ? 'ALL' : g.id)}>
                          {active ? 'Show all' : 'Show'}
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="eng-panel">
        <EnterpriseDataTable
          tableId="qr-services"
          title={selected ? 'Services in this scan' : 'Services'}
          subtitle="Each encrypted service: its key exchange, TLS 1.3 support, certificate key and what to change. Not ready first."
          rows={[...cur.rows].sort((a, b) => ({ vulnerable: 0, unknown: 1, safe: 2 }[a.kex] - { vulnerable: 0, unknown: 1, safe: 2 }[b.kex]) || String(a.endpoint).localeCompare(String(b.endpoint), undefined, { numeric: true }))}
          hideKeys={selected ? ['scan_id'] : []}
          loading={loading && !enterpriseData}
          columns={[
            {
              key: 'endpoint',
              label: 'Service',
              render: (r) => (
                <>
                  <code>{r.endpoint}</code>
                  <div className="muted" style={{ fontSize: 11 }}>{isSsh(r.svc) ? 'SSH' : 'TLS'}{r.svc.application_name && r.svc.application_name !== 'Unassigned' ? ` · ${r.svc.application_name}` : ''}</div>
                </>
              ),
            },
            { key: 'scan_id', label: 'Scan', render: (r) => (r.scan_id ? <ScanLink id={r.scan_id} /> : '—') },
            {
              key: 'kex_groups',
              label: 'Key exchange',
              render: (r) => {
                const g = keyExchangeLabels(r.svc);
                if (!g.length) return <span className="muted">Not reported</span>;
                return (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4, maxWidth: 230, whiteSpace: 'normal' }}>
                    {g.slice(0, 3).map((x) => (
                      <SemanticBadge key={x} status={isPqcGroup(x) ? 'valid' : 'unknown'}>{x}</SemanticBadge>
                    ))}
                    {g.length > 3 && <span className="muted" style={{ fontSize: 11 }}>+{g.length - 3}</span>}
                  </div>
                );
              },
            },
            {
              key: 'quantum',
              label: 'Quantum',
              render: (r) =>
                r.kex === 'safe' ? (
                  <SemanticBadge status="valid">Quantum-safe</SemanticBadge>
                ) : r.kex === 'unknown' ? (
                  <SemanticBadge status="unknown">Not reported</SemanticBadge>
                ) : (
                  <SemanticBadge status="expired">Vulnerable</SemanticBadge>
                ),
            },
            {
              key: 'tls13_label',
              label: 'TLS 1.3',
              render: (r) => (isSsh(r.svc) ? <span className="muted">n/a</span> : r.tls13 ? <SemanticBadge status="valid">Yes</SemanticBadge> : <SemanticBadge status="expiring">No</SemanticBadge>),
            },
            { key: 'cert_key', label: 'Certificate key', render: (r) => r.cert_key || <span className="muted">—</span> },
            { key: 'todo', label: 'What to do', render: (r) => <div style={{ minWidth: 170, maxWidth: 230, whiteSpace: 'normal', fontSize: 12.5 }}>{r.todo}</div> },
          ]}
          filters={[{ key: 'quantum', label: 'Quantum' }, { key: 'tls13_label', label: 'TLS 1.3' }]}
          exportFilename="zeno-quantum-readiness.csv"
        />
      </section>
    </div>
  );
}
