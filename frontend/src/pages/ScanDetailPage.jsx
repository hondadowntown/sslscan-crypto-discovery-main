import React, { useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import {
  TLS_PROTOCOLS,
  RESULT_ORDER,
  isTls,
  isSsh,
  hasPqc,
  checkTls,
  checkSsh,
  keyExchangeGroups,
  isPqcGroup,
  uncheckedReason,
  shortDate,
  ResultPill,
  Tag,
  ProtocolCell,
  StatTile,
  PageHeader,
  Panel,
  Segmented,
} from './dashboardShared.jsx';

/* ------------------------------------------------------------------ */
/* Helpers                                                             */
/* ------------------------------------------------------------------ */

const cnOf = (dn) => {
  const m = String(dn || '').match(/CN=([^/,]+)/);
  return m ? m[1] : String(dn || '—');
};

const targetOf = (job) => (job?.port > 0 ? `${job.host}:${job.port}` : job?.host || '');
const ipOf = (endpoint) => String(endpoint || '').replace(/:\d+$/, '');
const portOf = (endpoint) => Number(String(endpoint || '').split(':').pop()) || 0;

function downloadCsv(filename, columns, rows) {
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = [columns.map((c) => esc(c.label)).join(',')];
  for (const r of rows) lines.push(columns.map((c) => esc(c.csv ? c.csv(r) : '')).join(','));
  const url = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function certProblems(c) {
  const out = [];
  if (c.suspicious_flags?.length || c.validity_status === 'suspicious_metadata') out.push('Invalid dates');
  else if (c.validity_status === 'expired') out.push('Expired');
  else if (c.days_remaining != null && c.days_remaining <= 30) out.push(`Expires in ${c.days_remaining}d`);
  if (/RSA/i.test(c.pk_algorithm) && c.pk_bits && c.pk_bits < 2048) out.push(`RSA-${c.pk_bits} key`);
  if (/sha1|md5/i.test(c.signature_algorithm || '')) out.push('SHA-1/MD5 signature');
  if (c.self_signed || c.trust_status === 'self_signed') out.push('Self-signed');
  return out;
}

/** Worst problem of a certificate: fail (weak key, expired, bad dates, SHA-1/MD5), warn (self-signed, expiring) or pass. */
function certResult(problems) {
  if (problems.some((p) => /Invalid|Expired|key|SHA-1/.test(p))) return 'fail';
  return problems.length ? 'warn' : 'pass';
}

function priorityTone(p) {
  const s = String(p || '');
  if (/^P1/.test(s)) return 'bad';
  if (/^P2/.test(s)) return 'warn';
  if (/^P[34]/.test(s)) return 'neutral';
  return 'good';
}

function statusTone(s) {
  const v = String(s || '').toLowerCase();
  if (/broken|weak|deprecated|insufficient|vulnerable/.test(v)) return 'bad';
  if (/legacy|reduced/.test(v)) return 'warn';
  if (/strong|adequate|hybrid|pqc|safe/.test(v)) return 'good';
  return 'neutral';
}

/** Generic table with an optional CSV export; each column renders its own cell. */
function DataTable({ columns, rows, empty, exportName, limit = 25, detail }) {
  const [showAll, setShowAll] = useState(false);
  useEffect(() => setShowAll(false), [rows]);
  const shown = showAll ? rows : rows.slice(0, limit);
  return (
    <>
      <div className="zd-table-scroll">
        <table className="zd-table">
          <thead>
            <tr>
              {columns.map((c) => (
                <th key={c.label} scope="col" className={c.center ? 'zd-center' : undefined}>{c.label}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {shown.length === 0 ? (
              <tr>
                <td colSpan={columns.length} className="zd-empty">{empty}</td>
              </tr>
            ) : (
              shown.map((r, i) => {
                const extra = detail ? detail(r) : null;
                return (
                  <React.Fragment key={r.__key || i}>
                    <tr className={extra ? 'zd-row-open' : undefined}>
                      {columns.map((c) => (
                        <td key={c.label} className={c.center ? 'zd-center' : undefined}>{c.cell(r)}</td>
                      ))}
                    </tr>
                    {extra && (
                      <tr className="zd-row-detail">
                        <td colSpan={columns.length}>{extra}</td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })
            )}
          </tbody>
        </table>
      </div>
      {(rows.length > limit || (exportName && rows.length > 0)) && (
        <div className="zd-table-foot">
          {rows.length > limit ? (
            <button type="button" className="zd-link-btn" onClick={() => setShowAll((v) => !v)}>
              {showAll ? 'Show less' : `Show all ${rows.length}`}
            </button>
          ) : <span />}
          {exportName && rows.length > 0 && (
            <button type="button" className="zd-link-btn" onClick={() => downloadCsv(exportName, columns, rows)}>
              Export CSV
            </button>
          )}
        </div>
      )}
    </>
  );
}

const n = (count, one, many = `${one}s`) => `${count} ${count === 1 ? one : many}`;

/** Key exchange shown for a service: named groups when reported, else the method (DHE / ECDHE / RSA). */
function keyExchangeLabels(svc) {
  const groups = keyExchangeGroups(svc);
  if (groups.length) return groups;
  const dh = Number(svc.evidence?.min_dh_bits) || 0;
  return (svc.algorithms || [])
    .filter((a) => /^(ECDHE|DHE|ECDH|DH|RSA)$/.test(a))
    .map((a) => (a === "DHE" && dh ? `DHE ${dh}-bit` : a === "RSA" ? "RSA key transport" : a));
}

const sub = (text) => (text ? <p className="zd-cell-sub">{text}</p> : null);

/** Short tags for what makes a checked service Insecure / Needs update: [label, tone]. */
function issueTags(r) {
  if (isSsh(r.svc)) {
    if (r.weak.length) return r.weak.map((a) => [a, r.result === 'fail' ? 'bad' : 'warn']);
    return r.result === 'pass' ? [] : [[r.reason, 'warn']];
  }
  const out = r.weak.map((p) => [p, 'bad']);
  for (const c of r.ciphers) out.push([c, 'bad']);
  const dh = Number(r.svc.evidence?.min_dh_bits) || 0;
  if (dh > 0 && dh < 2048) out.push([`DH-${dh}`, 'bad']);
  if (!r.enabled.has('TLS 1.3')) out.push(['No TLS 1.3', 'warn']);
  return out;
}

/** Issue tags, worst first; `ports` (optional) shows which ports each tag came from on hover. */
function IssueTags({ tags, max = 5 }) {
  if (!tags.length) return null;
  const sorted = [...tags].sort((a, b) => (a.tone === b.tone ? 0 : a.tone === 'bad' ? -1 : 1));
  return (
    <div className="zd-tag-wrap zd-issue-tags">
      {sorted.slice(0, max).map((t) => (
        <Tag key={t.label} tone={t.tone} title={t.ports ? `Port ${t.ports.join(', ')}` : undefined}>{t.label}</Tag>
      ))}
      {sorted.length > max && <span className="zd-cell-sub">+{sorted.length - max}</span>}
    </div>
  );
}

const RESULT_TONE = { fail: 'bad', warn: 'warn', pass: 'good' };
const RESULT_WORD = { fail: 'Insecure', warn: 'Needs update', pass: 'Secure' };

/** The services an algorithm was seen on, coloured by each service's security check result. */
function AlgServices({ alg, resultOf }) {
  const eps = [...(alg.endpoints || [])].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  return (
    <div className="zd-alg-detail">
      <p className="zd-alg-detail-head">
        <strong>{alg.name}</strong> was seen on {n(eps.length, 'service')}
        {alg.migration_direction ? <span className="zd-cell-sub"> · {alg.migration_direction}</span> : null}
      </p>
      <div className="zd-tag-wrap">
        {eps.map((ep) => (
          <Tag key={ep} tone={RESULT_TONE[resultOf.get(ep)] || 'neutral'} title={RESULT_WORD[resultOf.get(ep)] || 'Not checked'}>
            <span className="zd-mono">{ep}</span>
          </Tag>
        ))}
      </div>
    </div>
  );
}

const RESULT_SEGMENTS = [
  ['fail', 'Insecure', 'var(--zd-error)'],
  ['warn', 'Needs update', 'var(--zd-warning)'],
  ['pass', 'Secure', 'var(--zd-success)'],
  ['plain', 'Plain HTTP', '#94a3b8'],
  ['unchecked', 'Not checked', '#cbd5e1'],
];

/** Donut of results with a clickable legend; clicking a slice or legend item filters the table below. */
function ResultDonut({ counts, unit, value, onPick, hint }) {
  const segs = RESULT_SEGMENTS.filter(([k]) => counts[k] > 0);
  const total = segs.reduce((sum, [k]) => sum + counts[k], 0);
  const R = 42;
  const C = 2 * Math.PI * R;
  let offset = 0;
  const pick = (k) => onPick(value === k ? 'all' : k);
  return (
    <div className="zd-donut-wrap">
      <svg viewBox="0 0 110 110" className="zd-donut" role="img" aria-label={`${total} ${unit}`}>
        <circle cx="55" cy="55" r={R} fill="none" stroke="#eef0f6" strokeWidth="14" />
        {segs.map(([k, label, color]) => {
          const len = (C * counts[k]) / total;
          const el = (
            <circle
              key={k}
              cx="55"
              cy="55"
              r={R}
              fill="none"
              stroke={color}
              strokeWidth={value === k ? 18 : 14}
              strokeDasharray={`${len} ${C - len}`}
              strokeDashoffset={-offset}
              transform="rotate(-90 55 55)"
              className="zd-donut-seg"
              onClick={() => pick(k)}
            >
              <title>{`${label}: ${counts[k]}`}</title>
            </circle>
          );
          offset += len;
          return el;
        })}
        <text x="55" y="54" textAnchor="middle" className="zd-donut-num">{total}</text>
        <text x="55" y="69" textAnchor="middle" className="zd-donut-unit" style={unit.length > 9 ? { fontSize: 7.5, letterSpacing: 0 } : undefined}>{unit}</text>
      </svg>
      <div className="zd-donut-side">
        <ul className="zd-donut-legend">
          {RESULT_SEGMENTS.filter(([k]) => k in counts).map(([k, label, color]) => (
            <li key={k}>
              <button
                type="button"
                className={`zd-donut-item ${value === k ? 'is-active' : ''}`}
                disabled={!counts[k]}
                onClick={() => pick(k)}
              >
                <i style={{ background: color }} />
                <span>{label}</span>
                <strong>{counts[k]}</strong>
              </button>
            </li>
          ))}
        </ul>
        <p className="zd-donut-hint">
          {value === 'all' ? hint : (
            <button type="button" className="zd-link-btn" onClick={() => onPick('all')}>Show all {unit}</button>
          )}
        </p>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Page                                                                */
/* ------------------------------------------------------------------ */

export default function ScanDetailPage({ scanId, scans, onBack, onRescan, onDelete, deletingId, rescanningId, apiDownload, setMessage }) {
  const [scan, setScan] = useState(null);
  const [ws, setWs] = useState(null);
  const [error, setError] = useState('');
  const [tab, setTab] = useState('summary');
  const [checkFilter, setCheckFilter] = useState('all');
  const [hostFilter, setHostFilter] = useState('all');
  const [openAlg, setOpenAlg] = useState(null);
  const [certFilter, setCertFilter] = useState('all');
  const [openCert, setOpenCert] = useState(null);

  const liveStatus = (scans || []).find((s) => s.id === scanId)?.status;

  useEffect(() => {
    setTab('summary');
    setCheckFilter('all');
    setHostFilter('all');
    setCertFilter('all');
    setOpenAlg(null);
    setOpenCert(null);
  }, [scanId]);

  useEffect(() => {
    if (!scanId) return undefined;
    let alive = true;
    setError('');
    Promise.all([
      apiFetch(`/api/scans/${encodeURIComponent(scanId)}`),
      apiFetch(`/api/scans/${encodeURIComponent(scanId)}/workspace`).catch(() => null),
    ])
      .then(([s, w]) => {
        if (!alive) return;
        setScan(s);
        setWs(w);
      })
      .catch((err) => alive && setError(err.message || 'Scan not found'));
    return () => {
      alive = false;
    };
    // Reload when the scan's status changes (e.g. it finishes while the page is open).
  }, [scanId, liveStatus]);

  const items = (id) => ws?.tabs?.find((t) => t.id === id)?.items || [];
  const job = ws?.job || scan || {};

  const model = useMemo(() => {
    const assets = items('infrastructure_assets');
    const services = [...items('services')].sort(
      (a, b) => ipOf(a.endpoint).localeCompare(ipOf(b.endpoint), undefined, { numeric: true }) || a.port - b.port
    );
    const certs = items('certificates').filter((c) => !c.chain_role || c.chain_role === 'leaf');
    const algorithms = items('algorithms');
    // The backend suggests hybrid ML-KEM for every classical key exchange; on a service that already
    // offers it, say so instead of asking for it again.
    const pqcEndpoints = new Set(items('services').filter(hasPqc).map((s) => s.endpoint));
    const actions = items('migration_actions').map((a) => {
      if (!pqcEndpoints.has(a.service_endpoint)) return a;
      if (a.purpose === 'Key Establishment') {
        return { ...a, done: true, treatment_target: 'Hybrid ML-KEM is already offered. Remove classical-only groups once all clients support ML-KEM.' };
      }
      if (/Key Transport|Public-Key Encryption/i.test(`${a.purpose} ${a.quantum_concern}`)) {
        return { ...a, treatment_target: 'Remove TLS_RSA_* key-transport suites (no forward secrecy). Hybrid ML-KEM is already offered on TLS 1.3.' };
      }
      return a;
    });
    const warnings = items('warnings');
    const pqcEvidence = items('pqc_evidence').filter((p) => !['UnsupportedCheck', 'Unknown'].includes(p.family_bucket));

    const tlsRows = services
      .filter(isTls)
      .map((s) => ({ svc: s, ...checkTls(s), __key: s.endpoint }))
      .sort((a, b) => RESULT_ORDER[a.result] - RESULT_ORDER[b.result] || a.svc.endpoint.localeCompare(b.svc.endpoint, undefined, { numeric: true }));
    const sshRows = services.filter(isSsh).map((s) => ({ svc: s, ...checkSsh(s), __key: s.endpoint }));
    const checked = [...tlsRows, ...sshRows];
    const unchecked = services.filter((s) => !isTls(s) && !isSsh(s));
    const plain = unchecked.filter((s) => ['confirmed_plaintext', 'identified_service'].includes(s.crypto_status) && /http/i.test(s.detected_protocol || ''));
    const certByEp = new Map();
    for (const c of certs) for (const ep of c.associated_endpoints || []) certByEp.set(ep, c);
    const badCerts = certs.filter((c) => certProblems(c).length);

    // One row per host for subnet scans.
    const hostMap = new Map();
    for (const a of assets) {
      const ip = String(a.host || '').split(':')[0];
      if (!hostMap.has(ip)) hostMap.set(ip, { ip, asset: a, svcs: [] });
    }
    for (const s of services) {
      const ip = ipOf(s.endpoint);
      if (!hostMap.has(ip)) hostMap.set(ip, { ip, asset: null, svcs: [] });
      hostMap.get(ip).svcs.push(s);
    }
    const hosts = Array.from(hostMap.values())
      .map((h) => {
        const tls = tlsRows.filter((r) => ipOf(r.svc.endpoint) === h.ip);
        const ssh = sshRows.filter((r) => ipOf(r.svc.endpoint) === h.ip);
        const all = [...tls, ...ssh];
        const result = all.length ? all.reduce((w, r) => (RESULT_ORDER[r.result] < RESULT_ORDER[w] ? r.result : w), 'pass') : null;
        // Issue tags across the host's ports, each listing the ports it was seen on.
        const tagMap = new Map();
        for (const r of all) {
          for (const [label, tone] of issueTags(r)) {
            if (!tagMap.has(label)) tagMap.set(label, { label, tone, ports: [] });
            tagMap.get(label).ports.push(r.svc.port);
          }
        }
        const plainHttp = h.svcs.some((s) => ['confirmed_plaintext', 'identified_service'].includes(s.crypto_status) && /http/i.test(s.detected_protocol || ''));
        return {
          ...h,
          __key: h.ip,
          issues: [...tagMap.values()],
          category: result || (plainHttp ? 'plain' : 'unchecked'),
          ports: h.svcs.map((s) => s.port).sort((x, y) => x - y),
          protocols: [...new Set(all.flatMap((r) => r.svc.tls_ssh_versions || []))].sort(),
          pqc: all.some((r) => hasPqc(r.svc)),
          result,
          note: all.length ? all.filter((r) => r.result !== 'pass').map((r) => `${r.svc.port}: ${r.reason}`).join('; ') : h.asset?.last_scan_error ? `Scan failed: ${h.asset.last_scan_error}` : h.svcs.length ? h.svcs.map((s) => `${s.port}: ${uncheckedReason(s)}`).join('; ') : 'No open ports found',
        };
      })
      .sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));

    // Findings, worst first.
    const findings = [];
    const old = tlsRows.filter((r) => r.weak.length);
    const ciphers = tlsRows.filter((r) => r.ciphers.length);
    const noTls13 = tlsRows.filter((r) => !r.enabled.has('TLS 1.3'));
    const weakDh = tlsRows.filter((r) => (Number(r.svc.evidence?.min_dh_bits) || 0) > 0 && r.svc.evidence.min_dh_bits < 2048);
    const sshBad = sshRows.filter((r) => r.result !== 'pass');
    const pqcSvcs = checked.filter((r) => hasPqc(r.svc));
    if (old.length) findings.push({ tone: 'bad', tab: 'checks', text: `${old.length} of ${n(tlsRows.length, 'TLS service')} allow${old.length === 1 ? 's' : ''} old protocols (${[...new Set(old.flatMap((r) => r.weak))].join(', ')}).` });
    if (ciphers.length) findings.push({ tone: 'bad', tab: 'checks', text: `${n(ciphers.length, 'TLS service')} accept${ciphers.length === 1 ? 's' : ''} weak ciphers (${[...new Set(ciphers.flatMap((r) => r.ciphers))].slice(0, 4).join(', ')}).` });
    if (weakDh.length) findings.push({ tone: 'bad', tab: 'checks', text: `${n(weakDh.length, 'TLS service')} use${weakDh.length === 1 ? 's' : ''} DH parameters below 2048 bits.` });
    const weakKeys = certs.filter((c) => /RSA/i.test(c.pk_algorithm) && c.pk_bits && c.pk_bits < 2048);
    if (weakKeys.length) findings.push({ tone: 'bad', tab: 'certificates', text: `${n(weakKeys.length, 'certificate')} use${weakKeys.length === 1 ? 's an RSA key' : ' RSA keys'} below 2048 bits.` });
    const invalid = certs.filter((c) => certProblems(c).some((p) => /Invalid|Expired/.test(p)));
    if (invalid.length) findings.push({ tone: 'bad', tab: 'certificates', text: `${n(invalid.length, 'certificate')} ${invalid.length === 1 ? 'is expired or has' : 'are expired or have'} invalid dates.` });
    if (sshBad.length) findings.push({ tone: 'bad', tab: 'checks', text: `${n(sshBad.length, 'SSH service')} still offer${sshBad.length === 1 ? 's' : ''} weak algorithms.` });
    if (noTls13.length) findings.push({ tone: 'warn', tab: 'quantum', text: `${noTls13.length} of ${n(tlsRows.length, 'TLS service')} ${noTls13.length === 1 ? 'has' : 'have'} no TLS 1.3, so post-quantum key exchange is not possible there.` });
    const selfSigned = certs.filter((c) => c.self_signed || c.trust_status === 'self_signed');
    if (selfSigned.length) findings.push({ tone: 'warn', tab: 'certificates', text: `${n(selfSigned.length, 'certificate')} ${selfSigned.length === 1 ? 'is' : 'are'} self-signed.` });
    if (plain.length) findings.push({ tone: 'warn', tab: 'ports', text: `${n(plain.length, 'port')} serve${plain.length === 1 ? 's' : ''} plain HTTP without encryption.` });
    if (checked.length) {
      findings.push(
        pqcSvcs.length
          ? { tone: 'good', tab: 'quantum', text: `${pqcSvcs.length} of ${n(checked.length, 'encrypted service')} offer${pqcSvcs.length === 1 ? 's' : ''} hybrid post-quantum key exchange (${[...new Set(pqcSvcs.flatMap((r) => keyExchangeGroups(r.svc).filter(isPqcGroup)))].join(', ')}).` }
          : { tone: 'warn', tab: 'quantum', text: checked.length === 1 ? 'The encrypted service does not offer post-quantum key exchange.' : `None of the ${checked.length} encrypted services offer post-quantum key exchange.` }
      );
    }
    if (checked.length && !findings.some((f) => f.tone === 'bad')) findings.unshift({ tone: 'good', tab: 'checks', text: 'No outdated protocols, weak ciphers or weak certificate keys found.' });

    return { assets, services, certs, algorithms, actions, warnings, pqcEvidence, tlsRows, sshRows, checked, unchecked, plain, certByEp, badCerts, hosts, findings };
  }, [ws]);

  if (error) {
    return (
      <div className="z-dash">
        <PageHeader title="Scan not found" subtitle={error}>
          <button type="button" className="zd-btn-secondary" onClick={onBack}>← Back</button>
        </PageHeader>
      </div>
    );
  }
  if (!scan) {
    return (
      <div className="z-dash">
        <div className="zd-card-lg" style={{ textAlign: 'center', padding: 36 }}>
          <p className="zd-subtitle">Loading scan {scanId}…</p>
        </div>
      </div>
    );
  }

  const isSubnet = /\//.test(scan.host || '') || model.hosts.length > 1;
  const running = /queued|running|pending|scanning/i.test(scan.status || '');
  const failed = model.checked.filter((r) => r.result === 'fail').length;
  const meta = scan.request?.asset_metadata || {};
  const title = meta.asset_name || scan.result?.actual_asset_name || targetOf(scan);

  const TABS = [
    ['summary', 'Summary', true],
    ['hosts', `Hosts (${model.hosts.length})`, isSubnet],
    ['checks', `Security checks (${model.checked.length})`, model.checked.length > 0],
    ['quantum', 'Quantum readiness', model.checked.length > 0],
    ['certificates', `Certificates (${model.certs.length})`, model.certs.length > 0],
    ['algorithms', `Algorithms (${model.algorithms.length})`, model.algorithms.length > 0],
    ['ports', `Open ports (${model.services.length})`, model.services.length > 0],
    ['actions', `Actions (${model.actions.filter((a) => !a.done).length})`, model.actions.length > 0],
    ['warnings', `Warnings (${model.warnings.length})`, model.warnings.length > 0],
  ].filter((t) => t[2]);
  const activeTab = TABS.some((t) => t[0] === tab) ? tab : 'summary';
  const csvName = (part) => `scan-${scan.id}-${part}.csv`;

  /* ---------------- tab bodies ---------------- */

  const summary = (
    <>
      <section className={`zd-kpi-grid ${isSubnet ? "zd-kpi-grid-5" : ""}`} aria-label="Scan summary">
        {isSubnet && (
          <StatTile label="Hosts found" value={model.hosts.length} foot={`${scan.host}`} onClick={() => setTab('hosts')} />
        )}
        <StatTile
          label="Encrypted services"
          value={model.checked.length}
          unit={`/ ${model.services.length} ports`}
          foot={`${model.tlsRows.length} TLS · ${model.sshRows.length} SSH · ${model.plain.length} plain HTTP`}
          onClick={model.services.length ? () => setTab('ports') : undefined}
        />
        <StatTile
          label="Insecure services"
          value={failed}
          unit={`/ ${model.checked.length}`}
          tone={failed ? 'error' : model.checked.length ? 'success' : undefined}
          foot={failed ? 'Old protocols, weak ciphers or small DH keys' : 'All services securely configured'}
          onClick={model.checked.length ? () => setTab('checks') : undefined}
        />
        <StatTile
          label="Quantum-safe services"
          value={model.checked.filter((r) => hasPqc(r.svc)).length}
          unit={`/ ${model.checked.length}`}
          foot="Offer hybrid ML-KEM key exchange"
          onClick={model.checked.length ? () => setTab('quantum') : undefined}
        />
        <StatTile
          label="Certificate issues"
          value={model.badCerts.length}
          unit={`/ ${model.certs.length}`}
          tone={model.badCerts.length ? 'warning' : undefined}
          foot="Weak key, invalid dates or self-signed"
          onClick={model.certs.length ? () => setTab('certificates') : undefined}
        />
      </section>

      <section className="zd-split-12">
        <article className="zd-card-lg zd-col-7">
          <header className="zd-card-head">
            <h2 className="zd-h2">Key findings</h2>
          </header>
          {running ? (
            <p className="zd-empty-text">The scan is still running. Results appear here when it finishes.</p>
          ) : model.findings.length === 0 ? (
            <p className="zd-empty-text">
              {model.services.length ? 'No encrypted service was found on the open ports.' : 'No open ports were found on this target.'}
            </p>
          ) : (
            <ul className="zd-findings">
              {model.findings.map((f) => (
                <li key={f.text} className="zd-finding">
                  <span className={`zd-sev zd-sev-${f.tone}`} aria-hidden="true" />
                  <span className="zd-finding-text">{f.text}</span>
                  {TABS.some((t) => t[0] === f.tab) && (
                    <button type="button" className="zd-link-btn" onClick={() => setTab(f.tab)}>View →</button>
                  )}
                </li>
              ))}
            </ul>
          )}
        </article>

        <article className="zd-card-lg zd-col-5 zd-card-top">
          <header className="zd-card-head">
            <h2 className="zd-h2">Scan details</h2>
          </header>
          <dl className="zd-dl">
            {[
              ['Target', <span className="zd-mono">{targetOf(scan)}</span>],
              ['Application', job.application || meta.application_name],
              ['Environment', job.environment || meta.environment],
              ['Status', scan.status],
              ['Scanner', job.active_scanner || scan.worker_id],
              ['Started', shortDate(job.started_at || scan.created_at)],
              ['Duration', scan.duration_seconds != null ? `${Math.round(scan.duration_seconds)} s` : running ? 'Running…' : '—'],
              ...(scan.message && !/^Scan completed/i.test(scan.message) ? [['Scanner message', scan.message]] : []),
            ].map(([k, v]) => (
              <div key={k} className="zd-dl-row">
                <dt className="zd-dl-dt">{k}</dt>
                <dd>{v || '—'}</dd>
              </div>
            ))}
          </dl>
        </article>
      </section>
    </>
  );

  const countBy = (rows, key) => {
    const c = {};
    for (const r of rows) c[key(r)] = (c[key(r)] || 0) + 1;
    return c;
  };
  const hostCounts = { fail: 0, warn: 0, pass: 0, plain: 0, unchecked: 0, ...countBy(model.hosts, (h) => h.category) };
  const shownHosts = hostFilter === 'all' ? model.hosts : model.hosts.filter((h) => h.category === hostFilter);

  const hostsTab = (
    <Panel
      title="Hosts"
      hint="Every live host found in the range, with its worst check result."
    >
      <div className="zd-donut-band">
        <ResultDonut
          counts={hostCounts}
          unit="hosts"
          value={hostFilter}
          onPick={setHostFilter}
          hint="Click a colour to filter the hosts."
        />
      </div>
      <DataTable
        exportName={csvName('hosts')}
        empty="No hosts in this filter."
        rows={shownHosts}
        columns={[
          { label: 'Host', cell: (h) => <><p className="zd-mono zd-strong">{h.ip}</p>{h.asset?.display_name !== h.ip && sub(h.asset?.display_name)}</>, csv: (h) => h.ip },
          { label: 'Type', cell: (h) => h.asset?.asset_type || '—', csv: (h) => h.asset?.asset_type },
          { label: 'Open ports', cell: (h) => <span className="zd-mono">{h.ports.join(', ') || '—'}</span>, csv: (h) => h.ports.join(' ') },
          { label: 'Protocols', cell: (h) => h.protocols.length ? <div className="zd-tag-wrap">{h.protocols.map((p) => <Tag key={p} tone={/SSL|1\.0|1\.1/.test(p) ? 'bad' : 'good'}>{p}</Tag>)}</div> : <span className="zd-cell-sub">None</span>, csv: (h) => h.protocols.join(' ') },
          { label: 'PQC', center: true, cell: (h) => (h.result ? (h.pqc ? <Tag tone="good">Yes</Tag> : <Tag>No</Tag>) : '—'), csv: (h) => (h.result ? (h.pqc ? 'Yes' : 'No') : '') },
          {
            label: 'Result',
            cell: (h) =>
              h.result ? (
                <div className="zd-result-cell">
                  <ResultPill result={h.result} />
                  <IssueTags tags={h.issues} />
                </div>
              ) : (
                <div className="zd-result-cell">
                  <Tag tone={h.category === 'plain' ? 'warn' : 'neutral'}>{h.category === 'plain' ? 'Plain HTTP' : 'Not checked'}</Tag>
                  {h.category !== 'plain' && <span className="zd-cell-sub">{h.note}</span>}
                </div>
              ),
            csv: (h) => `${h.result || h.category}: ${h.note}`,
          },
        ]}
      />
    </Panel>
  );

  const shownChecks = checkFilter === 'all' ? model.tlsRows : model.tlsRows.filter((r) => r.result === checkFilter);
  const checksTab = (
    <>
      {model.tlsRows.length > 0 && (
        <Panel
          title="TLS security check"
          hint="SSL 2.0 – TLS 1.1 should be Off, TLS 1.3 should be On, no weak ciphers."
        >
          <div className="zd-donut-band">
            <ResultDonut
              counts={{ fail: 0, warn: 0, pass: 0, ...countBy(model.tlsRows, (r) => r.result) }}
              unit="services"
              value={checkFilter}
              onPick={setCheckFilter}
              hint={
                <>
                  Click a colour to filter the services.
                  {model.plain.length > 0 && (
                    <>
                      {' '}{n(model.plain.length, 'more port')} serve{model.plain.length === 1 ? 's' : ''} plain HTTP with no encryption —{' '}
                      <button type="button" className="zd-link-btn" onClick={() => setTab('ports')}>Open ports →</button>
                    </>
                  )}
                </>
              }
            />
          </div>
          <DataTable
            exportName={csvName('tls-checks')}
            empty="Nothing in this filter."
            rows={shownChecks}
            columns={[
              { label: 'Endpoint', cell: (r) => <p className="zd-mono zd-strong">{r.svc.endpoint}</p>, csv: (r) => r.svc.endpoint },
              ...TLS_PROTOCOLS.map((p) => ({
                label: p.label,
                center: true,
                cell: (r) => <ProtocolCell on={r.enabled.has(p.label)} deprecated={p.deprecated} preferred={p.preferred} />,
                csv: (r) => (r.enabled.has(p.label) ? 'On' : 'Off'),
              })),
              {
                label: 'Result',
                cell: (r) => (
                  <div className="zd-result-cell">
                    <ResultPill result={r.result} />
                    <IssueTags tags={issueTags(r).map(([label, tone]) => ({ label, tone }))} />
                  </div>
                ),
                csv: (r) => `${r.result}: ${r.reason}`,
              },
            ]}
          />
        </Panel>
      )}
      {model.sshRows.length > 0 && (
        <Panel title="SSH security check" hint="SSH 2.0 only, no SHA-1 key exchange, no ssh-rsa / ssh-dss host keys, no CBC or MD5.">
          <DataTable
            exportName={csvName('ssh-checks')}
            empty="No SSH services."
            rows={model.sshRows}
            columns={[
              { label: 'Endpoint', cell: (r) => <p className="zd-mono zd-strong">{r.svc.endpoint}</p>, csv: (r) => r.svc.endpoint },
              { label: 'Version', cell: (r) => r.version, csv: (r) => r.version },
              {
                label: 'Result',
                cell: (r) => (
                  <div className="zd-result-cell">
                    <ResultPill result={r.result} />
                    <IssueTags tags={issueTags(r).map(([label, tone]) => ({ label, tone }))} />
                  </div>
                ),
                csv: (r) => `${r.result}: ${r.reason}${r.weak.length ? ` (${r.weak.join(' ')})` : ''}`,
              },
            ]}
          />
        </Panel>
      )}
    </>
  );

  const quantumTab = (
    <Panel
      title="Quantum readiness per service"
      hint="Post-quantum key exchange needs TLS 1.3 (or a modern SSH server) and a hybrid ML-KEM group. Certificates are still classical everywhere today."
    >
      <DataTable
        exportName={csvName('quantum')}
        empty="No encrypted services."
        rows={model.checked}
        columns={[
          { label: 'Endpoint', cell: (r) => <p className="zd-mono zd-strong">{r.svc.endpoint}</p>, csv: (r) => r.svc.endpoint },
          {
            label: 'TLS 1.3',
            center: true,
            cell: (r) => (isSsh(r.svc) ? <Tag>SSH</Tag> : r.enabled.has('TLS 1.3') ? <Tag tone="good">On</Tag> : <Tag tone="warn">Off</Tag>),
            csv: (r) => (isSsh(r.svc) ? 'SSH' : r.enabled.has('TLS 1.3') ? 'On' : 'Off'),
          },
          {
            label: 'Key exchange',
            cell: (r) => {
              const g = keyExchangeLabels(r.svc);
              if (!g.length) return <span className="zd-cell-sub">Not reported</span>;
              return <div className="zd-tag-wrap">{g.slice(0, 5).map((x) => <Tag key={x} tone={isPqcGroup(x) ? 'good' : 'neutral'}>{x}</Tag>)}{g.length > 5 && <span className="zd-cell-sub">+{g.length - 5}</span>}</div>;
            },
            csv: (r) => keyExchangeLabels(r.svc).join(' '),
          },
          {
            label: 'Certificate key',
            cell: (r) => {
              const c = model.certByEp.get(r.svc.endpoint);
              return c ? `${c.pk_algorithm || '?'}${c.pk_bits ? `-${c.pk_bits}` : ''}` : '—';
            },
            csv: (r) => {
              const c = model.certByEp.get(r.svc.endpoint);
              return c ? `${c.pk_algorithm}-${c.pk_bits || ''}` : '';
            },
          },
          {
            label: 'Status',
            cell: (r) =>
              hasPqc(r.svc) ? (
                <><Tag tone="good">Quantum-safe key exchange</Tag>{sub('Certificate signature is still classical')}</>
              ) : (
                <><Tag tone="bad">Not quantum-safe</Tag>{sub(isTls(r.svc) && !r.enabled.has('TLS 1.3') ? 'Enable TLS 1.3 first, then a hybrid ML-KEM group' : 'Enable a hybrid ML-KEM group (e.g. X25519MLKEM768)')}</>
              ),
            csv: (r) => (hasPqc(r.svc) ? 'Quantum-safe key exchange' : 'Not quantum-safe'),
          },
        ]}
      />
    </Panel>
  );

  const resultOf = new Map(model.checked.map((r) => [r.svc.endpoint, r.result]));

  const certRows = model.certs.map((c) => {
    const problems = certProblems(c);
    return { ...c, __key: c.id, problems, result: certResult(problems) };
  });
  const shownCerts = certFilter === 'all' ? certRows : certRows.filter((c) => c.result === certFilter);

  const certsTab = (
    <Panel title="Certificates" hint="Server certificates presented during the TLS handshake.">
      <div className="zd-donut-band">
        <ResultDonut
          counts={{ fail: 0, warn: 0, pass: 0, ...countBy(certRows, (c) => c.result) }}
          unit="certificates"
          value={certFilter}
          onPick={setCertFilter}
          hint="Insecure: weak key, expired, invalid dates or SHA-1/MD5 signature. Needs update: self-signed or expiring within 30 days."
        />
      </div>
      <DataTable
        exportName={csvName('certificates')}
        empty="No certificates in this filter."
        rows={shownCerts}
        detail={(c) =>
          openCert === c.__key ? <AlgServices alg={{ name: cnOf(c.subject), endpoints: c.associated_endpoints }} resultOf={resultOf} /> : null
        }
        columns={[
          { label: 'Common name', cell: (c) => <><p className="zd-strong">{cnOf(c.subject)}</p>{sub(`Issuer: ${cnOf(c.issuer)}`)}</>, csv: (c) => cnOf(c.subject) },
          {
            label: 'Used on',
            cell: (c) => {
              const eps = c.associated_endpoints || [];
              if (eps.length <= 2) return <span className="zd-mono">{eps.join(', ') || '—'}</span>;
              return (
                <>
                  <span className="zd-mono">{eps[0]}</span>{' '}
                  <button
                    type="button"
                    className={`zd-count-btn ${openCert === c.__key ? 'is-open' : ''}`}
                    aria-expanded={openCert === c.__key}
                    onClick={() => setOpenCert(openCert === c.__key ? null : c.__key)}
                  >
                    +{eps.length - 1} <span aria-hidden="true">{openCert === c.__key ? '▴' : '▾'}</span>
                  </button>
                </>
              );
            },
            csv: (c) => (c.associated_endpoints || []).join(' '),
          },
          { label: 'Key', cell: (c) => <Tag tone={c.problems.some((p) => /key/.test(p)) ? 'bad' : 'neutral'}>{`${c.pk_algorithm || '?'}${c.pk_bits ? `-${c.pk_bits}` : ''}`}</Tag>, csv: (c) => `${c.pk_algorithm}-${c.pk_bits || ''}` },
          { label: 'Signature', cell: (c) => <span className={/sha1|md5/i.test(c.signature_algorithm || '') ? 'zd-tone-error' : undefined}>{c.signature_algorithm || '—'}</span>, csv: (c) => c.signature_algorithm },
          {
            label: 'Expires',
            cell: (c) => (c.problems.includes('Invalid dates') ? <span className="zd-tone-error">Invalid dates</span> : <>{String(c.not_valid_after_iso || '').slice(0, 10) || '—'}{c.days_remaining != null && sub(c.days_remaining < 0 ? `Expired ${-c.days_remaining}d ago` : `${c.days_remaining} days left`)}</>),
            csv: (c) => String(c.not_valid_after_iso || '').slice(0, 10),
          },
          {
            label: 'Result',
            cell: (c) => (
              <div className="zd-result-cell">
                <ResultPill result={c.result} />
                <IssueTags tags={c.problems.map((p) => ({ label: p, tone: /Self|Expires in/.test(p) ? 'warn' : 'bad' }))} />
              </div>
            ),
            csv: (c) => `${c.result}: ${c.problems.join('; ') || 'OK'}`,
          },
        ]}
      />
    </Panel>
  );

  const algorithmsTab = (
    <Panel title="Algorithms in use" hint="Every algorithm seen in the handshakes and certificates, with its classical and quantum status.">
      <DataTable
        exportName={csvName('algorithms')}
        empty="No algorithms."
        rows={[...model.algorithms]
          .map((a) => ({ ...a, __key: a.id || a.name }))
          .sort((a, b) => String(a.migration_priority || 'Z').localeCompare(String(b.migration_priority || 'Z')))}
        columns={[
          { label: 'Algorithm', cell: (a) => <><p className="zd-strong">{a.name}</p>{a.parameter_set && a.parameter_set !== a.name && sub(a.parameter_set)}</>, csv: (a) => a.name },
          { label: 'Used for', cell: (a) => a.function_group || a.purpose || '—', csv: (a) => a.function_group || a.purpose },
          { label: 'Classical', cell: (a) => <Tag tone={statusTone(a.classical_status)}>{a.classical_status || '—'}</Tag>, csv: (a) => a.classical_status },
          { label: 'Quantum', cell: (a) => <Tag tone={statusTone(a.quantum_status)}>{a.quantum_status || '—'}</Tag>, csv: (a) => a.quantum_status },
          { label: 'Priority', cell: (a) => <Tag tone={priorityTone(a.migration_priority)}>{a.migration_priority || '—'}</Tag>, csv: (a) => a.migration_priority },
          ...(model.checked.length > 1
            ? [{
                label: 'Services',
                center: true,
                cell: (a) =>
                  (a.endpoints || []).length ? (
                    <button
                      type="button"
                      className={`zd-count-btn ${openAlg === a.__key ? 'is-open' : ''}`}
                      aria-expanded={openAlg === a.__key}
                      onClick={() => setOpenAlg(openAlg === a.__key ? null : a.__key)}
                      title="Show the services that use it"
                    >
                      {a.affected_services_count ?? a.endpoints.length} <span aria-hidden="true">{openAlg === a.__key ? '▴' : '▾'}</span>
                    </button>
                  ) : (a.affected_services_count ?? '—'),
                csv: (a) => `${a.affected_services_count ?? ''} ${(a.endpoints || []).join(' ')}`.trim(),
              }]
            : []),
        ]}
        detail={(a) => (openAlg === a.__key ? <AlgServices alg={a} resultOf={resultOf} /> : null)}
      />
    </Panel>
  );

  const portsTab = (
    <Panel title="Open ports" hint="Every open port the scan found and what was checked on it.">
      <DataTable
        exportName={csvName('ports')}
        empty="No open ports."
        rows={model.services.map((s) => ({ ...s, __key: s.endpoint }))}
        columns={[
          { label: 'Endpoint', cell: (s) => <p className="zd-mono zd-strong">{s.endpoint}</p>, csv: (s) => s.endpoint },
          { label: 'Service', cell: (s) => <>{String(s.detected_protocol || '—').toUpperCase()}{sub([s.product_name, s.product_version].filter(Boolean).join(' '))}</>, csv: (s) => s.detected_protocol },
          {
            label: 'Encryption',
            cell: (s) => (isTls(s) || isSsh(s) ? <div className="zd-tag-wrap">{(s.tls_ssh_versions || []).map((v) => <Tag key={v} tone={/SSL|1\.0|1\.1/.test(v) ? 'bad' : 'good'}>{v}</Tag>)}</div> : <Tag tone={/plaintext|identified/.test(s.crypto_status) ? 'warn' : 'neutral'}>{uncheckedReason(s)}</Tag>),
            csv: (s) => (isTls(s) || isSsh(s) ? (s.tls_ssh_versions || []).join(' ') : uncheckedReason(s)),
          },
          {
            label: 'Result',
            cell: (s) => {
              const c = isTls(s) ? checkTls(s) : isSsh(s) ? checkSsh(s) : null;
              return c ? <><ResultPill result={c.result} />{c.result !== 'pass' && sub(c.reason)}</> : /http/i.test(s.detected_protocol || '') && /plaintext|identified/.test(s.crypto_status) ? <Tag tone="warn">No encryption</Tag> : <span className="zd-cell-sub">Not checked</span>;
            },
            csv: (s) => {
              const c = isTls(s) ? checkTls(s) : isSsh(s) ? checkSsh(s) : null;
              return c ? `${c.result}: ${c.reason}` : 'not checked';
            },
          },
        ]}
      />
    </Panel>
  );

  const actionsTab = (
    <Panel title="Recommended actions" hint="What to change on each service, most urgent first.">
      <DataTable
        exportName={csvName('actions')}
        empty="No actions."
        rows={[...model.actions]
          .map((a) => ({ ...a, __key: a.id }))
          .sort((a, b) => Number(!!a.done) - Number(!!b.done) || String(a.priority).localeCompare(String(b.priority)) || String(a.service_endpoint).localeCompare(String(b.service_endpoint), undefined, { numeric: true }))}
        columns={[
          { label: 'Endpoint', cell: (a) => <p className="zd-mono zd-strong">{a.service_endpoint}</p>, csv: (a) => a.service_endpoint },
          { label: 'Current', cell: (a) => <>{a.current_mechanism}{sub(a.protocol)}</>, csv: (a) => a.current_mechanism },
          { label: 'Problem', cell: (a) => <>{a.quantum_concern}{a.classical_concern && !/^None/.test(a.classical_concern) && sub(a.classical_concern)}</>, csv: (a) => a.quantum_concern },
          { label: 'Change to', cell: (a) => <span className="zd-cell-sub">{a.treatment_target}</span>, csv: (a) => a.treatment_target },
          { label: 'Priority', cell: (a) => (a.done ? <Tag tone="good">Already offered</Tag> : <Tag tone={priorityTone(a.priority)}>{a.priority}</Tag>), csv: (a) => (a.done ? 'Already offered' : a.priority) },
        ]}
      />
    </Panel>
  );

  const warningsTab = (
    <Panel title="Scan warnings" hint="Problems the scanner hit while running.">
      <DataTable
        empty="No warnings."
        rows={model.warnings}
        columns={[
          { label: 'Target', cell: (w) => <span className="zd-mono">{w.target || '—'}</span> },
          { label: 'Stage', cell: (w) => w.stage || '—' },
          { label: 'Message', cell: (w) => w.message || w.code },
        ]}
      />
    </Panel>
  );

  const BODY = { summary, hosts: hostsTab, checks: checksTab, quantum: quantumTab, certificates: certsTab, algorithms: algorithmsTab, ports: portsTab, actions: actionsTab, warnings: warningsTab };

  return (
    <div className="z-dash">
      <PageHeader
        title={title}
        subtitle={
          <>
            <ResultPill result={/fail|cancel/i.test(scan.status) ? 'fail' : /warn|running|queued/i.test(scan.status) ? 'warn' : 'pass'}>{scan.status}</ResultPill>
            <span className="zd-dot-sep" />
            <span className="zd-mono">{scan.id}</span>
            <span className="zd-dot-sep" />
            {isSubnet ? 'Subnet scan' : 'Host scan'} · <span className="zd-mono">{targetOf(scan)}</span>
            {scan.completed_at && (
              <>
                <span className="zd-dot-sep" />
                {shortDate(scan.completed_at)}
              </>
            )}
          </>
        }
      >
        <button type="button" className="zd-btn-secondary" onClick={onBack}>← Back</button>
      </PageHeader>

      {model.warnings.length > 0 && activeTab !== 'warnings' && (
        <div className="zd-card zd-scan-warn">
          {model.warnings.length} scan warning{model.warnings.length > 1 ? 's' : ''}: {model.warnings[0].message}{' '}
          <button type="button" className="zd-link-btn" onClick={() => setTab('warnings')}>View →</button>
        </div>
      )}

      <div className="zd-scan-tabs">
        <Segmented options={TABS.map(([id, label]) => [id, label])} value={activeTab} onChange={setTab} />
      </div>

      {!ws && !running ? (
        <div className="zd-card-lg"><p className="zd-empty-text">Detailed results are not available for this scan.</p></div>
      ) : (
        BODY[activeTab]
      )}
    </div>
  );
}
