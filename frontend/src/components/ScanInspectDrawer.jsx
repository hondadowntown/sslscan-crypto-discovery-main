import React, { useEffect, useMemo, useRef, useState } from 'react';
import { apiFetch } from '../api.js';
import { fmtDuration, sevBadge } from '../utils/uiHelpers.js';
import TablePagination, { usePagination } from './TablePagination.jsx';

// ---------------------------------------------------------------------------
// Scan detail drawer. The workspace API returns 20 raw evidence domains; many
// repeat each other (one row per cipher suite, copies of the asset list).
// Here they are reduced to the tabs a reader needs, one row per real thing.
// ---------------------------------------------------------------------------

const cnOf = (dn) => {
  const m = String(dn || '').match(/CN=([^/,]+)/);
  return m ? m[1] : String(dn || '');
};

const ENCRYPTION = {
  confirmed_tls: { label: 'TLS', cls: 'isx-ok' },
  confirmed_ssh: { label: 'SSH', cls: 'isx-ok' },
  confirmed_plaintext: { label: 'Plain text', cls: 'isx-bad' },
  identified_service: { label: 'No TLS seen', cls: 'isx-warn' },
  unsupported_protocol: { label: 'Not probed', cls: 'isx-muted' },
};
const encryptionOf = (s) => ENCRYPTION[s] || { label: String(s || '—').replace(/_/g, ' '), cls: 'isx-muted' };

function pqcOf(status) {
  const s = String(status || '').toLowerCase();
  if (s.includes('hybrid') || s.includes('pqc_') || s.includes('ml-kem')) return { label: 'PQC hybrid', cls: 'isx-ok' };
  if (s.includes('classical')) return { label: 'Classical only', cls: 'isx-warn' };
  return { label: '—', cls: 'isx-muted' };
}

const TYPE_CHECK_STATUS = {
  ok: { label: 'OK', cls: 'is-ok' },
  risk: { label: 'Risk', cls: 'is-risk' },
  unknown: { label: 'No answer', cls: 'is-unknown' },
  not_checked: { label: 'Not checked', cls: 'is-off' },
  info: { label: 'Info', cls: 'is-info' },
};

const WARNING_TEXT = {
  TLS_PROBE_UNSUPPORTED: 'Protocol not probed',
  ENGINE_04_LIMITATION: 'Host login not used',
  ENGINE_05_LIMITATION: 'Cloud API not available',
  ENGINE_06_LIMITATION: 'Software path skipped',
};

function exportCsv(filename, rows, cols) {
  if (!rows.length) return;
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = [cols.map((c) => esc(c.label)).join(','), ...rows.map((r) => cols.map((c) => esc(c.text ? c.text(r) : r[c.key])).join(','))];
  const url = URL.createObjectURL(new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function Pill({ v }) {
  if (v === null || v === undefined || v === '') return <span className="isx-dash">—</span>;
  return <span className={sevBadge(String(v))}>{String(v)}</span>;
}

// Build the reader-facing view of one scan from the raw workspace tabs.
function buildView(ws, result) {
  const raw = Object.fromEntries((ws?.tabs || []).map((t) => [t.id, t]));
  const items = (id) => raw[id]?.items || [];

  const services = items('services').map((s) => ({
    host: s.address || s.asset_id,
    endpoint: s.endpoint,
    protocol: s.detected_protocol || '—',
    enc: encryptionOf(s.crypto_status),
    versions: (s.tls_ssh_versions || []).join(', '),
    pqc: pqcOf(s.pqc_status),
    product: [s.product_name, s.product_version].filter(Boolean).join(' '),
    note: s.limitations || '',
  }));

  const hosts = items('infrastructure_assets').map((a) => ({
    host: a.host,
    name: a.display_name && a.display_name !== a.host ? a.display_name : '',
    type: a.asset_type || a.inferred_asset_type || '—',
    services: services.filter((s) => s.host === a.host).length,
  }));

  const algorithms = items('algorithms').map((a) => ({
    name: a.name,
    purpose: a.purpose,
    params: a.parameter_set,
    classical: a.classical_status,
    quantum: a.quantum_status,
    priority: a.migration_priority,
    used: a.affected_services_count,
    endpoints: Array.isArray(a.endpoints) ? a.endpoints : [],
    direction: a.migration_direction,
  }));

  const certificates = items('certificates').map((c) => ({
    cn: cnOf(c.subject),
    issuer: cnOf(c.issuer),
    key: `${c.pk_algorithm || '?'}${c.pk_bits ? ` ${c.pk_bits}` : ''}`,
    sig: c.signature_algorithm,
    expires: c.suspicious_flags?.length ? 'Invalid dates' : String(c.not_valid_after_iso || '').slice(0, 10),
    days: c.suspicious_flags?.length ? null : c.days_remaining,
    status: c.suspicious_flags?.length ? 'Suspicious dates' : String(c.validity_status || '').replace(/_/g, ' '),
    selfSigned: Boolean(c.self_signed),
    quantum: c.quantum_status,
    endpoints: (c.associated_endpoints || []).join(', '),
    reused: Boolean(c.public_key_reused),
  }));

  // One row per endpoint + algorithm + purpose (the raw list has one per cipher suite).
  const riskMap = new Map();
  for (const q of items('quantum_vulnerabilities')) {
    const k = `${q.endpoint}|${q.algorithm}|${q.purpose}`;
    const prev = riskMap.get(k);
    const protos = new Set([...(prev?.protocols || []), q.protocol_version].filter(Boolean));
    riskMap.set(k, {
      endpoint: q.endpoint,
      algorithm: q.named_group && q.named_group !== '—' && !String(q.algorithm).includes(q.named_group) ? `${q.algorithm} (${q.named_group})` : q.algorithm,
      purpose: q.purpose,
      protocols: [...protos].sort(),
      concern: q.quantum_classification,
      priority: q.migration_priority,
      direction: q.migration_direction,
    });
  }
  const risks = [...riskMap.values()].map((r) => ({ ...r, protocols: r.protocols.join(', ') }));

  const pqcSeen = new Set();
  const pqc = items('pqc_evidence')
    .filter((p) => !['UnsupportedCheck', 'Unknown'].includes(p.family_bucket))
    .filter((p) => { const k = `${p.endpoint}|${p.algorithm}`; if (pqcSeen.has(k)) return false; pqcSeen.add(k); return true; })
    .map((p) => ({ endpoint: p.endpoint, algorithm: p.algorithm, protocol: p.protocol, family: p.family_bucket, status: String(p.verification_status || '').replace(/_/g, ' '), fallback: p.fallback_behavior }));

  const keys = items('key_management')
    .filter((k) => /public key/i.test(k.type || ''))
    .map((k) => ({ algorithm: k.algorithm, endpoints: k.endpoints, reused: k.reused ? 'Yes' : 'No' }));

  const actions = items('migration_actions').map((m) => ({
    endpoint: m.service_endpoint,
    current: m.current_mechanism,
    protocol: m.protocol,
    concern: m.quantum_concern,
    classical: m.classical_concern,
    target: m.treatment_target,
    priority: m.priority,
    wave: m.wave,
  }));

  const warnings = items('warnings').map((w) => ({ kind: WARNING_TEXT[w.code] || String(w.code || 'Warning').replace(/_/g, ' '), target: w.target, message: w.message }));
  const limits = items('evidence_and_limitations').map((l) => ({ target: l.target, enc: encryptionOf(l.crypto_status), message: l.limitation }));

  const checks = result?.type_checks?.items || [];
  const loginItem = checks.find((c) => c.check === 'ssh_login' || c.check === 'device_login');

  return {
    job: ws?.job || {},
    hosts, services, algorithms, certificates, risks, pqc, keys, actions, warnings, limits, checks, loginItem,
    cbom: { items: items('cbom'), meta: raw.cbom?.meta || null },
    hndlAssessed: raw.hndl?.state === 'executed',
    encrypted: services.filter((s) => s.enc.cls === 'isx-ok').length,
    plain: services.filter((s) => s.enc.label === 'Plain text').length,
  };
}

const COLS = {
  hosts: [
    { key: 'host', label: 'Host', mono: true },
    { key: 'name', label: 'Name' },
    { key: 'type', label: 'Type' },
    { key: 'services', label: 'Services' },
  ],
  services: [
    { key: 'endpoint', label: 'Endpoint', mono: true },
    { key: 'protocol', label: 'Protocol' },
    { key: 'enc', label: 'Encryption', tag: true, text: (r) => r.enc.label },
    { key: 'versions', label: 'TLS / SSH versions' },
    { key: 'pqc', label: 'Key exchange', tag: true, text: (r) => r.pqc.label },
    { key: 'product', label: 'Product' },
  ],
  algorithms: [
    { key: 'name', label: 'Algorithm', strong: true },
    { key: 'purpose', label: 'Used for' },
    { key: 'params', label: 'Parameters' },
    { key: 'classical', label: 'Today', pill: true },
    { key: 'quantum', label: 'Against quantum', pill: true },
    { key: 'priority', label: 'Priority', pill: true },
    { key: 'used', label: 'Services', expand: (r) => r.endpoints },
  ],
  certificates: [
    { key: 'cn', label: 'Common name', strong: true },
    { key: 'issuer', label: 'Issuer', text: (r) => (r.selfSigned ? `${r.issuer} (self-signed)` : r.issuer) },
    { key: 'key', label: 'Key' },
    { key: 'sig', label: 'Signature' },
    { key: 'expires', label: 'Expires' },
    { key: 'days', label: 'Days left' },
    { key: 'status', label: 'Status', pill: true },
    { key: 'endpoints', label: 'Used on', mono: true },
  ],
  risks: [
    { key: 'endpoint', label: 'Endpoint', mono: true },
    { key: 'algorithm', label: 'Algorithm', strong: true },
    { key: 'purpose', label: 'Used for' },
    { key: 'protocols', label: 'Protocols' },
    { key: 'concern', label: 'Quantum concern', pill: true },
    { key: 'priority', label: 'Priority', pill: true },
  ],
  pqc: [
    { key: 'endpoint', label: 'Endpoint', mono: true },
    { key: 'algorithm', label: 'Key exchange', strong: true },
    { key: 'protocol', label: 'Protocol' },
    { key: 'status', label: 'Evidence' },
    { key: 'fallback', label: 'Fallback' },
  ],
  keys: [
    { key: 'algorithm', label: 'Public key', strong: true },
    { key: 'endpoints', label: 'Used on', mono: true },
    { key: 'reused', label: 'Same key on other endpoints' },
  ],
  actions: [
    { key: 'endpoint', label: 'Endpoint', mono: true },
    { key: 'current', label: 'Now', strong: true },
    { key: 'protocol', label: 'Protocol' },
    { key: 'concern', label: 'Why', text: (r) => [r.concern, r.classical && !/^none/i.test(r.classical) ? r.classical : ''].filter(Boolean).join(' · ') },
    { key: 'target', label: 'Change to' },
    { key: 'priority', label: 'Priority', pill: true },
  ],
  cbom: [
    { key: 'name', label: 'Component', strong: true },
    { key: 'type', label: 'Type' },
    { key: 'asset', label: 'Crypto asset type', text: (r) => r.cryptoProperties?.assetType || '' },
    { key: 'where', label: 'Seen on', mono: true, text: (r) => (r.evidence?.occurrences || []).map((o) => o.location).slice(0, 3).join(', ') },
  ],
};

function DataTable({ rows, cols, empty, filename, search }) {
  const q = search.trim().toLowerCase();
  const shown = useMemo(
    () => (q ? rows.filter((r) => cols.some((c) => String(c.text ? c.text(r) : r[c.key] ?? '').toLowerCase().includes(q))) : rows),
    [rows, cols, q],
  );
  const paged = usePagination(shown, 25);
  // A column with `expand` shows its value as a button; clicking it lists the
  // row's items (for example the services an algorithm was seen on) below it.
  const expandCol = cols.find((c) => c.expand);
  const [open, setOpen] = useState(() => new Set());
  const toggle = (r) => setOpen((prev) => {
    const next = new Set(prev);
    if (next.has(r)) next.delete(r); else next.add(r);
    return next;
  });
  if (!rows.length) return <div className="isx-empty">{empty}</div>;
  return (
    <>
      <div className="isx-table-tools">
        <span>{shown.length === rows.length ? `${rows.length} row${rows.length === 1 ? '' : 's'}` : `${shown.length} of ${rows.length}`}</span>
        <button type="button" className="arx-link" onClick={() => exportCsv(filename, shown, cols)}>↓ CSV</button>
      </div>
      <div className="isx-table">
        <table>
          <thead><tr>{cols.map((c) => <th key={c.key}>{c.label}</th>)}</tr></thead>
          <tbody>
            {paged.pageItems.map((r, i) => {
              const list = expandCol ? expandCol.expand(r) || [] : [];
              const isOpen = list.length > 0 && open.has(r);
              return (
              <React.Fragment key={i}>
              <tr className={isOpen ? 'isx-row-open' : undefined}>
                {cols.map((c) => {
                  const v = c.text ? c.text(r) : r[c.key];
                  if (c.expand && list.length) {
                    return (
                      <td key={c.key}>
                        <button type="button" className="isx-expand-btn" aria-expanded={isOpen} onClick={() => toggle(r)} title={isOpen ? 'Hide services' : 'Show services'}>
                          {String(v ?? list.length)} <span aria-hidden="true">{isOpen ? '▾' : '▸'}</span>
                        </button>
                      </td>
                    );
                  }
                  if (c.tag) return <td key={c.key}><span className={`isx-tag ${r[c.key].cls}`}>{r[c.key].label}</span></td>;
                  if (c.pill) return <td key={c.key}><Pill v={v} /></td>;
                  if (v === null || v === undefined || v === '') return <td key={c.key} className="isx-dash">—</td>;
                  if (c.mono) return <td key={c.key}><code>{String(v)}</code></td>;
                  if (c.strong) return <td key={c.key}><strong>{String(v)}</strong></td>;
                  return <td key={c.key}>{String(v)}</td>;
                })}
              </tr>
              {isOpen && (
                <tr className="isx-expand-row">
                  <td colSpan={cols.length}>
                    <span className="isx-expand-label">{expandCol.label} ({list.length})</span>
                    <div className="isx-expand-list">
                      {list.map((x) => <code key={x}>{x}</code>)}
                    </div>
                  </td>
                </tr>
              )}
              </React.Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      {paged.totalPages > 1 && (
        <TablePagination
          page={paged.page}
          totalPages={paged.totalPages}
          total={paged.total}
          pageSize={paged.pageSize}
          onPageChange={paged.setPage}
          onPageSizeChange={paged.setPageSize}
          pageSizeOptions={[25, 50, 100]}
        />
      )}
    </>
  );
}

function HostChecks({ checks }) {
  if (!checks.length) return null;
  return (
    <ul className="isx-checks">
      {checks.map((it, i) => {
        const st = TYPE_CHECK_STATUS[it.status] || TYPE_CHECK_STATUS.unknown;
        return (
          <li key={i}>
            <span className={`insp-tc-badge ${st.cls}`}>{st.label}</span>
            <div>
              <strong>{it.title}</strong>
              <small>{it.summary}</small>
              {it.source && <code>{it.source}</code>}
              {Array.isArray(it.details) && it.details.length > 0 && (
                <details className="insp-tc-details">
                  <summary>Show {it.details.length} line{it.details.length === 1 ? '' : 's'}</summary>
                  <ul>{it.details.map((d, j) => <li key={j}><code>{d}</code></li>)}</ul>
                </details>
              )}
            </div>
          </li>
        );
      })}
    </ul>
  );
}

function Summary({ v, scan, onTab }) {
  const job = v.job;
  const fmt = (t) => (t ? new Date(t).toLocaleString() : '—');
  const quantumVuln = v.algorithms.filter((a) => /shor|insufficient/i.test(a.quantum || '')).length;
  const weakNow = v.algorithms.filter((a) => /weak|legacy|broken|insecure/i.test(a.classical || '')).length;
  const expiring = v.certificates.filter((c) => c.status !== 'valid' || (typeof c.days === 'number' && c.days < 30)).length;
  const cards = [
    { label: 'Hosts', value: v.hosts.length, tab: 'hosts' },
    { label: 'Services', value: v.services.length, sub: `${v.encrypted} encrypted · ${v.services.length - v.encrypted} without TLS`, tab: 'services' },
    { label: 'Algorithms', value: v.algorithms.length, sub: `${weakNow} weak today`, tab: 'algorithms' },
    { label: 'Quantum-vulnerable', value: quantumVuln, sub: 'algorithms', tab: 'risks', bad: quantumVuln > 0 },
    { label: 'PQC hybrid', value: new Set(v.pqc.map((p) => p.endpoint)).size, sub: 'endpoints', tab: 'risks', good: v.pqc.length > 0 },
    { label: 'Certificates', value: v.certificates.length, sub: expiring ? `${expiring} invalid or < 30 days` : 'all valid', tab: 'certificates', bad: expiring > 0 },
  ];
  const facts = [
    ['Target', scan.port > 0 ? `${scan.host}:${scan.port}` : scan.host],
    ['Application', job.application],
    ['Environment', job.environment],
    ['Scanner', job.active_scanner || scan.worker_id],
    ['Requested', fmt(scan.created_at)],
    ['Finished', fmt(scan.completed_at || job.completed_at)],
    ['Scan time', fmtDuration(scan.duration_seconds)],
    ['Host login', v.loginItem ? `${v.loginItem.status === 'ok' ? 'Used' : 'Failed'} · ${v.loginItem.title.replace(/^.*·\s*/, '')}` : 'Not used (network checks only)'],
  ];
  const top = [...v.actions].sort((a, b) => String(a.priority).localeCompare(String(b.priority))).slice(0, 4);
  return (
    <div className="isx-summary">
      <div className="isx-cards">
        {cards.map((c) => (
          <button type="button" key={c.label} className={`isx-card ${c.bad ? 'is-bad' : ''} ${c.good ? 'is-good' : ''}`} onClick={() => onTab(c.tab)}>
            <span>{c.label}</span>
            <strong>{c.value}</strong>
            {c.sub && <small>{c.sub}</small>}
          </button>
        ))}
      </div>
      <div className="isx-two">
        <section>
          <h5>Scan</h5>
          <dl className="isx-facts">
            {facts.map(([k, val]) => (<React.Fragment key={k}><dt>{k}</dt><dd>{val || '—'}</dd></React.Fragment>))}
          </dl>
          {scan.message && <p className="isx-msg">{scan.message}</p>}
          {!v.hndlAssessed && (
            <p className="isx-note">Harvest-now-decrypt-later risk is not scored: set the data lifetime in Business Priorities.</p>
          )}
        </section>
        <section>
          <h5>First things to change {v.actions.length > 0 && <button type="button" className="arx-link" onClick={() => onTab('actions')}>All {v.actions.length} →</button>}</h5>
          {top.length === 0 ? (
            <p className="isx-note">No changes suggested from this scan.</p>
          ) : (
            <ul className="isx-top">
              {top.map((a, i) => (
                <li key={i}>
                  <Pill v={a.priority} />
                  <div>
                    <strong>{a.current}</strong> on <code>{a.endpoint}</code>
                    <small>{a.target}</small>
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}

// asPage: shown as a page of its own (Scan History → Inspect) instead of a drawer over the page.
export default function ScanInspectDrawer({ selectedScan, onClose, apiDownload, setMessage, asPage = false }) {
  const [workspace, setWorkspace] = useState(null);
  const [loading, setLoading] = useState(true);
  const [tab, setTab] = useState('summary');
  const [search, setSearch] = useState('');

  useEffect(() => {
    if (!selectedScan?.id) return;
    setLoading(true);
    setTab('summary');
    setSearch('');
    apiFetch(`/api/scans/${encodeURIComponent(selectedScan.id)}/workspace`)
      .then(setWorkspace)
      .catch(() => setWorkspace(null))
      .finally(() => setLoading(false));
  }, [selectedScan?.id]);

  // As a dialog: focus moves into it, Tab stays inside, and closing returns focus to the control that
  // opened it (Inspect / Evidence on the page below), so the user is back where they were.
  const dialogRef = useRef(null);
  const openerRef = useRef(undefined);
  if (openerRef.current === undefined) openerRef.current = typeof document !== 'undefined' ? document.activeElement : null;
  useEffect(() => {
    if (asPage) return undefined;
    const opener = openerRef.current;
    const node = dialogRef.current;
    dialogRef.current?.querySelector('.isx-close')?.focus();
    const onTab = (e) => {
      const box = dialogRef.current;
      if (e.key !== 'Tab' || !box) return;
      const f = [...box.querySelectorAll('button:not([disabled]), [href], input, select, [tabindex="0"]')].filter((el) => el.offsetParent !== null);
      if (!f.length) return;
      const first = f[0]; const last = f[f.length - 1];
      if (e.shiftKey && (document.activeElement === first || !box.contains(document.activeElement))) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (document.activeElement === last || !box.contains(document.activeElement))) { e.preventDefault(); first.focus(); }
    };
    window.addEventListener('keydown', onTab);
    return () => {
      window.removeEventListener('keydown', onTab);
      // Only once the dialog has really left the page (React may re-run effects while it stays open).
      setTimeout(() => {
        if (node && node.isConnected) return;
        if (opener && opener.isConnected && typeof opener.focus === 'function') opener.focus();
      }, 0);
    };
  }, [asPage]);

  useEffect(() => {
    if (asPage) return undefined; // on a page, Escape must not leave the page
    const onKey = (e) => { if (e.key === 'Escape') onClose(); };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose, asPage]);

  const result = selectedScan?.result || null;
  const v = useMemo(() => buildView(workspace, result), [workspace, result]);

  if (!selectedScan) return null;
  const scan = selectedScan;
  const meta = scan.request?.asset_metadata || {};
  const target = scan.port > 0 ? `${scan.host}:${scan.port}` : scan.host;
  const issues = v.warnings.length + v.limits.length;

  const TABS = [
    { id: 'summary', label: 'Summary' },
    { id: 'hosts', label: 'Hosts', count: v.hosts.length },
    { id: 'services', label: 'Services', count: v.services.length },
    { id: 'algorithms', label: 'Algorithms', count: v.algorithms.length },
    { id: 'certificates', label: 'Certificates', count: v.certificates.length },
    { id: 'risks', label: 'Quantum risk', count: v.risks.length },
    { id: 'keys', label: 'Keys', count: v.keys.length },
    { id: 'checks', label: 'Host checks', count: v.checks.length },
    { id: 'actions', label: 'Actions', count: v.actions.length },
    { id: 'notes', label: 'Warnings & limits', count: issues },
    { id: 'cbom', label: 'CBOM', count: v.cbom.items.length },
  ];
  const go = (id) => { setTab(id); setSearch(''); };
  const download = (ver) => apiDownload(`/api/scans/${scan.id}/cbom?version=${ver}&download=1`, `cbom-${scan.id}-${ver}.json`)
    .catch((err) => setMessage({ type: 'error', text: err.message }));
  const file = (name) => `scan-${scan.id}-${name}.csv`;

  let body;
  if (loading) body = <div className="isx-empty">Loading the scan results…</div>;
  else if (!workspace) body = <div className="isx-empty">The results of this scan could not be loaded.</div>;
  else if (tab === 'summary') body = <Summary v={v} scan={scan} onTab={go} />;
  else if (tab === 'hosts') body = <DataTable rows={v.hosts} cols={COLS.hosts} search={search} filename={file('hosts')} empty="No hosts answered." />;
  else if (tab === 'services') body = <DataTable rows={v.services} cols={COLS.services} search={search} filename={file('services')} empty="No open services were found." />;
  else if (tab === 'algorithms') body = <DataTable rows={v.algorithms} cols={COLS.algorithms} search={search} filename={file('algorithms')} empty="No algorithms were observed (no TLS or SSH service answered)." />;
  else if (tab === 'certificates') body = <DataTable rows={v.certificates} cols={COLS.certificates} search={search} filename={file('certificates')} empty="No certificates were presented." />;
  else if (tab === 'risks') {
    body = (
      <>
        <h5 className="isx-h">Quantum-vulnerable algorithms in use</h5>
        <DataTable rows={v.risks} cols={COLS.risks} search={search} filename={file('quantum-risk')} empty="No quantum-vulnerable algorithm was observed." />
        <h5 className="isx-h">Post-quantum key exchange accepted</h5>
        <DataTable rows={v.pqc} cols={COLS.pqc} search={search} filename={file('pqc')} empty="No endpoint accepted a post-quantum (ML-KEM) key exchange." />
      </>
    );
  } else if (tab === 'keys') {
    body = <DataTable rows={v.keys} cols={COLS.keys} search={search} filename={file('keys')} empty="No public keys were seen (they come from certificates and SSH host keys)." />;
  } else if (tab === 'checks') {
    body = v.checks.length ? <HostChecks checks={v.checks} /> : (
      <div className="isx-empty">
        No extra checks for this host type. A read-only login adds config, key and certificate checks on the host:
        add one on <a href="#/start">Run Scan</a> and scan again.
      </div>
    );
  } else if (tab === 'actions') body = <DataTable rows={v.actions} cols={COLS.actions} search={search} filename={file('actions')} empty="No changes suggested from this scan." />;
  else if (tab === 'notes') {
    body = (
      <>
        <h5 className="isx-h">Warnings from the scanner</h5>
        <DataTable rows={v.warnings} cols={[{ key: 'kind', label: 'Warning', strong: true }, { key: 'target', label: 'Target', mono: true }, { key: 'message', label: 'Detail' }]} search={search} filename={file('warnings')} empty="No warnings." />
        <h5 className="isx-h">What could not be checked</h5>
        <DataTable rows={v.limits} cols={[{ key: 'target', label: 'Target', mono: true }, { key: 'enc', label: 'Service', tag: true, text: (r) => r.enc.label }, { key: 'message', label: 'Limit' }]} search={search} filename={file('limits')} empty="Nothing left unchecked." />
      </>
    );
  } else if (tab === 'cbom') {
    body = (
      <>
        <div className="isx-cbom-bar">
          {v.cbom.meta && (
            <span className={v.cbom.meta.schema_valid ? 'isx-tag isx-ok' : 'isx-tag isx-bad'}>
              {v.cbom.meta.schema_valid ? 'Valid CycloneDX' : 'Schema errors'}
            </span>
          )}
          <span>Cryptographic bill of materials for this scan.</span>
          <button type="button" className="esx-btn-ghost" onClick={() => download('1.7')}>↓ CycloneDX 1.7</button>
          <button type="button" className="esx-btn-ghost" onClick={() => download('1.6')}>↓ CycloneDX 1.6</button>
        </div>
        <DataTable rows={v.cbom.items} cols={COLS.cbom} search={search} filename={file('cbom')} empty="The CBOM has no components." />
      </>
    );
  }

  const content = (
    <>
        <header className="isx-head">
          <div className="isx-head-main">
            <div className="isx-head-tags">
              <span className={sevBadge(scan.status || 'Completed')}>{scan.status || 'Completed'}</span>
              {result?.subnet && <span className="isx-chip">Subnet · {result.subnet}</span>}
              <code className="isx-chip">{scan.id}</code>
            </div>
            <h2>{meta.application_name || meta.asset_name || target}</h2>
            <p>
              <code>{target}</code>
              {meta.asset_type ? ` · ${meta.asset_type}` : ''}
              {scan.created_at ? ` · ${new Date(scan.created_at).toLocaleString()}` : ''}
            </p>
          </div>
          {asPage ? (
            <button type="button" className="esx-btn-ghost isx-back" onClick={onClose}>← Scan History</button>
          ) : (
            <button type="button" className="isx-close" onClick={onClose} aria-label="Close">✕</button>
          )}
        </header>

        <nav className="isx-tabs">
          {TABS.map((t) => (
            <button key={t.id} type="button" className={tab === t.id ? 'is-on' : ''} onClick={() => go(t.id)}>
              {t.label}{t.count !== undefined && <span>{t.count}</span>}
            </button>
          ))}
          {tab !== 'summary' && tab !== 'checks' && (
            <input type="search" className="isx-search" placeholder="Search this tab…" value={search} onChange={(e) => setSearch(e.target.value)} />
          )}
        </nav>

        <div className="isx-body" key={tab}>{body}</div>
    </>
  );

  if (asPage) {
    return <section className="isx-page" aria-label={`Scan ${scan.id}`}>{content}</section>;
  }
  return (
    <div className="drawer-backdrop" onClick={onClose}>
      <div ref={dialogRef} className="drawer isx-drawer" onClick={(e) => e.stopPropagation()} role="dialog" aria-modal="true" aria-label={`Scan ${scan.id}`}>
        {content}
      </div>
    </div>
  );
}
