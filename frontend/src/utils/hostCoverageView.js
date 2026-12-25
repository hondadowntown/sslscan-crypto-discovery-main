// PAGE-017 Coverage & Evidence: one row per host, with a state that says what is known.
//
// Port buckets come from the shared definition in portPopulation.js (the Executive and the
// Assessment Coverage dashboards use it too), so the three pages cannot disagree:
//   checked   = TLS or SSH read (confirmed_tls, confirmed_ssh)
//   plain     = the service answered without encryption (confirmed_plaintext, identified_service)
//   unchecked = anything else: the encryption state is unknown.
// A host state follows from its ports. A host with no open port is "no open ports" only if it was
// scanned; a host that was never scanned is unknown, never "no encryption".
import { portBucket } from './portPopulation.js';
import { formatEvidenceUtc } from './uiHelpers.js';

export const HOST_STATES = {
  assessed: { label: 'Encryption checked', short: 'Checked', meaning: 'TLS or SSH was read on at least one port. Other ports on the host may still be plaintext or unchecked; they are listed.' },
  plaintext: { label: 'Plaintext only', short: 'Plaintext only', meaning: 'Every open port answered without encryption. The state is known: traffic to this host is not encrypted.' },
  unknown: { label: 'Not assessed (unknown)', short: 'Not assessed', meaning: 'The encryption state is unknown: the host was not scanned, the scan failed, or no open port could be checked.' },
  no_ports: { label: 'No open ports found', short: 'No open ports', meaning: 'The host was scanned and no open TCP port answered, so there was nothing to check.' },
};
export const STATE_ORDER = ['assessed', 'plaintext', 'unknown', 'no_ports'];

// Canonical cause codes: the backend's service crypto_status values, plus three host-level codes.
export const CAUSES = {
  confirmed_tls: { label: 'TLS read', next: 'No action needed for coverage. Review any diagnostics.' },
  confirmed_ssh: { label: 'SSH read', next: 'No action needed for coverage. Review any diagnostics.' },
  confirmed_plaintext: { label: 'Plaintext confirmed', next: 'Enable TLS on this port, or confirm with the owner that plaintext is acceptable here.' },
  identified_service: { label: 'Service without TLS', next: 'Enable TLS on this port, or confirm with the owner that plaintext is acceptable here.' },
  unsupported_protocol: { label: 'Protocol not checkable', next: 'The TLS/SSH scanner cannot read this protocol. Confirm its encryption with the service owner or a protocol-specific tool.' },
  failed_handshake: { label: 'Handshake failed', next: 'Check the service’s TLS configuration, then scan again.' },
  open_port_only: { label: 'Service not identified', next: 'Identify the service on this port, then scan again.' },
  not_assessed: { label: 'Not scanned yet', next: 'Run a scan for this host.' },
  scan_error: { label: 'Scan failed', next: 'Check that the scanner can reach the host (address, firewall, scanner online), then scan again.' },
  not_scanned: { label: 'Not scanned yet', next: 'Run a scan for this host.' },
  no_open_ports: { label: 'No open ports', next: 'None, unless services are expected here. If so, check firewall rules and the scope, then scan again.' },
};
const CONNECT_FAIL = /could not open a connection|timed out|connection refused/i;
const UNKNOWN_PRIORITY = ['scan_error', 'failed_handshake', 'open_port_only', 'unsupported_protocol', 'not_assessed'];

export function causeFor(code, svc = {}) {
  const c = CAUSES[code];
  if (!c) return { code, label: `Unrecognised status “${code}”`, next: 'The scanner returned a status this page does not know. Read the raw evidence below.' };
  if (code === 'failed_handshake' && CONNECT_FAIL.test(`${svc.limitations || ''} ${svc.last_scan_error || ''}`)) {
    return { code, label: 'Connection failed', next: 'Check that the scanner can reach the host and port, then scan again.' };
  }
  return { code, ...c };
}

/** Shortens long text at a word boundary, so a raw error cannot stretch a table row. */
export function shorten(text, max = 120) {
  const s = String(text ?? '').replace(/\s+/g, ' ').trim();
  if (s.length <= max) return { text: s, cut: false };
  const at = s.lastIndexOf(' ', max - 1);
  return { text: `${s.slice(0, at > max * 0.6 ? at : max - 1)}…`, cut: true };
}

const plainReason = (svc) => {
  switch (svc.crypto_status) {
    case 'confirmed_tls': return `TLS ${(svc.tls_ssh_versions || []).join(', ') || 'read'}`;
    case 'confirmed_ssh': return `${(svc.tls_ssh_versions || [])[0] || 'SSH'} read`;
    case 'confirmed_plaintext': return 'Plain HTTP, no encryption';
    case 'identified_service': return `${String(svc.detected_protocol || 'Service').toUpperCase()}, no TLS detected`;
    case 'unsupported_protocol': return `${String(svc.detected_protocol || 'This service').toUpperCase()} does not use direct TLS`;
    case 'failed_handshake': return CONNECT_FAIL.test(svc.limitations || '') ? 'Connection failed during the scan' : 'TLS handshake failed';
    case 'open_port_only': return 'Port open, service not identified';
    case 'not_assessed': return 'Not scanned yet';
    default: return svc.crypto_status || 'Unknown';
  }
};

/** Per-port evidence: what was found, the canonical code, the raw text and when. */
export function portEvidence(svc) {
  const code = svc.last_scan_error ? 'scan_error' : svc.crypto_status || 'unknown';
  const raw = [svc.last_scan_error, svc.limitations].filter(Boolean).join(' — ');
  return {
    port: svc.port,
    endpoint: svc.endpoint,
    bucket: portBucket(svc),
    protocol: svc.detected_protocol || '',
    code,
    cause: causeFor(code, svc),
    reason: svc.last_scan_error ? `Scan failed: ${svc.last_scan_error}` : plainReason(svc),
    raw,
    observed_at: svc.last_observed || null,
    scan_id: svc.scan_id || null,
  };
}

/**
 * Hosts from the analysed enterprise data. `diagnose(checkedServices)` returns the diagnostic
 * flags for the checked ports (the page passes the shared TLS/SSH checks); tests may pass none.
 */
export function buildHosts(enterpriseData, diagnose = () => []) {
  const assets = Array.isArray(enterpriseData?.assets) ? enterpriseData.assets : [];
  const services = Array.isArray(enterpriseData?.services) ? enterpriseData.services : [];
  const assetById = new Map(assets.map((a) => [a.id, a]));
  const hostMap = new Map();
  const hostOf = (a) => String(a.host || '').trim();

  for (const a of assets) {
    const host = hostOf(a);
    if (!host || host.includes('/')) continue; // a subnet record is not a host
    const h = hostMap.get(host) || { ip: host, name: null, applications: new Set(), services: new Map(), scanId: null, lastAssessed: null, scanError: null, assetIds: [] };
    h.assetIds.push(a.id);
    if (a.display_name && a.display_name !== host && !h.name) h.name = a.display_name;
    if (a.application && a.application !== 'Unassigned') h.applications.add(a.application);
    if (a.last_scan_error) h.scanError = a.last_scan_error;
    if (a.last_assessed && (!h.lastAssessed || String(a.last_assessed) > String(h.lastAssessed))) {
      h.lastAssessed = a.last_assessed;
      if (a.latest_scan_id) h.scanId = a.latest_scan_id;
    } else if (!h.scanId && a.latest_scan_id) h.scanId = a.latest_scan_id;
    hostMap.set(host, h);
  }
  for (const s of services) {
    const a = assetById.get(s.asset_id);
    const h = a && hostMap.get(hostOf(a));
    if (!h || !(Number(s.port) > 0)) continue; // port 0 marks a host that has not been scanned
    const prev = h.services.get(s.port);
    // Two records for one port (e.g. a subnet scan and a direct scan): keep the checked one.
    if (!prev || (portBucket(prev) !== 'checked' && portBucket(s) === 'checked')) h.services.set(s.port, s);
  }

  const hosts = [];
  for (const h of hostMap.values()) {
    const svcs = [...h.services.values()].sort((x, y) => x.port - y.port);
    const ports = svcs.map(portEvidence);
    const checked = svcs.filter((s) => portBucket(s) === 'checked');
    const plain = ports.filter((p) => p.bucket === 'plain');
    const unchecked = ports.filter((p) => p.bucket === 'unchecked');

    let state; let cause; let reason; let raw = '';
    if (checked.length) {
      state = 'assessed';
      const kinds = [checked.some((s) => s.crypto_status === 'confirmed_tls') && 'TLS', checked.some((s) => s.crypto_status === 'confirmed_ssh') && 'SSH'].filter(Boolean).join(' + ');
      const extra = [plain.length && `${plain.length} plaintext (${plain.map((p) => p.port).join(', ')})`, unchecked.length && `${unchecked.length} not checked (${unchecked.map((p) => p.port).join(', ')})`].filter(Boolean);
      reason = `${kinds} read on ${checked.length} of ${ports.length} open ${ports.length === 1 ? 'port' : 'ports'}${extra.length ? `; ${extra.join('; ')}` : ''}.`;
      const worst = unchecked[0] || plain[0];
      cause = worst ? worst.cause : causeFor(checked[0].crypto_status);
    } else if (h.scanError) {
      state = 'unknown'; cause = causeFor('scan_error'); reason = h.scanError; raw = h.scanError;
    } else if (unchecked.length) {
      state = 'unknown';
      const rank = (p) => { const i = UNKNOWN_PRIORITY.indexOf(p.code); return i < 0 ? UNKNOWN_PRIORITY.length : i; };
      const top = unchecked.slice().sort((a, b) => rank(a) - rank(b))[0];
      cause = top.cause;
      reason = unchecked.map((p) => `${p.port}: ${p.reason}`).join('; ') + (plain.length ? `; ${plain.length} plaintext (${plain.map((p) => p.port).join(', ')})` : '');
    } else if (plain.length) {
      state = 'plaintext'; cause = plain[0].cause; reason = plain.map((p) => `${p.port}: ${p.reason}`).join('; ');
    } else if (h.lastAssessed) {
      state = 'no_ports'; cause = causeFor('no_open_ports'); reason = 'Scanned; no open TCP port answered.';
    } else {
      state = 'unknown'; cause = causeFor('not_scanned'); reason = 'No scan result is recorded for this host.';
    }
    if (!raw) raw = ports.filter((p) => p.raw).map((p) => `${p.port}: ${p.raw}`).join('\n');

    const flags = checked.length ? diagnose(checked) : [];
    hosts.push({
      ip: h.ip,
      name: h.name || h.ip,
      application: [...h.applications].join(', ') || 'Unassigned',
      state,
      state_label: HOST_STATES[state].label,
      cause_code: cause.code,
      cause_label: cause.label,
      next_step: state === 'assessed' && !plain.length && !unchecked.length && flags.length ? 'Fix the diagnostics listed, then scan again to confirm.' : cause.next,
      reason,
      raw_evidence: raw,
      open_ports: ports.map((p) => p.port),
      checked_ports: ports.filter((p) => p.bucket === 'checked').map((p) => p.port),
      plaintext_ports: plain.map((p) => p.port),
      unchecked_ports: unchecked.map((p) => p.port),
      protocols: [...new Set(checked.flatMap((s) => s.tls_ssh_versions || []))].sort(),
      pqc: checked.some((s) => s.pqc_status === 'hybrid_advertised_or_negotiated' || s.pqc_status === 'pure_pqc'),
      diag_flags: flags,
      last_assessed: h.lastAssessed,
      last_assessed_text: formatEvidenceUtc(h.lastAssessed) || 'Never',
      scan_id: h.scanId,
      ports,
    });
  }
  return hosts.sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));
}

export function stateCounts(hosts) {
  const c = Object.fromEntries(STATE_ORDER.map((s) => [s, 0]));
  for (const h of hosts) c[h.state] = (c[h.state] || 0) + 1;
  return c;
}

export function filterHosts(hosts, { state = 'ALL', q = '' } = {}) {
  const needle = q.trim().toLowerCase();
  return hosts.filter((h) => {
    if (state !== 'ALL' && h.state !== state) return false;
    if (!needle) return true;
    return [h.ip, h.name, h.application, h.state_label, h.cause_label, h.reason, h.raw_evidence, h.protocols.join(' '), h.open_ports.join(' '), h.diag_flags.join(' ')]
      .join(' ').toLowerCase().includes(needle);
  });
}

/** Protocol adoption among checked hosts: each bar is a share of the same denominator. */
export function protocolAdoption(hosts) {
  const checked = hosts.filter((h) => h.state === 'assessed');
  const m = new Map();
  for (const h of checked) for (const p of h.protocols) m.set(p, (m.get(p) || 0) + 1);
  return {
    denominator: checked.length,
    rows: [...m.entries()].map(([name, count]) => ({ name, count, deprecated: /ssl|1\.0|1\.1/i.test(name) }))
      .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name)),
  };
}

// Every host field, for the Columns menu and the Details drawer. `ports` is shown as its own table.
export const HOST_FIELDS = [
  { key: 'ip', label: 'Host / IP', group: 'Host' },
  { key: 'name', label: 'Name', group: 'Host' },
  { key: 'application', label: 'Application', group: 'Host' },
  { key: 'state_label', label: 'Coverage state', group: 'Coverage' },
  { key: 'state_meaning', label: 'What this state means', group: 'Coverage' },
  { key: 'cause_label', label: 'Main reason', group: 'Coverage' },
  { key: 'cause_code', label: 'Cause code', group: 'Coverage' },
  { key: 'reason', label: 'Finding', group: 'Coverage' },
  { key: 'next_step', label: 'Next step', group: 'Coverage' },
  { key: 'open_ports', label: 'Open ports', group: 'Ports', format: (v) => (v.length ? v.join(', ') : 'None') , formatEmpty: true },
  { key: 'checked_ports', label: 'TLS / SSH read', group: 'Ports', format: (v) => (v.length ? v.join(', ') : 'None'), formatEmpty: true },
  { key: 'plaintext_ports', label: 'Plaintext', group: 'Ports', format: (v) => (v.length ? v.join(', ') : 'None'), formatEmpty: true },
  { key: 'unchecked_ports', label: 'Not checked', group: 'Ports', format: (v) => (v.length ? v.join(', ') : 'None'), formatEmpty: true },
  { key: 'protocols', label: 'Protocols read', group: 'Ports', format: (v) => (v.length ? v.join(', ') : 'None'), formatEmpty: true },
  { key: 'diag_flags', label: 'Diagnostics', group: 'Ports', format: (v) => (v.length ? v.join('; ') : 'None'), formatEmpty: true },
  { key: 'last_assessed_text', label: 'Last assessed', group: 'Evidence' },
  { key: 'scan_id', label: 'Latest scan ID', group: 'Evidence' },
  { key: 'raw_evidence', label: 'Raw evidence text', group: 'Evidence' },
];
export function drawerRecord(host) {
  const { ports, last_assessed, state, pqc, ...rest } = host;
  return { ...rest, state_meaning: HOST_STATES[state]?.meaning || '' };
}
