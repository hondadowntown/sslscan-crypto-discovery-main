// PAGE-014 Certificate Inventory: pure logic, shared by the page and its tests.
//
// How the server decides validity (backend/src/services/evidenceProcessor.js, evaluateCertificateValidity):
// - Reference time: the "report" basis is the time the server built the data (UTC); the
//   "observation" basis is the last observed time of the asset the certificate was first seen on (UTC).
// - Dates (notBefore / notAfter) are read from the certificate and never changed.
// - No notAfter, or one that cannot be read -> validity_status "unverified", days_remaining null.
// - A 1970-era date or notAfter before notBefore -> "suspicious_metadata".
// - Then not_yet_valid / expired / expiring (within the methodology window, 30 days by default) / valid.
// - A certificate inside its validity window whose DER fingerprint was not verified is also sent as
//   "unverified". So the server value mixes two things; dateState() separates them.

export const DATE_STATES = {
  invalid_dates: { label: 'Invalid dates', tone: 'suspicious' },
  dates_unknown: { label: 'Dates unknown', tone: 'unknown' },
  not_yet_valid: { label: 'Not yet valid', tone: 'warning' },
  expired: { label: 'Expired', tone: 'expired' },
  expiring: { label: 'Expiring soon', tone: 'expiring' },
  in_validity: { label: 'Within validity', tone: 'valid' },
};

export const TRUST_STATES = {
  self_signed: { label: 'Self-signed', tone: 'warning', note: 'Issued by itself; no certificate authority vouches for it.' },
  ca_issued_observed: { label: 'CA-issued (chain not validated)', tone: 'info', note: 'Issued by another certificate; the chain was not checked against a trust store.' },
  unverified_chain: { label: 'Unknown', tone: 'unknown', note: 'The issuer could not be confirmed from the captured data.' },
  trusted_chain: { label: 'Trusted chain', tone: 'success', note: 'The chain the server sent was checked against the scanner\'s trust store and is trusted.' },
  untrusted_chain: { label: 'Not trusted', tone: 'error', note: 'The chain the server sent was checked against the scanner\'s trust store and is not trusted.' },
};

// Revocation status from the scanner's OCSP / CRL check of the server certificate.
export const REVOCATION_STATES = {
  good: { label: 'Not revoked', tone: 'success', note: 'A signed OCSP answer or CRL says the certificate is not revoked.' },
  revoked: { label: 'Revoked', tone: 'error', note: 'The OCSP responder or the CRL lists this certificate as revoked.' },
  unknown: { label: 'Unknown', tone: 'unknown', note: 'The OCSP / CRL check gave no signed answer.' },
  not_listed: { label: 'No OCSP / CRL', tone: 'unknown', note: 'The certificate names no OCSP responder or CRL, so revocation cannot be checked.' },
};

const SOURCE_TEXT = {
  good: 'not revoked', revoked: 'revoked', unknown: 'unknown', not_listed: 'not listed in the certificate',
  not_checked: 'not checked', error: 'no answer',
};

export function revocationOf(c) {
  if (!c?.revocation_status) return { label: 'Not checked', tone: 'unknown', note: 'No chain / revocation check for this certificate (intermediate, or scanned before this check existed).' };
  return REVOCATION_STATES[c.revocation_status] || { label: String(c.revocation_status), tone: 'unknown', note: '' };
}

// "OCSP: not revoked (signed answer) · CRL: no answer (timed out)"
export function revocationDetail(c) {
  const k = c?.chain_check;
  if (!k) return '';
  const part = (name, x, signedKey) => {
    if (!x?.status) return '';
    const signed = x.status === 'good' || x.status === 'revoked' ? (x[signedKey] ? ' (signed answer)' : ' (signature not verified)') : '';
    return `${name}: ${SOURCE_TEXT[x.status] || x.status}${signed}${x.error ? ` (${x.error})` : ''}${x.revoked_at ? ` on ${x.revoked_at}` : ''}`;
  };
  return [part('OCSP', k.ocsp, 'response_verified'), part('CRL', k.crl, 'signature_verified')].filter(Boolean).join(' · ');
}

export const BASIS = {
  report: {
    label: 'Report date',
    explain: 'Validity is calculated against the time this data was built (UTC). Use it to see what is expired today.',
  },
  observation: {
    label: 'Scan observation date',
    explain: 'Validity is calculated against the time each certificate\'s asset was last observed by a scan (UTC). Use it to see what clients saw then.',
  },
};

export function dateState(c) {
  const v = c?.validity_status;
  if (v === 'suspicious_metadata') return 'invalid_dates';
  if (v === 'not_yet_valid' || v === 'expired' || v === 'expiring') return v;
  if (v === 'valid') return 'in_validity';
  // "unverified": no usable dates, or dates fine but the fingerprint was not verified.
  if (c?.days_remaining === null || c?.days_remaining === undefined) return 'dates_unknown';
  return c.days_remaining >= 0 ? 'in_validity' : 'expired';
}

export function invalidDateReason(c) {
  const f = c?.suspicious_flags || [];
  if (f.includes('EPOCH_DEFAULT_TIMESTAMP_1970')) return 'Dates are from 1970 (a device clock that was never set); clients treat it as expired.';
  if (f.includes('INVERTED_VALIDITY_WINDOW')) return 'The end date is before the start date.';
  if (f.includes('UNPARSEABLE_NOT_VALID_AFTER')) return 'The end date could not be read.';
  if (f.includes('MISSING_VALIDITY_DATES')) return 'The scan did not capture validity dates.';
  return '';
}

export const utcDate = (iso) => {
  if (!iso) return '';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
};

// "Expired 977 days before the report date" / "39 days left at the scan observation date".
export function daysText(c, basis = c?.date_basis_type) {
  const d = c?.days_remaining;
  if (d === null || d === undefined) return 'No end date to count from';
  const at = basis === 'observation' ? 'the scan observation date' : 'the report date';
  if (d < 0) return `Ended ${-d} ${-d === 1 ? 'day' : 'days'} before ${at}`;
  return `${d} ${d === 1 ? 'day' : 'days'} left at ${at}`;
}

export function trustOf(c) {
  return TRUST_STATES[c?.trust_status] || { label: c?.trust_status ? String(c.trust_status) : 'Unknown', tone: 'unknown', note: '' };
}

export const keyLabel = (c) => (c?.pk_algorithm && c.pk_algorithm !== 'Unknown' ? `${c.pk_algorithm}${c.pk_bits ? `-${c.pk_bits}` : ''}` : 'Unknown');

// Adds the derived fields the table filters and sorts on; the API fields are kept as they are.
export function certRows(items) {
  return (items || []).map((c) => ({
    ...c,
    date_state: DATE_STATES[dateState(c)].label,
    trust_label: trustOf(c).label,
    revocation_label: revocationOf(c).label,
    key_label: keyLabel(c),
    identity_label: c.fingerprint_verified ? 'DER verified' : 'Provisional ID',
  }));
}

export function certSummary(items) {
  const rows = items || [];
  const by = (fn) => rows.reduce((m, c) => { const k = fn(c); m[k] = (m[k] || 0) + 1; return m; }, {});
  return {
    total: rows.length,
    dates: by(dateState),
    trust: by((c) => c.trust_status || 'unknown'),
    verified: rows.filter((c) => c.fingerprint_verified).length,
  };
}

// Certificates whose date state differs between two payloads (same certificate ID).
export function basisChanges(a, b) {
  const other = new Map((b || []).map((c) => [c.id, c]));
  return (a || []).filter((c) => other.has(c.id) && dateState(c) !== dateState(other.get(c.id))).length;
}

// The chain as captured for the endpoint: leaf first. A self-signed certificate sent twice is its own root.
export function chainOf(c) {
  const peers = Array.isArray(c?.chain_peers) && c.chain_peers.length ? c.chain_peers : [{ id: c?.id, role: c?.chain_role || 'leaf', subject: c?.subject, issuer: c?.issuer, pk: keyLabel(c), sig: c?.signature_algorithm, validity_status: c?.validity_status }];
  return peers.map((p, i) => ({ ...p, self: i > 0 && p.id === peers[0].id }));
}

const dt = (v) => utcDate(v) || '';
// Every certificate field, grouped as identity, trust, validity, key and use.
export const CERT_FIELDS = [
  { key: 'subject', label: 'Subject DN', group: 'Identity' },
  { key: 'sans', label: 'Subject alternative names', group: 'Identity' },
  { key: 'serial_number', label: 'Serial number', group: 'Identity' },
  { key: 'identity_label', label: 'Identity', group: 'Identity' },
  { key: 'fingerprint_verified', label: 'DER fingerprint verified', group: 'Identity', format: (v) => (v ? 'Yes' : 'No') },
  { key: 'der_sha256', label: 'DER SHA-256', group: 'Identity' },
  { key: 'provisional_metadata_id', label: 'Provisional ID', group: 'Identity' },
  { key: 'id', label: 'Certificate ID', group: 'Identity' },
  { key: 'issuer', label: 'Issuer DN', group: 'Trust and chain' },
  { key: 'trust_label', label: 'Trust', group: 'Trust and chain' },
  { key: 'trust_status', label: 'Trust (API value)', group: 'Trust and chain' },
  { key: 'self_signed', label: 'Self-signed', group: 'Trust and chain', format: (v) => (v ? 'Yes' : 'No') },
  { key: 'chain_verify_error', label: 'Why not trusted', group: 'Trust and chain' },
  { key: 'revocation_label', label: 'Revocation', group: 'Trust and chain' },
  { key: 'chain_check', label: 'OCSP / CRL', group: 'Trust and chain', format: (v, r) => revocationDetail(r) },
  { key: 'chain_checked_at', label: 'Chain checked at', group: 'Trust and chain', format: dt },
  { key: 'revocation_status', label: 'Revocation (API value)', group: 'Trust and chain' },
  { key: 'ocsp_status', label: 'OCSP (API value)', group: 'Trust and chain' },
  { key: 'crl_status', label: 'CRL (API value)', group: 'Trust and chain' },
  { key: 'chain_role', label: 'Chain role', group: 'Trust and chain' },
  { key: 'chain_peers', label: 'Captured chain', group: 'Trust and chain', format: (v) => (Array.isArray(v) && v.length ? `${v.length} ${v.length === 1 ? 'certificate' : 'certificates'} (shown below)` : '') },
  { key: 'date_state', label: 'Date status', group: 'Validity' },
  { key: 'days_remaining', label: 'Days left', group: 'Validity', formatEmpty: true, format: (v, r) => daysText(r) },
  { key: 'date_basis_type', label: 'Date basis', group: 'Validity', format: (v) => BASIS[v]?.label || String(v) },
  { key: 'date_basis_iso', label: 'Reference time', group: 'Validity', format: dt },
  { key: 'not_valid_before_iso', label: 'Valid from', group: 'Validity', format: dt },
  { key: 'not_valid_after_iso', label: 'Valid until', group: 'Validity', format: dt },
  { key: 'raw_not_valid_before', label: 'Valid from (as captured)', group: 'Validity' },
  { key: 'raw_not_valid_after', label: 'Valid until (as captured)', group: 'Validity' },
  { key: 'validity_status', label: 'Validity (API value)', group: 'Validity' },
  { key: 'suspicious_flags', label: 'Date flags', group: 'Validity' },
  { key: 'key_label', label: 'Public key', group: 'Key' },
  { key: 'pk_algorithm', label: 'Key algorithm', group: 'Key' },
  { key: 'pk_bits', label: 'Key size (bits)', group: 'Key' },
  { key: 'spki_sha256', label: 'SPKI SHA-256', group: 'Key' },
  { key: 'public_key_reused', label: 'Key reused', group: 'Key', format: (v, r) => (v ? `Yes, on ${r.public_key_reuse_endpoints} endpoints` : 'No') },
  { key: 'public_key_reuse_endpoints', label: 'Endpoints with this key', group: 'Key' },
  { key: 'signature_algorithm', label: 'Signature algorithm', group: 'Key' },
  { key: 'classical_status', label: 'Classical status', group: 'Key' },
  { key: 'quantum_status', label: 'Quantum status', group: 'Key' },
  { key: 'pqc_status', label: 'PQC status', group: 'Key' },
  { key: 'associated_endpoints', label: 'Endpoints', group: 'Where it is used' },
  { key: 'associated_endpoints_count', label: 'Endpoint count', group: 'Where it is used' },
  { key: 'associated_assets', label: 'Assets', group: 'Where it is used' },
  { key: 'associated_assets_count', label: 'Asset count', group: 'Where it is used' },
  { key: 'associated_services', label: 'Services', group: 'Where it is used' },
  { key: 'associated_services_count', label: 'Service count', group: 'Where it is used' },
  { key: 'associated_applications', label: 'Applications', group: 'Where it is used' },
  { key: 'associated_applications_count', label: 'Application count', group: 'Where it is used' },
];
export const CERT_DEFAULT_COLUMNS = ['subject', 'date_state', 'not_valid_after_iso', 'trust_label', 'revocation_label', 'key_label', 'quantum_status', 'associated_endpoints_count'];
