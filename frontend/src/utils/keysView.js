import { utcDate } from './certificateView.js';

// PAGE-015 Cryptographic Keys: pure logic, shared by the page and its tests.
//
// Two different kinds of evidence (backend/src/services/evidenceProcessor.js and src/cbom.js):
// 1. Certificate public keys: one row per SPKI SHA-256 (SHA-256 of the certificate's DER
//    SubjectPublicKeyInfo), given by the scanner or computed from the captured PEM. This fingerprint
//    is the canonical key identity: the same value on two endpoints or in two certificates is the
//    same public key, so reuse can be shown ("reused" = more than one endpoint or certificate).
// 2. Observed key material: register records of key exchange, RSA key transport, certificate and
//    SSH host keys. They name an algorithm and size on an endpoint; no fingerprint is captured, so
//    they describe key types and cannot show reuse. Key exchange keys are made for each session.
// Only public information is involved; sanitizeRecord() still drops any secret-looking field.

const SECRET_KEY = /(private|secret|passw|passphrase|credential|token|api[_-]?key|pem|der_b64)/i;
const SECRET_VALUE = /-----BEGIN [A-Z ]*PRIVATE KEY-----|-----BEGIN OPENSSH PRIVATE KEY-----/;

// Copy of a record without fields that could hold private material, at any depth.
export function sanitizeRecord(v) {
  if (Array.isArray(v)) return v.map(sanitizeRecord);
  if (v && typeof v === 'object') {
    const out = {};
    for (const [k, x] of Object.entries(v)) {
      if (SECRET_KEY.test(k)) continue;
      if (typeof x === 'string' && SECRET_VALUE.test(x)) continue;
      out[k] = sanitizeRecord(x);
    }
    return out;
  }
  return v;
}

export const shortFp = (fp) => (fp ? `${String(fp).slice(0, 16)}…` : '');
const keyType = (alg, bits) => (alg ? `${alg}${bits ? `-${bits}` : ''}` : 'Unknown');

export function reuseText(k) {
  if (!k?.reused) return 'Not reused';
  const parts = [];
  if (k.endpoint_count > 1) parts.push(`${k.endpoint_count} endpoints`);
  if (k.certificate_count > 1) parts.push(`${k.certificate_count} certificates`);
  return `Reused: ${parts.join(', ')}`;
}

// Certificate public key rows, each traced to its certificates (by ID) and endpoints.
export function publicKeyRows(spki, certItems) {
  const byId = new Map((certItems || []).map((c) => [c.id, c]));
  return (spki || []).map((k) => {
    const certs = (k.certificate_ids || []).map((id) => byId.get(id)).filter(Boolean);
    return sanitizeRecord({
      ...k,
      key_type: keyType(k.pk_algorithm, k.pk_bits),
      reuse_label: k.reused ? 'Reused' : 'Not reused',
      reuse_text: reuseText(k),
      certificate_subjects: certs.map((c) => c.subject),
      untraced_certificates: (k.certificate_ids || []).length - certs.length,
    });
  });
}

export function keySummary(spki, certItems) {
  const keys = spki || [];
  const certs = certItems || [];
  return {
    keys: keys.length,
    reused: keys.filter((k) => k.reused).length,
    reusedEndpoints: keys.filter((k) => k.reused).reduce((n, k) => n + (k.endpoint_count || 0), 0),
    certificates: certs.length,
    withoutFingerprint: certs.filter((c) => !c.spki_sha256).length,
  };
}

export const CLAIM_LABELS = {
  negotiated: 'Negotiated in a handshake',
  offered_by_server: 'Offered by the server',
  present_in_certificate: 'Present in a certificate',
};

// What a register key record is: the role tells the reader what kind of key it was.
export function keyRole(i) {
  const ps = String(i?.protection_state || '');
  if (/Host Identity/i.test(ps)) return 'SSH host key';
  if (/Certificate/i.test(ps)) return 'Certificate public key';
  if (i?.purpose === 'Public-Key Encryption') return 'RSA key transport';
  if (i?.purpose === 'Key Establishment') return /^(DH|ECDH)$/i.test(String(i.algorithm || '')) ? 'Key exchange (static key)' : 'Key exchange (new key per session)';
  return 'Other key';
}

export const ROLE_NOTES = {
  'Key exchange (new key per session)': 'A fresh key pair is made for each connection; only the method and size are seen.',
  'Key exchange (static key)': 'The server uses a fixed key for key exchange.',
  'RSA key transport': 'The client encrypts the session secret with the server certificate key (no forward secrecy).',
  'Certificate public key': 'Its fingerprint and reuse are on the Certificate public keys tab.',
  'SSH host key': 'Identifies the SSH server; no fingerprint was captured.',
  'Other key': '',
};

const isKeyRecord = (i) => i.purpose === 'Key Establishment' || i.purpose === 'Public-Key Encryption'
  || (/Certificate|Host Identity/.test(i.protection_state || '') && !/with|^ecdsa-sha|^rsa-sha/i.test(i.algorithm));

// One row per endpoint + algorithm + size + purpose (the register has one per cipher suite).
export function keyMaterialRows(implementations) {
  const rows = new Map();
  for (const i of implementations || []) {
    if (!isKeyRecord(i)) continue;
    const k = `${i.endpoint}|${i.algorithm}|${i.parameter_set}|${i.purpose}`;
    if (!rows.has(k)) {
      rows.set(k, {
        id: k, endpoint: i.endpoint, asset_name: i.asset_name, application: i.application, algorithm: i.algorithm, family: i.family, purpose: i.purpose,
        parameter_set: i.parameter_set, key_length: i.key_length, named_group: i.named_group, protection_state: i.protection_state,
        key_role: keyRole(i), classical_security: i.classical_security, quantum_classification: i.quantum_classification, pqc_status: i.pqc_status,
        migration_priority: i.migration_priority, migration_direction: i.migration_direction,
        protocols: new Set(), claims: new Set(), confidences: [], record_count: 0, implementation_ids: [], last_observed: null,
      });
    }
    const r = rows.get(k);
    r.protocols.add(i.protocol_version);
    r.claims.add(i.claim_type);
    if (typeof i.confidence === 'number') r.confidences.push(i.confidence);
    r.record_count += 1;
    r.implementation_ids.push(i.implementation_id);
    if (i.observed_at && (!r.last_observed || i.observed_at > r.last_observed)) r.last_observed = i.observed_at;
  }
  return [...rows.values()].map(({ confidences, claims, ...r }) => {
    const conf = confidences.length ? Math.max(...confidences) : null;
    return sanitizeRecord({
      ...r,
      protocols: [...r.protocols].sort().join(', '),
      evidence: [...claims].map((c) => CLAIM_LABELS[c] || c).join(', '),
      confidence: conf,
      confidence_label: conf === null ? 'Not stated' : `${Math.round(conf * 100)}%`,
    });
  });
}

export const PUBLIC_KEY_FIELDS = [
  { key: 'spki_sha256', label: 'SPKI SHA-256 fingerprint', group: 'Key identity' },
  { key: 'key_type', label: 'Key type', group: 'Key identity' },
  { key: 'pk_algorithm', label: 'Key algorithm', group: 'Key identity' },
  { key: 'pk_bits', label: 'Key size (bits)', group: 'Key identity' },
  { key: 'reuse_text', label: 'Reuse', group: 'Reuse' },
  { key: 'reuse_label', label: 'Reuse status', group: 'Reuse' },
  { key: 'reused', label: 'Reused (API value)', group: 'Reuse', format: (v) => (v ? 'Yes' : 'No') },
  { key: 'endpoint_count', label: 'Endpoints', group: 'Reuse' },
  { key: 'certificate_count', label: 'Certificates', group: 'Reuse' },
  { key: 'asset_count', label: 'Assets', group: 'Reuse' },
  { key: 'endpoints', label: 'Endpoint list', group: 'Where it is used' },
  { key: 'certificate_subjects', label: 'Certificate subjects', group: 'Where it is used' },
  { key: 'certificate_ids', label: 'Certificate IDs', group: 'Where it is used' },
  { key: 'untraced_certificates', label: 'Certificate IDs not in the certificate list', group: 'Where it is used' },
];
export const PUBLIC_KEY_DEFAULT_COLUMNS = ['spki_sha256', 'key_type', 'reuse_text', 'endpoint_count', 'certificate_count', 'certificate_subjects'];

export const KEY_MATERIAL_FIELDS = [
  { key: 'endpoint', label: 'Endpoint', group: 'Where' },
  { key: 'asset_name', label: 'Asset', group: 'Where' },
  { key: 'application', label: 'Application', group: 'Where' },
  { key: 'protocols', label: 'Protocols', group: 'Where' },
  { key: 'algorithm', label: 'Algorithm', group: 'Key' },
  { key: 'key_role', label: 'Key role', group: 'Key' },
  { key: 'parameter_set', label: 'Size / curve', group: 'Key' },
  { key: 'key_length', label: 'Key length', group: 'Key' },
  { key: 'named_group', label: 'Named group', group: 'Key' },
  { key: 'family', label: 'Family', group: 'Key' },
  { key: 'purpose', label: 'Purpose', group: 'Key' },
  { key: 'protection_state', label: 'Used for', group: 'Key' },
  { key: 'evidence', label: 'Evidence type', group: 'Evidence' },
  { key: 'confidence_label', label: 'Confidence', group: 'Evidence' },
  { key: 'record_count', label: 'Register records', group: 'Evidence' },
  { key: 'last_observed', label: 'Last observed', group: 'Evidence', format: (v) => utcDate(v) },
  { key: 'implementation_ids', label: 'Implementation IDs', group: 'Evidence' },
  { key: 'classical_security', label: 'Classical security', group: 'Assessment' },
  { key: 'quantum_classification', label: 'Quantum status', group: 'Assessment' },
  { key: 'pqc_status', label: 'PQC status', group: 'Assessment' },
  { key: 'migration_priority', label: 'Migration priority', group: 'Assessment' },
  { key: 'migration_direction', label: 'Migration direction', group: 'Assessment' },
];
export const KEY_MATERIAL_DEFAULT_COLUMNS = ['endpoint', 'algorithm', 'key_role', 'parameter_set', 'evidence', 'confidence_label', 'quantum_classification'];
