// PAGE-015 Cryptographic Keys: reuse traced to certificates and endpoints, key material grouped with
// role and evidence confidence, no private material, page wiring. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  KEY_MATERIAL_DEFAULT_COLUMNS, KEY_MATERIAL_FIELDS, PUBLIC_KEY_DEFAULT_COLUMNS, PUBLIC_KEY_FIELDS, keyMaterialRows, keyRole, keySummary, publicKeyRows, reuseText, sanitizeRecord, shortFp,
} from '../src/utils/keysView.js';
import { rowsToCsv } from '../src/utils/tableExport.js';

const FP1 = 'ab'.repeat(32);
const FP2 = 'cd'.repeat(32);
const spki = [
  { spki_sha256: FP1, pk_algorithm: 'RSA', pk_bits: 2048, certificate_count: 1, endpoint_count: 2, asset_count: 1, reused: true, certificate_ids: ['c1'], endpoints: ['192.0.2.10:443', '192.0.2.10:8443'] },
  { spki_sha256: FP2, pk_algorithm: 'EC', pk_bits: 256, certificate_count: 1, endpoint_count: 1, asset_count: 1, reused: false, certificate_ids: ['c2', 'c-missing'], endpoints: ['198.51.100.20:443'] },
];
const certItems = [{ id: 'c1', subject: '/CN=mx1.example.test', spki_sha256: FP1 }, { id: 'c2', subject: '/CN=web.example.test', spki_sha256: FP2 }, { id: 'c3', subject: '/CN=nofp.example.test', spki_sha256: null }];
const impl = (n, extra) => ({ implementation_id: `i${n}`, endpoint: '192.0.2.10:443', asset_name: 'mx1.example.test', application: 'ZZ Mail', algorithm: 'ECDHE', family: 'ECDH', purpose: 'Key Establishment', parameter_set: 'P-256', protection_state: 'In Transit', protocol_version: 'TLS 1.2', claim_type: 'offered_by_server', confidence: 0.85, observed_at: '2026-12-20T08:00:00Z', ...extra });

test('public keys: reuse basis is stated and traced to certificates and endpoints', () => {
  const rows = publicKeyRows(spki, certItems);
  assert.equal(rows[0].reuse_text, 'Reused: 2 endpoints');
  assert.deepEqual(rows[0].certificate_subjects, ['/CN=mx1.example.test']);
  assert.equal(rows[0].key_type, 'RSA-2048');
  assert.equal(rows[1].reuse_text, 'Not reused');
  assert.equal(rows[1].untraced_certificates, 1); // an ID the certificate list does not have is counted, not hidden
  assert.equal(reuseText({ reused: true, endpoint_count: 3, certificate_count: 2 }), 'Reused: 3 endpoints, 2 certificates');
  const s = keySummary(spki, certItems);
  assert.deepEqual(s, { keys: 2, reused: 1, reusedEndpoints: 2, certificates: 3, withoutFingerprint: 1 });
  assert.equal(shortFp(FP1), 'abababababababab…');
  assert.equal(shortFp(null), '');
});

test('key material: one row per endpoint + key, with role, evidence and confidence', () => {
  const rows = keyMaterialRows([
    impl(1), impl(2, { protocol_version: 'TLS 1.3', claim_type: 'negotiated', confidence: 0.95, observed_at: '2026-12-22T08:00:00Z' }),
    impl(3, { algorithm: 'RSA', purpose: 'Public-Key Encryption', parameter_set: 'RSA' }),
    impl(4, { algorithm: 'ssh-ed25519', purpose: 'Signatures', protection_state: 'Host Identity', parameter_set: 'Ed25519', endpoint: '192.0.2.10:22' }),
    impl(5, { algorithm: 'sha256WithRSAEncryption', purpose: 'Signatures', protection_state: 'Certificate / Identity' }), // a signature, not a key
    impl(6, { algorithm: 'AES-128-GCM', purpose: 'Symmetric Encryption' }), // not key material
  ]);
  assert.equal(rows.length, 3);
  const ecdhe = rows.find((r) => r.algorithm === 'ECDHE');
  assert.deepEqual([ecdhe.record_count, ecdhe.protocols, ecdhe.evidence, ecdhe.confidence_label, ecdhe.last_observed], [2, 'TLS 1.2, TLS 1.3', 'Offered by the server, Negotiated in a handshake', '95%', '2026-12-22T08:00:00Z']);
  assert.deepEqual(ecdhe.implementation_ids, ['i1', 'i2']);
  assert.ok(!('confidences' in ecdhe) && !('claims' in ecdhe));
  assert.deepEqual(rows.map((r) => r.key_role), ['Key exchange (new key per session)', 'RSA key transport', 'SSH host key']);
  assert.equal(keyRole({ purpose: 'Key Establishment', algorithm: 'ECDH' }), 'Key exchange (static key)');
  assert.equal(keyRole({ purpose: 'Signatures', protection_state: 'Certificate / Identity', algorithm: 'RSA' }), 'Certificate public key');
  assert.equal(keyMaterialRows([impl(1, { confidence: undefined })])[0].confidence_label, 'Not stated');
});

test('no private material reaches the page, the drawer or a CSV', () => {
  const dirty = {
    spki_sha256: FP1, private_key: 'x', nested: { passphrase: 'p', ok: 1, list: [{ api_key: 'k', fine: 2 }] }, pem: '-----BEGIN CERTIFICATE-----',
    note: '-----BEGIN RSA PRIVATE KEY-----\nAAAA', token: 't', credentials: { u: 'a' }, der_b64: 'QUJD',
  };
  assert.deepEqual(sanitizeRecord(dirty), { spki_sha256: FP1, nested: { ok: 1, list: [{ fine: 2 }] } });
  const rows = publicKeyRows([{ ...spki[0], private_key_pem: '-----BEGIN PRIVATE KEY-----' }], certItems);
  assert.ok(!('private_key_pem' in rows[0]));
  const m = keyMaterialRows([impl(1, { secret: 's' })]);
  assert.ok(!JSON.stringify(m).includes('"secret"'));
  const csv = rowsToCsv(PUBLIC_KEY_FIELDS.map((f) => ({ key: f.key, label: f.label })), rows);
  assert.doesNotMatch(csv, /PRIVATE KEY/);
});

test('fields: every catalog field is in Columns and Details; defaults lead with fingerprint and type', () => {
  const pk = publicKeyRows(spki, certItems)[0];
  assert.deepEqual(Object.keys(pk).sort(), PUBLIC_KEY_FIELDS.map((f) => f.key).sort());
  const km = keyMaterialRows([impl(1)])[0];
  assert.deepEqual(Object.keys(km).filter((k) => k !== 'id' && k !== 'confidence').sort(), KEY_MATERIAL_FIELDS.map((f) => f.key).sort());
  assert.deepEqual(PUBLIC_KEY_DEFAULT_COLUMNS.slice(0, 2), ['spki_sha256', 'key_type']);
  assert.deepEqual(KEY_MATERIAL_DEFAULT_COLUMNS.slice(0, 4), ['endpoint', 'algorithm', 'key_role', 'parameter_set']);
  // The backend reuse rule the page explains.
  const src = fs.readFileSync(new URL('../../backend/src/services/evidenceProcessor.js', import.meta.url), 'utf8');
  assert.match(src, /reused: k\.endpoints\.size > 1 \|\| k\.certificate_ids\.size > 1,/);
});

test('wiring: two tabs with purpose text, separate tables, filters and exports; drawer explains', () => {
  const v = fs.readFileSync(new URL('../src/pages/CryptographicInventoryViews.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const k = v.slice(v.indexOf('SECTION 13: Cryptographic Keys'), v.indexOf('SECTION 14:'));
  assert.doesNotMatch(k, /eng-hero|diw-hero-pill/);
  assert.match(k, /role="tablist" aria-label="Key catalog"/);
  assert.match(k, /role="tabpanel" id="kex-panel-public" aria-labelledby="kex-tab-public" className="ivx-panel rgx-panel" hidden=\{tab !== 'public'\}/);
  assert.match(k, /role="tabpanel" id="kex-panel-material" aria-labelledby="kex-tab-material" className="ivx-panel rgx-panel" hidden=\{tab !== 'material'\}/);
  assert.equal((k.match(/<strong>Purpose:<\/strong>/g) || []).length, 2);
  assert.equal((k.match(/apply to this catalog only/g) || []).length, 2);
  assert.match(k, /tableId="spki-key-clusters-v2"[\s\S]*?exportFilename="zeno-spki-public-keys\.csv"/);
  assert.match(k, /tableId="key-material-observations-v2"[\s\S]*?exportFilename="zeno-key-material\.csv"/);
  assert.match(k, /The API sends no private keys or credentials/);
  assert.match(k, /<RecordDrawer[\s\S]*?Why this is or is not reuse/);
  const app = fs.readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(app, /<CryptographicKeysView enterpriseData=\{enterpriseDashboard\} loading=\{!enterpriseDashboard && dashboardLoad === 'loading'\} loadError=\{!enterpriseDashboard && dashboardLoad === 'error'\} \/>/);
});

test('the confidence rule stated on the page is the backend rule', () => {
  const src = fs.readFileSync(new URL('../../backend/src/services/cryptoRulesEngine.js', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(src, /claimType === 'negotiated' \|\| claimType === 'present_in_certificate'\n\s+\? 0\.95\n\s+: claimType === 'offered_by_server'\n\s+\? 0\.85/);
  const v = fs.readFileSync(new URL('../src/pages/CryptographicInventoryViews.jsx', import.meta.url), 'utf8');
  assert.match(v, /Set by evidence type: 95% negotiated or in a certificate, 85% offered/);
});
