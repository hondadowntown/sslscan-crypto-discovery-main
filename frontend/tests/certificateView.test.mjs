// PAGE-014 Certificate Inventory: explicit date and trust states, date basis wording, chain, fields
// grouped and covering the API record, page wiring. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  BASIS, CERT_DEFAULT_COLUMNS, CERT_FIELDS, DATE_STATES, basisChanges, certRows, certSummary, chainOf, dateState, daysText, invalidDateReason, trustOf, utcDate,
} from '../src/utils/certificateView.js';
import { detailGroups } from '../src/utils/registerView.js';

const cert = (extra = {}) => ({
  id: 'c1', subject: 'CN=mx1.example.test', issuer: 'CN=ZZ Test CA', fingerprint_verified: true, trust_status: 'ca_issued_observed', self_signed: false,
  pk_algorithm: 'RSA', pk_bits: 2048, validity_status: 'valid', days_remaining: 200, suspicious_flags: [], date_basis_type: 'report', date_basis_iso: '2026-12-24T10:00:00Z',
  not_valid_after_iso: '2027-07-12T00:00:00Z', chain_role: 'leaf', chain_peers: [], ...extra,
});

test('date state separates unknown dates, invalid dates and expiry; never calls "unverified" expired', () => {
  assert.equal(dateState(cert()), 'in_validity');
  assert.equal(dateState(cert({ validity_status: 'expired', days_remaining: -3 })), 'expired');
  assert.equal(dateState(cert({ validity_status: 'expiring', days_remaining: 5 })), 'expiring');
  assert.equal(dateState(cert({ validity_status: 'not_yet_valid', days_remaining: 400 })), 'not_yet_valid');
  assert.equal(dateState(cert({ validity_status: 'suspicious_metadata', suspicious_flags: ['EPOCH_DEFAULT_TIMESTAMP_1970'], days_remaining: -19000 })), 'invalid_dates');
  // The server sends "unverified" for missing dates AND for in-date certificates without a verified fingerprint.
  assert.equal(dateState(cert({ validity_status: 'unverified', days_remaining: null, suspicious_flags: ['MISSING_VALIDITY_DATES'] })), 'dates_unknown');
  assert.equal(dateState(cert({ validity_status: 'unverified', fingerprint_verified: false, days_remaining: 90 })), 'in_validity');
  assert.equal(dateState(cert({ validity_status: 'something_new', days_remaining: undefined })), 'dates_unknown');
  assert.match(invalidDateReason(cert({ suspicious_flags: ['EPOCH_DEFAULT_TIMESTAMP_1970'] })), /1970/);
  assert.match(invalidDateReason(cert({ suspicious_flags: ['INVERTED_VALIDITY_WINDOW'] })), /before the start/);
  assert.match(invalidDateReason(cert({ suspicious_flags: ['MISSING_VALIDITY_DATES'] })), /did not capture/);
});

test('days and reference time are stated with their basis, in UTC', () => {
  assert.equal(daysText(cert()), '200 days left at the report date');
  assert.equal(daysText(cert({ days_remaining: -1, date_basis_type: 'observation' })), 'Ended 1 day before the scan observation date');
  assert.equal(daysText(cert({ days_remaining: null })), 'No end date to count from');
  assert.equal(utcDate('2026-12-24T10:00:00Z'), '2026-12-24 10:00 UTC');
  assert.equal(utcDate(null), '');
  assert.equal(utcDate('not a date'), 'not a date');
  assert.match(BASIS.report.explain, /time this data was built \(UTC\)/);
  assert.match(BASIS.observation.explain, /last observed by a scan \(UTC\)/);
});

test('trust is never shown as "trusted": the chain is not validated against a trust store', () => {
  assert.equal(trustOf(cert()).label, 'CA-issued (chain not validated)');
  assert.equal(trustOf(cert({ trust_status: 'self_signed' })).label, 'Self-signed');
  assert.equal(trustOf(cert({ trust_status: 'unverified_chain' })).label, 'Unknown');
  assert.equal(trustOf(cert({ trust_status: undefined })).label, 'Unknown');
  for (const t of ['self_signed', 'ca_issued_observed', 'unverified_chain']) assert.doesNotMatch(trustOf(cert({ trust_status: t })).label, /^Trusted/);
});

test('summary and basis change counts', () => {
  const rows = [cert(), cert({ id: 'c2', validity_status: 'expired', days_remaining: -2 }), cert({ id: 'c3', validity_status: 'unverified', days_remaining: null }), cert({ id: 'c4', trust_status: 'self_signed' })];
  const s = certSummary(rows);
  assert.deepEqual(s.dates, { in_validity: 2, expired: 1, dates_unknown: 1 });
  assert.deepEqual(s.trust, { ca_issued_observed: 3, self_signed: 1 });
  assert.equal(s.verified, 4);
  const later = rows.map((c) => (c.id === 'c1' ? { ...c, validity_status: 'expiring', days_remaining: 3 } : c));
  assert.equal(basisChanges(rows, later), 1);
  assert.equal(basisChanges(rows, rows), 0);
  const r = certRows([cert({ trust_status: 'self_signed', pk_algorithm: 'Unknown', pk_bits: null })])[0];
  assert.deepEqual([r.date_state, r.trust_label, r.key_label, r.identity_label], ['Within validity', 'Self-signed', 'Unknown', 'DER verified']);
  assert.deepEqual(Object.keys(DATE_STATES), ['invalid_dates', 'dates_unknown', 'not_yet_valid', 'expired', 'expiring', 'in_validity']);
});

test('chain: leaf first; a self-signed certificate sent twice is marked as its own root', () => {
  const c = cert({ chain_peers: [{ id: 'c1', role: 'leaf', subject: 'CN=a' }, { id: 'c1', role: 'root', subject: 'CN=a' }] });
  assert.deepEqual(chainOf(c).map((p) => [p.role, p.self]), [['leaf', false], ['root', true]]);
  assert.deepEqual(chainOf(cert()).map((p) => [p.role, p.subject, p.pk]), [['leaf', 'CN=mx1.example.test', 'RSA-2048']]);
});

test('fields cover every key of the backend certificate record, grouped; details show all', () => {
  const src = fs.readFileSync(new URL('../../backend/src/services/evidenceProcessor.js', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const body = src.match(/certificatesMap\.set\(cid\.canonicalId, \{\n([\s\S]*?)\n {10}\}\);/);
  assert.ok(body, 'certificate record found');
  const keys = [...body[1].matchAll(/^\s+([a-z_0-9]+):/gm)].map((m) => m[1]);
  // Chain / revocation keys are spread in from chainCheckFields(); read them from its empty result.
  assert.match(body[1], /\.\.\.chainCheckFields\(chainCheck\),/);
  const empty = src.match(/export function chainCheckFields\(check\) \{\n\s+if \(!check\) \{\n\s+return \{ ([^}]+) \};/);
  assert.ok(empty, 'chainCheckFields found');
  keys.push(...[...empty[1].matchAll(/([a-z_]+): null/g)].map((m) => m[1]));
  // The server adds counts and key reuse when it builds the response.
  const extra = ['associated_assets_count', 'associated_services_count', 'associated_endpoints_count', 'associated_applications_count', 'public_key_reused', 'public_key_reuse_endpoints'];
  const derived = ['date_state', 'trust_label', 'revocation_label', 'key_label', 'identity_label'];
  assert.deepEqual(CERT_FIELDS.map((f) => f.key).filter((k) => !derived.includes(k)).sort(), [...keys, ...extra].sort());
  assert.deepEqual([...new Set(CERT_FIELDS.map((f) => f.group))], ['Identity', 'Trust and chain', 'Validity', 'Key', 'Where it is used']);
  for (const k of CERT_DEFAULT_COLUMNS) assert.ok(CERT_FIELDS.some((f) => f.key === k), k);
  const row = certRows([cert({ days_remaining: null, validity_status: 'unverified', not_valid_after_iso: null })])[0];
  const items = detailGroups(row, CERT_FIELDS).flatMap((g) => g.items);
  assert.equal(items.find((i) => i.key === 'days_remaining').value, 'No end date to count from'); // formatEmpty
  assert.equal(items.find((i) => i.key === 'not_valid_after_iso').empty, true);
  assert.equal(items.find((i) => i.key === 'fingerprint_verified').value, 'Yes');
});

test('wiring: labelled basis radios with adjacent explanation, shown basis from the payload, drawer with chain', () => {
  const v = fs.readFileSync(new URL('../src/pages/CryptographicInventoryViews.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const c = v.slice(v.indexOf('SECTION 11: Certificate Inventory'), v.indexOf('export function CryptographicKeysView'));
  assert.doesNotMatch(c, /eng-hero|diw-hero-pill|ent-modal|Raw Validity \(Unaltered\)/);
  assert.match(c, /<fieldset className="cex-basis" disabled=\{!ready\}>\n\s+<legend>Validity date basis<\/legend>/);
  assert.match(c, /<input type="radio" name="cex-basis"[^\n]*?aria-describedby="cex-basis-explain" \/>/);
  assert.match(c, /const shownBasis = data\?\.date_basis === 'observation' \? 'observation' : 'report';/);
  assert.match(c, /setSwitchError\('The scan observation view could not be loaded\. Still showing the report date\.'\);\n\s+setBasis\('report'\);/);
  assert.match(c, /const selected = selectedId \? rows\.find\(\(r\) => r\.id === selectedId\) : null;/); // details follow the basis
  assert.match(c, /tableId="cert-inventory-v2"/); // one table instance: search, filters, sort, page kept on switch
  assert.match(c, /<CertificateChain cert=\{selected\} \/>/);
  const app = fs.readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(app, /<CertificateInventoryView enterpriseData=\{enterpriseDashboard\} loading=\{!enterpriseDashboard && dashboardLoad === 'loading'\} loadError=\{!enterpriseDashboard && dashboardLoad === 'error'\} \/>/);
});

test('chain and revocation: labels from the scanner check, never invented', async () => {
  const { revocationOf, revocationDetail, trustOf: trust } = await import('../src/utils/certificateView.js');
  assert.equal(revocationOf(cert()).label, 'Not checked');
  assert.equal(revocationDetail(cert()), '');
  const revoked = cert({
    trust_status: 'untrusted_chain', revocation_status: 'revoked', chain_verify_error: 'unable to get local issuer certificate',
    chain_check: { ocsp: { status: 'not_checked', error: 'the server did not send the issuing certificate' }, crl: { status: 'revoked', signature_verified: false } },
  });
  assert.equal(revocationOf(revoked).label, 'Revoked');
  assert.equal(trust(revoked).label, 'Not trusted');
  assert.equal(revocationDetail(revoked), 'OCSP: not checked (the server did not send the issuing certificate) · CRL: revoked (signature not verified)');
  const good = cert({ trust_status: 'trusted_chain', revocation_status: 'good', chain_check: { ocsp: { status: 'good', response_verified: true }, crl: { status: 'not_listed' } } });
  assert.equal(trust(good).label, 'Trusted chain');
  assert.equal(revocationDetail(good), 'OCSP: not revoked (signed answer) · CRL: not listed in the certificate');
  assert.equal(certRows([good])[0].revocation_label, 'Not revoked');
});
