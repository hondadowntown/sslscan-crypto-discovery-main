// Certificate chain / revocation results and RDP TLS from the scanner reach the inventory unchanged.
import test from 'node:test';
import assert from 'node:assert/strict';
import { chainCheckFields, computeAnalyticsFromDataset } from '../src/services/evidenceProcessor.js';

const cert = (cn, issuer, extra = {}) => ({
  type: 'full',
  subject: `CN=${cn}`,
  issuer: `CN=${issuer}`,
  serial: `${cn.length}0${issuer.length}`,
  public_key_algorithm: 'RSA',
  public_key_bits: 2048,
  signature_algorithm: 'sha256WithRSAEncryption',
  not_valid_before: '2026-01-01T00:00:00Z',
  not_valid_after: '2027-06-01T00:00:00Z',
  ...extra,
});

function dataset() {
  const check443 = {
    chain_length: 2, checked_at: '2026-12-27T10:00:00Z', trusted: true,
    ocsp: { status: 'good', url: 'http://ocsp.zz.example', response_verified: true },
    crl: { status: 'good', url: 'http://crl.zz.example/int.crl', signature_verified: true, stale: false, entries: 3 },
    revocation: 'good',
  };
  const check3389 = {
    chain_length: 1, checked_at: '2026-12-27T10:00:01Z', trusted: false, verify_error: 'unable to get local issuer certificate',
    ocsp: { status: 'not_checked', url: 'http://ocsp.zz.example', error: 'the server did not send the issuing certificate' },
    crl: { status: 'revoked', url: 'http://crl.zz.example/int.crl', signature_verified: false },
    revocation: 'revoked',
  };
  const leaf443 = cert('zz-web.example', 'ZZ Intermediate', { chain_position: 0, chain_check: check443 });
  const inter = cert('ZZ Intermediate', 'ZZ Root', { chain_position: 1 });
  const leaf3389 = cert('zz-rdp.example', 'ZZ Intermediate', { chain_position: 0, chain_check: check3389 });
  return {
    applications: [{ id: 'app-zz', name: 'ZZ App', criticality: 'High', deployment_model: 'On-premises' }],
    assets: [{
      id: '198.51.100.7', host: '198.51.100.7', port: 443,
      first_observed: '2026-12-27T09:00:00Z', last_observed: '2026-12-27T10:00:00Z', latest_scan_id: 'zzscan01',
      context_json: JSON.stringify({ application_name: 'ZZ App', environment: 'Production' }),
      latest_json: JSON.stringify({
        scan_id: 'zzscan01',
        discovered_open_ports: [443, 3389, 3390],
        tls_ports: [443, 3389],
        protocols: [{ type: 'tls', version: '1.2', enabled: true }],
        ciphers: [{ status: 'preferred', sslversion: 'TLSv1.2', cipher: 'ECDHE-RSA-AES256-GCM-SHA384', bits: 256 }],
        certificates: [leaf443, inter, leaf3389],
        per_port: {
          443: { protocols: [{ type: 'tls', version: '1.2', enabled: true }], ciphers: [], groups: [], hybrid_groups: [], certificates: [leaf443, inter], chain_check: check443 },
          3389: { preamble: 'rdp', protocols: [{ type: 'tls', version: '1.2', enabled: true }, { type: 'tls', version: '1.3', enabled: true }], ciphers: [], groups: [], hybrid_groups: [], certificates: [leaf3389], chain_check: check3389 },
        },
        port_probes: { 3390: { status: 'failed_handshake', error: 'RDP: the server does not allow TLS: only Standard RDP Security (RC4-based legacy encryption)' } },
        rdp: { 3389: { status: 'tls', selected: 'TLS', nla: false }, 3390: { status: 'no_tls', selected: 'Standard RDP Security' } },
      }),
    }],
  };
}

test('chain position, trust and revocation come from the scanner check', () => {
  const res = computeAnalyticsFromDataset(dataset());
  const items = res.certificates.items;
  const by = (cn) => items.find((c) => c.subject === `CN=${cn}`);
  const web = by('zz-web.example');
  const inter = by('ZZ Intermediate');
  const rdp = by('zz-rdp.example');
  assert.ok(web && inter && rdp, 'three distinct certificates');
  // Before: list order made the second port's leaf an "intermediate".
  assert.equal(web.chain_role, 'leaf');
  assert.equal(rdp.chain_role, 'leaf');
  assert.equal(inter.chain_role, 'intermediate');

  assert.equal(web.trust_status, 'trusted_chain');
  assert.equal(web.revocation_status, 'good');
  assert.equal(web.ocsp_status, 'good');
  assert.equal(web.crl_status, 'good');
  assert.equal(web.chain_verify_error, null);
  assert.equal(web.chain_check.ocsp.response_verified, true);

  assert.equal(rdp.trust_status, 'untrusted_chain');
  assert.equal(rdp.chain_verify_error, 'unable to get local issuer certificate');
  assert.equal(rdp.revocation_status, 'revoked');
  assert.equal(rdp.chain_check.crl.signature_verified, false);

  // The intermediate was not checked on its own: no invented status.
  assert.equal(inter.revocation_status, null);
  assert.equal(inter.trust_status, 'unverified_chain', 'no PEM in this fixture: the existing rule applies');
});

test('RDP with TLS is a verified encrypted service; RDP without TLS keeps the scanner reason', () => {
  const res = computeAnalyticsFromDataset(dataset());
  const svc = (port) => res.services.find((s) => s.port === port);
  assert.equal(svc(3389).crypto_status, 'confirmed_tls');
  assert.deepEqual(svc(3389).tls_ssh_versions, ['TLS 1.2', 'TLS 1.3']);
  assert.equal(svc(3390).crypto_status, 'failed_handshake');
  assert.match(svc(3390).limitations, /^RDP: .*Standard RDP Security/);
});

test('results without a chain check keep the old behaviour', () => {
  assert.deepEqual(chainCheckFields(null), {
    revocation_status: null, chain_verify_error: null, ocsp_status: null, crl_status: null, chain_checked_at: null, chain_check: null,
  });
  const ds = dataset();
  const latest = JSON.parse(ds.assets[0].latest_json);
  latest.certificates = latest.certificates.map(({ chain_position, chain_check, ...c }) => c);
  latest.per_port = {};
  ds.assets[0].latest_json = JSON.stringify(latest);
  const items = computeAnalyticsFromDataset(ds).certificates.items;
  const web = items.find((c) => c.subject === 'CN=zz-web.example');
  assert.equal(web.chain_role, 'leaf');
  assert.equal(web.revocation_status, null);
  assert.notEqual(web.trust_status, 'trusted_chain');
});
