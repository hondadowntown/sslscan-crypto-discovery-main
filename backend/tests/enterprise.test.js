import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  AUTHORITATIVE_RULES,
  RULESET_VERSION,
  evaluatePrimitive,
  lookupCipherSuite,
} from '../src/services/cryptoRulesEngine.js';
import {
  buildCycloneDxCbom,
  compareCbomDocuments,
  extractCertIdentity,
  reconcileIngestedCbom,
  validateCbomDocument,
} from '../src/cbom.js';
import {
  computeAnalyticsFromDataset,
  computeMigrationImpact,
  deriveServiceInstancesForAsset,
  evaluateCertificateValidity,
} from '../src/services/evidenceProcessor.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

function walkJsFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...walkJsFiles(full));
    else if (entry.name.endsWith('.js')) out.push(full);
  }
  return out;
}

test('Section 1: SaaS backend contains zero network scanning or subprocess execution modules', () => {
  const srcDir = path.resolve(__dirname, '../src');
  const files = walkJsFiles(srcDir);
  assert.ok(files.length >= 6, 'Expected backend source files');
  for (const f of files) {
    const code = fs.readFileSync(f, 'utf8');
    assert.equal(/\bfrom\s+['"](?:node:)?(?:tls|net|dgram|child_process)['"]/.test(code), false, `Forbidden scanner module import in ${f}`);
    assert.equal(/\brequire\(\s*['"](?:node:)?(?:tls|net|dgram|child_process)['"]\s*\)/.test(code), false, `Forbidden scanner require in ${f}`);
  }
});

test('Section 6: Empty dataset suppresses overall readiness score with explicit explanation and zero fake KPIs', () => {
  const res = computeAnalyticsFromDataset({});
  assert.equal(res.kpis.discovered_assets.value, 0);
  assert.equal(res.kpis.implementations.value, 0);
  assert.equal(res.readiness.overall_suppressed, true);
  assert.equal(res.readiness.overall_score, null);
  assert.ok(res.readiness.suppression_reasons.length >= 1);
  assert.equal(res.readiness.dimensions.length, 9);
});

test('Section 8: Service instances strictly distinguish TLS, SSH, unsupported DB wire protocols, and plaintext HTTP', () => {
  const assetRow = {
    id: '10.20.30.40',
    host: '10.20.30.40',
    port: 443,
    first_observed: '2026-12-01T10:00:00Z',
    last_observed: '2026-12-06T10:00:00Z',
    latest_scan_id: 'scan00000001',
    latest_json: JSON.stringify({
      scan_id: 'scan00000001',
      discovered_open_ports: [22, 80, 443, 3306],
      tls_ports: [443],
      ssh_banners: { '22': 'SSH-2.0-OpenSSH_9.2p1' },
      protocols: [{ type: 'tls', version: '1.3', enabled: true }],
      ciphers: [{ status: 'preferred', sslversion: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', bits: 256 }],
      groups: [{ sslversion: 'TLSv1.3', name: 'X25519', bits: 253 }],
      certificates: [],
    }),
  };

  const svcs = deriveServiceInstancesForAsset(assetRow);
  const byPort = new Map(svcs.map((s) => [s.port, s]));
  assert.equal(byPort.get(443).crypto_status, 'confirmed_tls');
  assert.equal(byPort.get(22).crypto_status, 'confirmed_ssh');
  assert.equal(byPort.get(22).product_name, 'OpenSSH');
  assert.equal(byPort.get(3306).crypto_status, 'unsupported_protocol');
  assert.equal(byPort.get(80).crypto_status, 'identified_service');
});

test('Section 8: Worker per-port TLS evidence, ssh-audit algorithms, and HTTP banners map to the right service', () => {
  const assetRow = {
    id: '10.20.30.41',
    host: '10.20.30.41',
    port: 443,
    first_observed: '2026-12-01T10:00:00Z',
    last_observed: '2026-12-06T10:00:00Z',
    latest_scan_id: 'scan00000002',
    latest_json: JSON.stringify({
      scan_id: 'scan00000002',
      discovered_open_ports: [22, 80, 443, 8443],
      tls_ports: [443, 8443],
      // Host-wide merge (what older payloads carried): hybrid group came only from :443
      protocols: [{ type: 'tls', version: '1.3', enabled: true }, { type: 'tls', version: '1.1', enabled: true }],
      ciphers: [{ status: 'accepted', cipher: 'TLS_AES_128_GCM_SHA256' }, { status: 'accepted', cipher: 'ECDHE-RSA-AES128-SHA' }],
      groups: [{ name: 'X25519MLKEM768' }, { name: 'secp256r1' }],
      hybrid_groups: ['X25519MLKEM768'],
      certificates: [],
      per_port: {
        443: { protocols: [{ type: 'tls', version: '1.3', enabled: true }], ciphers: [{ status: 'accepted', cipher: 'TLS_AES_128_GCM_SHA256' }], groups: [{ name: 'X25519MLKEM768' }], hybrid_groups: ['X25519MLKEM768'], certificates: [] },
        8443: { protocols: [{ type: 'tls', version: '1.1', enabled: true }], ciphers: [{ status: 'accepted', cipher: 'ECDHE-RSA-AES128-SHA' }], groups: [{ name: 'secp256r1' }], hybrid_groups: [], certificates: [] },
      },
      ssh_banners: { 22: 'SSH-2.0-OpenSSH_9.9' },
      ssh_algorithms: { 22: { tool: 'ssh-audit', kex: ['mlkem768x25519-sha256', 'curve25519-sha256'], host_key: ['ssh-ed25519'], encryption: ['chacha20-poly1305@openssh.com'], mac: ['hmac-sha2-256-etm@openssh.com'], pqc_hybrid_kex: ['mlkem768x25519-sha256'] } },
      http_banners: { 80: { status_line: 'HTTP/1.1 301 Moved Permanently', server: 'nginx', redirects_to_https: true } },
    }),
  };

  const byPort = new Map(deriveServiceInstancesForAsset(assetRow).map((s) => [s.port, s]));
  assert.equal(byPort.get(443).pqc_status, 'hybrid_advertised_or_negotiated');
  assert.equal(byPort.get(8443).pqc_status, 'classical_only_observed', ':8443 must not inherit :443 hybrid group');
  assert.deepEqual(byPort.get(8443).tls_ssh_versions.length, 1);
  assert.equal(byPort.get(8443).evidence.evidence_scope, 'per_port');
  assert.equal(byPort.get(22).crypto_status, 'confirmed_ssh');
  assert.equal(byPort.get(22).pqc_status, 'hybrid_advertised_or_negotiated');
  assert.ok(byPort.get(22).algorithms.includes('ssh-ed25519'));
  assert.equal(byPort.get(22).limitations, null);
  assert.equal(byPort.get(80).crypto_status, 'confirmed_plaintext');
  assert.equal(byPort.get(80).product_name, 'nginx');
});

test('Section 11: Verified PEM DER/SPKI SHA-256 is separated from provisional metadata IDs, epoch-1970 is flagged, and date basis toggles validity', () => {
  // Generate a self-signed test X.509 PEM in memory using Node 22 crypto if supported, or a valid DER-encoded cert fixture
  const { privateKey, publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const spkiDer = publicKey.export({ type: 'spki', format: 'der' });
  const expectedSpki = crypto.createHash('sha256').update(spkiDer).digest('hex');

  // Metadata-only certificate (no DER/PEM) -> provisional ID only
  const provCert = extractCertIdentity({
    subject: 'CN=legacy.internal',
    issuer: 'CN=Internal CA',
    public_key_algorithm: 'RSA',
    public_key_bits: 2048,
    signature_algorithm: 'sha256WithRSAEncryption',
    not_valid_before: '1970-01-01T00:00:00Z',
    not_valid_after: '1970-01-01T00:00:00Z',
  });
  assert.equal(provCert.fingerprintVerified, false);
  assert.equal(provCert.derSha256, null);
  assert.match(provCert.provisionalMetadataId, /^PROV-CERT-[0-9a-f]{16}$/);

  // Suspicious 1970 epoch date flagged without mutating raw source date
  const epochEval = evaluateCertificateValidity(provCert, { basisDateIso: '2026-12-06T00:00:00Z', basisType: 'report' });
  assert.equal(epochEval.validity_status, 'suspicious_metadata');
  assert.ok(epochEval.suspicious_flags.includes('EPOCH_DEFAULT_TIMESTAMP_1970'));
  assert.equal(provCert.rawNva, '1970-01-01T00:00:00Z');

  // Verified DER hash certificate + Observation vs Report date basis
  const fakeDer = Buffer.from('3082010a0282010100c3', 'hex');
  const expectedDerHash = crypto.createHash('sha256').update(fakeDer).digest('hex');
  const verCert = extractCertIdentity({
    der_b64: fakeDer.toString('base64'),
    spki_sha256: expectedSpki,
    subject: 'CN=payments.example.com',
    issuer: 'CN=DigiCert Global G2',
    serial: '0A1B2C3D',
    public_key_algorithm: 'RSA',
    public_key_bits: 2048,
    signature_algorithm: 'sha256WithRSAEncryption',
    not_valid_before: '2024-06-01T00:00:00Z',
    not_valid_after: '2025-06-01T00:00:00Z',
  });
  assert.equal(verCert.fingerprintVerified, true);
  assert.equal(verCert.derSha256, expectedDerHash);
  assert.equal(verCert.spkiSha256, expectedSpki);
  assert.equal(verCert.provisionalMetadataId, null);

  const onObsDate = evaluateCertificateValidity(verCert, { basisDateIso: '2025-01-15T00:00:00Z', basisType: 'observation' });
  const onReportDate = evaluateCertificateValidity(verCert, { basisDateIso: '2026-12-06T00:00:00Z', basisType: 'report' });
  assert.equal(onObsDate.validity_status, 'valid');
  assert.equal(onReportDate.validity_status, 'expired');
  assert.ok(privateKey);
});

test('Section 12 & 13: Authoritative rules separate classical weaknesses from quantum Shor/Grover, and AES-256 over classical KEX is NOT quantum-ready', () => {
  // Verify rule metadata & zero invented regulatory deadlines
  assert.equal(RULESET_VERSION, '2.0.0');
  for (const r of AUTHORITATIVE_RULES) {
    assert.ok(r.rule_id);
    assert.ok(r.rationale);
    assert.ok(Array.isArray(r.authoritative_sources) && r.authoritative_sources.length > 0);
  }

  // Classical broken vs Shor vulnerable vs Pure PQC vs Hybrid
  const rc4 = evaluatePrimitive({ name: 'RC4', purpose: 'Symmetric Encryption', keyBits: 128 });
  assert.equal(rc4.classical_security, 'Broken');
  assert.equal(rc4.migration_priority, 'P1 Immediate');

  const desSpec = lookupCipherSuite('DES-CBC-SHA');
  assert.equal(desSpec.cipher, 'DES-CBC');
  const tdesSpec = lookupCipherSuite('DES-CBC3-SHA');
  assert.equal(tdesSpec.cipher, '3DES-CBC');

  const ecdhe = evaluatePrimitive({ name: 'ECDHE', purpose: 'Key Establishment' });
  assert.equal(ecdhe.classical_security, 'Strong');
  assert.equal(ecdhe.quantum_vulnerability, 'Shor-Vulnerable');
  assert.equal(ecdhe.function_group, 'Key Establishment');

  const mlkem = evaluatePrimitive({ name: 'ML-KEM-768', purpose: 'Key Establishment' });
  assert.equal(mlkem.family, 'ML-KEM');
  assert.equal(mlkem.quantum_vulnerability, 'Post-Quantum Resistant');

  const hybrid = evaluatePrimitive({ name: 'X25519MLKEM768', purpose: 'Key Establishment' });
  assert.equal(hybrid.family, 'Hybrid PQC KEM');
  assert.equal(hybrid.pqc_status, 'Hybrid Implemented');

  // Holistic channel test: AES-256-GCM + ECDHE-RSA on a subnet-discovered host
  const analytics = computeAnalyticsFromDataset({
    applications: [
      { id: 'app-core', name: 'Core Banking', criticality: 'Critical', confidentiality_lifetime: '15 years', deployment_model: 'Hybrid' },
    ],
    assets: [
      {
        id: '10.0.1.50',
        host: '10.0.1.50',
        port: 443,
        first_observed: '2026-12-06T08:00:00Z',
        last_observed: '2026-12-06T09:00:00Z',
        latest_scan_id: 'scan12345678',
        context_json: JSON.stringify({ application_name: 'Core Banking', environment: 'Production', subnet: '10.0.1.0/24' }),
        latest_json: JSON.stringify({
          scan_id: 'scan12345678',
          discovered_open_ports: [443],
          tls_ports: [443],
          protocols: [{ type: 'tls', version: '1.2', enabled: true }],
          ciphers: [{ status: 'preferred', sslversion: 'TLSv1.2', cipher: 'ECDHE-RSA-AES256-GCM-SHA384', bits: 256 }],
          groups: [], // Missing group enumeration -> PQC check must be 'unknown', not 'unsupported'!
          certificates: [
            {
              type: 'full',
              subject: 'CN=core.bank.internal',
              issuer: 'CN=Bank Issuing CA',
              public_key_algorithm: 'RSA',
              public_key_bits: 2048,
              signature_algorithm: 'sha256WithRSAEncryption',
              not_valid_before: '2025-01-01T00:00:00Z',
              not_valid_after: '2027-01-01T00:00:00Z',
            },
          ],
        }),
      },
    ],
  });

  const asset = analytics.assets[0];
  assert.equal(asset.holistic_channel_vulnerable, true, 'AES-256 over classical ECDHE must be flagged as holistic channel vulnerable');
  assert.notEqual(asset.quantum_exposure, 'Verified PQC / Hybrid Ready');
  assert.equal(asset.ownership_verified, false, 'Subnet discovery alone must not establish verified ownership');
  assert.equal(asset.application_associations[0].relationship_type, 'candidate_subnet');
  assert.equal(asset.hndl_exposed, true, '15y confidentiality + 3y lead > 10y horizon must flag HNDL');

  // Missing PQC group evidence -> 'unknown', NOT 'unsupported'
  assert.equal(analytics.pqc_discovery.funnel.unknown, 1);
  assert.equal(analytics.pqc_discovery.funnel.unsupported, 0);

  // Verify all 23 fields exist on Cryptographic Asset Register implementations
  const impl = analytics.crypto_register.implementations[0];
  for (const field of [
    'component_id', 'implementation_id', 'application', 'environment', 'asset_id',
    'service_id', 'endpoint', 'protocol_version', 'algorithm', 'purpose',
    'key_length', 'parameter_set', 'cipher_suite', 'named_group', 'pk_or_sig_algorithm',
    'protection_state', 'claim_type', 'discovery_method', 'tool_version', 'observed_at',
    'confidence', 'classical_security', 'quantum_classification', 'pqc_status',
    'compliance_status', 'migration_priority',
  ]) {
    assert.ok(field in impl, `Missing required Section 9 attribute: ${field}`);
  }

  // Verify Section 14 inferred edge & blast-radius impact analysis
  const subnetEdge = analytics.dependency_graph.edges.find((e) => e.relationship === 'candidate_subnet_host');
  assert.ok(subnetEdge);
  assert.equal(subnetEdge.confidence_type, 'inferred');

  const rsaComp = analytics.crypto_register.unique_components.find((c) => c.family === 'RSA');
  const impact = computeMigrationImpact(analytics.dependency_graph, `alg:${rsaComp.component_id}`);
  assert.ok(impact.impacted_count >= 2, 'RSA migration impact should trace upstream to protocol/service/asset');
});

test('Section 15: CycloneDX 1.7 CBOM passes official schema + semantic validation, separates completeness from schema validity, and reconciles local bom-refs', () => {
  // 1. Minimal empty CBOM is schema-valid per CycloneDX 1.7, with 0% completeness
  const emptyCbom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    version: 1,
    components: [],
  };
  const emptyVal = validateCbomDocument(emptyCbom);
  assert.equal(emptyVal.schema_valid, true);
  assert.equal(emptyVal.completeness_pct, 0);

  // 2. Full generated CBOM 1.7 validates cleanly with high completeness
  const fakeDer = Buffer.from('30820122300d06092a864886f70d0101010500', 'hex');
  const generated = buildCycloneDxCbom([
    {
      host: 'api.zeno.example',
      port: 443,
      result_json: {
        protocols: [{ type: 'tls', version: '1.3', enabled: true }],
        ciphers: [
          { status: 'preferred', sslversion: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', bits: 256 },
          { status: 'accepted', sslversion: 'TLSv1.2', cipher: 'ECDHE-RSA-DES-CBC3-SHA', bits: 112 },
          { status: 'accepted', sslversion: 'TLSv1.2', cipher: 'DES-CBC-SHA', bits: 56 },
        ],
        groups: [{ sslversion: 'TLSv1.3', name: 'X25519MLKEM768', bits: 1184 }],
        certificates: [
          {
            type: 'full',
            der_b64: fakeDer.toString('base64'),
            subject: 'CN=api.zeno.example',
            issuer: 'CN=Zeno Root CA',
            serial: '99AABBCC',
            public_key_algorithm: 'RSA',
            public_key_bits: 2048,
            signature_algorithm: 'sha256WithRSAEncryption',
            not_valid_before: '2025-01-01T00:00:00Z',
            not_valid_after: '2027-01-01T00:00:00Z',
          },
          {
            type: 'short',
            subject: 'api.zeno.example',
            self_signed: false,
            not_valid_after: '2027-01-01T00:00:00Z',
          },
        ],
      },
    },
  ], '1.7');

  const fullVal = validateCbomDocument(generated);
  assert.equal(fullVal.schema_valid, true, `Schema errors: ${fullVal.schema_errors.join('; ')}`);
  assert.equal(fullVal.semantic_valid, true, `Semantic errors: ${fullVal.semantic_errors.join('; ')}`);
  assert.ok(fullVal.completeness_pct >= 90, `Expected completeness >= 90, got ${fullVal.completeness_pct}`);

  // Ensure DES and 3DES were NOT conflated and short duplicate cert was filtered
  const certsInBom = generated.components.filter((c) => c.cryptoProperties?.assetType === 'certificate');
  assert.equal(certsInBom.length, 1);
  const algNames = generated.components.filter((c) => c.cryptoProperties?.assetType === 'algorithm').map((c) => c.name);
  assert.ok(algNames.includes('3DES-CBC'));
  assert.ok(algNames.includes('DES-CBC'));

  // 3. Reconcile external CBOM with local bom-refs ("local-alg-1", "local-cert-1")
  const externalBom = {
    bomFormat: 'CycloneDX',
    specVersion: '1.7',
    version: 1,
    components: [
      {
        'bom-ref': 'local-alg-1',
        type: 'cryptographic-asset',
        name: 'SHA256-RSA',
        cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'signature' } },
        evidence: { occurrences: [{ location: '192.168.1.10:443' }] },
      },
      {
        'bom-ref': 'local-cert-1',
        type: 'cryptographic-asset',
        name: 'CN=portal.corp',
        cryptoProperties: {
          assetType: 'certificate',
          certificateProperties: {
            subjectName: 'CN=portal.corp',
            issuerName: 'CN=Corp CA',
            certificateFormat: 'X.509',
            signatureAlgorithmRef: 'local-alg-1',
          },
        },
        evidence: { occurrences: [{ location: '192.168.1.10:443' }] },
      },
    ],
    dependencies: [{ ref: 'local-cert-1', dependsOn: ['local-alg-1'] }],
  };

  const { reconciledCbom } = reconcileIngestedCbom(externalBom);
  const recVal = validateCbomDocument(reconciledCbom);
  assert.equal(recVal.schema_valid, true);
  assert.equal(recVal.semantic_valid, true);
  const recCert = reconciledCbom.components.find((c) => c.cryptoProperties?.assetType === 'certificate');
  assert.match(recCert['bom-ref'], /^cert:prov:/);
  assert.ok(recCert.properties.some((p) => p.name === 'cbom.original_document_ref' && p.value === 'local-cert-1'));

  // 4. Snapshot diff
  const diff = compareCbomDocuments(reconciledCbom, generated);
  assert.ok(diff.added_count > 0);
  assert.ok(diff.removed_count > 0);
});

const analyze = (assets, scans = []) =>
  computeAnalyticsFromDataset({
    organizations: [], applications: [], environments: [], scopes: [], workers: [], scans, assets,
    assetApplications: [], risks: [], cbomSnapshots: [], postureSnapshots: [], methodology: null,
  }, {});

test('ML-KEM-only key exchange and ML-DSA certificates count as post-quantum; EC certificates do not', () => {
  const tlsAsset = (host, group, cert) => ({
    id: host, host, port: 443, context_json: {}, latest_scan_id: `S-${host}`, first_observed: new Date(), last_observed: new Date(),
    latest_json: {
      scan_id: `S-${host}`, target: { host, port: 443 }, tls_ports: [443],
      protocols: [{ type: 'tls', version: '1.3', enabled: true }],
      groups: [{ name: group, sslversion: 'TLSv1.3' }],
      certificates: [{ type: 'full', subject: `/CN=${host}`, issuer: '/CN=ca', ...cert }],
    },
  });
  const a = analyze([
    tlsAsset('kem.test', 'MLKEM768', { public_key_algorithm: 'EC', public_key_bits: 256 }),
    tlsAsset('dsa.test', 'x25519', { public_key_algorithm: 'ML-DSA-65', signature_algorithm: 'ML-DSA-65' }),
  ]);
  const svc = (h) => a.services.find((s) => s.endpoint === `${h}:443`);
  assert.equal(svc('kem.test').pqc_status, 'hybrid_advertised_or_negotiated');
  assert.equal(svc('dsa.test').pqc_status, 'classical_only_observed');
  assert.equal(a.pqc_discovery.items.filter((r) => r.family_bucket === 'ML-DSA').length, 1);
  const cert = (h) => a.certificates.items.find((c) => c.associated_endpoints.includes(`${h}:443`));
  assert.equal(cert('kem.test').quantum_status, 'Shor-Vulnerable');
  assert.notEqual(cert('dsa.test').quantum_status, 'Shor-Vulnerable');
});

test('A target whose only scan failed carries the failure reason and is not reported as reachable', () => {
  const asset = { id: 'x', host: 'gone.test', port: 443, context_json: {}, latest_json: {}, latest_scan_id: null };
  const a = analyze([asset], [
    { id: 'S1', host: 'gone.test', port: 443, status: 'Failed', message: 'Could not resolve hostname gone.test.', created_at: new Date() },
  ]);
  assert.equal(a.assets[0].last_scan_error, 'Could not resolve hostname gone.test.');
  assert.equal(a.assets[0].reachability, 'Unreachable');
  assert.match(a.services[0].limitations, /Last scan failed/);
});

test('Register classifies suite parts correctly: SHA-384, HMAC-SHA1, Camellia, anonymous DH, RSA key transport', () => {
  const camellia = lookupCipherSuite('DHE-RSA-CAMELLIA256-SHA');
  assert.equal(camellia.cipher, 'CAMELLIA-256-CBC');
  assert.equal(camellia.key_exchange, 'DHE');
  assert.equal(camellia.hash_alg, 'SHA-1');
  assert.equal(lookupCipherSuite('ADH-AES128-GCM-SHA256').key_exchange, 'DH-anon');
  assert.equal(lookupCipherSuite('TLS_UNKNOWN_SUITE'), null);

  assert.equal(evaluatePrimitive({ name: 'SHA-384', purpose: 'Hashes / PRF' }).family, 'SHA-2');
  const hmac = evaluatePrimitive({ name: 'SHA-1', purpose: 'Hashes / PRF' });
  assert.equal(hmac.classical_security, 'Legacy (HMAC-SHA1)');
  assert.equal(evaluatePrimitive({ name: 'SHA-1', purpose: 'Signatures' }).classical_security, 'Broken (Collision)');
  assert.equal(evaluatePrimitive({ name: 'CAMELLIA-256-CBC', purpose: 'Symmetric Encryption', keyBits: 256 }).quantum_vulnerability, 'Grover-Adequate (>=128-bit Q-sec)');
  assert.equal(evaluatePrimitive({ name: 'DH-anon', purpose: 'Key Establishment' }).classical_security, 'Broken');
  const rsaKex = evaluatePrimitive({ name: 'RSA', purpose: 'Public-Key Encryption (Key Transport)' });
  assert.equal(rsaKex.classical_security, 'Legacy (no forward secrecy)');
  assert.equal(evaluatePrimitive({ name: 'RSA', purpose: 'Signatures', keyBits: 2048 }).classical_security, 'Legacy-Acceptable (112-bit)');
});

test('Hash or serial-number certificate CNs are not used as asset names', () => {
  const mk = (host, name) => ({ id: host, host, port: 443, context_json: { asset_name: name }, latest_scan_id: 'S', first_observed: new Date(), last_observed: new Date(), latest_json: { scan_id: 'S', actual_asset_name: name } });
  const a = analyze([mk('10.0.0.1', 'caa47b1a59f6062dafc636dd8177ba1e'), mk('10.0.0.2', '-1390690766539221580'), mk('10.0.0.3', 'www.routerlogin.net')]);
  assert.deepEqual(a.assets.map((x) => x.display_name), ['10.0.0.1', '10.0.0.2', 'www.routerlogin.net']);
});

test('Named groups carry key size, and deprecated curves are flagged', async () => {
  const { groupKeyBits } = await import('../src/services/evidenceProcessor.js');
  assert.deepEqual(['secp256r1', 'secp521r1', 'x25519', 'sect571k1', 'ffdhe2048', 'X25519MLKEM768'].map(groupKeyBits), [256, 521, 255, 571, 2048, null]);
  assert.equal(evaluatePrimitive({ name: 'sect283k1', purpose: 'Key Establishment' }).classical_security, 'Deprecated (RFC 8422)');
  assert.equal(evaluatePrimitive({ name: 'secp256k1', purpose: 'Key Establishment' }).classical_security, 'Deprecated (RFC 8422)');
  assert.equal(evaluatePrimitive({ name: 'secp384r1', purpose: 'Key Establishment' }).classical_security, 'Strong');
  assert.equal(evaluatePrimitive({ name: 'brainpoolP256r1', purpose: 'Key Establishment' }).classical_security, 'Strong');
});

test('SSH key exchange, host keys, ciphers and MACs reach the register and PQC evidence', () => {
  const asset = {
    id: 'ssh.test', host: 'ssh.test', port: 22, context_json: {}, latest_scan_id: 'S', first_observed: new Date(), last_observed: new Date(),
    latest_json: {
      scan_id: 'S', discovered_open_ports: [22], ssh_banners: { 22: 'SSH-2.0-OpenSSH_10.0' },
      ssh_algorithms: { 22: {
        tool: 'ssh-kexinit',
        kex: ['mlkem768x25519-sha256', 'curve25519-sha256', 'diffie-hellman-group14-sha1', 'ext-info-s', 'kex-strict-s-v00@openssh.com'],
        host_key: ['ssh-ed25519', 'ssh-rsa'],
        encryption: ['aes256-gcm@openssh.com', 'aes128-cbc'],
        mac: ['hmac-sha2-256-etm@openssh.com', 'umac-64@openssh.com'],
        pqc_hybrid_kex: ['mlkem768x25519-sha256'],
      } },
    },
  };
  const a = analyze([asset]);
  const rows = a.crypto_register.implementations.filter((i) => i.endpoint === 'ssh.test:22');
  const by = (n) => rows.find((r) => r.algorithm === n);
  assert.equal(rows.length, 9);
  assert.equal(by('mlkem768x25519-sha256').quantum_classification, 'Hybrid Classical+PQC');
  assert.equal(by('curve25519-sha256').quantum_classification, 'Shor-Vulnerable');
  assert.equal(by('diffie-hellman-group14-sha1').classical_security, 'Weak (SHA-1)');
  assert.equal(by('ssh-ed25519').purpose, 'Signatures');
  assert.equal(by('ssh-rsa').classical_security, 'Deprecated (SHA-1 signature)');
  assert.equal(by('aes128-cbc').classical_security, 'Weak (CBC in SSH)');
  assert.equal(by('hmac-sha2-256-etm@openssh.com').purpose, 'MAC');
  assert.equal(by('umac-64@openssh.com').classical_security, 'Weak (64-bit tag)');
  assert.equal(a.pqc_discovery.items.filter((r) => r.endpoint === 'ssh.test:22').length, 1);
});
