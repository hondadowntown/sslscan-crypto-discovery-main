import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  evaluateApiCompatibility,
  loadScannerSaasContract,
  validateContractOperation,
} from '../src/services/scannerContractValidator.js';
import { computeTenantNetworkAssetId } from '../src/services/canonicalPersistence.js';
import {
  canDispatchJobToScanner,
  decryptAtRest,
  encryptAtRest,
  hasPermission,
  requirePermission,
  sanitizeUntrustedPayload,
  signBackupManifest,
  validateSafeUpload,
  verifyBackupSignature,
} from '../src/services/securityGuard.js';
import {
  REPORT_CATALOG,
  buildEnterpriseReport,
  renderReportAsCsv,
  renderReportAsPdf,
  renderReportAsXlsx,
} from '../src/services/reportingEngine.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BACKEND_SRC = path.resolve(__dirname, '..', 'src');

// ---------------------------------------------------------------------------
// 1. Section 26: Shared Versioned Machine-Readable Scanner-SaaS Contract
// ---------------------------------------------------------------------------
test('Section 26: Shared v2.0.0 Scanner-SaaS contract validates operations and rejects incompatible versions', () => {
  const contract = loadScannerSaasContract();
  assert.equal(contract.contract_version, '2.0.0');
  assert.ok(contract.operations.register && contract.operations.submit_results && contract.operations.ack_control);

  assert.equal(evaluateApiCompatibility('2.0.0').compatible, true);
  assert.equal(evaluateApiCompatibility('2.0').compatible, true);
  assert.equal(evaluateApiCompatibility('0.1.0').compatible, false);

  const okReg = validateContractOperation('register', {
    worker_id: 'scanner-ksa-01',
    hostname: 'collector-01.corp.local',
    scanner_version: 'cryptoinv-agent-2.1.0',
  });
  assert.equal(okReg.valid, true);

  const badReg = validateContractOperation('register', { hostname: 'missing-worker-id' });
  assert.equal(badReg.valid, false);
  assert.ok(badReg.errors.some((e) => e.includes('worker_id')));

  const okSubmit = validateContractOperation('submit_results', {
    scan_id: 'scan-123',
    worker_id: 'scanner-ksa-01',
    result: { target: { host: '10.0.1.10', port: 443 }, status: 'Completed' },
  });
  assert.equal(okSubmit.valid, true);
});

// ---------------------------------------------------------------------------
// 2. Section 24 & 28: Tenant + Network-Zone Identity Isolation
// ---------------------------------------------------------------------------
test('Section 24 & 28: Tenant and network-zone canonical asset IDs strictly prevent cross-tenant or RFC1918 collisions', () => {
  const orgAZone1 = computeTenantNetworkAssetId({ orgId: 'org-alpha', networkZone: 'vpc-prod', canonicalKey: '10.0.1.50' });
  const orgBZone1 = computeTenantNetworkAssetId({ orgId: 'org-beta', networkZone: 'vpc-prod', canonicalKey: '10.0.1.50' });
  const orgAZone2 = computeTenantNetworkAssetId({ orgId: 'org-alpha', networkZone: 'vpc-dmz', canonicalKey: '10.0.1.50' });
  const orgAZone1Repeat = computeTenantNetworkAssetId({ orgId: 'org-alpha', networkZone: 'vpc-prod', canonicalKey: '10.0.1.50' });

  assert.equal(orgAZone1, orgAZone1Repeat, 'Same tenant + zone + IP must deterministically deduplicate');
  assert.notEqual(orgAZone1, orgBZone1, 'Different tenants with same RFC1918 IP must never collide');
  assert.notEqual(orgAZone1, orgAZone2, 'Different network zones in same tenant with same IP must never collide');
});

// ---------------------------------------------------------------------------
// 3. Section 25: Authorized & Compatible Scanner Dispatch Gate
// ---------------------------------------------------------------------------
test('Section 25: Job dispatch gate allows only approved, active, tenant-matching, scope-authorized, API-compatible scanners with capacity', () => {
  const job = {
    org_id: 'org-alpha',
    host: '10.10.1.25',
    request_json: JSON.stringify({ scan_mode: 'cbom-lens' }),
  };

  const healthyScanner = {
    id: 'sc-1',
    org_id: 'org-alpha',
    registration_state: 'approved',
    is_active: true,
    api_schema_version: '2.0',
    max_concurrent_jobs: 2,
    active_jobs_count: 1,
    authorized_scopes: ['10.10.1.0/24'],
    available_engines: ['sslscan', 'openssl', 'cbom-lens'],
  };
  assert.equal(canDispatchJobToScanner(job, healthyScanner).allowed, true);
  assert.equal(canDispatchJobToScanner(job, { ...healthyScanner, registration_state: 'pending_approval' }).allowed, false);
  assert.equal(canDispatchJobToScanner(job, { ...healthyScanner, registration_state: 'revoked' }).allowed, false);
  assert.equal(canDispatchJobToScanner(job, { ...healthyScanner, is_active: false }).allowed, false);
  assert.equal(canDispatchJobToScanner(job, { ...healthyScanner, org_id: 'org-beta' }).allowed, false);
  assert.equal(canDispatchJobToScanner(job, { ...healthyScanner, active_jobs_count: 2 }).allowed, false);
  assert.equal(canDispatchJobToScanner(job, { ...healthyScanner, authorized_scopes: ['192.168.5.0/24'] }).allowed, false);
  assert.equal(canDispatchJobToScanner(job, { ...healthyScanner, available_engines: ['sslscan'] }).allowed, false);
  assert.equal(canDispatchJobToScanner(job, { ...healthyScanner, api_schema_version: '0.1.0' }).allowed, false);
});

// ---------------------------------------------------------------------------
// 4. Section 28: Server-Side RBAC, Untrusted Sanitization, Upload Guard, Encryption & Signed Backups
// ---------------------------------------------------------------------------
test('Section 28: Server-side RBAC middleware enforces role permissions', () => {
  assert.equal(hasPermission('admin', 'admin'), true);
  assert.equal(hasPermission('architect', 'write:migration_tasks'), true);
  assert.equal(hasPermission('auditor', 'write:migration_tasks'), false);
  assert.equal(hasPermission('executive', 'admin'), false);

  const mw = requirePermission('write:migration_tasks');
  let statusCode = 200;
  let nextCalled = false;
  const mockRes = {
    status(code) { statusCode = code; return this; },
    json() { return this; },
  };

  mw({ user: { role: 'auditor' } }, mockRes, () => { nextCalled = true; });
  assert.equal(statusCode, 403);
  assert.equal(nextCalled, false);

  statusCode = 200;
  mw({ user: { role: 'architect' } }, mockRes, () => { nextCalled = true; });
  assert.equal(nextCalled, true);
});

test('Section 28: Untrusted scanner payload sanitizer redacts secrets, strips XSS, and blocks prototype pollution', () => {
  const malicious = JSON.parse(
    '{"host":"app.corp","banner":"<script>alert(1)</script>OK","leak":"-----BEGIN RSA PRIVATE KEY-----\\nMIIE...\\n-----END RSA PRIVATE KEY-----","aws":"AKIA1234567890ABCDEF","private_key_pem":"should-be-dropped","__proto__":{"polluted":true}}'
  );
  const { sanitized, stats } = sanitizeUntrustedPayload(malicious);
  assert.equal(sanitized.host, 'app.corp');
  assert.ok(!sanitized.banner.includes('<script>'));
  assert.ok(sanitized.leak.includes('REDACTED_PRIVATE_KEY'));
  assert.ok(sanitized.aws.includes('REDACTED_CLOUD_KEY'));
  assert.equal(sanitized.private_key_pem, undefined);
  assert.ok(stats.secretsRedactedCount >= 3);
  assert.equal(({}).polluted, undefined);

  assert.equal(validateSafeUpload({ filename: 'malware.exe', mimeType: 'application/octet-stream', content: 'MZ' }).safe, false);
  assert.equal(validateSafeUpload({ filename: 'page.html', mimeType: 'text/html', content: '<script>' }).safe, false);
  assert.equal(
    validateSafeUpload({
      filename: 'key.txt',
      mimeType: 'text/plain',
      content: '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----',
    }).safe,
    false
  );
  assert.equal(
    validateSafeUpload({ filename: 'vendor-attestation.txt', mimeType: 'text/plain', content: 'ML-KEM-768 supported in v4.2' }).safe,
    true
  );
});

test('Section 28: AES-256-GCM encryption at rest and HMAC-SHA256 signed backup verification detect tampering', () => {
  const cipher = encryptAtRest('sensitive-residency-metadata');
  assert.ok(cipher.startsWith('enc:v1:'));
  assert.equal(decryptAtRest(cipher), 'sensitive-residency-metadata');

  const manifest = JSON.stringify({ backup_id: 'bkp-001', org_id: 'org-alpha', record_counts: { assets: 12, certs: 5 } });
  const sig = signBackupManifest(manifest);
  assert.equal(verifyBackupSignature(manifest, sig), true);
  assert.equal(verifyBackupSignature(manifest.replace('12', '999'), sig), false);
});

// ---------------------------------------------------------------------------
// 5. Section 27: All 18 Enterprise Reports, Cross-Layer Reconciliation & Binary Exports (PDF/XLSX/CSV)
// ---------------------------------------------------------------------------
test('Section 27: All 18 enterprise reports reconcile counts, tag provenance, and emit valid PDF/XLSX/CSV', () => {
  assert.equal(REPORT_CATALOG.length, 18);

  const fixtureAnalytics = {
    kpis: {
      applications: { value: 1 },
      environments: { value: 1 },
      discovered_assets: { value: 2 },
      total_services: { value: 2 },
      unique_components: { value: 2 },
      implementations: { value: 2 },
      observations: { value: 2 },
      certificates: { value: 1 },
    },
    readiness: {
      overall_suppressed: false,
      overall_score: 62,
      dimensions: [{ title: 'Discovery Coverage', score: 85, suppressed: false, evidence_completeness_pct: 90, status: 'Scored' }],
      historical_trends: [{ timestamp: '2026-01-01', assessed_assets: 2, vulnerable_implementations: 1, hybrid_implementations: 1, coverage_pct: 90 }],
    },
    assets: [
      { id: 'a1', host: 'api.bank.local', environment: 'Production', criticality: 'Critical', pqc_status: 'Quantum Vulnerable', services_count: 1 },
      { id: 'a2', host: 'pqc.bank.local', environment: 'Production', criticality: 'High', pqc_status: 'Hybrid PQC Ready', services_count: 1 },
    ],
    services: [
      { endpoint: 'api.bank.local:443', host: 'api.bank.local', port: 443, protocol: 'HTTPS', tls_versions: ['TLSv1.2'], cipher_count: 4 },
      { endpoint: 'pqc.bank.local:443', host: 'pqc.bank.local', port: 443, protocol: 'HTTPS', tls_versions: ['TLSv1.3'], cipher_count: 2 },
    ],
    crypto_register: {
      unique_components: [
        { algorithm: 'RSA-2048', family: 'Asymmetric', quantum_classification: 'Shor-Vulnerable' },
        { algorithm: 'X25519MLKEM768', family: 'Hybrid KEM', quantum_classification: 'Hybrid PQC' },
      ],
      implementations: [
        { endpoint: 'api.bank.local:443', application: 'Core Banking', algorithm: 'RSA-2048', purpose: 'Key Establishment', classical_security: 'Acceptable', quantum_classification: 'Shor-Vulnerable', migration_priority: 'P2', migration_direction: 'Hybrid PQC' },
        { endpoint: 'pqc.bank.local:443', application: 'Core Banking', algorithm: 'X25519MLKEM768', purpose: 'Key Establishment', classical_security: 'Strong', quantum_classification: 'Hybrid PQC', migration_priority: 'P4', migration_direction: 'Monitor' },
      ],
      endpoint_observations: [
        { endpoint: 'api.bank.local:443', algorithm: 'RSA-2048' },
        { endpoint: 'pqc.bank.local:443', algorithm: 'X25519MLKEM768' },
      ],
    },
    certificates: {
      items: [
        { subject: 'CN=api.bank.local', issuer: 'CN=Corp CA', key_algorithm: 'RSA', key_size: 2048, signature_algorithm: 'sha256WithRSAEncryption', days_until_expiry: 180, status: 'Valid' },
      ],
    },
    pqc_discovery: {
      items: [{ endpoint: 'pqc.bank.local:443', mechanism: 'X25519MLKEM768', status: 'Negotiated' }],
    },
  };

  for (const item of REPORT_CATALOG) {
    const rep = buildEnterpriseReport(item.id, {
      analytics: fixtureAnalytics,
      orgName: 'Test Financial Corp',
      dateBasis: 'report',
    });
    assert.equal(rep.report_type, item.id);
    assert.equal(rep.reconciliation_manifest.reconciled, true, `Report ${item.id} must be count-reconciled`);
    assert.ok(rep.scope && rep.methodology && Array.isArray(rep.limitations) && Array.isArray(rep.recommendations));
    assert.ok(rep.reconciliation_manifest.provenance_policy.includes('Original collector observations'));

    const csv = renderReportAsCsv(rep);
    assert.ok(csv.length > 10);

    if (item.formats.includes('pdf')) {
      const pdf = renderReportAsPdf(rep);
      assert.equal(pdf.subarray(0, 8).toString('utf8'), '%PDF-1.4', `Report ${item.id} PDF must start with %PDF-1.4`);
    }
    if (item.formats.includes('xlsx')) {
      const xlsx = renderReportAsXlsx(rep);
      assert.equal(xlsx[0], 0x50); // 'P'
      assert.equal(xlsx[1], 0x4b); // 'K'
      assert.equal(xlsx[2], 0x03);
      assert.equal(xlsx[3], 0x04);
    }
  }
});

// ---------------------------------------------------------------------------
// 6. Section 29: Zero Direct Infrastructure Scanning from SaaS Backend
// ---------------------------------------------------------------------------
test('Section 29: SaaS backend contains zero direct infrastructure scanning or child_process scanner execution', () => {
  const forbidden = [
    /child_process/,
    /tls\.connect\s*\(/,
    /net\.createConnection\s*\(/,
    /execFile\s*\(/,
    /\bspawn\s*\(\s*['"](sslscan|nmap|testssl|openssl|pqcscan)/,
  ];
  const files = [];
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.js')) files.push(full);
    }
  }
  walk(BACKEND_SRC);
  assert.ok(files.length > 5, 'Should scan backend/src JS files');
  for (const f of files) {
    const src = fs.readFileSync(f, 'utf8');
    for (const rx of forbidden) {
      assert.equal(rx.test(src), false, `Forbidden direct-scanning pattern ${rx} found in ${path.relative(BACKEND_SRC, f)}`);
    }
  }
});
