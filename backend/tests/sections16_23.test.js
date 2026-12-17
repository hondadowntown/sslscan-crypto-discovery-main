import test from 'node:test';
import assert from 'node:assert/strict';

import { computeAnalyticsFromDataset } from '../src/services/evidenceProcessor.js';
import {
  buildCoverageAndWarningsReport,
  buildHndlAssessmentReport,
  buildMigrationTasksFromAnalytics,
  buildScanJobRecord,
  buildScanResultsWorkspace,
  compareScansEnterprise,
  evaluateComplianceBaselines,
  recommendCompatibleTarget,
  resolveApplicableJobStages,
} from '../src/services/governanceOperationsEngine.js';

test('Section 16: Applicable stages exclude unrequested engines, separate execution vs ingestion progress, and track control acknowledgment', () => {
  const stages = resolveApplicableJobStages({
    scan_mode: 'host',
    discovery_engines: ['tls_handshake', 'x509_certificates', 'pqc_groups'],
    asset_metadata: { deployment_type: 'On-premises' },
  });
  const stageIds = stages.map((s) => s.id);
  assert.ok(stageIds.includes('scope_validation'));
  assert.ok(stageIds.includes('network_crypto'));
  assert.ok(stageIds.includes('pqc'));
  assert.equal(stageIds.includes('authenticated'), false, 'Unrequested authenticated stage must not be displayed');
  assert.equal(stageIds.includes('cloud'), false, 'Unrequested cloud stage must not be displayed');
  assert.equal(stageIds.includes('software'), false, 'Unrequested software stage must not be displayed');

  // Running job with pause_requested is NOT acknowledged until worker confirms
  const runningPauseReq = buildScanJobRecord({
    id: 'job000000001',
    host: 'api.corp.local',
    port: 443,
    status: 'Pause Requested',
    worker_id: 'worker-ksa-01',
    control_action: 'pause_requested',
    control_ack_at: null,
    started_at: '2026-12-07T04:00:00Z',
    request_json: { discovery_engines: ['tls_handshake', 'pqc_groups'] },
    progress_json: { current_stage: 'network_crypto', completed_stages: ['scope_validation', 'asset_discovery_identification', 'services'] },
  });
  assert.equal(runningPauseReq.control_acknowledged, false);
  assert.ok(runningPauseReq.execution_progress_pct > 0 && runningPauseReq.execution_progress_pct < 100);
  assert.equal(runningPauseReq.ingestion_progress_pct, 0);

  // Worker acknowledged paused state
  const ackedPause = buildScanJobRecord({
    ...runningPauseReq,
    status: 'Paused',
    control_action: 'paused',
    control_ack_at: '2026-12-07T04:00:05Z',
  });
  assert.equal(ackedPause.control_acknowledged, true);
});

test('Section 17: Scan Results Workspace exposes exact 20 tabs with counts and requested/executed/unsupported/not_assessed states', () => {
  const ws = buildScanResultsWorkspace({
    id: 'scan20tabs01',
    host: 'gateway.example.com',
    port: 443,
    status: 'Completed',
    created_at: '2026-12-07T04:00:00Z',
    completed_at: '2026-12-07T04:01:00Z',
    request_json: {
      discovery_engines: ['tls_handshake', 'x509_certificates', 'pqc_groups'],
      asset_metadata: { application_name: 'Gateway', environment: 'Production' },
    },
    result_json: {
      discovered_open_ports: [443],
      tls_ports: [443],
      protocols: [{ type: 'tls', version: '1.3', enabled: true }],
      ciphers: [{ status: 'preferred', sslversion: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', bits: 256 }],
      groups: [{ sslversion: 'TLSv1.3', name: 'X25519', bits: 253 }],
      certificates: [],
    },
  });

  assert.equal(ws.tabs.length, 20);
  const authTab = ws.tabs.find((t) => t.id === 'authenticated_discovery');
  assert.equal(authTab.count, 0);
  assert.equal(authTab.state, 'not_assessed');
  const svcTab = ws.tabs.find((t) => t.id === 'services');
  assert.equal(svcTab.state, 'executed');
  assert.equal(svcTab.count, 1);
});

test('Section 18: 9-slice coverage separates all 11 states, discloses denominator subtracting excluded/not_applicable, and flags reassessment candidates', () => {
  const analytics = computeAnalyticsFromDataset({
    assets: [
      {
        id: '10.10.1.5',
        host: '10.10.1.5',
        port: 443,
        first_observed: '2026-12-07T01:00:00Z',
        last_observed: '2026-12-07T02:00:00Z',
        latest_scan_id: 'scanCov00001',
        context_json: { application_name: 'ERP', environment: 'Production', cloud_provider: 'AWS' },
        latest_json: {
          scan_id: 'scanCov00001',
          discovered_open_ports: [80, 443, 3306],
          tls_ports: [443],
          protocols: [{ type: 'tls', version: '1.3', enabled: true }],
          ciphers: [{ status: 'preferred', sslversion: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', bits: 256 }],
          groups: [],
          certificates: [],
          warnings: [{ code: 'TLS_PROBE_UNSUPPORTED', target: '10.10.1.5:3306', stage: 'collect', message: 'Raw TLS unsupported on MySQL:3306' }],
        },
      },
    ],
  });

  const cov = buildCoverageAndWarningsReport({
    analytics,
    scans: [{ id: 'scanCov00001', exit_code: 0, status: 'Completed with Warnings' }],
    scopes: [{ id: 'sc1', application_name: 'ERP', environment: 'Production', items_json: [{ exclusions: ['10.10.1.99'] }] }],
  });

  for (const key of ['app', 'environment', 'provider', 'scope', 'subnet', 'asset', 'service', 'engine', 'check']) {
    assert.ok(Array.isArray(cov.slices[key]), `Missing coverage slice: ${key}`);
  }
  const erpRow = cov.slices.app.find((r) => r.key === 'ERP');
  assert.equal(erpRow.excluded, 1, 'Scope exclusion must be counted separately');
  assert.equal(erpRow.not_applicable, 1, 'Plaintext HTTP 80 must be not_applicable for TLS handshake');
  assert.equal(erpRow.completed, 1, 'Port 443 confirmed TLS completed');
  assert.equal(erpRow.unsupported, 1, 'MySQL 3306 counted as unsupported');
  // Planned = 4 (1 excluded + 3 ports), Effective Denom = 4 - 1 (excluded) - 1 (not_applicable) = 2 -> Completed 1/2 = 50%
  assert.equal(erpRow.effective_denominator, 2);
  assert.equal(erpRow.coverage_pct, 50);
  assert.ok(cov.warning_register.length >= 1);
  assert.ok(cov.reassessment_candidates.length >= 1);
});

test('Overview dashboards: effective crypto coverage KPI equals the coverage dashboard, evidence age is the last completed scan, and app vulnerable counts reconcile with the KPI', () => {
  const analytics = computeAnalyticsFromDataset({
    scans: [
      { id: 'scanOld00001', completed_at: '2026-12-01T08:00:00Z' },
      { id: 'scanNew00001', completed_at: '2026-12-07T02:00:00Z' },
      { id: 'scanRun00001', completed_at: null },
    ],
    assets: [
      {
        id: '10.10.1.5',
        host: '10.10.1.5',
        port: 443,
        first_observed: '2026-12-07T01:00:00Z',
        last_observed: '2026-12-07T02:00:00Z',
        latest_scan_id: 'scanNew00001',
        context_json: { application_name: 'ERP', environment: 'Production' },
        latest_json: {
          scan_id: 'scanNew00001',
          discovered_open_ports: [80, 443, 3306],
          tls_ports: [443],
          protocols: [{ type: 'tls', version: '1.2', enabled: true }],
          ciphers: [{ status: 'preferred', sslversion: 'TLSv1.2', cipher: 'ECDHE-RSA-AES128-SHA', bits: 128 }],
          groups: [{ sslversion: 'TLSv1.2', name: 'secp256r1', bits: 128 }],
          certificates: [],
        },
      },
    ],
  });

  const cov = buildCoverageAndWarningsReport({ analytics, scans: [{ id: 'scanNew00001', exit_code: 0 }] });
  const sum = (f) => cov.slices.service.reduce((acc, r) => acc + r[f], 0);
  const covDenom = sum('planned') - sum('excluded') - sum('not_applicable');
  const covPct = +((sum('completed') / covDenom) * 100).toFixed(1);

  const kpi = analytics.kpis.effective_crypto_coverage_pct;
  assert.equal(kpi.numerator, sum('completed'));
  assert.equal(kpi.denominator, covDenom);
  assert.equal(kpi.value, covPct, 'Executive/Readiness coverage must match the Assessment Coverage dashboard');
  // HTTP:80 is not applicable, 443 completed, 3306 unsupported -> 1 / 2
  assert.equal(kpi.value, 50);
  assert.equal(analytics.kpis.discovery_coverage_pct.value, 100, 'Asset-level coverage stays a separate metric');

  assert.equal(analytics.methodology.last_evidence_at, '2026-12-07T02:00:00Z', 'Evidence age is the latest completed scan, not now');

  const appVulnSum = analytics.readiness.application_comparison.reduce((acc, a) => acc + a.vulnerable_count, 0);
  assert.equal(appVulnSum, analytics.kpis.vulnerable_implementations.value, 'Per-app vulnerable counts must reconcile with the KPI');
});

test('Overview dashboards: no completed scans means no evidence timestamp (never substituted with now)', () => {
  const analytics = computeAnalyticsFromDataset({ scans: [{ id: 'queued000001', completed_at: null }] });
  assert.equal(analytics.methodology.last_evidence_at, null);
  assert.equal(analytics.kpis.effective_crypto_coverage_pct.value, 0);
  assert.equal(analytics.kpis.effective_crypto_coverage_pct.denominator, 0);
});

test('Section 19: HNDL never fabricates confidentiality lifetime or migration duration and updates verdict once owner supplies context', () => {
  const analytics = computeAnalyticsFromDataset({
    assets: [
      {
        id: 'api.finance.local:443',
        host: 'api.finance.local',
        port: 443,
        first_observed: '2026-12-07T01:00:00Z',
        last_observed: '2026-12-07T02:00:00Z',
        latest_scan_id: 'scanHndl0001',
        context_json: { application_name: 'Treasury', environment: 'Production', confidentiality_period: '5–10 years' }, // 10y, <= 10y horizon if Y is unknown!
        latest_json: {
          scan_id: 'scanHndl0001',
          discovered_open_ports: [443],
          tls_ports: [443],
          protocols: [{ type: 'tls', version: '1.2', enabled: true }],
          ciphers: [{ status: 'preferred', sslversion: 'TLSv1.2', cipher: 'ECDHE-RSA-AES256-GCM-SHA384', bits: 256 }],
          groups: [{ sslversion: 'TLSv1.2', name: 'secp256r1', bits: 256 }],
          certificates: [],
        },
      },
    ],
  });

  // Without owner migration_duration_years (Y), must NOT invent 3y/4y!
  const beforeOwner = buildHndlAssessmentReport({ analytics, hndlProfiles: [] });
  assert.equal(beforeOwner.items[0].migration_duration_years, null);
  assert.equal(beforeOwner.items[0].risk_rating, 'Incomplete Context');
  assert.ok(beforeOwner.items[0].missing_information.includes('Migration Duration (Y)'));

  // Once owner supplies X=7y, Y=4y against Z=10y baseline -> 7 + 4 = 11 > 10 -> Exposed!
  const afterOwner = buildHndlAssessmentReport({
    analytics,
    hndlProfiles: [
      {
        target_type: 'asset',
        target_ref: 'api.finance.local:443',
        criticality: 'Critical',
        data_classification: 'Highly Confidential',
        confidentiality_lifetime_years: 7,
        retention_years: 7,
        migration_duration_years: 4,
        network_exposure: 'Internet-Facing',
      },
    ],
  });
  assert.equal(afterOwner.items[0].risk_rating, 'Critical HNDL Exposure');
  assert.equal(afterOwner.items[0].missing_information.length, 0);
});

test('Section 21 & 22: Classical compliance stays independent of quantum exposure, unvalidated baselines are not_applicable, and migration tasks match purpose/protocol', () => {
  const analytics = computeAnalyticsFromDataset({
    assets: [
      {
        id: 'portal.ksa.example:443',
        host: 'portal.ksa.example',
        port: 443,
        first_observed: '2026-12-07T01:00:00Z',
        last_observed: '2026-12-07T02:00:00Z',
        latest_scan_id: 'scanComp0001',
        context_json: { application_name: 'Portal', environment: 'Production' },
        latest_json: {
          scan_id: 'scanComp0001',
          discovered_open_ports: [443],
          tls_ports: [443],
          protocols: [{ type: 'tls', version: '1.2', enabled: true }],
          ciphers: [{ status: 'preferred', sslversion: 'TLSv1.2', cipher: 'ECDHE-RSA-AES256-GCM-SHA384', bits: 256 }],
          groups: [{ sslversion: 'TLSv1.2', name: 'secp256r1', bits: 256 }],
          certificates: [
            {
              type: 'full',
              der_b64: Buffer.from('3082010a0282010100aa', 'hex').toString('base64'),
              subject: 'CN=portal.ksa.example',
              issuer: 'CN=Enterprise CA',
              public_key_algorithm: 'RSA',
              public_key_bits: 2048,
              signature_algorithm: 'sha256WithRSAEncryption',
              not_valid_before: '2025-01-01T00:00:00Z',
              not_valid_after: '2028-01-01T00:00:00Z',
            },
          ],
        },
      },
    ],
  });

  const baselines = [
    {
      id: 'NIST-SP800-52R2',
      authority: 'NIST',
      framework_code: 'SP 800-52r2',
      version: 'Rev. 2',
      is_validated: true,
      is_active: true,
      applicability_scope_json: { quantum_independent: true },
      controls_json: [{ control_id: 'NIST-52R2-3.1', requirement: 'TLS 1.2+', check_type: 'no_deprecated_tls' }],
    },
    {
      id: 'SAMA-CSF-3.3.6',
      authority: 'SAMA',
      framework_code: 'SAMA CSF',
      version: 'v1.0',
      is_validated: false,
      is_active: false,
      applicability_scope_json: { quantum_independent: true },
      controls_json: [{ control_id: 'SAMA-3.3.6-NET', requirement: 'Strong TLS', check_type: 'no_deprecated_tls_or_cipher' }],
    },
  ];

  const evals = evaluateComplianceBaselines({ analytics, baselines });
  const nistCtrl = evals.find((e) => e.control === 'NIST-52R2-3.1');
  const samaCtrl = evals.find((e) => e.control === 'SAMA-3.3.6-NET');

  assert.equal(nistCtrl.status, 'compliant', 'Classical TLS 1.2 AEAD endpoint is compliant with SP 800-52r2 even while Shor-vulnerable');
  assert.ok(analytics.assets[0].quantum_exposure.includes('Shor-Vulnerable'), 'Quantum exposure remains independently Shor-Vulnerable');
  assert.equal(samaCtrl.status, 'not_applicable', 'Unvalidated/inactive SAMA baseline must evaluate to not_applicable');

  // Section 22: Purpose/protocol-compatible recommendations
  const sigRec = recommendCompatibleTarget({ algorithm: 'RSA', family: 'RSA', purpose: 'Signatures', protocolVersion: 'X.509 Certificate' });
  assert.equal(/ML-KEM/i.test(sigRec.treatment_target), false, 'Must NEVER recommend ML-KEM for X.509 signatures');
  assert.ok(/ML-DSA|SLH-DSA/i.test(sigRec.treatment_target));

  const tasks = buildMigrationTasksFromAnalytics(analytics);
  const kexTask = tasks.find((t) => t.purpose === 'Key Establishment');
  assert.ok(kexTask.prerequisites.some((p) => p.includes('TLS 1.3')), 'TLS 1.2 endpoint must list TLS 1.3 prerequisite before hybrid ML-KEM');
  assert.equal(kexTask.implementation_status, 'planned');
  assert.equal(kexTask.validation_status, 'not_validated');
});

test('Section 23: Scan Comparison distinguishes confirmed_removed on clean probe from not_rediscovered on failed/partial probe and not_comparable on profile drift', () => {
  const baselineScan = {
    id: 'scanBase0001',
    host: 'edge.example.com',
    port: 443,
    status: 'Completed',
    exit_code: 0,
    request_json: { certificate: true, groups: true },
    result_json: {
      scanner_version: '2.2.3',
      discovered_open_ports: [443],
      tls_ports: [443],
      protocols: [{ type: 'tls', version: '1.2', enabled: true }, { type: 'tls', version: '1.3', enabled: true }],
      ciphers: [
        { status: 'accepted', sslversion: 'TLSv1.2', cipher: 'ECDHE-RSA-DES-CBC3-SHA', bits: 112 },
        { status: 'preferred', sslversion: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', bits: 256 },
      ],
      groups: [{ sslversion: 'TLSv1.3', name: 'X25519MLKEM768', bits: 1184 }],
      certificates: [],
    },
  };

  // Case A: Clean target scan where 3DES was remediated, but `groups: false` disabled PQC enumeration
  const remediatedScanNoGroups = {
    id: 'scanTarget01',
    host: 'edge.example.com',
    port: 443,
    status: 'Completed',
    exit_code: 0,
    request_json: { certificate: true, groups: false },
    result_json: {
      scanner_version: '2.2.3',
      discovered_open_ports: [443],
      tls_ports: [443],
      protocols: [{ type: 'tls', version: '1.3', enabled: true }],
      ciphers: [{ status: 'preferred', sslversion: 'TLSv1.3', cipher: 'TLS_AES_256_GCM_SHA384', bits: 256 }],
      groups: [],
      certificates: [],
    },
  };

  const cmpClean = compareScansEnterprise(baselineScan, remediatedScanNoGroups);
  assert.equal(cmpClean.compatibility.status, 'partially_comparable');
  const tdesDelta = cmpClean.domains.algorithms.find((d) => d.item.includes('3DES-CBC'));
  assert.equal(tdesDelta.state, 'confirmed_removed', 'Cleanly re-probed TLS endpoint without 3DES proves confirmed_removed');
  const pqcDelta = cmpClean.domains.pqc[0];
  assert.equal(pqcDelta.state, 'not_comparable', 'Disabled groups flag must mark missing PQC group not_comparable, NOT removed');

  // Case B: Target scan timed out / handshake failed -> missing 3DES must be `not_rediscovered`, NEVER `confirmed_removed`!
  const timedOutScan = {
    id: 'scanTimeout1',
    host: 'edge.example.com',
    port: 443,
    status: 'Completed with Warnings',
    exit_code: 124,
    request_json: { certificate: true, groups: true },
    result_json: {
      scanner_version: '2.2.3',
      partial_scan: true,
      discovered_open_ports: [443],
      tls_ports: [],
      protocols: [],
      ciphers: [],
      groups: [],
      certificates: [],
    },
  };

  const cmpTimeout = compareScansEnterprise(baselineScan, timedOutScan);
  const tdesTimeoutDelta = cmpTimeout.domains.algorithms.find((d) => d.item.includes('3DES-CBC'));
  assert.equal(tdesTimeoutDelta.state, 'not_rediscovered', 'Missing observation on timed-out/failed handshake must NEVER establish removal');
});
