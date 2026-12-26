/**
 * Enterprise Operations, Coverage, HNDL, Agility/Vendor, Compliance, Migration & Scan Comparison Engine
 * (Sections 16, 17, 18, 19, 20, 21, 22, 23)
 *
 * Pure + DB-composable functions so every rule is deterministically unit-testable via `node --test`.
 */

import crypto from 'node:crypto';
import { buildCycloneDxCbom, extractCertIdentity, validateCbomDocument } from '../cbom.js';
import { lookupCipherSuite, normalizeProtocolVersion } from './cryptoRulesEngine.js';
import {
  computeAnalyticsFromDataset,
  deriveServiceInstancesForAsset,
  isCoverageNotApplicableService,
  isVulnerableImplementation,
} from './evidenceProcessor.js';

function safeJson(val, fallback = null) {
  if (val === null || val === undefined) return fallback;
  if (typeof val === 'object') return val;
  try {
    return JSON.parse(val);
  } catch {
    return fallback;
  }
}

function shaShort(prefix, seed, len = 14) {
  return `${prefix}-${crypto.createHash('sha256').update(String(seed)).digest('hex').slice(0, len)}`;
}

// ============================================================================
// SECTION 16: 14-Stage Catalog, Applicable Stages Only & Real Execution/Ingestion Progress
// ============================================================================
export const CANONICAL_JOB_STAGES = [
  { id: 'scope_validation', label: 'Scope Validation', phase: 'execution' },
  { id: 'asset_discovery_identification', label: 'Asset Discovery & Identification', phase: 'execution' },
  { id: 'services', label: 'Services', phase: 'execution' },
  { id: 'network_crypto', label: 'Network Crypto', phase: 'execution' },
  { id: 'pqc', label: 'PQC', phase: 'execution' },
  { id: 'authenticated', label: 'Authenticated', phase: 'execution' },
  { id: 'cloud', label: 'Cloud', phase: 'execution' },
  { id: 'software', label: 'Software', phase: 'execution' },
  { id: 'key_management', label: 'Key Management', phase: 'execution' },
  { id: 'evidence', label: 'Evidence', phase: 'execution' },
  { id: 'cbom_validation', label: 'CBOM Validation', phase: 'execution' },
  { id: 'ingestion', label: 'Ingestion', phase: 'ingestion' },
  { id: 'quantum_assessment', label: 'Quantum Assessment', phase: 'ingestion' },
  { id: 'reporting', label: 'Reporting', phase: 'ingestion' },
];

/**
 * Resolve ONLY the applicable stages for a scan job based on requested engines, scan_mode, and deployment_model.
 * Non-applicable stages (e.g. `authenticated`, `cloud`, `software` when not requested) are excluded!
 */
export function resolveApplicableJobStages(requestObj = {}) {
  const req = safeJson(requestObj, {}) || {};
  const meta = req.asset_metadata || {};
  const scanMode = String(req.scan_mode || '').toLowerCase();
  const engines = Array.isArray(req.discovery_engines)
    ? req.discovery_engines.map((e) => String(e).toLowerCase())
    : ['tls_handshake', 'x509_certificates', 'pqc_groups', 'service_banners'];
  const depModel = String(meta.deployment_type || '').toLowerCase();

  const isCbomLensOnly = scanMode === 'cbom-lens' && !engines.includes('tls_handshake');
  const hasNetworkCrypto = !isCbomLensOnly && (engines.includes('tls_handshake') || engines.includes('service_banners') || req.certificate !== false);
  const hasPqc = !isCbomLensOnly && (engines.includes('pqc_groups') || req.groups !== false);
  const hasAuthenticated = engines.includes('authenticated') || engines.includes('authenticated_discovery') || engines.includes('ssh_authenticated');
  const hasCloud = engines.includes('cloud') || engines.includes('cloud_discovery') || (['cloud', 'multi-cloud'].includes(depModel) && engines.includes('cloud_api'));
  const hasSoftware = scanMode === 'cbom-lens' || engines.includes('cbom_lens') || engines.includes('software');
  const hasKeyMgmt = engines.includes('x509_certificates') || engines.includes('key_management') || req.certificate !== false || hasSoftware;

  return CANONICAL_JOB_STAGES.filter((st) => {
    if (st.id === 'network_crypto') return hasNetworkCrypto;
    if (st.id === 'pqc') return hasPqc;
    if (st.id === 'authenticated') return hasAuthenticated;
    if (st.id === 'cloud') return hasCloud;
    if (st.id === 'software') return hasSoftware;
    if (st.id === 'key_management') return hasKeyMgmt;
    return true;
  });
}

/**
 * Compile enriched Scan Job Telemetry (Section 16) with ZERO simulated progress:
 * Progress percentages come strictly from completed stages & worker-reported counters.
 */
export function buildScanJobRecord(scanRow) {
  const req = safeJson(scanRow.request_json || scanRow.request, {}) || {};
  const res = safeJson(scanRow.result_json || scanRow.result, null);
  const prog = safeJson(scanRow.progress_json, {}) || {};
  const meta = req.asset_metadata || {};

  const applicableStages = resolveApplicableJobStages(req);
  const execStages = applicableStages.filter((s) => s.phase === 'execution');
  const ingStages = applicableStages.filter((s) => s.phase === 'ingestion');

  const isDone = ['Completed', 'Completed with Warnings'].includes(scanRow.status);
  const isFailed = scanRow.status === 'Failed';
  const isCancelled = scanRow.status === 'Cancelled' || scanRow.control_action === 'cancelled';

  const reportedCompleted = new Set(Array.isArray(prog.completed_stages) ? prog.completed_stages : []);
  if (isDone) {
    applicableStages.forEach((s) => reportedCompleted.add(s.id));
  }

  const execDoneCount = execStages.filter((s) => reportedCompleted.has(s.id)).length;
  const ingDoneCount = ingStages.filter((s) => reportedCompleted.has(s.id)).length;

  const executionProgressPct = execStages.length > 0 ? Math.round((execDoneCount / execStages.length) * 100) : 0;
  const ingestionProgressPct = ingStages.length > 0 ? Math.round((ingDoneCount / ingStages.length) * 100) : 0;

  const isSubnet = String(scanRow.host || '').includes('/');
  const discoveredHostsCount = Array.isArray(res?.discovered_hosts) ? res.discovered_hosts.length : (isDone && !isSubnet ? 1 : 0);

  const startedMs = scanRow.started_at ? new Date(scanRow.started_at).getTime() : null;
  const completedMs = scanRow.completed_at ? new Date(scanRow.completed_at).getTime() : null;
  const elapsedSeconds =
    scanRow.duration_seconds != null
      ? Number(scanRow.duration_seconds)
      : startedMs && !Number.isNaN(startedMs)
        ? Math.max(0, Math.round(((completedMs || Date.now()) - startedMs) / 1000))
        : null;

  const currentStageId =
    scanRow.current_stage ||
    prog.current_stage ||
    (isDone ? 'reporting' : isCancelled ? 'cancelled' : isFailed ? 'failed' : scanRow.started_at ? execStages[0]?.id : 'queued');

  const controlState = scanRow.control_action || 'none';
  const controlAcknowledged =
    controlState === 'none' ||
    controlState === 'paused' ||
    controlState === 'cancelled' ||
    Boolean(scanRow.control_ack_at);

  return {
    id: scanRow.id,
    host: scanRow.host,
    port: scanRow.port,
    application: meta.application_name || 'Unassigned',
    environment: meta.environment || 'Production',
    deployment_model: meta.deployment_type || meta.hosting_type || 'Hybrid',
    cloud_provider: meta.cloud_provider || (Array.isArray(meta.cloud_providers) ? meta.cloud_providers.join(', ') : '') || 'On-premises',
    assigned_scanner: req.assigned_scanner_id || 'auto',
    active_scanner: scanRow.worker_id || null,
    requested_engines: Array.isArray(req.discovery_engines)
      ? req.discovery_engines
      : ['tls_handshake', 'x509_certificates', 'pqc_groups', 'service_banners'],
    authorized_engines: Array.isArray(req.authorized_engines)
      ? req.authorized_engines
      : ['infrastructure', 'network_cryptography', 'post_quantum'],
    engine_pipeline: res?.engine_pipeline || null,
    status: scanRow.status,
    control_action: controlState,
    control_acknowledged: controlAcknowledged,
    control_ack_at: scanRow.control_ack_at || null,
    created_at: scanRow.created_at,
    started_at: scanRow.started_at || null,
    completed_at: scanRow.completed_at || null,
    elapsed_seconds: elapsedSeconds,
    current_stage: currentStageId,
    applicable_stages: applicableStages.map((st) => ({
      ...st,
      status: reportedCompleted.has(st.id)
        ? 'completed'
        : st.id === currentStageId && !isDone && !isFailed && !isCancelled
          ? 'in_progress'
          : 'pending',
    })),
    execution_progress_pct: executionProgressPct,
    ingestion_progress_pct: ingestionProgressPct,
    counters: {
      scopes_done: isDone ? 1 : prog.scopes_done ?? 0,
      scopes_total: prog.scopes_total ?? 1,
      subnets_done: isSubnet ? (isDone ? 1 : prog.subnets_done ?? 0) : 0,
      subnets_total: isSubnet ? (prog.subnets_total ?? 1) : 0,
      assets_done: prog.assets_done ?? discoveredHostsCount,
      assets_total: prog.assets_total ?? (isSubnet ? (prog.live_hosts_total ?? discoveredHostsCount) : 1),
      collectors_done: prog.collectors_done ?? (isDone ? execStages.length : execDoneCount),
      collectors_total: prog.collectors_total ?? execStages.length,
    },
    message: scanRow.message || '',
  };
}

// ============================================================================
// SECTION 17: 20-Tab Scan Results Workspace (Counts, 4 States, Empty != Success)
// ============================================================================
export function buildScanResultsWorkspace(scanRow, extraContext = {}) {
  const req = safeJson(scanRow.request_json || scanRow.request, {}) || {};
  const res = safeJson(scanRow.result_json || scanRow.result, null);
  const meta = req.asset_metadata || {};
  const engines = Array.isArray(req.discovery_engines)
    ? req.discovery_engines.map((e) => String(e).toLowerCase())
    : ['tls_handshake', 'x509_certificates', 'pqc_groups', 'service_banners'];
  const scanDone = Boolean(res) && ['Completed', 'Completed with Warnings'].includes(scanRow.status);

  // Materialize synthetic asset rows strictly from THIS scan so cross-tab filters work cleanly
  const syntheticAssets = [];
  if (res) {
    if (Array.isArray(res.discovered_hosts) && res.discovered_hosts.length > 0) {
      for (const dh of res.discovered_hosts) {
        syntheticAssets.push({
          id: dh.host,
          host: dh.host,
          port: Number(dh.tls_ports?.[0] || dh.open_ports?.[0] || 0),
          first_observed: scanRow.started_at || scanRow.created_at,
          last_observed: scanRow.completed_at || scanRow.created_at,
          latest_scan_id: scanRow.id,
          context_json: { ...meta, subnet: res.subnet || scanRow.host, asset_name: dh.actual_name || dh.host, asset_type: dh.asset_type || 'Server' },
          latest_json: {
            scan_id: scanRow.id,
            scanner_version: res.scanner_version || null,
            actual_asset_name: dh.actual_name || dh.host,
            detected_asset_type: dh.asset_type || 'Server',
            discovered_open_ports: dh.open_ports || [],
            tls_ports: dh.tls_ports || [],
            protocols: dh.protocols || [],
            ciphers: dh.ciphers || [],
            groups: dh.groups || [],
            hybrid_groups: dh.hybrid_groups || [],
            certificates: dh.certificates || [],
            findings: dh.findings || [],
            warnings: dh.warnings || [],
            crypto_summary: dh.crypto_summary || null,
            // Per-port / per-protocol evidence, as routes/worker.js stores it for Assets, so a subnet
            // scan's services keep their own state (SSH banner, plain HTTP banner, failed handshake).
            per_port: dh.per_port || {},
            port_probes: dh.port_probes || {},
            ssh_banners: dh.ssh_banners || {},
            ssh_algorithms: dh.ssh_algorithms || {},
            http_banners: dh.http_banners || {},
          },
        });
      }
    } else if (!String(scanRow.host || '').includes('/')) {
      syntheticAssets.push({
        id: scanRow.port > 0 ? `${scanRow.host}:${scanRow.port}` : scanRow.host,
        host: scanRow.host,
        port: Number(scanRow.port || 0),
        first_observed: scanRow.started_at || scanRow.created_at,
        last_observed: scanRow.completed_at || scanRow.created_at,
        latest_scan_id: scanRow.id,
        context_json: meta,
        latest_json: res,
      });
    }
  }

  const localAnalytics = computeAnalyticsFromDataset({
    applications: meta.application_name
      ? [{ id: shaShort('app', meta.application_name), name: meta.application_name, criticality: meta.application_criticality || 'Unknown', confidentiality_lifetime: meta.confidentiality_period || 'Unknown', deployment_model: meta.deployment_type || 'Hybrid' }]
      : [],
    scans: [scanRow],
    assets: syntheticAssets,
    risks: extraContext.risks || [],
  });

  const cbomDoc = res?.cbom_document || buildCycloneDxCbom([{ host: scanRow.host, port: scanRow.port, result_json: res || {} }], '1.7');
  const cbomVal = validateCbomDocument(cbomDoc);

  const warnings = Array.isArray(res?.warnings) ? res.warnings : [];
  const hasUnsupportedProto = localAnalytics.services.some((s) => s.crypto_status === 'unsupported_protocol');

  const engineState = (engineKeys, executedCond, unsupportedCond = false) => {
    const requested = engineKeys.some((k) => engines.includes(k));
    if (unsupportedCond) return 'unsupported';
    if (!requested) return 'not_assessed';
    if (scanDone && executedCond) return 'executed';
    if (requested && !scanDone) return 'requested';
    return scanDone ? 'executed' : 'not_assessed';
  };

  const pipelineStages = Array.isArray(res?.engine_pipeline?.stages) ? res.engine_pipeline.stages : [];
  const findStage = (eid) => pipelineStages.find((s) => s.engine_id === eid) || null;
  const authStage = findStage('authenticated');
  const cloudStage = findStage('cloud');
  const swStage = findStage('software');
  const kmsStage = findStage('key_management');

  // Older workers filled `collected_metadata` with the scanner container's own OpenSSL/hostname when no
  // credential was given. That describes the scanner, not the target, so it is never shown as target evidence.
  const authItems = Array.isArray(authStage?.result?.results)
    ? authStage.result.results.map((r) => {
        const scannerLocal = Boolean(r.collected_metadata?.scanner_hostname);
        return {
          domain: r.domain,
          target: r.target,
          status: scannerLocal ? 'not_collected' : r.status,
          least_privilege_role: r.least_privilege_role,
          collected_metadata: scannerLocal ? {} : r.collected_metadata || {},
          limitations: scannerLocal
            ? 'No credential reference supplied, so the target host was not inspected.'
            : [...(r.permission_limitations || []), ...(r.coverage_limitations || [])].join('; ') || 'None',
        };
      })
    : [];

  const cloudStageItems = Array.isArray(cloudStage?.result?.results)
    ? cloudStage.result.results.map((r) => ({
        provider: r.provider,
        account_or_tenancy_id: r.account_or_tenancy_id || '—',
        region: r.region || 'default',
        status: r.status,
        resources_count: Array.isArray(r.resources) ? r.resources.length : 0,
        limitations: (r.unavailable_capabilities || []).join('; ') || 'None',
      }))
    : [];

  // `/app` is the scanner container's own install folder (old scope-form default). Findings from it describe
  // the scanner's source code, not the customer's software, so they are dropped.
  const swPaths = Array.isArray(swStage?.result?.paths) ? swStage.result.paths : [];
  const swSelfScan = swPaths.length > 0 && swPaths.every((p) => String(p).replace(/\/+$/, '') === '/app');
  const shownWarnings = swSelfScan ? warnings.filter((w) => w.stage !== 'software') : warnings;

  const swStageItems = !swSelfScan && Array.isArray(swStage?.result?.findings)
    ? swStage.result.findings.map((f) => ({
        name: f.component_or_algorithm || f.name || 'Artifact',
        version: f.version || f.usage_state || 'Observed',
        artifact_type: f.artifact_type || swStage?.result?.artifact_type || 'source',
        endpoint: f.artifact_locator || scanRow.host,
        asset: scanRow.host,
        application: meta.application_name || 'Unassigned',
        environment: meta.environment || 'Production',
      }))
    : [];

  const kmsStageItems = [
    ...(Array.isArray(kmsStage?.result?.ca_hierarchy)
      ? kmsStage.result.ca_hierarchy.map((ca) => ({
          id: ca.ca_id,
          type: `CA (${ca.role})`,
          algorithm: `${ca.signing_algorithm || 'X.509'}${ca.key_size_bits ? ` (${ca.key_size_bits}-bit)` : ''}`,
          endpoints: ca.subject || ca.name,
          provider: ca.product || 'Enterprise PKI',
        }))
      : []),
    ...(Array.isArray(kmsStage?.result?.keys)
      ? kmsStage.result.keys.map((k) => ({
          id: k.key_id,
          type: 'Managed Key Metadata',
          algorithm: `${k.algorithm}${k.key_size_bits ? `-${k.key_size_bits}` : ''}`,
          endpoints: (k.linked_service_endpoints || []).join(', ') || scanRow.host,
          provider: k.provider,
        }))
      : []),
  ];

  const cloudItems = [
    ...localAnalytics.assets.filter(
      (a) => a.hosting_model !== 'On-premises' && a.cloud_provider && a.cloud_provider !== 'On-premises' && a.cloud_provider !== 'Unspecified'
    ),
    ...cloudStageItems,
  ];
  const softwareItems = [
    ...localAnalytics.services.filter((s) => s.product_name).map((s) => ({
      name: s.product_name,
      version: s.product_version || 'Unknown',
      endpoint: s.endpoint,
      asset: s.address,
      application: s.application_name,
      environment: s.environment,
    })),
    ...(cbomDoc.components || []).filter((c) => c.type === 'library' || c.type === 'application').map((c) => ({
      name: c.name,
      version: c.version || 'Observed',
      endpoint: scanRow.host,
      asset: scanRow.host,
      application: meta.application_name || 'Unassigned',
      environment: meta.environment || 'Production',
    })),
    ...swStageItems,
  ];
  const keyItems = [
    ...localAnalytics.certificates.spki_key_reuse.map((k) => ({
      id: k.spki_sha256,
      type: 'Verified SPKI Public Key',
      algorithm: `${k.pk_algorithm}-${k.pk_bits}`,
      endpoints: k.endpoints.join(', '),
      reused: k.reused,
    })),
    ...localAnalytics.crypto_register.implementations
      .filter((i) => i.purpose === 'Key Establishment' || i.protection_state.includes('Certificate'))
      .map((i) => ({
        id: i.implementation_id,
        type: i.purpose,
        algorithm: `${i.algorithm} (${i.parameter_set})`,
        endpoints: i.endpoint,
        application: i.application,
        environment: i.environment,
        asset: i.asset_name,
      })),
    ...kmsStageItems,
  ];

  const vulnItems = localAnalytics.crypto_register.implementations.filter(isVulnerableImplementation);
  const migActions = buildMigrationTasksFromAnalytics(localAnalytics);
  const limitationsList = [
    ...localAnalytics.services.filter((s) => s.limitations).map((s) => ({
      target: s.endpoint,
      crypto_status: s.crypto_status,
      limitation: s.limitations,
      application: s.application_name,
      environment: s.environment,
      asset: s.address,
      service: s.endpoint,
    })),
    ...(!engines.includes('authenticated') && authItems.length === 0
      ? [{ target: scanRow.host, crypto_status: 'not_assessed', limitation: 'Authenticated OS/filesystem key & config inspection was not requested for this job.' }]
      : []),
  ];

  const authTabState =
    authItems.length > 0 && authItems.every((a) => a.status === 'not_collected')
      ? 'unsupported'
      : authStage?.status === 'completed' || authItems.length > 0
      ? 'executed'
      : engines.includes('authenticated')
        ? (scanDone ? 'unsupported' : 'requested')
        : 'not_assessed';

  const tabs = [
    { id: 'overview', label: 'Overview', count: localAnalytics.assets.length, state: scanDone ? 'executed' : 'requested', items: [buildScanJobRecord(scanRow)] },
    { id: 'infrastructure_assets', label: 'Infrastructure Assets', count: localAnalytics.assets.length, state: scanDone ? 'executed' : 'requested', items: localAnalytics.assets },
    { id: 'services', label: 'Services', count: localAnalytics.services.length, state: scanDone ? 'executed' : 'requested', items: localAnalytics.services },
    { id: 'cryptographic_assets', label: 'Cryptographic Assets', count: localAnalytics.crypto_register.implementations.length, state: engineState(['tls_handshake', 'x509_certificates', 'cbom_lens'], localAnalytics.crypto_register.implementations.length >= 0), items: localAnalytics.crypto_register.implementations },
    { id: 'algorithms', label: 'Algorithms', count: localAnalytics.algorithm_inventory.all.length, state: engineState(['tls_handshake', 'x509_certificates', 'cbom_lens'], true), items: localAnalytics.algorithm_inventory.all },
    { id: 'certificates', label: 'Certificates', count: localAnalytics.certificates.items.length, state: req.certificate === false ? 'not_assessed' : engineState(['x509_certificates', 'tls_handshake'], true), items: localAnalytics.certificates.items },
    { id: 'pqc_evidence', label: 'PQC Evidence', count: localAnalytics.pqc_discovery.items.length, state: req.groups === false ? 'not_assessed' : engineState(['pqc_groups', 'tls_handshake'], true, hasUnsupportedProto && localAnalytics.pqc_discovery.funnel.completed === 0), items: localAnalytics.pqc_discovery.items },
    { id: 'quantum_vulnerabilities', label: 'Quantum Vulnerabilities', count: vulnItems.length, state: scanDone ? 'executed' : 'not_assessed', items: vulnItems },
    { id: 'authenticated_discovery', label: 'Authenticated Discovery', count: authItems.length, state: authTabState, state_reason: authTabState === 'unsupported' ? 'Authenticated SSH/WinRM host credential vault was not attached to worker.' : 'Authenticated host engine was not requested or returned zero records.', items: authItems },
    { id: 'cloud_resources', label: 'Cloud Resources', count: cloudItems.length, state: cloudItems.length > 0 || cloudStage?.status === 'completed' || engines.includes('cloud') ? 'executed' : 'not_assessed', state_reason: 'Cloud provider API discovery was not enabled or target is On-premises.', items: cloudItems },
    { id: 'software_cryptography', label: 'Software Cryptography', count: softwareItems.length, state: swSelfScan && softwareItems.length === 0 ? 'not_assessed' : softwareItems.length > 0 || swStage?.status === 'completed' || req.scan_mode === 'cbom-lens' || engines.includes('cbom_lens') || engines.includes('software') ? 'executed' : 'not_assessed', state_reason: swSelfScan ? 'The software path was /app, which is the scanner\'s own folder, so those results were ignored. Set the path of your application code in the scope and re-scan.' : 'Software/artifact inspection was not run and service banners did not expose software versions.', items: softwareItems },
    { id: 'key_management', label: 'Key Management', count: keyItems.length, state: keyItems.length > 0 || kmsStage?.status === 'completed' ? 'executed' : 'not_assessed', state_reason: 'No public keys, ephemeral KEX parameters, or KMS/HSM key references were observed.', items: keyItems },
    { id: 'dependencies', label: 'Dependencies', count: localAnalytics.dependency_graph.edges.length, state: scanDone ? 'executed' : 'not_assessed', items: localAnalytics.dependency_graph.edges },
    { id: 'cbom', label: 'CBOM', count: (cbomDoc.components || []).length, state: scanDone ? 'executed' : 'not_assessed', meta: cbomVal, items: cbomDoc.components || [] },
    { id: 'compliance', label: 'Compliance', count: localAnalytics.crypto_register.implementations.length, state: scanDone ? 'executed' : 'not_assessed', items: localAnalytics.crypto_register.implementations },
    { id: 'hndl', label: 'HNDL', count: localAnalytics.assets.length, state: localAnalytics.assets.some((a) => a.confidentiality_years !== null) ? 'executed' : 'not_assessed', state_reason: 'Confidentiality lifetime (X) and migration duration (Y) business context have not been supplied yet.', items: localAnalytics.assets },
    { id: 'migration_actions', label: 'Migration Actions', count: migActions.length, state: scanDone ? 'executed' : 'not_assessed', items: migActions },
    { id: 'coverage', label: 'Coverage', count: localAnalytics.services.length, state: scanDone ? 'executed' : 'requested', items: localAnalytics.services },
    { id: 'warnings', label: 'Warnings', count: shownWarnings.length, state: scanDone ? 'executed' : 'requested', items: shownWarnings },
    { id: 'evidence_and_limitations', label: 'Evidence and Limitations', count: limitationsList.length, state: scanDone ? 'executed' : 'requested', items: limitationsList },
  ];

  return {
    scan_id: scanRow.id,
    job: buildScanJobRecord(scanRow),
    filter_dimensions: {
      applications: Array.from(new Set(localAnalytics.assets.map((a) => a.application).filter(Boolean))),
      environments: Array.from(new Set(localAnalytics.assets.map((a) => a.environment).filter(Boolean))),
      networks: Array.from(new Set(localAnalytics.assets.map((a) => a.subnet).filter(Boolean))),
      providers: Array.from(new Set(localAnalytics.assets.map((a) => a.cloud_provider).filter(Boolean))),
      assets: Array.from(new Set(localAnalytics.assets.map((a) => a.host).filter(Boolean))),
      services: Array.from(new Set(localAnalytics.services.map((s) => s.endpoint).filter(Boolean))),
    },
    tabs,
  };
}

// ============================================================================
// SECTION 18: 9-Slice Coverage, 11 Separated States, 11-Col Warning Register & Reassessment
// ============================================================================
const ELEVEN_STATES = [
  'planned',
  'attempted',
  'completed',
  'failed',
  'timeout',
  'unsupported',
  'denied',
  'excluded',
  'not_assessed',
  'not_applicable',
  'unverified',
];

function empty11Row(key, label) {
  const base = { key, label };
  for (const st of ELEVEN_STATES) base[st] = 0;
  return base;
}

function finalize11Row(row) {
  const effectiveDenominator = Math.max(0, row.planned - row.excluded - row.not_applicable);
  const coveragePct = effectiveDenominator > 0 ? Math.round((row.completed / effectiveDenominator) * 100) : null;
  return {
    ...row,
    effective_denominator: effectiveDenominator,
    coverage_pct: coveragePct,
  };
}

export function buildCoverageAndWarningsReport({
  analytics,
  scans = [],
  scopes = [],
  warningsRows = [],
} = {}) {
  const assets = analytics?.assets || [];
  const services = analytics?.services || [];

  const sliceMaps = {
    app: new Map(),
    environment: new Map(),
    provider: new Map(),
    scope: new Map(),
    subnet: new Map(),
    asset: new Map(),
    service: new Map(),
    engine: new Map(),
    check: new Map(),
  };

  const ensureBucket = (slice, key, label = key) => {
    const k = String(key || 'Unspecified');
    if (!sliceMaps[slice].has(k)) sliceMaps[slice].set(k, empty11Row(k, String(label || k)));
    return sliceMaps[slice].get(k);
  };

  const bump = (buckets, state, n = 1) => {
    for (const b of buckets) {
      if (b && state in b) b[state] += n;
    }
  };

  // 1. Account for Scope Exclusions explicitly!
  for (const sc of scopes) {
    const items = safeJson(sc.items_json || sc.items, []) || [];
    const scBucket = ensureBucket('scope', sc.id, `${sc.application_name} (${sc.id})`);
    const appBucket = ensureBucket('app', sc.application_name || 'Unassigned');
    const envBucket = ensureBucket('environment', sc.environment || 'Production');
    const seenExcl = new Set();
    for (const it of items) {
      for (const ex of it.exclusions || []) {
        if (!seenExcl.has(ex)) {
          seenExcl.add(ex);
          bump([scBucket, appBucket, envBucket], 'planned', 1);
          bump([scBucket, appBucket, envBucket], 'excluded', 1);
        }
      }
    }
  }

  // 2. Account for Every Service Instance, Asset, Provider, Subnet, Engine & Check
  const assetById = new Map(assets.map((a) => [a.id, a]));
  const scanById = new Map(scans.map((s) => [s.id, s]));
  const reassessmentCandidates = [];

  for (const svc of services) {
    const asset = assetById.get(svc.asset_id) || {};
    const scan = svc.scan_id ? scanById.get(svc.scan_id) : null;
    const exitCode = scan?.exit_code != null ? Number(scan.exit_code) : 0;
    const scanMsg = String(scan?.message || '').toLowerCase();

    const buckets = [
      ensureBucket('app', asset.application || svc.application_name || 'Unassigned'),
      ensureBucket('environment', asset.environment || svc.environment || 'Unspecified'),
      ensureBucket('provider', asset.cloud_provider || 'Unspecified'),
      ensureBucket('subnet', asset.subnet || 'Direct / Single Host'),
      ensureBucket('asset', asset.id || svc.asset_id, `${asset.display_name || svc.address} (${svc.address})`),
      ensureBucket('service', svc.id, `${svc.endpoint}/${svc.transport} (${svc.detected_protocol})`),
      ensureBucket(
        'engine',
        svc.detected_protocol === 'ssh' ? 'service_banners' : 'tls_handshake',
        svc.detected_protocol === 'ssh'
          ? '01 — Infrastructure & Service Banners'
          : '02 — Network TLS/SSL & X.509 Certificates'
      ),
      ensureBucket('check', svc.port === 80 || svc.port === 8080 ? 'plaintext_http_check' : svc.port === 22 ? 'ssh_banner_check' : 'tls_cipher_and_cert_probe'),
    ];
    if (scopes[0]) {
      const matchScope = scopes.find((sc) => sc.application_name === (asset.application || svc.application_name));
      if (matchScope) buckets.push(ensureBucket('scope', matchScope.id, `${matchScope.application_name} (${matchScope.id})`));
    }

    bump(buckets, 'planned', 1);

    if (svc.crypto_status === 'confirmed_tls' || svc.crypto_status === 'confirmed_ssh') {
      bump(buckets, 'attempted', 1);
      bump(buckets, 'completed', 1);
      // Also account for PQC named-group sub-check on TLS services
      if (svc.crypto_status === 'confirmed_tls') {
        const pqcBuckets = [
          ensureBucket('engine', 'pqc_groups', '03 — Post-Quantum & Hybrid KEM Probing'),
          ensureBucket('check', 'pqc_named_group_enumeration'),
        ];
        bump(pqcBuckets, 'planned', 1);
        bump(pqcBuckets, 'attempted', 1);
        if (svc.pqc_status === 'unknown') {
          bump(pqcBuckets, 'unverified', 1);
          reassessmentCandidates.push({
            id: `reassess-pqc-${svc.id}`,
            asset_id: svc.asset_id,
            host: svc.address,
            port: svc.port,
            endpoint: svc.endpoint,
            application: asset.application || 'Unassigned',
            reason: 'PQC named-group enumeration missing (unknown)',
            recommended_action: 'Re-run with --all-groups / PQC KEM capability enabled.',
          });
        } else {
          bump(pqcBuckets, 'completed', 1);
        }
      }
    } else if (isCoverageNotApplicableService(svc)) {
      // TLS handshake check is not_applicable on confirmed plaintext HTTP port!
      bump(buckets, 'not_applicable', 1);
    } else if (svc.crypto_status === 'unsupported_protocol') {
      bump(buckets, 'attempted', 1);
      bump(buckets, 'unsupported', 1);
      reassessmentCandidates.push({
        id: `reassess-unsup-${svc.id}`,
        asset_id: svc.asset_id,
        host: svc.address,
        port: svc.port,
        endpoint: svc.endpoint,
        application: asset.application || 'Unassigned',
        reason: `Unsupported raw TLS wire protocol (${svc.detected_protocol})`,
        recommended_action: 'Schedule protocol-aware STARTTLS / database TLS configuration check.',
      });
    } else if (svc.crypto_status === 'failed_handshake') {
      bump(buckets, 'attempted', 1);
      if (exitCode === 124 || scanMsg.includes('timed out') || scanMsg.includes('timeout')) {
        bump(buckets, 'timeout', 1);
      } else if (scanMsg.includes('denied') || scanMsg.includes('refused') || scanMsg.includes('permission')) {
        bump(buckets, 'denied', 1);
      } else {
        bump(buckets, 'failed', 1);
      }
      reassessmentCandidates.push({
        id: `reassess-fail-${svc.id}`,
        asset_id: svc.asset_id,
        host: svc.address,
        port: svc.port,
        endpoint: svc.endpoint,
        application: asset.application || 'Unassigned',
        reason: exitCode === 124 ? 'TLS probe timed out' : 'TLS handshake failed',
        recommended_action: 'Verify network ACL / SNI / timeout and re-queue endpoint.',
      });
    } else if (svc.crypto_status === 'open_port_only' || svc.crypto_status === 'identified_service') {
      bump(buckets, 'attempted', 1);
      bump(buckets, 'unverified', 1);
      reassessmentCandidates.push({
        id: `reassess-unver-${svc.id}`,
        asset_id: svc.asset_id,
        host: svc.address,
        port: svc.port,
        endpoint: svc.endpoint,
        application: asset.application || 'Unassigned',
        reason: 'Open port heuristic only — cryptographic posture unverified',
        recommended_action: 'Run targeted service & protocol banner/handshake verification.',
      });
    } else {
      bump(buckets, 'not_assessed', 1);
      reassessmentCandidates.push({
        id: `reassess-na-${svc.id}`,
        asset_id: svc.asset_id,
        host: svc.address,
        port: svc.port,
        endpoint: svc.endpoint,
        application: asset.application || 'Unassigned',
        reason: 'Registered target not yet assessed',
        recommended_action: 'Dispatch queued discovery scan to online worker.',
      });
    }
  }

  // 2b. Account for Extended Discovery Engines (04–07) across scans
  const EXTENDED_ENGINE_LABELS = [
    ['authenticated', '04 — Authenticated Discovery Engine'],
    ['cloud', '05 — Cloud Cryptographic Discovery Engine'],
    ['software', '06 — Software Cryptographic Discovery Engine'],
    ['key_management', '07 — Key Management Discovery Engine'],
  ];
  for (const scanRow of scans) {
    const resObj = safeJson(scanRow.result_json, null);
    const reqObj = safeJson(scanRow.request_json, {}) || {};
    const stages = Array.isArray(resObj?.engine_pipeline?.stages) ? resObj.engine_pipeline.stages : [];
    const reqEngines = Array.isArray(reqObj.discovery_engines) ? reqObj.discovery_engines : [];
    if (!stages.length && !reqEngines.length) continue;

    for (const [eid, elabel] of EXTENDED_ENGINE_LABELS) {
      const stg = stages.find((s) => s.engine_id === eid);
      if (!stg && !reqEngines.includes(eid)) continue;
      const eb = ensureBucket('engine', eid, elabel);
      bump([eb], 'planned', 1);
      const st = String(stg?.status || '').toLowerCase();
      if (st === 'completed') {
        bump([eb], 'attempted', 1);
        bump([eb], 'completed', 1);
      } else if (st === 'requires_authorization' || st === 'denied') {
        bump([eb], 'denied', 1);
      } else if (st === 'failed') {
        bump([eb], 'attempted', 1);
        bump([eb], 'failed', 1);
      } else if (st === 'skipped' || st === 'not_applicable') {
        bump([eb], 'not_applicable', 1);
      } else {
        bump([eb], 'not_assessed', 1);
      }
    }
  }

  const slices = {};
  for (const [k, map] of Object.entries(sliceMaps)) {
    slices[k] = Array.from(map.values()).map(finalize11Row);
  }

  // 3. Build 11-Column Warning Register (merging persisted DB rows + scan warnings)
  const persistedMap = new Map(warningsRows.map((w) => [w.id, w]));
  for (const a of assets) {
    for (const w of a.warnings || []) {
      const wid = shaShort('WARN', `${a.latest_scan_id || ''}|${w.target || a.host}|${w.code || w.message}`, 10).toUpperCase();
      if (!persistedMap.has(wid)) {
        const code = String(w.code || 'OPERATIONAL_WARNING');
        persistedMap.set(wid, {
          id: wid,
          scan_id: a.latest_scan_id || '—',
          asset_id: a.id,
          endpoint: w.target || a.host,
          stage: w.stage || 'collect',
          collector: 'sslscan',
          category: code.includes('UNSUPPORTED') ? 'protocol_support' : code.includes('NO_OPEN') ? 'reachability' : 'collector_execution',
          description: w.message || code,
          created_at: a.last_observed,
          assessment_impact: code.includes('UNSUPPORTED')
            ? 'Service remains unverified for transport encryption; excluded from validated quantum-ready count.'
            : 'Partial telemetry; overall readiness score gate may suppress composite claim until re-verified.',
          resolution_status: 'open',
          resolution_note: null,
        });
      }
    }
  }

  return {
    denominator_disclosure: {
      formula: 'Coverage % = Completed / (Planned - Excluded - Not Applicable) × 100',
      rules: [
        'Excluded scope targets and Not Applicable checks (e.g. raw TLS handshake on confirmed plaintext HTTP port 80) are subtracted from the effective denominator and disclosed explicitly.',
        'Failed, Timeout, Denied, Unsupported, Unverified, and Not Assessed items remain IN the effective denominator so coverage is never artificially inflated.',
        'When Effective Denominator is 0, Coverage % is reported as null (N/A) — never 100%.',
      ],
    },
    slices,
    warning_register: Array.from(persistedMap.values()),
    reassessment_candidates: reassessmentCandidates,
  };
}

// ============================================================================
// SECTION 19: Zero-Fabrication HNDL Engine (10 Inputs, Scenarios & Missing Info)
// ============================================================================
export function buildHndlAssessmentReport({
  analytics,
  hndlProfiles = [],
  threatScenarios = [],
} = {}) {
  const assets = analytics?.assets || [];
  const scenarios = threatScenarios.length > 0
    ? threatScenarios
    : [
        { id: 'scenario-accelerated', name: 'Accelerated Planning Horizon (7 Years)', horizon_years: 7, is_default: false },
        { id: 'scenario-baseline', name: 'Enterprise Baseline Planning Horizon (10 Years)', horizon_years: 10, is_default: true },
        { id: 'scenario-conservative', name: 'Extended Planning Horizon (15 Years)', horizon_years: 15, is_default: false },
      ];
  const defaultScenario = scenarios.find((s) => s.is_default) || scenarios[0];
  const scenarioById = new Map(scenarios.map((s) => [s.id, s]));
  const profileByRef = new Map(hndlProfiles.map((p) => [`${p.target_type}:${p.target_ref.toLowerCase()}`, p]));

  const items = assets.map((asset) => {
    const assetProf = profileByRef.get(`asset:${String(asset.id).toLowerCase()}`);
    const appProf = profileByRef.get(`application:${String(asset.application || '').toLowerCase()}`);
    const prof = assetProf || appProf || {};

    const scenario = scenarioById.get(prof.threat_scenario_id) || defaultScenario;
    const horizonZ = Number(scenario.horizon_years || 10);

    const criticality = prof.criticality && prof.criticality !== 'Unknown' ? prof.criticality : 'Unknown';
    const classification = prof.data_classification && prof.data_classification !== 'Unknown' ? prof.data_classification : 'Unknown';
    const confX =
      prof.confidentiality_lifetime_years != null
        ? Number(prof.confidentiality_lifetime_years)
        : asset.confidentiality_years != null
          ? Number(asset.confidentiality_years)
          : null;
    const retentionYears = prof.retention_years != null ? Number(prof.retention_years) : null;
    const migrationY =
      prof.migration_duration_years != null
        ? Number(prof.migration_duration_years)
        : asset.migration_duration_years != null
          ? Number(asset.migration_duration_years)
          : null;
    const exposure = prof.network_exposure || 'Unknown';
    const controls = safeJson(prof.compensating_controls_json, []) || [];
    const kexVuln = asset.shor_vulnerable_count > 0 || asset.holistic_channel_vulnerable;

    const missingInfo = [];
    if (confX === null) missingInfo.push('Confidentiality Lifetime (X)');
    if (migrationY === null) missingInfo.push('Migration Duration (Y)');
    if (retentionYears === null) missingInfo.push('Retention Period');
    if (criticality === 'Unknown') missingInfo.push('Business Criticality');
    if (classification === 'Unknown') missingInfo.push('Data Classification');
    if (exposure === 'Unknown') missingInfo.push('Network Exposure');

    let riskRating = 'Incomplete Context';
    let priority = 'Pending Owner Context';
    let rationale = '';

    if (!asset.is_assessed) {
      riskRating = 'Not Assessed';
      priority = 'Assess Technical Posture First';
      rationale = 'Technical cryptographic discovery has not completed on this asset.';
    } else if (!kexVuln && (asset.pure_pqc_count > 0 || asset.hybrid_pqc_count > 0)) {
      riskRating = 'Low (Verified Hybrid/PQC KEX)';
      priority = 'P4 Monitor';
      rationale = 'Key establishment uses verified post-quantum or hybrid KEM; traffic capture is resistant to Shor decryption.';
    } else if (confX !== null && migrationY !== null) {
      const moscaSum = +(confX + migrationY).toFixed(1);
      if (kexVuln && moscaSum > horizonZ) {
        const isInternet = String(exposure).toLowerCase().includes('internet') || String(exposure).toLowerCase().includes('external');
        riskRating = isInternet || criticality === 'Critical' ? 'Critical HNDL Exposure' : 'High HNDL Exposure';
        priority = riskRating.startsWith('Critical') ? 'P1 Immediate' : 'P2 Short-Term';
        rationale = `Mosca threshold breached: X (${confX}y confidentiality) + Y (${migrationY}y migration) = ${moscaSum}y > Z (${horizonZ}y ${scenario.name}) with ${asset.shor_vulnerable_count} Shor-vulnerable KEX implementation(s).`;
      } else if (kexVuln) {
        riskRating = 'Moderate (Within Planning Horizon)';
        priority = 'P3 Planned PQC Transition';
        rationale = `X (${confX}y) + Y (${migrationY}y) = ${moscaSum}y <= Z (${horizonZ}y ${scenario.name}), though classical KEX remains Shor-vulnerable.`;
      } else {
        riskRating = 'Unknown Crypto Channel';
        priority = 'Verify Transport Channel';
        rationale = 'No confirmed TLS/SSH KEX implementations observed on active ports.';
      }
    } else if (kexVuln && confX !== null && confX > horizonZ) {
      riskRating = 'High HNDL Exposure (Partial Context)';
      priority = 'P1 / Complete Migration Duration';
      rationale = `Confidentiality lifetime X (${confX}y) alone exceeds scenario horizon Z (${horizonZ}y) on Shor-vulnerable KEX; owner must still provide Migration Duration (Y).`;
    } else {
      riskRating = 'Incomplete Context';
      priority = 'Owner Input Required';
      rationale = `Zero fabrication policy: ${missingInfo.join(', ')} must be provided by application/asset owner before computing Mosca X + Y > Z.`;
    }

    return {
      id: `hndl:${asset.id}`,
      asset_id: asset.id,
      asset_name: asset.display_name,
      application: asset.application,
      affected_services_count: asset.confirmed_crypto_service_count || asset.service_count,
      affected_implementations_count: asset.shor_vulnerable_count,
      kex_vulnerability: !asset.is_assessed
        ? 'Not Assessed'
        : kexVuln
          ? `Shor-Vulnerable KEX (${asset.shor_vulnerable_count} impls)`
          : asset.hybrid_pqc_count > 0
            ? 'Hybrid PQC KEX'
            : 'No TLS/SSH KEX Observed',
      criticality,
      data_classification: classification,
      confidentiality_lifetime_years: confX,
      retention_years: retentionYears,
      migration_duration_years: migrationY,
      network_exposure: exposure,
      compensating_controls: controls,
      threat_scenario_id: scenario.id,
      threat_scenario_name: scenario.name,
      horizon_years: horizonZ,
      risk_rating: riskRating,
      rationale,
      missing_information: missingInfo,
      treatment: prof.treatment || (missingInfo.length > 0 ? 'Pending Context' : 'Mitigate via Hybrid ML-KEM'),
      priority,
      owner: prof.owner || null,
    };
  });

  return {
    scenarios,
    items,
  };
}

// ============================================================================
// SECTION 21: Versioned Compliance Baselines (6 Statuses, Quantum-Independent)
// ============================================================================
export function evaluateComplianceBaselines({
  analytics,
  baselines = [],
} = {}) {
  const assets = analytics?.assets || [];
  const assessedAssets = assets.filter((a) => a.is_assessed);
  const impls = analytics?.crypto_register?.implementations || [];
  const certs = analytics?.certificates?.items || [];
  const services = analytics?.services || [];

  const results = [];

  for (const b of baselines) {
    const controls = safeJson(b.controls_json || b.controls, []) || [];
    const scope = safeJson(b.applicability_scope_json || b.applicability_scope, {}) || {};

    for (const ctrl of controls) {
      // If baseline is NOT validated/activated yet -> status is strictly `not_applicable`!
      if (!b.is_validated || !b.is_active) {
        results.push({
          id: `${b.id}:${ctrl.control_id}`,
          baseline_id: b.id,
          baseline_name: `${b.framework_code} (${b.version})`,
          authority: b.authority,
          quantum_independent: scope.quantum_independent !== false,
          control: ctrl.control_id,
          requirement: ctrl.requirement,
          affected_assets: [],
          affected_assets_count: 0,
          status: 'not_applicable',
          observations: 0,
          evidence: 'Baseline is inactive / awaiting organizational applicability validation.',
          gaps: 'Validate exact requirements and applicability in Baselines before activation.',
          actions: 'Review & validate baseline applicability if your organization is subject to this framework.',
        });
        continue;
      }

      // Policy / KMS / governance attestation controls cannot be verified by network packets alone -> `not_verified`
      if (ctrl.check_type === 'policy_attestation_required') {
        results.push({
          id: `${b.id}:${ctrl.control_id}`,
          baseline_id: b.id,
          baseline_name: `${b.framework_code} (${b.version})`,
          authority: b.authority,
          quantum_independent: scope.quantum_independent !== false,
          control: ctrl.control_id,
          requirement: ctrl.requirement,
          affected_assets: assets.map((a) => a.host),
          affected_assets_count: assets.length,
          status: ctrl.manual_verified ? 'compliant' : 'not_verified',
          observations: 0,
          evidence: ctrl.manual_verified ? 'Approved governance attestation uploaded.' : 'Requires organizational policy / KMS / HSM custody document verification.',
          gaps: ctrl.manual_verified ? 'None' : 'Technical network discovery alone cannot prove governance/custody documentation.',
          actions: 'Attach approved cryptographic standard & key-custody attestation in Crypto-Agility / Governance.',
        });
        continue;
      }

      // If zero assets have been assessed -> strictly `not_assessed` (NEVER false green `compliant`!)
      if (assessedAssets.length === 0 || impls.length === 0) {
        results.push({
          id: `${b.id}:${ctrl.control_id}`,
          baseline_id: b.id,
          baseline_name: `${b.framework_code} (${b.version})`,
          authority: b.authority,
          quantum_independent: scope.quantum_independent !== false,
          control: ctrl.control_id,
          requirement: ctrl.requirement,
          affected_assets: [],
          affected_assets_count: 0,
          status: 'not_assessed',
          observations: 0,
          evidence: 'Zero assessed cryptographic implementations available.',
          gaps: 'No active TLS/SSH/CBOM evidence collected yet.',
          actions: 'Execute discovery assessment on in-scope applications and endpoints.',
        });
        continue;
      }

      let failingAssetSet = new Set();
      let obsCount = 0;
      let evidenceDesc = '';
      let gapDesc = 'None';
      let actionDesc = 'Maintain baseline configuration and monitor via continuous discovery.';

      if (ctrl.check_type === 'no_deprecated_tls' || ctrl.check_type === 'no_deprecated_tls_or_cipher') {
        for (const s of services) {
          if (s.crypto_status === 'confirmed_tls') obsCount += 1;
          if ((s.tls_ssh_versions || []).some((v) => ['SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1'].includes(v))) {
            failingAssetSet.add(s.address);
          }
        }
        if (ctrl.check_type === 'no_deprecated_tls_or_cipher') {
          for (const i of impls) {
            if (i.classical_security.startsWith('Broken') || i.classical_security.startsWith('Weak')) {
              failingAssetSet.add(i.asset_name || i.asset_id);
            }
          }
        }
        evidenceDesc = `${obsCount} confirmed TLS service(s) evaluated for protocol & cipher baseline.`;
        if (failingAssetSet.size > 0) {
          gapDesc = `${failingAssetSet.size} asset(s) still allow SSLv2/v3, TLS 1.0/1.1, or classically weak ciphers.`;
          actionDesc = 'Disable deprecated SSL/TLS versions and restrict suites to TLS 1.2/1.3 AEAD.';
        }
      } else if (ctrl.check_type === 'no_broken_or_sweet32_cipher') {
        const symImpls = impls.filter((i) => i.purpose === 'Symmetric Encryption');
        obsCount = symImpls.length;
        for (const i of symImpls) {
          if (i.classical_security.startsWith('Broken') || i.classical_security.startsWith('Weak')) {
            failingAssetSet.add(i.asset_name || i.asset_id);
          }
        }
        evidenceDesc = `${obsCount} symmetric cipher implementation(s) inspected (independent of quantum KEX status).`;
        if (failingAssetSet.size > 0) {
          gapDesc = `${failingAssetSet.size} asset(s) offer RC4, DES, 3DES (Sweet32), or NULL ciphers.`;
          actionDesc = 'Remove RC4/DES/3DES/NULL suites; enforce AES-128/256-GCM or ChaCha20-Poly1305.';
        }
      } else if (ctrl.check_type === 'min_classical_key_strength') {
        const asym = impls.filter((i) => ['Key Establishment', 'Public-Key Encryption', 'Signatures'].includes(i.purpose));
        obsCount = asym.length;
        for (const i of asym) {
          if (i.classical_security.includes('< 2048') || i.classical_security === 'Deprecated') {
            failingAssetSet.add(i.asset_name || i.asset_id);
          }
        }
        evidenceDesc = `${obsCount} asymmetric key/group implementation(s) checked for classical modulus/curve strength (kept independent of Shor quantum exposure).`;
        if (failingAssetSet.size > 0) {
          gapDesc = `${failingAssetSet.size} asset(s) use < 2048-bit RSA/DH or deprecated DSA.`;
          actionDesc = 'Re-key < 2048-bit RSA/DH and DSA to >= 2048/3072-bit RSA or ECDSA P-256/P-384.';
        }
      } else if (ctrl.check_type === 'no_weak_signature_hash') {
        const sigs = impls.filter((i) => i.purpose === 'Signatures' || i.purpose === 'Hashes');
        obsCount = sigs.length;
        for (const i of sigs) {
          if (i.family === 'MD5' || (i.family === 'SHA-1' && i.purpose === 'Signatures')) {
            failingAssetSet.add(i.asset_name || i.asset_id);
          }
        }
        evidenceDesc = `${obsCount} signature/hash observation(s) evaluated.`;
        if (failingAssetSet.size > 0) {
          gapDesc = `${failingAssetSet.size} asset(s) present MD5 or SHA-1 signatures.`;
          actionDesc = 'Re-issue certificates using SHA-256/SHA-384/SHA-512.';
        }
      } else if (ctrl.check_type === 'valid_certificate_window' || ctrl.check_type === 'valid_certificate_and_key_strength') {
        obsCount = certs.length;
        for (const c of certs) {
          if (['expired', 'not_yet_valid', 'suspicious_metadata'].includes(c.validity_status) || (c.pk_bits && c.pk_bits < 2048 && c.pk_algorithm === 'RSA')) {
            c.associated_assets.forEach((aid) => failingAssetSet.add(aid));
          }
        }
        evidenceDesc = `${obsCount} X.509 certificate(s) checked for RFC 5280 validity window & classical key strength.`;
        if (failingAssetSet.size > 0) {
          gapDesc = `${failingAssetSet.size} asset(s) present expired, epoch-1970, or < 2048-bit certificates.`;
          actionDesc = 'Renew invalid certificates and synchronize NTP clocks.';
        }
      } else if (ctrl.check_type === 'pqc_kem_or_hybrid_present') {
        const tlsSvcs = services.filter((s) => s.crypto_status === 'confirmed_tls');
        obsCount = tlsSvcs.length;
        for (const s of tlsSvcs) {
          if (!['hybrid_advertised_or_negotiated', 'pure_pqc'].includes(s.pqc_status)) {
            failingAssetSet.add(s.address);
          }
        }
        evidenceDesc = `${obsCount} TLS service(s) evaluated against optional FIPS 203 ML-KEM target baseline.`;
        if (failingAssetSet.size > 0) {
          gapDesc = `${failingAssetSet.size} TLS endpoint(s) have not yet enabled FIPS 203 ML-KEM or hybrid groups.`;
          actionDesc = 'Enable TLS 1.3 and deploy hybrid X25519MLKEM768 / SecP256r1MLKEM768 where supported.';
        }
      } else if (ctrl.check_type === 'pqc_signature_present') {
        obsCount = certs.length;
        for (const c of certs) {
          if (!/ML-?DSA|SLH-?DSA/i.test(c.pk_algorithm || '')) {
            c.associated_assets.forEach((aid) => failingAssetSet.add(aid));
          }
        }
        evidenceDesc = `${obsCount} X.509 certificate(s) evaluated against FIPS 204/205 PQC signature target.`;
        if (failingAssetSet.size > 0) {
          gapDesc = `${failingAssetSet.size} asset(s) currently use classical X.509 signatures.`;
          actionDesc = 'Track CA & client ecosystem readiness for FIPS 204 ML-DSA / FIPS 205 SLH-DSA certificates.';
        }
      }

      const unassessedCount = assets.length - assessedAssets.length;
      let status = 'compliant';
      if (obsCount === 0) {
        status = 'not_assessed';
      } else if (failingAssetSet.size >= assessedAssets.length) {
        status = 'non_compliant';
      } else if (failingAssetSet.size > 0 || unassessedCount > 0) {
        status = failingAssetSet.size > 0 ? 'partially_compliant' : 'partially_compliant';
      }

      results.push({
        id: `${b.id}:${ctrl.control_id}`,
        baseline_id: b.id,
        baseline_name: `${b.framework_code} (${b.version})`,
        authority: b.authority,
        quantum_independent: scope.quantum_independent !== false,
        control: ctrl.control_id,
        requirement: ctrl.requirement,
        affected_assets: Array.from(failingAssetSet),
        affected_assets_count: failingAssetSet.size,
        status,
        observations: obsCount,
        evidence: evidenceDesc,
        gaps: gapDesc,
        actions: actionDesc,
      });
    }
  }

  return results;
}

// ============================================================================
// SECTION 22: 17-Attribute Migration Tasks (Purpose, Protocol & Product Compatible)
// ============================================================================
export function recommendCompatibleTarget({
  algorithm,
  family,
  purpose,
  protocolVersion,
  productName = null,
  productVersion = null,
  serviceSupportsTls13 = false,
}) {
  const protoUp = String(protocolVersion || 'TLS').toUpperCase();
  const hasVerifiedProduct = Boolean(productName && productName !== 'Unverified');
  const vendorCap = hasVerifiedProduct
    ? `${productName}${productVersion ? ` ${productVersion}` : ''} — verify vendor PQC release matrix before production rollout`
    : 'Unverified Product/Library Version — run banner/CBOM-Lens verification to confirm PQC compatibility';

  const prereqs = [];
  if (!hasVerifiedProduct) {
    prereqs.push('Fingerprint server product & cryptographic library version (e.g. OpenSSL 3.5+ / BoringSSL / OpenSSH 9.9+)');
  }

  // 1. Key Establishment (NEVER recommend ML-DSA for key exchange; fit TLS vs SSH!)
  if (purpose === 'Key Establishment' || purpose === 'Public-Key Encryption') {
    if (protoUp.includes('SSH')) {
      prereqs.push('Confirm OpenSSH >= 9.0 (sntrup761x25519-sha512) or >= 9.9 (mlkem768x25519-sha256) compatibility on SSH server & clients');
      return {
        treatment_target: 'Adopt SSH hybrid post-quantum key exchange (mlkem768x25519-sha256 or sntrup761x25519-sha512)',
        vendor_capability: vendorCap,
        prerequisites: prereqs,
        validation_tests: ['Verify SSH KEX algorithms in banner/handshake negotiation', 'Confirm legacy diffie-hellman-group1/14 fallbacks disabled if policy permits'],
      };
    }
    if (!serviceSupportsTls13) {
      prereqs.unshift('Enable TLS 1.3 (RFC 8446) — required prerequisite for TLS key_share hybrid ML-KEM negotiation');
    }
    return {
      treatment_target: 'Enable TLS 1.3 with hybrid FIPS 203 key establishment (X25519MLKEM768 or SecP256r1MLKEM768) while retaining TLS 1.3 ECDHE fallback during transition',
      vendor_capability: vendorCap,
      prerequisites: prereqs,
      validation_tests: ['Run PQC group probe (--all-groups) to confirm X25519MLKEM768 advertised/negotiated', 'Verify client handshake MTU/fragmentation tolerance for larger KeyShare'],
    };
  }

  // 2. Digital Signatures / X.509 Certificates (NEVER recommend ML-KEM for signatures!)
  if (purpose === 'Signatures') {
    if (family === 'MD5' || family === 'SHA-1' || (family === 'RSA' && String(algorithm).includes('1024')) || family === 'DSA') {
      prereqs.unshift('Issue replacement X.509 certificate from SHA-256+ CA immediately');
      return {
        treatment_target: 'Immediate classical re-key to ECDSA P-256/P-384 or RSA-3072 with SHA-256/SHA-384; stage PKI roadmap for FIPS 204 ML-DSA / FIPS 205 SLH-DSA when relying-party trust stores support PQC X.509',
        vendor_capability: vendorCap,
        prerequisites: prereqs,
        validation_tests: ['Confirm new DER SHA-256 fingerprint, >= 2048/3072-bit key, and SHA-256+ signature on endpoint', 'Verify full chain validation by clients'],
      };
    }
    prereqs.push('Confirm CA hierarchy & client browser/OS trust-store support for FIPS 204 ML-DSA / composite X.509 before production cutover');
    return {
      treatment_target: 'Maintain automated short-lived classical ECDSA/RSA-3072 SHA-256+ rotation via ACME/CLM while staging FIPS 204 ML-DSA / FIPS 205 SLH-DSA or composite certificates in PKI sandbox',
      vendor_capability: vendorCap,
      prerequisites: prereqs,
      validation_tests: ['Verify automated certificate renewal pipeline', 'Test larger ML-DSA certificate chain size across proxies/load balancers'],
    };
  }

  // 3. Symmetric Encryption
  if (purpose === 'Symmetric Encryption') {
    return {
      treatment_target: 'Disable broken/legacy ciphers (RC4, DES, 3DES, NULL) and enforce 256-bit AEAD (TLS_AES_256_GCM_SHA384 or TLS_CHACHA20_POLY1305_SHA256) paired with hybrid ML-KEM KEX',
      vendor_capability: vendorCap,
      prerequisites: prereqs,
      validation_tests: ['Re-scan cipher suite enumeration and confirm RC4/DES/3DES rejected', 'Confirm AEAD suite preferred'],
    };
  }

  // 4. Hashes / Other
  return {
    treatment_target: 'Replace legacy MD5/SHA-1 digest usage with SHA-256, SHA-384, or SHA-3 (FIPS 180-4 / FIPS 202)',
    vendor_capability: vendorCap,
    prerequisites: prereqs,
    validation_tests: ['Verify weak hash algorithms absent in reassessment CBOM'],
  };
}

export function buildMigrationTasksFromAnalytics(analytics, persistedTasks = []) {
  const persistedById = new Map(persistedTasks.map((t) => [t.id, t]));
  const svcById = new Map((analytics?.services || []).map((s) => [s.id, s]));
  const generatedMap = new Map();

  for (const impl of analytics?.crypto_register?.implementations || []) {
    const isClassicalIssue = impl.classical_security.startsWith('Broken') || impl.classical_security.startsWith('Weak') || impl.classical_security === 'Deprecated';
    const isQuantumIssue = impl.quantum_classification === 'Shor-Vulnerable' || impl.quantum_classification === 'Grover-Insufficient';
    if (!isClassicalIssue && !isQuantumIssue) continue;

    const taskId = shaShort('TASK', `${impl.asset_id}|${impl.endpoint}|${impl.purpose}|${impl.family}`, 10).toUpperCase();
    if (generatedMap.has(taskId)) continue;

    const svc = impl.service_id ? svcById.get(impl.service_id) : null;
    const supportsTls13 = (svc?.tls_ssh_versions || []).includes('TLS 1.3');
    const rec = recommendCompatibleTarget({
      algorithm: impl.algorithm,
      family: impl.family,
      purpose: impl.purpose,
      protocolVersion: impl.protocol_version,
      productName: svc?.product_name || null,
      productVersion: svc?.product_version || null,
      serviceSupportsTls13: supportsTls13,
    });

    const saved = persistedById.get(taskId);
    const wave = isClassicalIssue
      ? 'Wave 1 (Immediate Classical Hygiene)'
      : impl.purpose === 'Key Establishment' || impl.purpose === 'Public-Key Encryption'
        ? 'Wave 2 (Hybrid PQC Key Exchange — HNDL)'
        : 'Wave 3 (PKI & PQC Signatures)';

    generatedMap.set(taskId, {
      id: taskId,
      application: impl.application,
      environment: impl.environment,
      asset_id: impl.asset_id,
      service_endpoint: impl.endpoint,
      current_mechanism: `${impl.algorithm} (${impl.parameter_set})`,
      purpose: impl.purpose,
      protocol: impl.protocol_version,
      quantum_concern: isQuantumIssue ? `${impl.quantum_classification} (${impl.purpose})` : 'None (Quantum-Adequate Primitive)',
      classical_concern: isClassicalIssue ? `${impl.classical_security} — immediate pre-quantum exposure` : 'None (Classically Acceptable)',
      treatment_target: saved?.treatment_target || rec.treatment_target,
      dependencies: safeJson(saved?.dependencies_json, []) || (!supportsTls13 && impl.purpose === 'Key Establishment' ? ['Requires TLS 1.3 Protocol Upgrade'] : []),
      vendor_capability: saved?.vendor_capability || rec.vendor_capability,
      prerequisites: safeJson(saved?.prerequisites_json, rec.prerequisites) || rec.prerequisites,
      validation_tests: safeJson(saved?.validation_tests_json, rec.validation_tests) || rec.validation_tests,
      priority: saved?.priority || impl.migration_priority,
      wave: saved?.wave || wave,
      owner: saved?.owner || null,
      target_date: saved?.target_date || null,
      // Strictly keep implementation_status separate from validation_status!
      implementation_status: saved?.implementation_status || 'planned',
      validation_status: saved?.validation_status || 'not_validated',
      risk_acceptance: safeJson(saved?.risk_acceptance_json, null),
      evidence: safeJson(saved?.evidence_json, null),
      still_observed_in_latest_scan: true,
    });
  }

  // Also include persisted tasks whose underlying vulnerability is NO LONGER observed in latest scan!
  for (const saved of persistedTasks) {
    if (!generatedMap.has(saved.id)) {
      const assetAssessed = (analytics?.assets || []).find((a) => a.id === saved.asset_id)?.is_assessed;
      generatedMap.set(saved.id, {
        ...saved,
        dependencies: safeJson(saved.dependencies_json, []),
        prerequisites: safeJson(saved.prerequisites_json, []),
        validation_tests: safeJson(saved.validation_tests_json, []),
        risk_acceptance: safeJson(saved.risk_acceptance_json, null),
        evidence: safeJson(saved.evidence_json, null),
        validation_status: assetAssessed && saved.implementation_status === 'implemented' ? 'verified_by_evidence' : saved.validation_status,
        still_observed_in_latest_scan: false,
      });
    }
  }

  return Array.from(generatedMap.values());
}

// ============================================================================
// SECTION 23: Compatibility-Aware 10-Domain Scan Comparison (6 Delta States)
// ============================================================================
/**
 * Compare two scan records across all 10 domains:
 *   assets, services, algorithms, mechanisms, key_lengths, certificates, pqc, exposure, coverage, warnings
 *
 * Strictly distinguishes 6 delta states:
 *   - new
 *   - changed
 *   - unchanged
 *   - not_rediscovered
 *   - confirmed_removed
 *   - not_comparable
 *
 * Core Invariant:
 *   Missing observations NEVER establish `confirmed_removed` unless the exact same endpoint was
 *   cleanly probed in the right-hand scan (`exit_code === 0`, no timeout/partial flag) with the
 *   same profile capability enabled!
 */
export function compareScansEnterprise(scanLeft, scanRight) {
  const reqL = safeJson(scanLeft?.request_json || scanLeft?.request, {}) || {};
  const reqR = safeJson(scanRight?.request_json || scanRight?.request, {}) || {};
  const resL = safeJson(scanLeft?.result_json || scanLeft?.result, {}) || {};
  const resR = safeJson(scanRight?.result_json || scanRight?.result, {}) || {};

  const wsL = buildScanResultsWorkspace(scanLeft);
  const wsR = buildScanResultsWorkspace(scanRight);

  const tabMapL = new Map(wsL.tabs.map((t) => [t.id, t.items]));
  const tabMapR = new Map(wsR.tabs.map((t) => [t.id, t.items]));

  const assetsL = tabMapL.get('infrastructure_assets') || [];
  const assetsR = tabMapR.get('infrastructure_assets') || [];
  const hostsL = new Set(assetsL.map((a) => a.host));
  const hostsR = new Set(assetsR.map((a) => a.host));

  const sameTargetSpec = String(scanLeft.host) === String(scanRight.host) && Number(scanLeft.port || 0) === Number(scanRight.port || 0);
  const overlappingHosts = Array.from(hostsL).filter((h) => hostsR.has(h));
  const isScopeComparable = sameTargetSpec || overlappingHosts.length > 0;

  const exclL = new Set(reqL.exclusions || []);
  const exclR = new Set(reqR.exclusions || []);
  const profileNotes = [];

  const certComparable = Boolean(reqL.certificate !== false) === Boolean(reqR.certificate !== false) && reqR.certificate !== false;
  const groupsComparable = Boolean(reqL.groups !== false) === Boolean(reqR.groups !== false) && reqR.groups !== false;
  const verL = resL.scanner_version || 'unknown';
  const verR = resR.scanner_version || 'unknown';

  if (!isScopeComparable) {
    profileNotes.push(`Disjoint target scopes (${scanLeft.host}:${scanLeft.port} vs ${scanRight.host}:${scanRight.port}); records marked not_comparable.`);
  }
  if (verL !== verR) {
    profileNotes.push(`Scanner version changed (${verL} → ${verR}).`);
  }
  if (!certComparable) {
    profileNotes.push('Certificate collection profile differed between scans; missing certificates are marked not_comparable rather than removed.');
  }
  if (!groupsComparable) {
    profileNotes.push('Named-group / PQC enumeration profile differed between scans; PQC group deltas are marked not_comparable.');
  }

  // Endpoints cleanly & completely probed in Right scan (eligible to prove `confirmed_removed`)
  const rightScanClean = Number(scanRight.exit_code ?? 0) === 0 && !resR.partial_scan;
  const cleanlyProbedTlsEndpointsR = new Set(
    (tabMapR.get('services') || [])
      .filter((s) => rightScanClean && s.crypto_status === 'confirmed_tls')
      .map((s) => s.endpoint)
  );
  const reachableHostsR = new Set(
    assetsR.filter((a) => a.reachability === 'Reachable').map((a) => a.host)
  );

  // 1. Assets Delta
  const assetDeltas = [];
  const assetMapL = new Map(assetsL.map((a) => [a.host, a]));
  const assetMapR = new Map(assetsR.map((a) => [a.host, a]));
  for (const [host, aR] of assetMapR.entries()) {
    if (!isScopeComparable && !assetMapL.has(host)) {
      assetDeltas.push({ item: host, domain: 'assets', state: 'not_comparable', detail: 'Target outside baseline scan scope.' });
    } else if (!assetMapL.has(host)) {
      assetDeltas.push({ item: host, domain: 'assets', state: 'new', detail: `Newly discovered ${aR.asset_type} (${aR.quantum_exposure}).` });
    } else {
      const aL = assetMapL.get(host);
      const changed = aL.quantum_exposure !== aR.quantum_exposure || aL.service_count !== aR.service_count;
      assetDeltas.push({
        item: host,
        domain: 'assets',
        state: changed ? 'changed' : 'unchanged',
        detail: changed ? `Exposure: ${aL.quantum_exposure} → ${aR.quantum_exposure}; Services: ${aL.service_count} → ${aR.service_count}` : `Unchanged (${aR.quantum_exposure})`,
      });
    }
  }
  for (const [host] of assetMapL.entries()) {
    if (!assetMapR.has(host)) {
      if (!isScopeComparable || exclR.has(host)) {
        assetDeltas.push({ item: host, domain: 'assets', state: 'not_comparable', detail: exclR.has(host) ? 'Host excluded in target scan.' : 'Target scope differs.' });
      } else {
        // Missing host on network discovery is NEVER `confirmed_removed` (could be offline, firewalled, packet loss)!
        assetDeltas.push({ item: host, domain: 'assets', state: 'not_rediscovered', detail: 'Host did not respond in target scan; missing network response does not establish asset decommissioning.' });
      }
    }
  }

  // 2. Services Delta
  const serviceDeltas = [];
  const svcMapL = new Map((tabMapL.get('services') || []).map((s) => [s.endpoint, s]));
  const svcMapR = new Map((tabMapR.get('services') || []).map((s) => [s.endpoint, s]));
  for (const [ep, sR] of svcMapR.entries()) {
    if (!isScopeComparable && !svcMapL.has(ep)) {
      serviceDeltas.push({ item: ep, domain: 'services', state: 'not_comparable', detail: 'Different scan target scope.' });
    } else if (!svcMapL.has(ep)) {
      serviceDeltas.push({ item: ep, domain: 'services', state: 'new', detail: `New service (${sR.crypto_status})` });
    } else {
      const sL = svcMapL.get(ep);
      const changed = sL.crypto_status !== sR.crypto_status || (sL.tls_ssh_versions || []).join(',') !== (sR.tls_ssh_versions || []).join(',');
      serviceDeltas.push({
        item: ep,
        domain: 'services',
        state: changed ? 'changed' : 'unchanged',
        detail: changed ? `${sL.crypto_status} [${(sL.tls_ssh_versions || []).join(', ')}] → ${sR.crypto_status} [${(sR.tls_ssh_versions || []).join(', ')}]` : `Unchanged (${sR.crypto_status})`,
      });
    }
  }
  for (const [ep, sL] of svcMapL.entries()) {
    if (!svcMapR.has(ep)) {
      if (!isScopeComparable || exclR.has(sL.address)) {
        serviceDeltas.push({ item: ep, domain: 'services', state: 'not_comparable', detail: 'Scope or exclusion changed.' });
      } else if (reachableHostsR.has(sL.address) && rightScanClean) {
        serviceDeltas.push({ item: ep, domain: 'services', state: 'confirmed_removed', detail: 'Host was reachable and port no longer open in clean port probe.' });
      } else {
        serviceDeltas.push({ item: ep, domain: 'services', state: 'not_rediscovered', detail: 'Parent host not rediscovered or scan incomplete; removal not confirmed.' });
      }
    }
  }

  // Helper for Endpoint-Scoped Mechanisms / Algorithms / Key Lengths / PQC
  const diffEndpointItems = (itemsL, itemsR, domain, keyFn, labelFn, profileOk = true) => {
    const out = [];
    const mL = new Map(itemsL.map((x) => [keyFn(x), x]));
    const mR = new Map(itemsR.map((x) => [keyFn(x), x]));
    for (const [k, rItem] of mR.entries()) {
      if (!isScopeComparable || !profileOk) {
        out.push({ item: labelFn(rItem), domain, state: 'not_comparable', detail: 'Scope or collection profile differs.' });
      } else if (!mL.has(k)) {
        out.push({ item: labelFn(rItem), domain, state: 'new', detail: `Newly observed on ${rItem.endpoint || scanRight.host}` });
      } else {
        out.push({ item: labelFn(rItem), domain, state: 'unchanged', detail: `Present in both scans (${rItem.endpoint || ''})` });
      }
    }
    for (const [k, lItem] of mL.entries()) {
      if (!mR.has(k)) {
        const ep = lItem.endpoint || `${scanLeft.host}:${scanLeft.port}`;
        if (!isScopeComparable || !profileOk) {
          out.push({ item: labelFn(lItem), domain, state: 'not_comparable', detail: 'Profile flag disabled or scope incompatible; cannot infer removal.' });
        } else if (cleanlyProbedTlsEndpointsR.has(ep)) {
          out.push({ item: labelFn(lItem), domain, state: 'confirmed_removed', detail: `Endpoint ${ep} completed clean TLS handshake and no longer offers this mechanism.` });
        } else {
          out.push({ item: labelFn(lItem), domain, state: 'not_rediscovered', detail: `Endpoint ${ep} did not complete a clean comparable handshake; missing observation does not establish removal.` });
        }
      }
    }
    return out;
  };

  const implsL = tabMapL.get('cryptographic_assets') || [];
  const implsR = tabMapR.get('cryptographic_assets') || [];

  const algorithmDeltas = diffEndpointItems(
    implsL,
    implsR,
    'algorithms',
    (i) => `${i.endpoint}|${i.algorithm}`,
    (i) => `${i.algorithm} @ ${i.endpoint}`
  );
  const mechanismDeltas = diffEndpointItems(
    implsL,
    implsR,
    'mechanisms',
    (i) => `${i.endpoint}|${i.protocol_version}|${i.cipher_suite}|${i.named_group}|${i.algorithm}`,
    (i) => `${i.protocol_version} ${i.cipher_suite !== '—' ? i.cipher_suite : i.algorithm} @ ${i.endpoint}`
  );
  const keyLengthDeltas = diffEndpointItems(
    implsL.filter((i) => i.key_length),
    implsR.filter((i) => i.key_length),
    'key_lengths',
    (i) => `${i.endpoint}|${i.family}|${i.key_length}`,
    (i) => `${i.family} ${i.key_length}-bit @ ${i.endpoint}`
  );

  // Certificates Delta (detects rotation -> `changed` when endpoint presents a new DER/provisional cert ID!)
  const certDeltas = [];
  const certsL = tabMapL.get('certificates') || [];
  const certsR = tabMapR.get('certificates') || [];
  const certByEpL = new Map();
  certsL.forEach((c) => (c.associated_endpoints || []).forEach((ep) => certByEpL.set(ep, c)));
  const certByEpR = new Map();
  certsR.forEach((c) => (c.associated_endpoints || []).forEach((ep) => certByEpR.set(ep, c)));

  const allCertEps = new Set([...certByEpL.keys(), ...certByEpR.keys()]);
  for (const ep of allCertEps) {
    const cL = certByEpL.get(ep);
    const cR = certByEpR.get(ep);
    if (!isScopeComparable || !certComparable) {
      certDeltas.push({ item: ep, domain: 'certificates', state: 'not_comparable', detail: 'Certificate collection flag or target scope differs.' });
    } else if (!cL && cR) {
      certDeltas.push({ item: `${cR.subject} @ ${ep}`, domain: 'certificates', state: 'new', detail: `New certificate (${cR.id})` });
    } else if (cL && cR) {
      const rotated = cL.id !== cR.id || cL.validity_status !== cR.validity_status;
      certDeltas.push({
        item: `${cR.subject} @ ${ep}`,
        domain: 'certificates',
        state: rotated ? 'changed' : 'unchanged',
        detail: rotated ? `Certificate changed: ${cL.id} (${cL.validity_status}) → ${cR.id} (${cR.validity_status})` : `Identical certificate (${cR.id})`,
      });
    } else if (cL && !cR) {
      certDeltas.push({
        item: `${cL.subject} @ ${ep}`,
        domain: 'certificates',
        state: cleanlyProbedTlsEndpointsR.has(ep) ? 'confirmed_removed' : 'not_rediscovered',
        detail: cleanlyProbedTlsEndpointsR.has(ep) ? 'TLS handshake succeeded without presenting previous certificate.' : 'Endpoint handshake not cleanly completed; certificate removal not confirmed.',
      });
    }
  }

  const pqcDeltas = diffEndpointItems(
    (tabMapL.get('pqc_evidence') || []).filter((p) => p.claim_type === 'advertised_group'),
    (tabMapR.get('pqc_evidence') || []).filter((p) => p.claim_type === 'advertised_group'),
    'pqc',
    (p) => `${p.endpoint}|${p.algorithm}`,
    (p) => `${p.algorithm} (${p.family_bucket}) @ ${p.endpoint}`,
    groupsComparable
  );

  const vulnL = (tabMapL.get('quantum_vulnerabilities') || []).length;
  const vulnR = (tabMapR.get('quantum_vulnerabilities') || []).length;
  const exposureDeltas = [
    {
      item: 'Vulnerable Cryptographic Implementations',
      domain: 'exposure',
      state: !isScopeComparable ? 'not_comparable' : vulnL === vulnR ? 'unchanged' : 'changed',
      detail: `${vulnL} → ${vulnR} vulnerable implementation(s)`,
    },
  ];

  const covL = (tabMapL.get('services') || []).filter((s) => ['confirmed_tls', 'confirmed_ssh'].includes(s.crypto_status)).length;
  const covR = (tabMapR.get('services') || []).filter((s) => ['confirmed_tls', 'confirmed_ssh'].includes(s.crypto_status)).length;
  const coverageDeltas = [
    {
      item: 'Confirmed TLS/SSH Service Coverage',
      domain: 'coverage',
      state: !isScopeComparable ? 'not_comparable' : covL === covR ? 'unchanged' : 'changed',
      detail: `${covL}/${(tabMapL.get('services') || []).length} → ${covR}/${(tabMapR.get('services') || []).length} confirmed crypto service(s)`,
    },
  ];

  const warnL = tabMapL.get('warnings') || [];
  const warnR = tabMapR.get('warnings') || [];
  const warningDeltas = diffEndpointItems(
    warnL.map((w) => ({ ...w, endpoint: w.target })),
    warnR.map((w) => ({ ...w, endpoint: w.target })),
    'warnings',
    (w) => `${w.target}|${w.code}`,
    (w) => `${w.code} @ ${w.target}`
  );

  const domains = {
    assets: assetDeltas,
    services: serviceDeltas,
    algorithms: algorithmDeltas,
    mechanisms: mechanismDeltas,
    key_lengths: keyLengthDeltas,
    certificates: certDeltas,
    pqc: pqcDeltas,
    exposure: exposureDeltas,
    coverage: coverageDeltas,
    warnings: warningDeltas,
  };

  const allRows = Object.values(domains).flat();
  const stateSummary = {
    new: allRows.filter((r) => r.state === 'new').length,
    changed: allRows.filter((r) => r.state === 'changed').length,
    unchanged: allRows.filter((r) => r.state === 'unchanged').length,
    not_rediscovered: allRows.filter((r) => r.state === 'not_rediscovered').length,
    confirmed_removed: allRows.filter((r) => r.state === 'confirmed_removed').length,
    not_comparable: allRows.filter((r) => r.state === 'not_comparable').length,
  };

  return {
    compatibility: {
      status: !isScopeComparable ? 'not_comparable' : (!certComparable || !groupsComparable || verL !== verR) ? 'partially_comparable' : 'compatible',
      same_target_spec: sameTargetSpec,
      overlapping_hosts_count: overlappingHosts.length,
      left_scanner_version: verL,
      right_scanner_version: verR,
      notes: profileNotes,
    },
    state_summary: stateSummary,
    domains,
    all_deltas: allRows,
  };
}
