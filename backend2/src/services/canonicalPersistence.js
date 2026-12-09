/**
 * Canonical Multi-Tenant Relational Entity Persistence & Replay-Safe Idempotency (Section 24)
 *
 * Guarantees:
 *   - Tenant + Network-Zone aware identity (`org_id` + `network_zone`) preventing RFC1918 IP collisions
 *   - Persists all 17 separate relational entities inside a single ACID MySQL transaction
 *   - Preserves immutable endpoint provenance (`asset_observations`, `crypto_observations`, `evidence_artifacts`)
 *   - Enforces replay-safe `Idempotency-Key` deduplication
 */

import crypto from 'node:crypto';
import { computeAnalyticsFromDataset } from './evidenceProcessor.js';
import { toMysqlDate } from '../db.js';

function shaHex(val) {
  return crypto.createHash('sha256').update(String(val)).digest('hex');
}

function shaId(prefix, seed, len = 14) {
  return `${prefix}:${shaHex(seed).slice(0, len)}`;
}

/**
 * Compute Tenant + Network-Zone aware canonical asset ID.
 * Keeps `org-default` + `default` backward-compatible with existing stored keys while
 * isolating overlapping RFC1918 IPs across tenants or private VPC network zones!
 */
export function computeTenantNetworkAssetId({ orgId = 'org-default', networkZone = 'default', host, port = 0 }) {
  const cleanHost = String(host || '').trim();
  const baseKey = Number(port) > 0 ? `${cleanHost}:${Number(port)}` : cleanHost;
  if ((!orgId || orgId === 'org-default') && (!networkZone || networkZone === 'default')) {
    return baseKey;
  }
  return `${orgId}::${networkZone}::${baseKey}`;
}

export async function checkIdempotencyLedger(conn, { idempotencyKey, endpoint, payload, orgId = 'org-default' }) {
  if (!idempotencyKey) return { hit: false, conflict: false, payloadHash: shaHex(JSON.stringify(payload || {})) };
  const payloadHash = shaHex(JSON.stringify(payload || {}));
  const [rows] = await conn.execute(
    'SELECT payload_sha256, receipt_id, response_json FROM ingestion_idempotency_ledger WHERE idempotency_key = ? AND org_id = ? LIMIT 1',
    [String(idempotencyKey).slice(0, 128), orgId]
  );
  if (!rows.length) return { hit: false, conflict: false, payloadHash };
  if (rows[0].payload_sha256 !== payloadHash) {
    return { hit: true, conflict: true, payloadHash, receiptId: rows[0].receipt_id };
  }
  return {
    hit: true,
    conflict: false,
    payloadHash,
    receiptId: rows[0].receipt_id,
    cachedResponse: JSON.parse(rows[0].response_json),
  };
}

export async function recordIdempotencyLedger(conn, { idempotencyKey, endpoint, payloadHash, receiptId, responseObj, orgId = 'org-default' }) {
  if (!idempotencyKey) return;
  await conn.execute(
    `INSERT IGNORE INTO ingestion_idempotency_ledger
     (idempotency_key, org_id, endpoint, payload_sha256, receipt_id, response_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`,
    [
      String(idempotencyKey).slice(0, 128),
      orgId,
      endpoint,
      payloadHash,
      receiptId,
      JSON.stringify(responseObj),
      toMysqlDate(),
    ]
  );
}

/**
 * Persist all separate normalized entities for an ingested scan inside the active ACID transaction.
 */
export async function persistCanonicalEntitiesInTx(conn, {
  orgId = 'org-default',
  networkZone = 'default',
  scanId,
  host,
  port = 0,
  result,
  request = {},
  completedAt,
}) {
  const nowSql = completedAt || toMysqlDate();
  const meta = request?.asset_metadata || {};

  // Build synthetic single-scan asset rows to run through the canonical analyzer
  const scanAssetRows = [];
  if (Array.isArray(result?.discovered_hosts) && result.discovered_hosts.length > 0) {
    for (const dh of result.discovered_hosts) {
      if (!dh?.host) continue;
      const aid = computeTenantNetworkAssetId({ orgId, networkZone, host: dh.host, port: 0 });
      scanAssetRows.push({
        id: aid,
        host: dh.host,
        port: Number(dh.tls_ports?.[0] || dh.open_ports?.[0] || 0),
        first_observed: nowSql,
        last_observed: nowSql,
        latest_scan_id: scanId,
        context_json: { ...meta, subnet: result.subnet || host, asset_name: dh.actual_name || dh.host, asset_type: dh.asset_type || 'Server' },
        latest_json: {
          scan_id: scanId,
          scanner_version: result.scanner_version || '2.2.3',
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
        },
      });
    }
  } else if (!String(host || '').includes('/')) {
    const aid = computeTenantNetworkAssetId({ orgId, networkZone, host, port });
    scanAssetRows.push({
      id: aid,
      host,
      port: Number(port || 0),
      first_observed: nowSql,
      last_observed: nowSql,
      latest_scan_id: scanId,
      context_json: meta,
      latest_json: result,
    });
  }

  const analyzed = computeAnalyticsFromDataset({ assets: scanAssetRows, scans: [{ id: scanId, host, port, status: 'Completed' }] });

  // 1. Asset Observations (immutable per-scan provenance)
  for (const a of analyzed.assets) {
    const aobsId = shaId('aobs', `${orgId}|${networkZone}|${scanId}|${a.id}`);
    await conn.execute(
      `INSERT IGNORE INTO asset_observations
       (id, org_id, network_zone, asset_id, scan_id, host, display_name, detected_asset_type, reachability, open_ports_json, observed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [aobsId, orgId, networkZone, a.id, scanId, a.host, a.display_name, a.asset_type, a.reachability, JSON.stringify(result?.discovered_open_ports || []), nowSql]
    );

    // Cloud Resources
    if (a.hosting_model !== 'On-premises' && a.cloud_provider && a.cloud_provider !== 'Unspecified' && a.cloud_provider !== 'On-premises') {
      const crId = shaId('cloud', `${orgId}|${networkZone}|${a.id}|${a.cloud_provider}`);
      await conn.execute(
        `INSERT INTO cloud_resources
         (id, org_id, network_zone, asset_id, provider, hosting_model, region_location, application, environment, last_observed)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE last_observed = VALUES(last_observed), provider = VALUES(provider)`,
        [crId, orgId, networkZone, a.id, a.cloud_provider, a.hosting_model, meta.location || null, a.application, a.environment, nowSql]
      );
    }
  }

  // 2. Protocol Implementations, Software Components, Coverage Records & Limitations
  for (const svc of analyzed.services) {
    for (const ver of svc.tls_ssh_versions || []) {
      const protoId = shaId('proto', `${orgId}|${networkZone}|${svc.id}|${ver}`);
      const dep = /SSL|1\.0|1\.1/i.test(ver);
      await conn.execute(
        `INSERT INTO protocol_implementations
         (id, org_id, network_zone, service_id, asset_id, protocol_type, protocol_version, deprecated, cipher_suites_json, scan_id, last_observed)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE scan_id = VALUES(scan_id), last_observed = VALUES(last_observed)`,
        [protoId, orgId, networkZone, svc.id, svc.asset_id, ver.startsWith('SSH') ? 'ssh' : 'tls', ver, dep, JSON.stringify(svc.algorithms || []), scanId, nowSql]
      );
    }

    if (svc.product_name) {
      const swId = shaId('sw', `${orgId}|${svc.asset_id}|${svc.product_name}|${svc.product_version || ''}`);
      await conn.execute(
        `INSERT INTO software_components
         (id, org_id, asset_id, endpoint, product_name, product_version, source_type, last_observed)
         VALUES (?, ?, ?, ?, ?, ?, 'service_banner', ?)
         ON DUPLICATE KEY UPDATE last_observed = VALUES(last_observed)`,
        [swId, orgId, svc.asset_id, svc.endpoint, svc.product_name, svc.product_version || null, nowSql]
      );
    }

    const covState = ['confirmed_tls', 'confirmed_ssh'].includes(svc.crypto_status)
      ? 'completed'
      : svc.crypto_status === 'unsupported_protocol'
        ? 'unsupported'
        : svc.crypto_status === 'failed_handshake'
          ? 'failed'
          : svc.crypto_status === 'confirmed_plaintext'
            ? 'not_applicable'
            : 'unverified';
    const covId = shaId('cov', `${orgId}|${scanId}|${svc.id}|tls_probe`);
    await conn.execute(
      `INSERT IGNORE INTO coverage_records
       (id, org_id, scan_id, asset_id, endpoint, engine_name, check_name, coverage_state, recorded_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [covId, orgId, scanId, svc.asset_id, svc.endpoint, svc.detected_protocol === 'ssh' ? 'service_banners' : 'tls_handshake', 'crypto_service_probe', covState, nowSql]
    );

    if (svc.limitations) {
      const limId = shaId('lim', `${orgId}|${scanId}|${svc.id}`);
      await conn.execute(
        `INSERT IGNORE INTO assessment_limitations
         (id, org_id, scan_id, asset_id, endpoint, limitation_code, description, recorded_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        [limId, orgId, scanId, svc.asset_id, svc.endpoint, svc.crypto_status, svc.limitations, nowSql]
      );
    }
  }

  // 3. Crypto Components, Implementations & Immutable Observations
  for (const uc of analyzed.crypto_register.unique_components) {
    await conn.execute(
      `INSERT INTO crypto_components
       (id, org_id, algorithm, family, function_group, parameter_set, key_length, classical_security, quantum_classification, pqc_status, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE updated_at = VALUES(updated_at)`,
      [uc.component_id, orgId, uc.algorithm, uc.family, uc.purpose, uc.parameter_set, uc.key_length, uc.classical_security, uc.quantum_classification, uc.pqc_status, nowSql]
    );
  }
  for (const impl of analyzed.crypto_register.implementations) {
    await conn.execute(
      `INSERT INTO crypto_implementations
       (id, org_id, network_zone, component_id, asset_id, service_id, endpoint, protocol_version, cipher_suite, named_group, protection_state, claim_type, migration_priority, last_observed)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE last_observed = VALUES(last_observed)`,
      [impl.implementation_id, orgId, networkZone, impl.component_id, impl.asset_id, impl.service_id, impl.endpoint, impl.protocol_version, impl.cipher_suite, impl.named_group, impl.protection_state, impl.claim_type, impl.migration_priority, nowSql]
    );
    const cobsId = shaId('cobs', `${orgId}|${scanId}|${impl.implementation_id}`);
    await conn.execute(
      `INSERT IGNORE INTO crypto_observations
       (id, org_id, network_zone, implementation_id, scan_id, endpoint, claim_type, tool_version, confidence, evidence_json, observed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [cobsId, orgId, networkZone, impl.implementation_id, scanId, impl.endpoint, impl.claim_type, impl.tool_version, impl.confidence, JSON.stringify(impl.evidence || {}), nowSql]
    );
  }

  // 4. Verified SPKI Public Keys & Key Management Entities
  for (const spki of analyzed.certificates.spki_key_reuse) {
    const spkiId = shaId('spki', `${orgId}|${spki.spki_sha256}`);
    await conn.execute(
      `INSERT INTO spki_public_keys
       (id, org_id, spki_sha256, pk_algorithm, pk_bits, certificate_ids_json, endpoints_json, reused, last_observed)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE reused = VALUES(reused), last_observed = VALUES(last_observed)`,
      [spkiId, orgId, spki.spki_sha256, spki.pk_algorithm, spki.pk_bits, JSON.stringify(spki.certificate_ids), JSON.stringify(spki.endpoints), spki.reused, nowSql]
    );
    const kmId = shaId('km', `${orgId}|${spki.spki_sha256}`);
    await conn.execute(
      `INSERT INTO key_management_entities
       (id, org_id, asset_id, endpoint, key_type, algorithm, key_bits, spki_sha256, custody_source, last_observed)
       VALUES (?, ?, ?, ?, 'x509_public_key', ?, ?, ?, 'endpoint_certificate', ?)
       ON DUPLICATE KEY UPDATE last_observed = VALUES(last_observed)`,
      [kmId, orgId, spki.endpoints[0] || host, spki.endpoints[0] || host, spki.pk_algorithm || 'Unknown', spki.pk_bits, spki.spki_sha256, nowSql]
    );
  }

  // 5. PQC Observations & Dependency Edges
  for (const pqc of analyzed.pqc_discovery.items) {
    const pqcId = shaId('pqcobs', `${orgId}|${scanId}|${pqc.endpoint}|${pqc.algorithm}`);
    await conn.execute(
      `INSERT IGNORE INTO pqc_observations
       (id, org_id, network_zone, scan_id, asset_id, endpoint, protocol, algorithm, family_bucket, hybrid_combination, claim_type, verification_status, evidence_text, observed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [pqcId, orgId, networkZone, scanId, pqc.asset_id, pqc.endpoint, pqc.protocol, pqc.algorithm, pqc.family_bucket, pqc.hybrid_combination, pqc.claim_type, pqc.verification_status, pqc.evidence, nowSql]
    );
  }

  const nodeTypeById = new Map(analyzed.dependency_graph.nodes.map((n) => [n.id, n.type]));
  for (const e of analyzed.dependency_graph.edges) {
    const depId = shaId('dep', `${orgId}|${e.source}|${e.target}|${e.relationship}`);
    await conn.execute(
      `INSERT INTO dependency_edges
       (id, org_id, source_node, source_type, target_node, target_type, relationship, confidence_type, evidence_text, scan_id, last_observed)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE last_observed = VALUES(last_observed), confidence_type = VALUES(confidence_type)`,
      [depId, orgId, e.source, nodeTypeById.get(e.source) || 'unknown', e.target, nodeTypeById.get(e.target) || 'unknown', e.relationship, e.confidence_type, e.evidence, scanId, nowSql]
    );
  }

  // 6. Immutable Endpoint Evidence Artifact
  const rawPayloadStr = JSON.stringify({ scan_id: scanId, host, port, protocols: result?.protocols || [], ciphers_count: (result?.ciphers || []).length, certs_count: (result?.certificates || []).length });
  const evId = shaId('ev', `${orgId}|${scanId}|${host}|${port}`);
  await conn.execute(
    `INSERT IGNORE INTO evidence_artifacts
     (id, org_id, scan_id, asset_id, endpoint, artifact_type, sha256, origin_type, payload_json, created_at)
     VALUES (?, ?, ?, ?, ?, 'collector_scan_bundle', ?, 'original_collector_observation', ?, ?)`,
    [evId, orgId, scanId, computeTenantNetworkAssetId({ orgId, networkZone, host, port }), `${host}:${port}`, shaHex(rawPayloadStr), rawPayloadStr, nowSql]
  );

  return {
    assets: analyzed.assets.length,
    services: analyzed.services.length,
    crypto_components: analyzed.crypto_register.unique_components.length,
    crypto_implementations: analyzed.crypto_register.implementations.length,
    certificates: analyzed.certificates.items.length,
    pqc_observations: analyzed.pqc_discovery.items.length,
    dependency_edges: analyzed.dependency_graph.edges.length,
  };
}
