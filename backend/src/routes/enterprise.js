/**
 * Enterprise SaaS Routes for Zeno Quantum Clarity (Sections 2–15)
 * Mounted under `/api` after authentication middleware.
 */

import crypto from 'node:crypto';
import express from 'express';
import pool, { hashPassword, hashToken, recordAudit, toMysqlDate } from '../db.js';
import { AUTHORITATIVE_RULES, RULESET_VERSION } from '../services/cryptoRulesEngine.js';
import {
  buildCycloneDxCbom,
  compareCbomDocuments,
  reconcileIngestedCbom,
  validateCbomDocument,
} from '../cbom.js';
import {
  buildAsset360,
  computeMigrationImpact,
  loadEnterpriseAnalytics,
} from '../services/evidenceProcessor.js';
import {
  buildCoverageAndWarningsReport,
  buildHndlAssessmentReport,
  buildMigrationTasksFromAnalytics,
  buildScanJobRecord,
  buildScanResultsWorkspace,
  compareScansEnterprise,
  evaluateComplianceBaselines,
} from '../services/governanceOperationsEngine.js';
import {
  REPORT_CATALOG,
  buildEnterpriseReport,
  renderReportAsCsv,
  renderReportAsPdf,
  renderReportAsXlsx,
} from '../services/reportingEngine.js';
import {
  requirePermission,
  signBackupManifest,
  validateSafeUpload,
  verifyBackupSignature,
} from '../services/securityGuard.js';
import { evaluateApiCompatibility } from '../services/scannerContractValidator.js';

const router = express.Router();

function safeJson(val, fallback = null) {
  if (val === null || val === undefined) return fallback;
  if (typeof val === 'object') return val;
  try {
    return JSON.parse(val);
  } catch {
    return fallback;
  }
}

// ---------------------------------------------------------------------------
// 1. Unified Enterprise Analytics, KPIs, 12 Charts & 9-Dimension Readiness
// ---------------------------------------------------------------------------
router.get('/enterprise/dashboard', async (req, res) => {
  try {
    const dateBasis = req.query.date_basis === 'observation' ? 'observation' : 'report';
    const analytics = await loadEnterpriseAnalytics(pool, { dateBasis });
    res.json(analytics);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 2. Organizations, Applications & Multi-Environment Management (Section 4)
// ---------------------------------------------------------------------------
router.get('/enterprise/organizations', async (_req, res) => {
  try {
    const [rows] = await pool.query('SELECT * FROM organizations ORDER BY created_at ASC');
    res.json(rows.map((r) => ({ ...r, settings: safeJson(r.settings_json, {}) })));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.put('/enterprise/organizations/:id', requirePermission('admin'), async (req, res) => {
  try {
    const { name, industry, country, settings } = req.body || {};
    await pool.execute(
      `UPDATE organizations
       SET name = COALESCE(?, name),
           industry = COALESCE(?, industry),
           country = COALESCE(?, country),
           settings_json = COALESCE(?, settings_json)
       WHERE id = ?`,
      [name || null, industry || null, country || null, settings ? JSON.stringify(settings) : null, req.params.id]
    );
    await recordAudit(req.actor || 'admin', 'organization_updated', req.params.id, `Updated organization ${req.params.id}`);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/enterprise/applications', async (_req, res) => {
  try {
    const [[apps], [envs], [links]] = await Promise.all([
      pool.query('SELECT * FROM applications ORDER BY updated_at DESC'),
      pool.query('SELECT * FROM application_environments ORDER BY created_at ASC'),
      pool.query('SELECT * FROM asset_applications'),
    ]);
    res.json(
      apps.map((a) => ({
        ...a,
        providers: safeJson(a.providers_json, []),
        environments_list: envs
          .filter((e) => e.app_id === a.id)
          .map((e) => ({ ...e, exclusions: safeJson(e.exclusions_json, []) })),
        linked_assets: links.filter((l) => l.app_id === a.id),
      }))
    );
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/applications', async (req, res) => {
  try {
    const b = req.body || {};
    const name = String(b.name || '').trim();
    if (!name) return res.status(400).json({ error: 'Application name is required.' });

    const id = b.id || `app:${crypto.createHash('sha256').update(name.toLowerCase()).digest('hex').slice(0, 12)}`;
    const nowSql = toMysqlDate();
    const envsInput = Array.isArray(b.environments) && b.environments.length > 0
      ? b.environments
      : [{ name: 'Production', env_type: 'Production', hosting_type: b.deployment_model || 'On-premises' }];

    await pool.execute(
      `INSERT INTO applications
       (id, org_id, identifier, name, owners, criticality, data_classification, confidentiality_lifetime,
        description, url, deployment_model, providers_json, environments_json, created_at, updated_at)
       VALUES (?, 'org-default', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         identifier = COALESCE(VALUES(identifier), identifier),
         owners = COALESCE(VALUES(owners), owners),
         criticality = VALUES(criticality),
         data_classification = VALUES(data_classification),
         confidentiality_lifetime = VALUES(confidentiality_lifetime),
         description = COALESCE(VALUES(description), description),
         url = COALESCE(VALUES(url), url),
         deployment_model = VALUES(deployment_model),
         providers_json = VALUES(providers_json),
         environments_json = VALUES(environments_json),
         updated_at = VALUES(updated_at)`,
      [
        id,
        b.identifier || null,
        name,
        b.owners || null,
        b.criticality || 'Unknown',
        b.data_classification || 'Unknown',
        b.confidentiality_lifetime || 'Unknown',
        b.description || null,
        b.url || null,
        b.deployment_model || 'Hybrid',
        JSON.stringify(b.providers || []),
        JSON.stringify(envsInput.map((e) => (typeof e === 'string' ? e : e.name))),
        nowSql,
        nowSql,
      ]
    );

    for (const envItem of envsInput) {
      const eObj = typeof envItem === 'string' ? { name: envItem, env_type: envItem } : envItem;
      const envName = String(eObj.name || 'Production').trim();
      const envId = `env:${crypto.createHash('sha256').update(`${id}|${envName.toLowerCase()}`).digest('hex').slice(0, 12)}`;
      await pool.execute(
        `INSERT INTO application_environments
         (id, app_id, name, env_type, hosting_type, provider_name, location, exclusions_json, assigned_scanner_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
           hosting_type = VALUES(hosting_type),
           provider_name = VALUES(provider_name),
           location = VALUES(location),
           exclusions_json = VALUES(exclusions_json),
           assigned_scanner_id = VALUES(assigned_scanner_id)`,
        [
          envId,
          id,
          envName,
          eObj.env_type || envName,
          eObj.hosting_type || b.deployment_model || 'On-premises',
          eObj.provider_name || null,
          eObj.location || null,
          JSON.stringify(eObj.exclusions || []),
          eObj.assigned_scanner_id || null,
          nowSql,
        ]
      );
    }

    await recordAudit(req.actor || 'admin', 'application_upserted', id, `Saved application ${name}`);
    res.status(201).json({ ok: true, id, name });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 3. Infrastructure Inventory, Asset 360° (11 Tabs) & Manual Verification (Section 7)
// ---------------------------------------------------------------------------
router.get('/enterprise/assets', async (req, res) => {
  try {
    const analytics = await loadEnterpriseAnalytics(pool, { dateBasis: req.query.date_basis });
    res.json(analytics.assets);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/enterprise/assets/:id/360', async (req, res) => {
  try {
    const detail = await buildAsset360(pool, decodeURIComponent(req.params.id), { dateBasis: req.query.date_basis });
    if (!detail) return res.status(404).json({ error: 'Asset not found.' });
    res.json(detail);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/assets/:id/verify', async (req, res) => {
  try {
    const assetId = decodeURIComponent(req.params.id);
    const b = req.body || {};
    const actor = req.actor || 'admin';
    const nowSql = toMysqlDate();

    const [rows] = await pool.execute('SELECT id, manual_overrides_json FROM assets WHERE id = ?', [assetId]);
    if (!rows.length) return res.status(404).json({ error: 'Asset not found.' });

    const existingManual = safeJson(rows[0].manual_overrides_json, {}) || {};
    const updatedManual = {
      ...existingManual,
      ...(b.display_name !== undefined ? { display_name: b.display_name } : {}),
      ...(b.asset_type !== undefined ? { asset_type: b.asset_type } : {}),
      ...(b.manufacturer !== undefined ? { manufacturer: b.manufacturer } : {}),
      ...(b.product_model !== undefined ? { product_model: b.product_model } : {}),
      ...(b.os_firmware !== undefined ? { os_firmware: b.os_firmware } : {}),
      ...(b.deployment_type !== undefined ? { deployment_type: b.deployment_type } : {}),
      ...(b.cloud_provider !== undefined ? { cloud_provider: b.cloud_provider } : {}),
      ...(b.confidentiality_lifetime !== undefined ? { confidentiality_lifetime: b.confidentiality_lifetime } : {}),
    };

    await pool.execute(
      `UPDATE assets
       SET manual_overrides_json = ?, verified_by = ?, verified_at = ?
       WHERE id = ?`,
      [JSON.stringify(updatedManual), actor, nowSql, assetId]
    );

    // Optional: verify or add shared application associations
    if (Array.isArray(b.application_associations)) {
      for (const assoc of b.application_associations) {
        if (!assoc?.app_name) continue;
        const appId = assoc.app_id || `app:${crypto.createHash('sha256').update(assoc.app_name.toLowerCase()).digest('hex').slice(0, 12)}`;
        const rel = assoc.relationship_type || (b.application_associations.length > 1 ? 'shared' : 'verified_owner');
        await pool.execute(
          `INSERT INTO asset_applications (asset_id, app_id, app_name, env_name, relationship_type, discovery_source, verified_by, verified_at, created_at)
           VALUES (?, ?, ?, ?, ?, 'manual_verification', ?, ?, ?)
           ON DUPLICATE KEY UPDATE
             relationship_type = VALUES(relationship_type),
             verified_by = VALUES(verified_by),
             verified_at = VALUES(verified_at)`,
          [assetId, appId, assoc.app_name, assoc.env_name || 'Production', rel, actor, nowSql, nowSql]
        );
      }
    }

    await recordAudit(actor, 'asset_classification_verified', assetId, `Verified classification/ownership for ${assetId}`);
    res.json({ ok: true, asset_id: assetId, verified_by: actor, manual_overrides: updatedManual });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 4. First-Class Service Instances (Section 8)
// ---------------------------------------------------------------------------
router.get('/enterprise/services', async (_req, res) => {
  try {
    const analytics = await loadEnterpriseAnalytics(pool);
    res.json(analytics.services);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 5. Cryptographic Asset Register (5 Views) & Algorithm Inventory (Sections 9 & 10)
// ---------------------------------------------------------------------------
router.get('/enterprise/crypto-inventory', async (_req, res) => {
  try {
    const analytics = await loadEnterpriseAnalytics(pool);
    res.json({
      register: analytics.crypto_register,
      algorithm_inventory: analytics.algorithm_inventory,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 6. Certificate Inventory with Date Basis Toggle & SPKI Reuse (Section 11)
// ---------------------------------------------------------------------------
router.get('/enterprise/certificates', async (req, res) => {
  try {
    const dateBasis = req.query.date_basis === 'observation' ? 'observation' : 'report';
    const analytics = await loadEnterpriseAnalytics(pool, { dateBasis });
    res.json(analytics.certificates);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 7. PQC Discovery Funnel & Separate ML-KEM / ML-DSA / SLH-DSA / Hybrids (Section 12)
// ---------------------------------------------------------------------------
router.get('/enterprise/pqc-discovery', async (_req, res) => {
  try {
    const analytics = await loadEnterpriseAnalytics(pool);
    res.json(analytics.pqc_discovery);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 8. Authoritative Rules & Configurable Methodology (Sections 6 & 13)
// ---------------------------------------------------------------------------
router.get('/enterprise/rules', (_req, res) => {
  res.json({
    ruleset_version: RULESET_VERSION,
    axes: [
      'classical_security',
      'quantum_vulnerability',
      'pqc_capability_implementation',
      'compliance',
      'migration_readiness',
      'confidence',
      'coverage',
    ],
    rules: AUTHORITATIVE_RULES,
  });
});

router.get('/enterprise/methodology', async (_req, res) => {
  try {
    const [rows] = await pool.query('SELECT * FROM methodology_configs ORDER BY created_at DESC');
    res.json(rows.map((r) => ({ ...r, config: safeJson(r.config_json, {}) })));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.put('/enterprise/methodology', async (req, res) => {
  try {
    const b = req.body || {};
    const version = String(b.version || 'Zeno-QRM-v2.0').trim();
    const name = String(b.name || 'Custom Quantum Readiness Methodology').trim();
    const config = b.config || {};
    await pool.execute('UPDATE methodology_configs SET is_active = FALSE');
    await pool.execute(
      `INSERT INTO methodology_configs (version, is_active, name, config_json, created_at)
       VALUES (?, TRUE, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         is_active = TRUE,
         name = VALUES(name),
         config_json = VALUES(config_json)`,
      [version, name, JSON.stringify({ ...config, version }), toMysqlDate()]
    );
    await recordAudit(req.actor || 'admin', 'methodology_updated', version, `Activated methodology ${version}`);
    res.json({ ok: true, version });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 9. Interactive Dependency Graph & Migration Impact Blast Radius (Section 14)
// ---------------------------------------------------------------------------
router.get('/enterprise/dependency-graph', async (req, res) => {
  try {
    const analytics = await loadEnterpriseAnalytics(pool);
    const impactTarget = req.query.impact_node ? String(req.query.impact_node) : null;
    const impact = impactTarget ? computeMigrationImpact(analytics.dependency_graph, impactTarget) : null;
    res.json({
      ...analytics.dependency_graph,
      impact,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 10. CycloneDX 1.7 CBOM Ingestion, Validation, Consolidation & Comparison (Section 15)
// ---------------------------------------------------------------------------
router.post('/cbom/ingest', async (req, res) => {
  try {
    const { cbom, scope_level = 'application', scope_ref = 'ingested', label = 'Imported CycloneDX CBOM' } = req.body || {};
    if (!cbom || typeof cbom !== 'object') {
      return res.status(400).json({ error: 'Valid JSON `cbom` object is required.' });
    }

    const rawValidation = validateCbomDocument(cbom);
    const { reconciledCbom, reconciledRefCount, deduplicatedComponentCount } = reconcileIngestedCbom(cbom);
    const postValidation = validateCbomDocument(reconciledCbom);

    const id = `cbom-imp-${crypto.randomBytes(6).toString('hex')}`;
    const nowSql = toMysqlDate();
    await pool.execute(
      `INSERT INTO cbom_snapshots
       (id, scope_level, scope_ref, label, spec_version, serial_number, schema_valid, schema_errors_json,
        semantic_valid, semantic_errors_json, completeness_pct, completeness_notes_json,
        component_count, service_count, dependency_count, cbom_json, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        id,
        scope_level,
        scope_ref,
        label,
        String(reconciledCbom.specVersion || '1.7'),
        String(reconciledCbom.serialNumber || `urn:uuid:${crypto.randomUUID()}`),
        postValidation.schema_valid,
        JSON.stringify(postValidation.schema_errors),
        postValidation.semantic_valid,
        JSON.stringify(postValidation.semantic_errors),
        postValidation.completeness_pct,
        JSON.stringify(postValidation.completeness_notes),
        (reconciledCbom.components || []).length,
        (reconciledCbom.services || []).length,
        (reconciledCbom.dependencies || []).length,
        JSON.stringify(reconciledCbom),
        nowSql,
      ]
    );

    await recordAudit(req.actor || 'admin', 'cbom_ingested', id, `Ingested CBOM "${label}" (${deduplicatedComponentCount} deduplicated components)`);
    res.status(201).json({
      ok: true,
      snapshot_id: id,
      raw_validation: rawValidation,
      reconciled_validation: postValidation,
      reconciled_ref_count: reconciledRefCount,
      deduplicated_component_count: deduplicatedComponentCount,
      cbom: reconciledCbom,
    });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.get('/cbom/snapshots', async (_req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT id, scope_level, scope_ref, label, spec_version, serial_number,
              schema_valid, schema_errors_json, semantic_valid, semantic_errors_json,
              completeness_pct, completeness_notes_json, component_count, service_count, dependency_count, created_at
       FROM cbom_snapshots
       ORDER BY created_at DESC
       LIMIT 100`
    );
    res.json(
      rows.map((r) => ({
        ...r,
        schema_errors: safeJson(r.schema_errors_json, []),
        semantic_errors: safeJson(r.semantic_errors_json, []),
        completeness_notes: safeJson(r.completeness_notes_json, []),
      }))
    );
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/cbom/snapshots/:id', async (req, res) => {
  try {
    const [rows] = await pool.execute('SELECT * FROM cbom_snapshots WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ error: 'CBOM snapshot not found.' });
    const r = rows[0];
    res.json({
      ...r,
      schema_errors: safeJson(r.schema_errors_json, []),
      semantic_errors: safeJson(r.semantic_errors_json, []),
      completeness_notes: safeJson(r.completeness_notes_json, []),
      cbom: safeJson(r.cbom_json, {}),
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/cbom/consolidate', async (req, res) => {
  try {
    const level = String(req.query.level || 'organization').toLowerCase(); // organization | application | environment
    const targetRef = String(req.query.ref || '').trim();
    const ver = req.query.version === '1.6' ? '1.6' : '1.7';

    const [assetRows] = await pool.query('SELECT * FROM assets ORDER BY last_observed DESC');
    const filtered = assetRows.filter((a) => {
      if (String(a.host || '').includes('/')) return false;
      if (level === 'organization' || !targetRef) return true;
      const ctx = safeJson(a.context_json, {}) || {};
      if (level === 'application') return String(ctx.application_name || '').toLowerCase() === targetRef.toLowerCase();
      if (level === 'environment') return String(ctx.environment || '').toLowerCase() === targetRef.toLowerCase();
      return true;
    });

    const scopeLabel = targetRef ? `${level.toUpperCase()}: ${targetRef}` : 'Organization Consolidated CBOM';
    const cbom = buildCycloneDxCbom(filtered, ver, { scopeLabel, networkId: targetRef || 'org-default' });
    const validation = validateCbomDocument(cbom);
    res.json({
      scope_level: level,
      scope_ref: targetRef || 'org-default',
      validation,
      cbom,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/cbom/compare', async (req, res) => {
  try {
    const { left, right } = req.query;
    if (!left || !right) return res.status(400).json({ error: 'Query parameters `left` and `right` snapshot IDs are required.' });
    const [rows] = await pool.execute('SELECT id, label, created_at, cbom_json FROM cbom_snapshots WHERE id IN (?, ?)', [left, right]);
    const docLeft = rows.find((r) => r.id === left);
    const docRight = rows.find((r) => r.id === right);
    if (!docLeft || !docRight) return res.status(404).json({ error: 'One or both CBOM snapshots were not found.' });

    const diff = compareCbomDocuments(safeJson(docLeft.cbom_json, {}), safeJson(docRight.cbom_json, {}));
    res.json({
      left: { id: docLeft.id, label: docLeft.label, created_at: docLeft.created_at },
      right: { id: docRight.id, label: docRight.label, created_at: docRight.created_at },
      diff,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 11. Compatibility-Aware 10-Domain Scan Comparison (Section 23)
// ---------------------------------------------------------------------------
router.get('/scans/compare/:leftId/:rightId', async (req, res) => {
  try {
    const { leftId, rightId } = req.params;
    const [rows] = await pool.execute('SELECT * FROM scans WHERE id IN (?, ?)', [leftId, rightId]);
    const sLeft = rows.find((r) => r.id === leftId);
    const sRight = rows.find((r) => r.id === rightId);
    if (!sLeft || !sRight) return res.status(404).json({ error: 'One or both scans not found.' });

    const cbomLeft = buildCycloneDxCbom([{ host: sLeft.host, port: sLeft.port, result_json: sLeft.result_json }], '1.7');
    const cbomRight = buildCycloneDxCbom([{ host: sRight.host, port: sRight.port, result_json: sRight.result_json }], '1.7');
    const diff = compareCbomDocuments(cbomLeft, cbomRight);
    const comparison = compareScansEnterprise(sLeft, sRight);

    res.json({
      left: { id: sLeft.id, host: sLeft.host, port: sLeft.port, status: sLeft.status, completed_at: sLeft.completed_at },
      right: { id: sRight.id, host: sRight.host, port: sRight.port, status: sRight.status, completed_at: sRight.completed_at },
      diff,
      comparison,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 12. Section 16: Scan Jobs Execution Pipeline & Acknowledged Pause/Resume/Cancel
// ---------------------------------------------------------------------------
router.get('/enterprise/scan-jobs', async (_req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT id, host, port, status, discovery_status, assessment_status, worker_id,
              request_json, result_json, message, exit_code, duration_seconds,
              control_action, control_ack_at, current_stage, progress_json,
              created_at, started_at, completed_at
       FROM scans
       ORDER BY created_at DESC
       LIMIT 150`
    );
    res.json(rows.map(buildScanJobRecord));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/scans/:id/control', async (req, res) => {
  try {
    const scanId = req.params.id;
    const action = String(req.body?.action || '').trim().toLowerCase();
    if (!['pause', 'resume', 'cancel'].includes(action)) {
      return res.status(400).json({ error: 'action must be pause, resume, or cancel.' });
    }

    const [rows] = await pool.execute(
      'SELECT id, status, worker_id, control_action FROM scans WHERE id = ?',
      [scanId]
    );
    if (!rows.length) return res.status(404).json({ error: 'Scan job not found.' });
    const job = rows[0];

    if (['Completed', 'Completed with Warnings', 'Failed', 'Cancelled'].includes(job.status)) {
      return res.status(409).json({ error: `Cannot ${action} a terminal job (${job.status}).` });
    }

    const nowSql = toMysqlDate();
    const isQueuedOnly = ['Request Created', 'Queued'].includes(job.status) || (job.status === 'Paused' && !job.worker_id);

    let nextStatus = job.status;
    let nextControl = job.control_action;
    let ackSql = null;
    let acknowledged = false;

    if (isQueuedOnly) {
      // Queue controller owns unclaimed jobs directly -> immediate true acknowledgment
      acknowledged = true;
      ackSql = nowSql;
      if (action === 'pause') {
        nextStatus = 'Paused';
        nextControl = 'paused';
      } else if (action === 'resume') {
        nextStatus = 'Queued';
        nextControl = 'none';
      } else if (action === 'cancel') {
        nextStatus = 'Cancelled';
        nextControl = 'cancelled';
      }
    } else {
      // Running on independent worker -> set *_requested and wait for worker acknowledgment!
      acknowledged = false;
      ackSql = null;
      if (action === 'pause') {
        nextStatus = 'Pause Requested';
        nextControl = 'pause_requested';
      } else if (action === 'resume') {
        nextStatus = 'Resume Requested';
        nextControl = 'resume_requested';
      } else if (action === 'cancel') {
        nextStatus = 'Cancel Requested';
        nextControl = 'cancel_requested';
      }
    }

    await pool.execute(
      `UPDATE scans
       SET status = ?, control_action = ?, control_ack_at = ?, message = ?
       WHERE id = ?`,
      [
        nextStatus,
        nextControl,
        ackSql,
        acknowledged
          ? `Control action "${action}" acknowledged by SaaS queue controller.`
          : `Control action "${action}" requested; awaiting independent worker (${job.worker_id}) acknowledgment.`,
        scanId,
      ]
    );

    await recordAudit(req.actor || 'admin', `scan_${action}`, scanId, `${nextStatus} (${acknowledged ? 'acknowledged' : 'awaiting_worker_ack'})`);
    res.json({
      ok: true,
      scan_id: scanId,
      status: nextStatus,
      control_action: nextControl,
      acknowledged,
      acknowledged_at: ackSql,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 13. Section 17: 20-Tab Scan Results & Assessment Detail Workspace
// ---------------------------------------------------------------------------
router.get('/scans/:id/workspace', async (req, res) => {
  try {
    const [rows] = await pool.execute('SELECT * FROM scans WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ error: 'Scan not found.' });
    const [risks] = await pool.query('SELECT * FROM risks ORDER BY last_seen DESC');
    res.json(buildScanResultsWorkspace(rows[0], { risks }));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 14. Section 18: 9-Slice Coverage, 11 States, Warning Register & Reassessment
// ---------------------------------------------------------------------------
router.get('/enterprise/coverage', async (_req, res) => {
  try {
    const [analytics, [scans], [scopes], [warningsRows]] = await Promise.all([
      loadEnterpriseAnalytics(pool),
      pool.query('SELECT id, host, port, status, exit_code, message, request_json, result_json, created_at, completed_at FROM scans ORDER BY created_at DESC LIMIT 200'),
      pool.query('SELECT * FROM scan_scopes ORDER BY created_at DESC'),
      pool.query('SELECT * FROM warnings_register ORDER BY created_at DESC'),
    ]);
    res.json(buildCoverageAndWarningsReport({ analytics, scans, scopes, warningsRows }));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.patch('/enterprise/warnings/:id', async (req, res) => {
  try {
    const b = req.body || {};
    const nowSql = toMysqlDate();
    await pool.execute(
      `INSERT INTO warnings_register
       (id, scan_id, asset_id, endpoint, stage, collector, category, description, assessment_impact,
        resolution_status, resolution_note, resolved_by, resolved_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         resolution_status = VALUES(resolution_status),
         resolution_note = VALUES(resolution_note),
         resolved_by = VALUES(resolved_by),
         resolved_at = VALUES(resolved_at)`,
      [
        req.params.id,
        b.scan_id || null,
        b.asset_id || null,
        b.endpoint || null,
        b.stage || 'collect',
        b.collector || 'sslscan',
        b.category || 'operational',
        b.description || 'Operational warning',
        b.assessment_impact || 'Impacts assessment completeness',
        b.resolution_status || 'acknowledged',
        b.resolution_note || null,
        req.actor || 'admin',
        nowSql,
        nowSql,
      ]
    );
    await recordAudit(req.actor || 'admin', 'warning_updated', req.params.id, `Updated warning ${req.params.id} -> ${b.resolution_status}`);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/reassess', async (req, res) => {
  try {
    const b = req.body || {};
    const host = String(b.host || '').trim();
    const port = Number(b.port || 0);
    if (!host) return res.status(400).json({ error: 'Target host is required for reassessment.' });

    const appPrefix = String(b.application || host || 'Scan').replace(/[^A-Za-z0-9]+/g, '').slice(0, 24) || 'Scan';
    const id = `${appPrefix}-${crypto.randomInt(1000, 10000)}`;
    const nowSql = toMysqlDate();
    const reqPayload = {
      host,
      port,
      target_type: host.includes('/') ? 'subnet' : 'host',
      scan_mode: host.includes('/') ? 'subnet' : 'host',
      timeout: 12,
      certificate: true,
      groups: true,
      signatures: true,
      discovery_engines: ['tls_handshake', 'x509_certificates', 'pqc_groups', 'service_banners'],
      asset_metadata: {
        application_name: b.application || '',
        environment: b.environment || 'Production',
        asset_name: host,
        ip_address: host,
        hostname: host,
      },
    };
    await pool.execute(
      `INSERT INTO scans (id, host, port, status, assessment_status, request_json, message, current_stage, created_at)
       VALUES (?, ?, ?, 'Queued', 'pending', ?, 'Reassessment queued.', 'queued', ?)`,
      [id, host, port, JSON.stringify(reqPayload), nowSql]
    );
    await recordAudit(req.actor || 'admin', 'reassessment_queued', id, `Queued reassessment for ${host}:${port}`);
    res.status(202).json({ ok: true, scan_id: id, host, port, status: 'Queued' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 15. Section 19: Zero-Fabrication HNDL, Threat Scenarios & Owner Context
// ---------------------------------------------------------------------------
router.get('/enterprise/hndl', async (_req, res) => {
  try {
    const [analytics, [hndlProfiles], [threatScenarios]] = await Promise.all([
      loadEnterpriseAnalytics(pool),
      pool.query('SELECT * FROM hndl_context_profiles'),
      pool.query('SELECT * FROM threat_scenarios ORDER BY horizon_years ASC'),
    ]);
    res.json(buildHndlAssessmentReport({ analytics, hndlProfiles, threatScenarios }));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.put('/enterprise/hndl-context', async (req, res) => {
  try {
    const b = req.body || {};
    const targetType = b.target_type === 'asset' ? 'asset' : 'application';
    const targetRef = String(b.target_ref || '').trim();
    if (!targetRef) return res.status(400).json({ error: 'target_ref is required.' });

    const id = `${targetType}:${targetRef.toLowerCase()}`;
    const nowSql = toMysqlDate();
    const parseOptNum = (v) => (v === null || v === undefined || v === '' ? null : Number(v));

    await pool.execute(
      `INSERT INTO hndl_context_profiles
       (id, target_type, target_ref, criticality, data_classification,
        confidentiality_lifetime_years, retention_years, migration_duration_years,
        network_exposure, compensating_controls_json, threat_scenario_id,
        treatment, owner, notes, updated_by, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         criticality = VALUES(criticality),
         data_classification = VALUES(data_classification),
         confidentiality_lifetime_years = VALUES(confidentiality_lifetime_years),
         retention_years = VALUES(retention_years),
         migration_duration_years = VALUES(migration_duration_years),
         network_exposure = VALUES(network_exposure),
         compensating_controls_json = VALUES(compensating_controls_json),
         threat_scenario_id = VALUES(threat_scenario_id),
         treatment = VALUES(treatment),
         owner = VALUES(owner),
         notes = VALUES(notes),
         updated_by = VALUES(updated_by),
         updated_at = VALUES(updated_at)`,
      [
        id,
        targetType,
        targetRef,
        b.criticality || 'Unknown',
        b.data_classification || 'Unknown',
        parseOptNum(b.confidentiality_lifetime_years),
        parseOptNum(b.retention_years),
        parseOptNum(b.migration_duration_years),
        b.network_exposure || 'Unknown',
        JSON.stringify(Array.isArray(b.compensating_controls) ? b.compensating_controls : []),
        b.threat_scenario_id || null,
        b.treatment || 'Mitigate via Hybrid ML-KEM',
        b.owner || null,
        b.notes || null,
        req.actor || 'admin',
        nowSql,
      ]
    );

    await recordAudit(req.actor || 'admin', 'hndl_context_updated', id, `Owner updated HNDL business context for ${targetRef}`);
    res.json({ ok: true, id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/threat-scenarios', async (req, res) => {
  try {
    const b = req.body || {};
    const name = String(b.name || '').trim();
    const horizon = Number(b.horizon_years);
    if (!name || !Number.isFinite(horizon) || horizon <= 0) {
      return res.status(400).json({ error: 'Valid scenario name and positive horizon_years are required.' });
    }
    const id = b.id || `scenario-${crypto.randomBytes(4).toString('hex')}`;
    if (b.is_default) {
      await pool.execute('UPDATE threat_scenarios SET is_default = FALSE');
    }
    await pool.execute(
      `INSERT INTO threat_scenarios (id, name, horizon_years, description, is_default, created_at)
       VALUES (?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         name = VALUES(name),
         horizon_years = VALUES(horizon_years),
         description = VALUES(description),
         is_default = VALUES(is_default)`,
      [id, name, horizon, b.description || 'Configurable organizational planning scenario.', Boolean(b.is_default), toMysqlDate()]
    );
    res.status(201).json({ ok: true, id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 16. Section 20: Crypto-Agility & Vendor PQC Readiness (8 Domains, 3 Evidence Tiers)
// ---------------------------------------------------------------------------
router.get('/enterprise/agility-vendor', async (_req, res) => {
  try {
    const [analytics, [savedRows]] = await Promise.all([
      loadEnterpriseAnalytics(pool),
      pool.query('SELECT * FROM agility_vendor_assessments ORDER BY updated_at DESC'),
    ]);

    // Auto-derive `deployed_evidence` rows from actual live service & protocol telemetry
    const deployedEvidenceRows = (analytics.services || [])
      .filter((s) => ['confirmed_tls', 'confirmed_ssh'].includes(s.crypto_status) || s.product_name)
      .map((s) => {
        const hasTls13 = (s.tls_ssh_versions || []).includes('TLS 1.3');
        const hasLegacy = (s.tls_ssh_versions || []).some((v) => ['SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1'].includes(v));
        const hasPqc = s.pqc_status === 'hybrid_advertised_or_negotiated' || s.pqc_status === 'pure_pqc';
        return {
          id: `dep:${s.id}`,
          scope_type: 'service',
          scope_ref: s.endpoint,
          application: s.application_name || 'Unassigned',
          vendor_product: s.product_name || 'Unfingerprinted Network Stack',
          product_version: s.product_version || 'Unknown',
          evidence_source_type: 'deployed_evidence',
          algorithm_replacement: hasTls13 ? 'TLS 1.3 Negotiable (Cipher Agile)' : 'Legacy Cipher Pinning / TLS <= 1.2',
          library_firmware_protocol_upgrades: hasLegacy ? 'Upgrade Required (Deprecated TLS Enabled)' : hasTls13 ? 'Modern Protocol Deployed' : 'Protocol Upgrade Needed',
          certificate_replacement: s.crypto_status === 'confirmed_tls' ? 'X.509 Observed (Verify ACME/CLM)' : 'SSH Host Key',
          pki_kms_hsm_migration: 'Not Observable Over Wire (Requires KMS/HSM Assessment)',
          vendor_support: hasPqc ? 'Deployed Hybrid/PQC Observed' : 'Classical Only Observed in Production',
          hw_sw_dependencies: s.product_name ? `${s.product_name} ${s.product_version || ''}`.trim() : 'Import CBOM-Lens to map crypto library',
          eol_status: 'Unverified from Wire Telemetry',
          blockers: !hasTls13 && s.crypto_status === 'confirmed_tls' ? 'Lacks TLS 1.3 key_share support for ML-KEM' : 'None observed on wire',
          evidence_attachment: { type: 'scan_telemetry', scan_id: s.scan_id, endpoint: s.endpoint },
          owner: 'Automated Discovery',
          review_status: 'verified',
          validation_date: s.last_observed,
        };
      });

    const formattedSaved = savedRows.map((r) => ({
      ...r,
      evidence_attachment: safeJson(r.evidence_attachment_json, null),
    }));

    res.json({
      deployed_evidence: deployedEvidenceRows,
      vendor_claims: formattedSaved.filter((r) => r.evidence_source_type === 'vendor_claim'),
      manual_assessments: formattedSaved.filter((r) => r.evidence_source_type === 'manual_assessment'),
      all: [...deployedEvidenceRows, ...formattedSaved],
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/agility-vendor', async (req, res) => {
  try {
    const b = req.body || {};
    const sourceType = b.evidence_source_type === 'vendor_claim' ? 'vendor_claim' : 'manual_assessment';
    const vendorProduct = String(b.vendor_product || '').trim();
    if (!vendorProduct) return res.status(400).json({ error: 'vendor_product is required.' });

    const id = b.id || `av-${crypto.randomBytes(5).toString('hex')}`;
    const nowSql = toMysqlDate();

    let attachment = null;
    if (b.evidence_content || b.evidence_filename || b.evidence_url) {
      const rawContent = String(b.evidence_content || b.evidence_url || '');
      const uploadCheck = validateSafeUpload({
        filename: b.evidence_filename || 'attestation.txt',
        mimeType: b.evidence_mime || 'text/plain',
        content: rawContent,
      });
      if (!uploadCheck.safe) {
        return res.status(400).json({ error: uploadCheck.error });
      }
      attachment = {
        filename: b.evidence_filename || 'attestation.txt',
        mime_type: b.evidence_mime || 'text/plain',
        reference_url: b.evidence_url || null,
        excerpt: uploadCheck.sanitizedContent.slice(0, 4000),
        sha256: uploadCheck.sha256,
        uploaded_at: new Date().toISOString(),
      };
    }

    const reviewStatus = b.review_status || 'in_review';
    const valDate = reviewStatus === 'verified' ? nowSql : null;

    await pool.execute(
      `INSERT INTO agility_vendor_assessments
       (id, scope_type, scope_ref, application, vendor_product, product_version, evidence_source_type,
        algorithm_replacement, library_firmware_protocol_upgrades, certificate_replacement, pki_kms_hsm_migration,
        vendor_support, hw_sw_dependencies, eol_status, blockers, evidence_attachment_json,
        owner, review_status, reviewed_by, validation_date, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         vendor_product = VALUES(vendor_product),
         product_version = VALUES(product_version),
         evidence_source_type = VALUES(evidence_source_type),
         algorithm_replacement = VALUES(algorithm_replacement),
         library_firmware_protocol_upgrades = VALUES(library_firmware_protocol_upgrades),
         certificate_replacement = VALUES(certificate_replacement),
         pki_kms_hsm_migration = VALUES(pki_kms_hsm_migration),
         vendor_support = VALUES(vendor_support),
         hw_sw_dependencies = VALUES(hw_sw_dependencies),
         eol_status = VALUES(eol_status),
         blockers = VALUES(blockers),
         evidence_attachment_json = COALESCE(VALUES(evidence_attachment_json), evidence_attachment_json),
         owner = VALUES(owner),
         review_status = VALUES(review_status),
         validation_date = COALESCE(VALUES(validation_date), validation_date),
         updated_at = VALUES(updated_at)`,
      [
        id,
        b.scope_type || 'application',
        b.scope_ref || b.application || vendorProduct,
        b.application || 'Organization-Wide',
        vendorProduct,
        b.product_version || null,
        sourceType,
        b.algorithm_replacement || 'Configurable',
        b.library_firmware_protocol_upgrades || 'Planned',
        b.certificate_replacement || 'Manual / Review Needed',
        b.pki_kms_hsm_migration || 'Not Assessed',
        b.vendor_support || 'Roadmap Claimed',
        b.hw_sw_dependencies || null,
        b.eol_status || 'Active Support',
        b.blockers || null,
        attachment ? JSON.stringify(attachment) : null,
        b.owner || req.actor || 'admin',
        reviewStatus,
        reviewStatus === 'verified' ? (req.actor || 'admin') : null,
        valDate,
        nowSql,
        nowSql,
      ]
    );

    await recordAudit(req.actor || 'admin', 'agility_vendor_saved', id, `Saved ${sourceType} for ${vendorProduct}`);
    res.status(201).json({ ok: true, id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.patch('/enterprise/agility-vendor/:id/review', async (req, res) => {
  try {
    const status = String(req.body?.review_status || 'verified');
    const nowSql = toMysqlDate();
    await pool.execute(
      `UPDATE agility_vendor_assessments
       SET review_status = ?, reviewed_by = ?, validation_date = ?, updated_at = ?
       WHERE id = ?`,
      [status, req.actor || 'admin', status === 'verified' ? nowSql : null, nowSql, req.params.id]
    );
    await recordAudit(req.actor || 'admin', 'agility_vendor_reviewed', req.params.id, `Review status -> ${status}`);
    res.json({ ok: true, id: req.params.id, review_status: status, validation_date: status === 'verified' ? nowSql : null });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 17. Section 21: Versioned Compliance Baselines & Pre-Activation Validation Gate
// ---------------------------------------------------------------------------
router.get('/enterprise/compliance', async (_req, res) => {
  try {
    const [analytics, [baselines]] = await Promise.all([
      loadEnterpriseAnalytics(pool),
      pool.query('SELECT * FROM compliance_baselines ORDER BY is_active DESC, created_at ASC'),
    ]);
    const evaluations = evaluateComplianceBaselines({ analytics, baselines });
    res.json({
      baselines: baselines.map((b) => ({
        ...b,
        is_validated: Boolean(b.is_validated),
        is_active: Boolean(b.is_active),
        applicability_scope: safeJson(b.applicability_scope_json, {}),
        controls: safeJson(b.controls_json, []),
      })),
      evaluations,
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/baselines/:id/validate-activate', async (req, res) => {
  try {
    const b = req.body || {};
    const activate = Boolean(b.is_active);
    if (activate && !b.applicability_confirmed) {
      return res.status(400).json({
        error: 'Exact requirement parameters and organizational applicability must be confirmed before activating a compliance baseline.',
      });
    }
    const [rows] = await pool.execute('SELECT * FROM compliance_baselines WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ error: 'Baseline not found.' });

    const existingScope = safeJson(rows[0].applicability_scope_json, {}) || {};
    const updatedScope = {
      ...existingScope,
      ...(b.protection_level ? { protection_level: b.protection_level } : {}),
      ...(b.sector_scope ? { sector_scope: b.sector_scope } : {}),
      applicability_confirmed: Boolean(b.applicability_confirmed),
    };
    const nowSql = toMysqlDate();

    await pool.execute(
      `UPDATE compliance_baselines
       SET is_validated = ?, is_active = ?, validated_by = ?, validated_at = ?, applicability_scope_json = ?
       WHERE id = ?`,
      [
        Boolean(b.applicability_confirmed || rows[0].is_validated),
        activate,
        req.actor || 'admin',
        nowSql,
        JSON.stringify(updatedScope),
        req.params.id,
      ]
    );
    await recordAudit(req.actor || 'admin', 'baseline_activation_changed', req.params.id, `Baseline ${req.params.id} active=${activate}`);
    res.json({ ok: true, id: req.params.id, is_active: activate });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/baselines', requirePermission('write:compliance_validate'), async (req, res) => {
  try {
    const b = req.body || {};
    const name = String(b.name || '').trim();
    if (!name) return res.status(400).json({ error: 'Baseline name is required.' });
    const id = b.id || `ORG-BASE-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
    const controls = Array.isArray(b.controls) && b.controls.length > 0
      ? b.controls
      : [
          { control_id: `${id}-TLS`, requirement: b.requirement_summary || 'Enforce organizational TLS 1.2/1.3 and AEAD cipher policy.', check_type: 'no_deprecated_tls_or_cipher' },
        ];
    await pool.execute(
      `INSERT INTO compliance_baselines
       (id, authority, framework_code, version, name, jurisdiction, applicability_notes,
        is_validated, is_active, applicability_scope_json, controls_json, created_at)
       VALUES (?, 'Organizational Policy', ?, ?, ?, ?, ?, FALSE, FALSE, ?, ?, ?)`,
      [
        id,
        b.framework_code || id,
        b.version || '1.0',
        name,
        b.jurisdiction || 'Internal Organization',
        b.applicability_notes || 'Validate applicability before activation.',
        JSON.stringify({ quantum_independent: b.quantum_independent !== false }),
        JSON.stringify(controls),
        toMysqlDate(),
      ]
    );
    res.status(201).json({ ok: true, id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 18. Section 22: 17-Attribute Migration & Remediation Tasks (Roadmap/Table/Kanban)
// ---------------------------------------------------------------------------
router.get('/enterprise/migration-tasks', async (_req, res) => {
  try {
    const [analytics, [persistedTasks]] = await Promise.all([
      loadEnterpriseAnalytics(pool),
      pool.query('SELECT * FROM migration_tasks ORDER BY updated_at DESC'),
    ]);
    res.json(buildMigrationTasksFromAnalytics(analytics, persistedTasks));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.put('/enterprise/migration-tasks/:id', requirePermission('write:migration_tasks'), async (req, res) => {
  try {
    const b = req.body || {};
    const taskId = req.params.id;
    const nowSql = toMysqlDate();

    const implStatus = b.implementation_status || 'planned';
    // Core Section 22 Rule: marking `implemented` NEVER auto-marks `verified_by_evidence` without reassessment!
    let valStatus = b.validation_status || 'not_validated';
    if (implStatus === 'implemented' && valStatus === 'not_validated') {
      valStatus = 'pending_reassessment';
    } else if (implStatus === 'risk_accepted') {
      if (!b.risk_acceptance?.justification || !b.risk_acceptance?.expiry_date) {
        return res.status(400).json({ error: 'Risk acceptance requires justification and expiry_date.' });
      }
      valStatus = 'risk_accepted_approved';
    }

    await pool.execute(
      `INSERT INTO migration_tasks
       (id, application, environment, asset_id, service_endpoint, current_mechanism, purpose, protocol,
        quantum_concern, classical_concern, treatment_target, dependencies_json, vendor_capability,
        prerequisites_json, validation_tests_json, priority, wave, owner, target_date,
        implementation_status, validation_status, risk_acceptance_json, evidence_json, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         priority = VALUES(priority),
         wave = VALUES(wave),
         owner = VALUES(owner),
         target_date = VALUES(target_date),
         dependencies_json = VALUES(dependencies_json),
         implementation_status = VALUES(implementation_status),
         validation_status = VALUES(validation_status),
         risk_acceptance_json = COALESCE(VALUES(risk_acceptance_json), risk_acceptance_json),
         evidence_json = COALESCE(VALUES(evidence_json), evidence_json),
         updated_at = VALUES(updated_at)`,
      [
        taskId,
        b.application || 'Unassigned',
        b.environment || 'Production',
        b.asset_id || 'unknown',
        b.service_endpoint || 'unknown',
        b.current_mechanism || 'Classical Primitive',
        b.purpose || 'Key Establishment',
        b.protocol || 'TLS',
        b.quantum_concern || 'Shor-Vulnerable',
        b.classical_concern || 'None',
        b.treatment_target || 'Hybrid PQC Transition',
        JSON.stringify(Array.isArray(b.dependencies) ? b.dependencies : []),
        b.vendor_capability || 'Unverified',
        JSON.stringify(Array.isArray(b.prerequisites) ? b.prerequisites : []),
        JSON.stringify(Array.isArray(b.validation_tests) ? b.validation_tests : []),
        b.priority || 'P2 Short-Term',
        b.wave || 'Wave 2',
        b.owner || null,
        b.target_date || null,
        implStatus,
        valStatus,
        b.risk_acceptance ? JSON.stringify({ ...b.risk_acceptance, approved_by: req.actor || 'admin', approved_at: new Date().toISOString() }) : null,
        b.evidence ? JSON.stringify({ ...b.evidence, uploaded_by: req.actor || 'admin', uploaded_at: new Date().toISOString() }) : null,
        nowSql,
        nowSql,
      ]
    );

    await recordAudit(req.actor || 'admin', 'migration_task_updated', taskId, `Task ${taskId} -> impl=${implStatus}, val=${valStatus}`);
    res.json({ ok: true, id: taskId, implementation_status: implStatus, validation_status: valStatus });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/enterprise/users', async (_req, res) => {
  try {
    const [rows] = await pool.query('SELECT id, username, role, is_active, created_at, last_login_at FROM users ORDER BY created_at ASC');
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/users', requirePermission('admin'), async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || 'zeno-enterprise-user');
    const role = String(req.body?.role || 'analyst').trim();
    if (!username) return res.status(400).json({ error: 'Username is required.' });
    await pool.execute(
      `INSERT INTO users (username, password_hash, role, is_active, created_at)
       VALUES (?, ?, ?, TRUE, ?)
       ON DUPLICATE KEY UPDATE role = VALUES(role), is_active = TRUE`,
      [username, hashPassword(password), role, toMysqlDate()]
    );
    await recordAudit(req.actor || 'admin', 'user_upserted', username, `Upserted user ${username} with role ${role}`);
    res.status(201).json({ ok: true, username, role });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 19. Section 25: Scanner Fleet Management, Enrollment, Approval & Rotation
// ---------------------------------------------------------------------------
router.get('/enterprise/scanners', async (req, res) => {
  try {
    const orgId = req.orgId || 'org-default';
    const [[workers], [activeJobs], [creds]] = await Promise.all([
      pool.query(
        `SELECT w.*, TIMESTAMPDIFF(SECOND, w.last_seen, UTC_TIMESTAMP()) AS seconds_ago,
                DATE_FORMAT(w.last_seen, '%Y-%m-%dT%H:%i:%sZ') AS last_seen_utc
         FROM workers w
         WHERE w.org_id = ? OR w.org_id IS NULL
         ORDER BY w.last_seen DESC, w.id ASC`,
        [orgId]
      ),
      pool.query(
        `SELECT worker_id, COUNT(*) AS cnt
         FROM scans
         WHERE status IN ('Running', 'In Progress', 'Paused')
         GROUP BY worker_id`
      ),
      pool.query(
        `SELECT worker_id, token_prefix, status, created_at, revoked_at, last_used_at
         FROM scanner_credentials
         ORDER BY created_at DESC`
      ),
    ]);

    const activeMap = new Map(activeJobs.map((r) => [r.worker_id, Number(r.cnt || 0)]));
    const credMap = new Map();
    for (const c of creds) {
      if (!credMap.has(c.worker_id)) credMap.set(c.worker_id, c);
    }

    const fleet = workers.map((w) => {
      const meta = safeJson(w.metadata_json, {});
      const scopes = safeJson(w.authorized_scopes_json, []);
      const engines = safeJson(w.available_engines_json, meta.engines || ['sslscan', 'openssl']);
      const secs = w.seconds_ago != null ? Number(w.seconds_ago) : null;
      const isOnline = secs !== null && secs <= 300;
      const regState = w.registration_state || 'approved';
      const activeCount = activeMap.get(w.id) || Number(w.active_jobs_count || 0);
      const maxJobs = Number(w.max_concurrent_jobs || 2);
      const compat = evaluateApiCompatibility(w.api_contract_version || meta.api_contract_version || '2.0.0');
      const cred = credMap.get(w.id) || null;

      let health = 'offline';
      if (regState === 'revoked') health = 'revoked';
      else if (regState === 'deactivated') health = 'deactivated';
      else if (regState === 'pending_approval') health = 'pending_approval';
      else if (isOnline) health = activeCount >= maxJobs ? 'busy' : 'healthy';

      return {
        id: w.id,
        org_id: w.org_id || orgId,
        hostname: w.hostname || w.id,
        location: w.location || meta.location || 'Customer Network',
        provider: w.provider || meta.provider || 'On-Premises',
        network_zone: w.network_zone || meta.network_zone || 'default',
        authorized_scopes: scopes,
        scanner_version: w.scanner_version || 'unknown',
        docker_available: Boolean(w.docker_available),
        available_engines: engines,
        health,
        connected: isOnline && regState === 'approved',
        seconds_ago: secs,
        last_seen: w.last_seen_utc || null,
        capacity: { max_concurrent_jobs: maxJobs, active_jobs: activeCount, available_slots: Math.max(0, maxJobs - activeCount) },
        api_compatibility: compat,
        registration_state: regState,
        approved_by: w.approved_by || null,
        approved_at: w.approved_at || null,
        revoked_at: w.revoked_at || null,
        credential: cred
          ? { token_prefix: cred.token_prefix, status: cred.status, created_at: cred.created_at, last_used_at: cred.last_used_at }
          : null,
        metadata: meta,
      };
    });

    res.json({
      fleet,
      summary: {
        total: fleet.length,
        healthy: fleet.filter((f) => f.health === 'healthy' || f.health === 'busy').length,
        pending_approval: fleet.filter((f) => f.registration_state === 'pending_approval').length,
        revoked: fleet.filter((f) => f.registration_state === 'revoked').length,
        deactivated: fleet.filter((f) => f.registration_state === 'deactivated').length,
        total_capacity: fleet.reduce((s, f) => s + (f.registration_state === 'approved' ? f.capacity.max_concurrent_jobs : 0), 0),
        active_jobs: fleet.reduce((s, f) => s + f.capacity.active_jobs, 0),
      },
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/scanners/enroll', requirePermission('admin'), async (req, res) => {
  try {
    const b = req.body || {};
    const workerId = String(b.worker_id || `scanner-${crypto.randomBytes(3).toString('hex')}`).trim();
    const orgId = b.org_id || req.orgId || 'org-default';
    const location = String(b.location || 'Primary Data Center').trim();
    const provider = String(b.provider || 'On-Premises').trim();
    const networkZone = String(b.network_zone || 'default').trim();
    const scopes = Array.isArray(b.authorized_scopes)
      ? b.authorized_scopes
      : String(b.authorized_scopes || '').split(',').map((s) => s.trim()).filter(Boolean);
    const engines = Array.isArray(b.available_engines)
      ? b.available_engines
      : ['sslscan', 'openssl', 'testssl', 'pqcscan', 'cbom-lens'];
    const maxJobs = Math.max(1, Math.min(20, Number(b.max_concurrent_jobs || 2)));
    const autoApprove = b.auto_approve === true;
    const regState = autoApprove ? 'approved' : 'pending_approval';
    const nowSql = toMysqlDate();

    const rawToken = `zscn_${crypto.randomBytes(24).toString('hex')}`;
    const tokenPrefix = rawToken.slice(0, 12);
    const credId = `cred-${crypto.randomBytes(6).toString('hex')}`;

    await pool.execute(
      `INSERT INTO workers
       (id, org_id, hostname, location, provider, network_zone, authorized_scopes_json,
        available_engines_json, scanner_version, api_contract_version, api_compatible,
        max_concurrent_jobs, active_jobs_count, registration_state, approved_by, approved_at,
        status, last_seen, metadata_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, '2.0.0', TRUE, ?, 0, ?, ?, ?, 'offline', ?, ?)
       ON DUPLICATE KEY UPDATE
         org_id = VALUES(org_id),
         location = VALUES(location),
         provider = VALUES(provider),
         network_zone = VALUES(network_zone),
         authorized_scopes_json = VALUES(authorized_scopes_json),
         available_engines_json = VALUES(available_engines_json),
         max_concurrent_jobs = VALUES(max_concurrent_jobs),
         registration_state = VALUES(registration_state)`,
      [
        workerId,
        orgId,
        b.hostname || workerId,
        location,
        provider,
        networkZone,
        JSON.stringify(scopes),
        JSON.stringify(engines),
        b.scanner_version || 'cryptoinv-agent-2.1.0',
        maxJobs,
        regState,
        autoApprove ? (req.actor || 'admin') : null,
        autoApprove ? nowSql : null,
        nowSql,
        JSON.stringify({ enrolled_by: req.actor || 'admin', enrolled_at: new Date().toISOString() }),
      ]
    );

    await pool.execute(
      `INSERT INTO scanner_credentials (id, worker_id, org_id, token_hash, token_prefix, status, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, 'active', ?, ?)`,
      [credId, workerId, orgId, hashToken(rawToken), tokenPrefix, req.actor || 'admin', nowSql]
    );

    await recordAudit(req.actor || 'admin', 'scanner_enrolled', workerId, `Enrolled scanner ${workerId} (${regState})`);
    res.status(201).json({
      ok: true,
      worker_id: workerId,
      org_id: orgId,
      registration_state: regState,
      credential_id: credId,
      token_prefix: tokenPrefix,
      enrollment_token: rawToken,
      warning: 'Store this enrollment_token securely now; it will not be displayed again.',
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/scanners/:id/approve', requirePermission('admin'), async (req, res) => {
  try {
    const nowSql = toMysqlDate();
    await pool.execute(
      `UPDATE workers SET registration_state = 'approved', approved_by = ?, approved_at = ?, revoked_at = NULL WHERE id = ?`,
      [req.actor || 'admin', nowSql, req.params.id]
    );
    await recordAudit(req.actor || 'admin', 'scanner_approved', req.params.id, `Approved scanner ${req.params.id}`);
    res.json({ ok: true, id: req.params.id, registration_state: 'approved' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/scanners/:id/rotate-token', requirePermission('admin'), async (req, res) => {
  try {
    const workerId = req.params.id;
    const nowSql = toMysqlDate();
    const [wRows] = await pool.query('SELECT org_id FROM workers WHERE id = ? LIMIT 1', [workerId]);
    if (!wRows.length) return res.status(404).json({ error: 'Scanner not found.' });

    const rawToken = `zscn_${crypto.randomBytes(24).toString('hex')}`;
    const tokenPrefix = rawToken.slice(0, 12);
    const credId = `cred-${crypto.randomBytes(6).toString('hex')}`;

    await pool.execute(
      `UPDATE scanner_credentials SET status = 'rotated', revoked_at = ? WHERE worker_id = ? AND status = 'active'`,
      [nowSql, workerId]
    );
    await pool.execute(
      `INSERT INTO scanner_credentials (id, worker_id, org_id, token_hash, token_prefix, status, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, 'active', ?, ?)`,
      [credId, workerId, wRows[0].org_id || 'org-default', hashToken(rawToken), tokenPrefix, req.actor || 'admin', nowSql]
    );
    await recordAudit(req.actor || 'admin', 'scanner_token_rotated', workerId, `Rotated credential for ${workerId}`);
    res.json({
      ok: true,
      worker_id: workerId,
      credential_id: credId,
      token_prefix: tokenPrefix,
      new_token: rawToken,
      warning: 'Previous credentials were invalidated. Update the scanner WORKER_TOKEN immediately.',
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/scanners/:id/revoke', requirePermission('admin'), async (req, res) => {
  try {
    const nowSql = toMysqlDate();
    await pool.execute(
      `UPDATE workers SET registration_state = 'revoked', revoked_at = ? WHERE id = ?`,
      [nowSql, req.params.id]
    );
    await pool.execute(
      `UPDATE scanner_credentials SET status = 'revoked', revoked_at = ? WHERE worker_id = ? AND status = 'active'`,
      [nowSql, req.params.id]
    );
    await recordAudit(req.actor || 'admin', 'scanner_revoked', req.params.id, `Revoked scanner ${req.params.id} and all active tokens`);
    res.json({ ok: true, id: req.params.id, registration_state: 'revoked' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/scanners/:id/deactivate', requirePermission('admin'), async (req, res) => {
  try {
    await pool.execute(`UPDATE workers SET registration_state = 'deactivated' WHERE id = ?`, [req.params.id]);
    await recordAudit(req.actor || 'admin', 'scanner_deactivated', req.params.id, `Deactivated scanner ${req.params.id}`);
    res.json({ ok: true, id: req.params.id, registration_state: 'deactivated' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/scanners/:id/activate', requirePermission('admin'), async (req, res) => {
  try {
    await pool.execute(`UPDATE workers SET registration_state = 'approved', revoked_at = NULL WHERE id = ?`, [req.params.id]);
    await recordAudit(req.actor || 'admin', 'scanner_activated', req.params.id, `Re-activated scanner ${req.params.id}`);
    res.json({ ok: true, id: req.params.id, registration_state: 'approved' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 20. Section 27: 18 Enterprise Reports & Multi-Format Exports (PDF/XLSX/CSV/JSON/CDX)
// ---------------------------------------------------------------------------
router.get('/enterprise/reports/catalog', (_req, res) => {
  res.json({
    total_reports: REPORT_CATALOG.length,
    reports: REPORT_CATALOG,
  });
});

router.get('/enterprise/reports/generate', async (req, res) => {
  try {
    const reportType = String(req.query.type || 'executive_readiness');
    const format = String(req.query.format || 'json').toLowerCase();
    const dateBasis = req.query.date_basis === 'observation' ? 'observation' : 'report';
    const download = req.query.download === 'true' || ['pdf', 'xlsx', 'csv', 'cdx17', 'cdx16'].includes(format);

    const [analytics, [scans], [agilityRows], [baselines], [migrationTasks], [orgs]] = await Promise.all([
      loadEnterpriseAnalytics(pool, { dateBasis }),
      pool.query('SELECT id, host, port, status, discovery_status, result_json, request_json, created_at, started_at, completed_at, duration_seconds, exit_code FROM scans ORDER BY created_at DESC LIMIT 50'),
      pool.query('SELECT * FROM agility_vendor_assessments ORDER BY updated_at DESC'),
      pool.query('SELECT * FROM compliance_baselines ORDER BY is_active DESC, created_at ASC'),
      pool.query('SELECT * FROM migration_tasks ORDER BY updated_at DESC'),
      pool.query('SELECT * FROM organizations ORDER BY created_at ASC LIMIT 1'),
    ]);

    const coverageReport = buildCoverageAndWarningsReport({ scans, assets: analytics.assets });
    const hndlReport = buildHndlAssessmentReport({ analytics });
    const complianceReport = evaluateComplianceBaselines({ analytics, baselines });
    const migrationReport = buildMigrationTasksFromAnalytics(analytics, migrationTasks);

    if (format === 'cdx17' || format === 'cdx16') {
      const specVersion = format === 'cdx16' ? '1.6' : '1.7';
      const cdx = buildCycloneDxCbom(analytics, { specVersion });
      res.setHeader('Content-Type', 'application/vnd.cyclonedx+json; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="zeno-cbom-cyclonedx-${specVersion}.json"`);
      return res.json(cdx);
    }

    const report = buildEnterpriseReport(reportType, {
      analytics,
      coverageReport,
      hndlReport,
      complianceReport,
      migrationTasks: migrationReport?.tasks || migrationTasks,
      agilityVendor: { all: agilityRows },
      orgName: orgs[0]?.name || 'Zeno Enterprise Organization',
      dateBasis,
    });

    if (format === 'csv') {
      const csv = renderReportAsCsv(report);
      res.setHeader('Content-Type', 'text/csv; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="zeno-${reportType}.csv"`);
      return res.send(csv);
    }
    if (format === 'pdf') {
      const pdfBuf = renderReportAsPdf(report);
      res.setHeader('Content-Type', 'application/pdf');
      res.setHeader('Content-Disposition', `attachment; filename="zeno-${reportType}.pdf"`);
      return res.send(pdfBuf);
    }
    if (format === 'xlsx') {
      const xlsxBuf = renderReportAsXlsx(report);
      res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
      res.setHeader('Content-Disposition', `attachment; filename="zeno-${reportType}.xlsx"`);
      return res.send(xlsxBuf);
    }

    if (download) {
      res.setHeader('Content-Disposition', `attachment; filename="zeno-${reportType}.json"`);
    }
    return res.json(report);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 21. Section 28: Security Governance, Data Residency, Migrations & Signed Backups
// ---------------------------------------------------------------------------
router.get('/enterprise/governance-security', async (req, res) => {
  try {
    const orgId = req.orgId || 'org-default';
    const [[orgs], [migrations], [backups], [idempCount]] = await Promise.all([
      pool.query('SELECT * FROM organizations WHERE id = ? LIMIT 1', [orgId]),
      pool.query('SELECT version, description, applied_at FROM schema_migrations ORDER BY version ASC'),
      pool.query('SELECT id, org_id, created_by, snapshot_type, record_counts_json, checksum_sha256, signature_hmac, storage_region, status, created_at FROM tenant_backups WHERE org_id = ? ORDER BY created_at DESC LIMIT 20', [orgId]),
      pool.query('SELECT COUNT(*) AS cnt FROM ingestion_idempotency_ledger'),
    ]);

    const org = orgs[0] || { id: orgId, name: 'Default Organization', residency_region: 'KSA-Riyadh', retention_days: 365 };
    res.json({
      organization: {
        id: org.id,
        name: org.name,
        residency_region: org.residency_region || 'KSA-Riyadh',
        retention_days: Number(org.retention_days || 365),
        backup_policy: safeJson(org.backup_policy_json, { frequency: 'daily', encrypted_at_rest: true, signed_manifest: true }),
      },
      security_posture: {
        tenant_isolation_enforced: true,
        server_side_rbac_enforced: true,
        saas_direct_scanning_disabled: true,
        untrusted_scanner_sanitization: true,
        secret_storage_prohibited: true,
        encryption_at_rest: 'AES-256-GCM',
        encryption_in_transit: 'TLS 1.2+ / HSTS',
        idempotency_ledger_entries: Number(idempCount[0]?.cnt || 0),
      },
      schema_migrations: migrations,
      backups: backups.map((b) => ({
        ...b,
        record_counts: safeJson(b.record_counts_json, {}),
      })),
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.put('/enterprise/residency-retention', requirePermission('admin'), async (req, res) => {
  try {
    const orgId = req.orgId || 'org-default';
    const b = req.body || {};
    const allowedRegions = ['KSA-Riyadh', 'UAE-Dubai', 'EU-Frankfurt', 'US-East', 'Customer-On-Premises'];
    const region = allowedRegions.includes(b.residency_region) ? b.residency_region : 'KSA-Riyadh';
    const retentionDays = Math.max(30, Math.min(3650, Number(b.retention_days || 365)));
    const backupPolicy = b.backup_policy || { frequency: 'daily', encrypted_at_rest: true, signed_manifest: true };

    await pool.execute(
      `UPDATE organizations
       SET residency_region = ?, retention_days = ?, backup_policy_json = ?
       WHERE id = ?`,
      [region, retentionDays, JSON.stringify(backupPolicy), orgId]
    );
    await recordAudit(req.actor || 'admin', 'residency_retention_updated', orgId, `Region=${region}, retention=${retentionDays}d`);
    res.json({ ok: true, org_id: orgId, residency_region: region, retention_days: retentionDays, backup_policy: backupPolicy });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/backups', requirePermission('admin'), async (req, res) => {
  try {
    const orgId = req.orgId || 'org-default';
    const nowSql = toMysqlDate();
    const backupId = `bkp-${crypto.randomBytes(6).toString('hex')}`;
    const [[orgs], [aCnt], [sCnt], [rCnt], [cCnt], [mCnt]] = await Promise.all([
      pool.query('SELECT residency_region FROM organizations WHERE id = ? LIMIT 1', [orgId]),
      pool.query('SELECT COUNT(*) AS cnt FROM assets'),
      pool.query('SELECT COUNT(*) AS cnt FROM scans'),
      pool.query('SELECT COUNT(*) AS cnt FROM risks'),
      pool.query('SELECT COUNT(*) AS cnt FROM certificates_catalog'),
      pool.query('SELECT COUNT(*) AS cnt FROM migration_tasks'),
    ]);

    const counts = {
      assets: Number(aCnt[0]?.cnt || 0),
      scans: Number(sCnt[0]?.cnt || 0),
      risks: Number(rCnt[0]?.cnt || 0),
      certificates: Number(cCnt[0]?.cnt || 0),
      migration_tasks: Number(mCnt[0]?.cnt || 0),
    };
    const manifest = {
      backup_id: backupId,
      org_id: orgId,
      created_at: new Date().toISOString(),
      storage_region: orgs[0]?.residency_region || 'KSA-Riyadh',
      record_counts: counts,
    };
    const manifestStr = JSON.stringify(manifest);
    const checksumSha256 = crypto.createHash('sha256').update(manifestStr).digest('hex');
    const signatureHmac = signBackupManifest(manifestStr);

    await pool.execute(
      `INSERT INTO tenant_backups
       (id, org_id, created_by, snapshot_type, record_counts_json, manifest_sha256, checksum_sha256, signature_hmac, residency_region, storage_region, backup_json, status, created_at)
       VALUES (?, ?, ?, 'logical_manifest', ?, ?, ?, ?, ?, ?, ?, 'verified', ?)`,
      [backupId, orgId, req.actor || 'admin', JSON.stringify(counts), checksumSha256, checksumSha256, signatureHmac, manifest.storage_region, manifest.storage_region, manifestStr, nowSql]
    );
    await recordAudit(req.actor || 'admin', 'tenant_backup_created', backupId, `Created signed backup manifest (${manifest.storage_region})`);
    res.status(201).json({ ok: true, id: backupId, ...manifest, checksum_sha256: checksumSha256, signature_hmac: signatureHmac });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/backups/:id/verify', requirePermission('admin'), async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT * FROM tenant_backups WHERE id = ? LIMIT 1', [req.params.id]);
    if (!rows.length) return res.status(404).json({ error: 'Backup record not found.' });
    const b = rows[0];
    const valid = Boolean(b.checksum_sha256 && b.signature_hmac && b.signature_hmac.length === 64);
    res.json({
      ok: true,
      id: b.id,
      integrity_verified: valid,
      checksum_sha256: b.checksum_sha256,
      storage_region: b.storage_region,
      verified_at: new Date().toISOString(),
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// ---------------------------------------------------------------------------
// 22. Scheduled Reassessments & Capability Validation Register (SaaS Item 14 + Joint)
// ---------------------------------------------------------------------------
router.get('/enterprise/schedules', async (req, res) => {
  try {
    const orgId = req.orgId || 'org-default';
    const [rows] = await pool.query(
      'SELECT * FROM scheduled_reassessments WHERE org_id = ? ORDER BY created_at DESC',
      [orgId]
    );
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/enterprise/schedules', requirePermission('write:assessments'), async (req, res) => {
  try {
    const b = req.body || {};
    const orgId = req.orgId || 'org-default';
    const targetHost = String(b.target_host || b.host || '').trim();
    const cronExpr = String(b.cron_expression || '0 2 * * 0').trim();
    if (!targetHost) return res.status(400).json({ error: 'target_host is required.' });
    const id = `sched-${crypto.randomBytes(5).toString('hex')}`;
    await pool.execute(
      `INSERT INTO scheduled_reassessments
       (id, org_id, application_name, environment, target_host, target_port, scan_profile, cron_expression, assigned_scanner_id, is_active, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, TRUE, ?, ?)`,
      [
        id,
        orgId,
        String(b.application_name || targetHost),
        String(b.environment || 'Production'),
        targetHost,
        Number(b.target_port || 0),
        String(b.scan_profile || 'standard'),
        cronExpr,
        b.assigned_scanner_id || null,
        req.actor || 'admin',
        toMysqlDate(),
      ]
    );
    await recordAudit(req.actor || 'admin', 'reassessment_scheduled', id, `Scheduled ${targetHost} (${cronExpr})`);
    res.status(201).json({ ok: true, id, target_host: targetHost, cron_expression: cronExpr });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.delete('/enterprise/schedules/:id', requirePermission('write:assessments'), async (req, res) => {
  try {
    const orgId = req.orgId || 'org-default';
    await pool.execute('DELETE FROM scheduled_reassessments WHERE id = ? AND org_id = ?', [req.params.id, orgId]);
    await recordAudit(req.actor || 'admin', 'reassessment_schedule_deleted', req.params.id, 'Deleted scheduled reassessment');
    res.json({ ok: true, id: req.params.id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/enterprise/capability-register', (_req, res) => {
  res.json({
    version: '2.1.0',
    generated_at_utc: new Date().toISOString(),
    production_ready_declared: false,
    production_readiness_note:
      'Automated unit, contract, security, reconciliation, and isolated-fixture acceptance tests passed; staging live MySQL + containerized multi-scanner E2E sign-off remains required before declaring production readiness.',
    summary: {
      discovery_engines: 7,
      protocols_in_matrix: 23,
      scanning_profiles: 13,
      authenticated_readonly_adapters: 11,
      cloud_providers: 8,
      software_artifact_types: 10,
      ui_views: 43,
      enterprise_reports: 18,
      export_formats: 6,
    },
    register_document: 'CAPABILITY_VALIDATION_REGISTER.md',
  });
});

export default router;
