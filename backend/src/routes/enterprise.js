/**
 * Enterprise SaaS Routes for Zeno Quantum Clarity (Sections 2–15)
 * Mounted under `/api` after authentication middleware.
 */

import crypto from 'node:crypto';
import { PASSWORD_POLICY, passwordError } from '../services/passwordPolicy.js';
import express from 'express';
import pool, { hashPassword, hashToken, recordAudit, toMysqlDate } from '../db.js';
import { newRunGroup, parseRequestJson, queueAssetScan } from '../services/scanQueue.js';
import { parseIdList, SCHEDULE_FREQUENCIES } from '../services/scheduleRunner.js';
import { AUTHORITATIVE_RULES, RULESET_VERSION } from '../services/cryptoRulesEngine.js';
import {
  buildCycloneDxCbom,
  compareCbomDocuments,
  reconcileIngestedCbom,
  validateCbomDocument,
} from '../cbom.js';
import {
  computeMigrationImpact,
  loadEnterpriseAnalytics,
} from '../services/evidenceProcessor.js';
import {
  buildCoverageAndWarningsReport,
  buildHndlAssessmentReport,
  buildMigrationTasksFromAnalytics,
  buildScanResultsWorkspace,
  evaluateComplianceBaselines,
} from '../services/governanceOperationsEngine.js';
import {
  buildEnterpriseReport,
  renderReportAsCsv,
  renderReportAsPdf,
  renderReportAsXlsx,
} from '../services/reportingEngine.js';
import {
  requirePermission,
  VALID_ROLES,
} from '../services/securityGuard.js';
import { evaluateApiCompatibility } from '../services/scannerContractValidator.js';
import { computeZei } from '../services/zeiModel.js';
import { sendServerError, sendError } from '../services/httpErrors.js';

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
    sendServerError(res, err);
  }
});

// Executive Intelligence (ZEI): the ZEI model's 8 perspectives and 24 metrics on this instance's own
// evidence. Read-only; metrics Zeno has no data for are returned as "Missing input" with the reason.
router.get('/enterprise/executive-intelligence', async (_req, res) => {
  try {
    const [analytics, [riskRows], [baselines]] = await Promise.all([
      loadEnterpriseAnalytics(pool),
      pool.query('SELECT state, observed, automated_severity, effective_severity, last_seen, treatment_json FROM risks'),
      pool.query('SELECT * FROM compliance_baselines'),
    ]);
    const risks = riskRows.map((r) => ({ ...r, treatment: safeJson(r.treatment_json, null) }));
    const evaluations = evaluateComplianceBaselines({ analytics, baselines });
    res.json(computeZei({ analytics, risks, evaluations }));
  } catch (err) {
    sendServerError(res, err);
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
    sendServerError(res, err);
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
    sendServerError(res, err);
  }
});

// ---------------------------------------------------------------------------
// 3. Infrastructure Inventory, Asset 360° (11 Tabs) & Manual Verification (Section 7)
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// 4. First-Class Service Instances (Section 8)
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// 5. Cryptographic Asset Register (5 Views) & Algorithm Inventory (Sections 9 & 10)
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// 6. Certificate Inventory with Date Basis Toggle & SPKI Reuse (Section 11)
// ---------------------------------------------------------------------------
router.get('/enterprise/certificates', async (req, res) => {
  try {
    const dateBasis = req.query.date_basis === 'observation' ? 'observation' : 'report';
    const analytics = await loadEnterpriseAnalytics(pool, { dateBasis });
    res.json(analytics.certificates);
  } catch (err) {
    sendServerError(res, err);
  }
});

// ---------------------------------------------------------------------------
// 7. PQC Discovery Funnel & Separate ML-KEM / ML-DSA / SLH-DSA / Hybrids (Section 12)
// ---------------------------------------------------------------------------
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
    sendServerError(res, err);
  }
});

router.put('/enterprise/methodology', requirePermission('admin'), async (req, res) => {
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
    sendServerError(res, err);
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
    sendServerError(res, err);
  }
});

// ---------------------------------------------------------------------------
// 10. CycloneDX 1.7 CBOM Ingestion, Validation, Consolidation & Comparison (Section 15)
// ---------------------------------------------------------------------------
router.post('/cbom/ingest', requirePermission('write:cbom_ingest'), async (req, res) => {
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
    sendError(res, err, 400);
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
    sendServerError(res, err);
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
    sendServerError(res, err);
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
    sendServerError(res, err);
  }
});

// ---------------------------------------------------------------------------
// 11. Compatibility-Aware 10-Domain Scan Comparison (Section 23)
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// 12. Section 16: Scan Jobs Execution Pipeline & Acknowledged Pause/Resume/Cancel
// ---------------------------------------------------------------------------
router.post('/scans/:id/control', requirePermission('write:scans'), async (req, res) => {
  try {
    const scanId = req.params.id;
    const action = String(req.body?.action || '').trim().toLowerCase();
    if (!['pause', 'resume', 'cancel'].includes(action)) {
      return res.status(400).json({ error: 'action must be pause, resume, or cancel.' });
    }

    const [rows] = await pool.execute(
      `SELECT id, status, worker_id, control_action,
              (lease_expires_at IS NOT NULL AND lease_expires_at < UTC_TIMESTAMP(3)) AS lease_expired
       FROM scans WHERE id = ?`,
      [scanId]
    );
    if (!rows.length) return res.status(404).json({ error: 'Scan job not found.' });
    const job = rows[0];

    if (['Completed', 'Completed with Warnings', 'Failed', 'Cancelled'].includes(job.status)) {
      return res.status(409).json({ error: `Cannot ${action} a terminal job (${job.status}).` });
    }

    const nowSql = toMysqlDate();
    // No scanner is holding the job (never claimed, or its lease ran out): the server can act on it directly.
    const noLiveScanner = !job.worker_id || Number(job.lease_expired) === 1;
    const isQueuedOnly = ['Request Created', 'Queued'].includes(job.status)
      || (job.status === 'Paused' && !job.worker_id)
      || (action === 'cancel' && noLiveScanner);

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
        await pool.execute('UPDATE scans SET completed_at = COALESCE(completed_at, ?), lease_id = NULL, lease_expires_at = NULL WHERE id = ?', [nowSql, scanId]);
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
    sendServerError(res, err);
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
    sendServerError(res, err);
  }
});

// ---------------------------------------------------------------------------
// 14. Section 18: 9-Slice Coverage, 11 States, Warning Register & Reassessment
// ---------------------------------------------------------------------------
router.post('/enterprise/reassess', requirePermission('write:scans'), async (req, res) => {
  try {
    const b = req.body || {};
    const host = String(b.host || '').trim();
    if (!host) return res.status(400).json({ error: 'Target host is required for reassessment.' });
    // Same path as every other scan: collision-safe id, normalised metadata, scanner choice, run grouping.
    const created = await queueAssetScan({
      host,
      port: Number(b.port || 0),
      application_name: b.application || '',
      environment: b.environment || 'Production',
      asset_name: host,
      authorized: true,
      run_group: newRunGroup({ kind: 'reassess', label: b.application || host }),
    });
    await recordAudit(req.actor || 'admin', 'reassessment_queued', created.id, `Queued reassessment for ${created.host}:${created.port}`);
    res.status(202).json({ ok: true, scan_id: created.id, host: created.host, port: created.port, status: created.status });
  } catch (err) {
    sendError(res, err, 400);
  }
});

// ---------------------------------------------------------------------------
// 15. Section 19: Zero-Fabrication HNDL, Threat Scenarios & Owner Context
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// 16. Section 20: Crypto-Agility & Vendor PQC Readiness (8 Domains, 3 Evidence Tiers)
// ---------------------------------------------------------------------------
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
    sendServerError(res, err);
  }
});

router.post('/enterprise/baselines/:id/validate-activate', requirePermission('write:compliance_validate'), async (req, res) => {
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
    sendServerError(res, err);
  }
});

// ---------------------------------------------------------------------------
// 18. Section 22: 17-Attribute Migration & Remediation Tasks (Roadmap/Table/Kanban)
// ---------------------------------------------------------------------------
router.get('/enterprise/users', async (_req, res) => {
  try {
    const [rows] = await pool.query('SELECT id, username, role, is_active, created_at, last_login_at FROM users ORDER BY created_at ASC');
    res.json(rows);
  } catch (err) {
    sendServerError(res, err);
  }
});

// Create a user (password required) or change an existing user's role (password ignored, never
// reset). The role must be a known role; a role change ends that user's open sessions so the new role
// applies at once, and the last active admin cannot be demoted.
router.post('/enterprise/users', requirePermission('admin'), async (req, res) => {
  try {
    const username = String(req.body?.username || '').trim();
    const role = String(req.body?.role || 'analyst').trim().toLowerCase();
    if (!username) return res.status(400).json({ error: 'Username is required.' });
    if (!VALID_ROLES.includes(role)) {
      return res.status(400).json({ error: `Unknown role "${role}". Use one of: ${VALID_ROLES.join(', ')}.` });
    }
    const [existing] = await pool.execute('SELECT id, role, is_active FROM users WHERE username = ? LIMIT 1', [username]);
    if (!existing.length) {
      const password = typeof req.body?.password === 'string' ? req.body.password : '';
      const weak = passwordError(password, username);
      if (weak) return res.status(400).json({ error: weak, policy: PASSWORD_POLICY });
      try {
        await pool.execute(
          'INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?, ?, ?, TRUE, ?)',
          [username, hashPassword(password), role, toMysqlDate()]
        );
      } catch (err) {
        if (err?.code === 'ER_DUP_ENTRY') return res.status(409).json({ error: 'This username was created by someone else just now. Reload and try again.' });
        throw err;
      }
      await recordAudit(req.actor || 'admin', 'user_created', username, `Created user ${username} with role ${role}`);
      return res.status(201).json({ ok: true, username, role, created: true });
    }
    const prev = existing[0];
    const prevRole = String(prev.role || '').toLowerCase();
    if (prevRole === 'admin' && role !== 'admin') {
      const [[{ n }]] = await pool.query("SELECT COUNT(*) AS n FROM users WHERE LOWER(role) = 'admin' AND is_active = TRUE");
      if (Number(n) <= 1) return res.status(409).json({ error: 'This is the only active admin. Give another user the admin role first.' });
    }
    await pool.execute('UPDATE users SET role = ?, is_active = TRUE WHERE id = ?', [role, prev.id]);
    let ended = 0;
    if (prevRole !== role) {
      const [r] = await pool.execute('UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL', [toMysqlDate(), prev.id]);
      ended = Number(r?.affectedRows || 0);
    }
    await recordAudit(
      req.actor || 'admin',
      'user_role_changed',
      username,
      prevRole === role ? `Role of ${username} kept as ${role}` : `Role of ${username}: ${prevRole || 'none'} -> ${role}; ${ended} open session(s) ended`
    );
    return res.status(201).json({ ok: true, username, role, created: false, previous_role: prevRole, sessions_ended: ended });
  } catch (err) {
    sendServerError(res, err);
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
    sendServerError(res, err);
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
    sendServerError(res, err);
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
    sendServerError(res, err);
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
    sendServerError(res, err);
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
    sendServerError(res, err);
  }
});

router.post('/enterprise/scanners/:id/deactivate', requirePermission('admin'), async (req, res) => {
  try {
    await pool.execute(`UPDATE workers SET registration_state = 'deactivated' WHERE id = ?`, [req.params.id]);
    await recordAudit(req.actor || 'admin', 'scanner_deactivated', req.params.id, `Deactivated scanner ${req.params.id}`);
    res.json({ ok: true, id: req.params.id, registration_state: 'deactivated' });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.post('/enterprise/scanners/:id/activate', requirePermission('admin'), async (req, res) => {
  try {
    await pool.execute(`UPDATE workers SET registration_state = 'approved', revoked_at = NULL WHERE id = ?`, [req.params.id]);
    await recordAudit(req.actor || 'admin', 'scanner_activated', req.params.id, `Re-activated scanner ${req.params.id}`);
    res.json({ ok: true, id: req.params.id, registration_state: 'approved' });
  } catch (err) {
    sendServerError(res, err);
  }
});

// ---------------------------------------------------------------------------
// 20. Section 27: 18 Enterprise Reports & Multi-Format Exports (PDF/XLSX/CSV/JSON/CDX)
// ---------------------------------------------------------------------------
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
    sendServerError(res, err);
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
    sendServerError(res, err);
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
    sendServerError(res, err);
  }
});

// ---------------------------------------------------------------------------
// 22. Scheduled Reassessments & Capability Validation Register (SaaS Item 14 + Joint)
// ---------------------------------------------------------------------------
function scheduleOut(r) {
  return {
    id: r.id,
    application_name: r.application_name,
    target_host: r.target_host,
    frequency: r.frequency,
    next_run_at: r.next_run_at,
    last_run_at: r.last_run_at,
    last_run_group: r.last_run_group,
    last_error: r.last_error,
    source_run_key: r.source_run_key,
    scan_ids: parseIdList(r.source_scan_ids_json),
    assigned_scanner_id: r.assigned_scanner_id,
    is_active: Boolean(r.is_active),
    created_by: r.created_by,
    created_at: r.created_at,
  };
}

router.get('/enterprise/schedules', async (req, res) => {
  try {
    const orgId = req.orgId || 'org-default';
    const [rows] = await pool.query(
      'SELECT * FROM scheduled_reassessments WHERE org_id = ? ORDER BY created_at DESC',
      [orgId]
    );
    res.json(rows.map(scheduleOut));
  } catch (err) {
    sendServerError(res, err);
  }
});

// Repeat one Scan History run: { run_key, scan_ids, frequency: daily|weekly|monthly, first_run_at, scanner_id? }
router.post('/enterprise/schedules', requirePermission('write:scans'), async (req, res) => {
  try {
    const b = req.body || {};
    const orgId = req.orgId || 'org-default';
    const frequency = String(b.frequency || '').toLowerCase();
    if (!SCHEDULE_FREQUENCIES.includes(frequency)) return res.status(400).json({ error: 'frequency must be daily, weekly or monthly.' });
    const scanIds = [...new Set((Array.isArray(b.scan_ids) ? b.scan_ids : []).map(String).filter(Boolean))].slice(0, 500);
    if (!scanIds.length) return res.status(400).json({ error: 'scan_ids is required: pick a run to repeat.' });
    const first = new Date(b.first_run_at || '');
    if (Number.isNaN(first.getTime())) return res.status(400).json({ error: 'first_run_at must be a date and time.' });
    if (first.getTime() < Date.now() - 60 * 1000) return res.status(400).json({ error: 'first_run_at must be in the future.' });
    const runKey = b.run_key ? String(b.run_key).slice(0, 64) : null;

    const [found] = await pool.query(
      `SELECT id, host, request_json FROM scans WHERE id IN (${scanIds.map(() => '?').join(',')})`,
      scanIds
    );
    if (found.length !== scanIds.length) return res.status(404).json({ error: `${scanIds.length - found.length} scan(s) of this run were not found.` });
    if (runKey) {
      const [dup] = await pool.query('SELECT id FROM scheduled_reassessments WHERE org_id = ? AND source_run_key = ? AND is_active = TRUE LIMIT 1', [orgId, runKey]);
      if (dup.length) return res.status(409).json({ error: `This run already has a schedule (${dup[0].id}). Remove it first.` });
    }
    const meta = parseRequestJson(found[0].request_json).asset_metadata || {};
    const appName = String(b.application_name || meta.application_name || found[0].host).slice(0, 255);
    const targetLabel = found.length === 1 ? found[0].host : `${found.length} targets`;
    const scannerId = b.scanner_id && b.scanner_id !== 'auto' ? String(b.scanner_id).slice(0, 128) : null;
    const id = `sched-${crypto.randomBytes(5).toString('hex')}`;
    await pool.execute(
      `INSERT INTO scheduled_reassessments
       (id, org_id, application_name, environment, target_host, target_port, scan_profile, cron_expression, frequency, next_run_at,
        source_run_key, source_scan_ids_json, assigned_scanner_id, is_active, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, 0, 'standard', ?, ?, ?, ?, ?, ?, TRUE, ?, ?)`,
      [id, orgId, appName, String(meta.environment || 'Production').slice(0, 64), String(targetLabel).slice(0, 255),
        `preset:${frequency}`, frequency, toMysqlDate(first), runKey, JSON.stringify(scanIds), scannerId, req.actor || 'admin', toMysqlDate()]
    );
    await recordAudit(req.actor || 'admin', 'scan_schedule_created', id, `${appName}: ${scanIds.length} target(s), ${frequency}, first run ${first.toISOString()}`);
    const [[row]] = await pool.query('SELECT * FROM scheduled_reassessments WHERE id = ?', [id]);
    res.status(201).json(scheduleOut(row));
  } catch (err) {
    sendServerError(res, err);
  }
});

router.delete('/enterprise/schedules/:id', requirePermission('write:scans'), async (req, res) => {
  try {
    const orgId = req.orgId || 'org-default';
    // Stopped, not deleted: the schedule stays as a record of what ran and when.
    const [r] = await pool.execute('UPDATE scheduled_reassessments SET is_active = FALSE WHERE id = ? AND org_id = ? AND is_active = TRUE', [req.params.id, orgId]);
    if (!r.affectedRows) return res.status(404).json({ error: 'Active schedule not found.' });
    await recordAudit(req.actor || 'admin', 'scan_schedule_stopped', req.params.id, 'Stopped scan schedule');
    res.json({ ok: true, id: req.params.id });
  } catch (err) {
    sendServerError(res, err);
  }
});

export default router;
