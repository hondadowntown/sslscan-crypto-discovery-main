import crypto from 'node:crypto';
import express from 'express';
import pool, { hashToken, recordAudit, toMysqlDate, verifyPassword } from '../db.js';
import { requireAdminAuth } from '../auth.js';
import { changeOwnPassword } from '../services/passwordChange.js';
import { requirePermission } from '../services/securityGuard.js';
import { buildCycloneDxCbom } from '../cbom.js';
import { loadEnterpriseAnalytics } from '../services/evidenceProcessor.js';
import { buildEnterpriseReport } from '../services/reportingEngine.js';
import enterpriseRouter from './enterprise.js';
import importsRouter from './imports.js';
import { bundleStatus } from '../services/workerBundle.js';
import { pickBaseline, scanChanges } from '../services/scanChanges.js';
import { linkDiff, shapeScenarios, unknownIds, validateScenario } from '../services/riskScenarios.js';
import { auditSubjects, cleanReason, scenarioChange, treatmentChange } from '../services/changeHistory.js';
import {
  buildRescanPayload,
  cleanExclusions,
  isValidIpv4Cidr,
  newRunGroup,
  parseRequestJson,
  parseTarget,
  queueAssetScan,
  queueRunAgain,
  runGroupOf,
} from '../services/scanQueue.js';
import { sendServerError, sendError } from '../services/httpErrors.js';
import { cleanAssetType, cleanTypeHosts, setHostTypes } from '../services/assetType.js';
import {
  createSavedLogin,
  deleteSavedLogin,
  listSavedLogins,
  loginParamsFrom,
  markSavedLoginUsed,
  queueLoginScans,
  queueRescanWithLogin,
  resolveSavedLogin,
} from '../services/loginScans.js';

const router = express.Router();

const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Unknown'];

function normalizeSeverity(value) {
  const s = String(value || 'Unknown').trim().toLowerCase();
  if (s === 'critical') return 'Critical';
  if (s === 'high') return 'High';
  if (s === 'medium') return 'Medium';
  if (s === 'low') return 'Low';
  return 'Unknown';
}

function matrixSeverity(impact, likelihood) {
  const score = impact * likelihood;
  if (score >= 20) return 'critical';
  if (score >= 12) return 'high';
  if (score >= 6) return 'medium';
  return 'low';
}

router.get('/health', async (_req, res) => {
  try {
    await pool.query('SELECT 1');
    const [[workerCount]] = await pool.query(
      "SELECT COUNT(*) AS online FROM workers WHERE last_seen >= DATE_SUB(UTC_TIMESTAMP(3), INTERVAL 5 MINUTE)"
    );
    res.json({
      status: 'ok',
      database: 'mysql',
      workers_online: workerCount.online,
      time: new Date().toISOString(),
    });
  } catch (err) {
    console.error('[health] database check failed', err);
    res.status(503).json({ status: 'error', error: 'Database unavailable.' });
  }
});

// Scanner list and scan results need a signed-in user (they name internal hosts and findings).
router.get('/workers', requireAdminAuth, async (_req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT id, hostname, scanner_version, docker_available, status,
              DATE_FORMAT(last_seen, '%Y-%m-%dT%H:%i:%sZ') AS last_seen_utc,
              TIMESTAMPDIFF(SECOND, last_seen, UTC_TIMESTAMP()) AS seconds_ago,
              metadata
       FROM workers
       ORDER BY last_seen DESC`
    );
    res.json(
      rows.map((r) => {
        const secs = r.seconds_ago != null ? Number(r.seconds_ago) : null;
        const connected = secs !== null && secs >= -60 && secs <= 300;
        const meta = typeof r.metadata === 'string' ? JSON.parse(r.metadata) : (r.metadata || {});
        return {
          id: r.id,
          hostname: r.hostname,
          scanner_version: r.scanner_version,
          docker_available: r.docker_available,
          status: connected ? 'online' : 'offline',
          connected,
          seconds_ago: secs,
          last_seen: r.last_seen_utc || null,
          metadata: meta,
        };
      })
    );
  } catch (err) {
    sendServerError(res, err);
  }
});

const NON_RAW_TLS_PORT_LABELS = { 445: 'SMB', 3306: 'MySQL', 5432: 'PostgreSQL', 1433: 'MSSQL', 1521: 'Oracle' };

function deriveScanWarnings(result, exitCode, host) {
  if (!result) return [];
  if (Array.isArray(result.warnings)) return result.warnings;
  const warnings = [];
  if (exitCode != null && Number(exitCode) !== 0) {
    warnings.push({
      code: 'SSLSCAN_NONZERO_EXIT',
      target: host || 'target',
      stage: 'collect',
      message: `Scanner exited with code ${exitCode}; partial TLS telemetry may have been collected.`,
    });
  }
  const dHosts = Array.isArray(result.discovered_hosts) ? result.discovered_hosts : [];
  if (dHosts.length > 0) {
    for (const dh of dHosts) {
      const open = (dh.open_ports || []).map(Number);
      const hasTls = Boolean((dh.ciphers && dh.ciphers.length) || (dh.certificates && dh.certificates.length));
      const unsup = open.filter((p) => NON_RAW_TLS_PORT_LABELS[p]).map((p) => `${NON_RAW_TLS_PORT_LABELS[p]}:${p}`);
      if (unsup.length > 0 && !hasTls) {
        warnings.push({
          code: 'TLS_PROBE_UNSUPPORTED',
          target: dh.host || dh.ip || host,
          stage: 'collect',
          message: `Raw TLS probe unsupported for ${unsup.join(', ')}; protocol-specific STARTTLS/encryption probe was not run.`,
        });
      }
    }
  } else {
    const open = (result.discovered_open_ports || []).map(Number);
    const hasTls = Boolean((result.ciphers && result.ciphers.length) || (result.certificates && result.certificates.length));
    const unsup = open.filter((p) => NON_RAW_TLS_PORT_LABELS[p]).map((p) => `${NON_RAW_TLS_PORT_LABELS[p]}:${p}`);
    if (unsup.length > 0 && !hasTls) {
      warnings.push({
        code: 'TLS_PROBE_UNSUPPORTED',
        target: host || 'target',
        stage: 'collect',
        message: `Raw TLS probe unsupported for ${unsup.join(', ')}; protocol-specific STARTTLS/encryption probe was not run.`,
      });
    }
  }
  return warnings;
}

function normalizeScanStatus(rawStatus, warnings) {
  if (rawStatus === 'Completed with Warnings' && (!warnings || warnings.length === 0)) {
    return 'Completed';
  }
  if (rawStatus === 'Completed' && warnings && warnings.length > 0) {
    return 'Completed with Warnings';
  }
  return rawStatus;
}

// Newest first. ?limit=1..500 (default 100). Older pages: ?before=<created_at of the oldest row>&before_id=<its id>.
router.get('/scans', requireAdminAuth, async (req, res) => {
  try {
    const limit = Math.min(500, Math.max(1, Number.parseInt(req.query.limit, 10) || 100));
    const before = req.query.before ? new Date(String(req.query.before)) : null;
    if (before && Number.isNaN(before.getTime())) return res.status(400).json({ error: 'before must be a date.' });
    const beforeId = String(req.query.before_id || '');
    const where = before ? 'WHERE (created_at < ? OR (created_at = ? AND id < ?))' : '';
    const params = before ? [toMysqlDate(before), toMysqlDate(before), beforeId] : [];
    const [rows] = await pool.query(
      `SELECT id, host, port, status, discovery_status, assessment_status, worker_id,
              request_json, result_json, message, exit_code, duration_seconds, created_at, started_at, completed_at
       FROM scans
       ${where}
       ORDER BY created_at DESC, id DESC
       LIMIT ${limit}`,
      params
    );
    res.json(
      rows.map((r) => {
        const reqObj = typeof r.request_json === 'string' ? JSON.parse(r.request_json) : (r.request_json || {});
        const resObj = r.result_json ? (typeof r.result_json === 'string' ? JSON.parse(r.result_json) : r.result_json) : null;
        const warnings = deriveScanWarnings(resObj, r.exit_code, r.host);
        const normStatus = normalizeScanStatus(r.status, warnings);
        const { request_json: _ignored, result_json: _ignoredRes, ...rest } = r;
        return {
          ...rest,
          status: normStatus,
          discovery_status: normalizeScanStatus(r.discovery_status, warnings),
          warnings_count: warnings.length,
          warnings,
          asset_metadata: reqObj.asset_metadata || null,
          run_group: runGroupOf(reqObj),
          rescan_of: reqObj.rescan_of || null,
          request_options: {
            timeout: reqObj.timeout ?? 10,
            certificate: reqObj.certificate ?? true,
            groups: reqObj.groups ?? true,
            signatures: reqObj.signatures ?? true,
          },
        };
      })
    );
  } catch (err) {
    sendServerError(res, err);
  }
});

router.get('/scans/:id', requireAdminAuth, async (req, res) => {
  try {
    const [rows] = await pool.execute('SELECT * FROM scans WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ error: 'Scan not found.' });
    const scan = rows[0];
    const parsedRes = scan.result_json ? JSON.parse(scan.result_json) : null;
    const warnings = deriveScanWarnings(parsedRes, scan.exit_code, scan.host);
    if (parsedRes && !Array.isArray(parsedRes.warnings)) {
      parsedRes.warnings = warnings;
    }
    const normStatus = normalizeScanStatus(scan.status, warnings);
    res.json({
      ...scan,
      status: normStatus,
      discovery_status: normalizeScanStatus(scan.discovery_status, warnings),
      warnings_count: warnings.length,
      warnings,
      request: typeof scan.request_json === 'string' ? JSON.parse(scan.request_json) : scan.request_json,
      result: parsedRes,
    });
  } catch (err) {
    sendServerError(res, err);
  }
});

// Changes since the previous completed scan of the same target in the same scope (Scan History).
// Read-only. A host that did not answer is reported as not observed, never as removed.
router.get('/scans/:id/changes', requireAdminAuth, async (req, res) => {
  try {
    const [rows] = await pool.execute('SELECT id, host, port, status, exit_code, request_json, result_json, created_at FROM scans WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ error: 'Scan not found.' });
    const scan = rows[0];
    const [earlier] = await pool.execute(
      `SELECT id, host, port, status, exit_code, request_json, result_json, created_at FROM scans
       WHERE host = ? AND port = ? AND id <> ? AND created_at < ? AND status LIKE 'Completed%'
       ORDER BY created_at DESC LIMIT 20`,
      [scan.host, scan.port, scan.id, scan.created_at]
    );
    res.json(scanChanges(scan, pickBaseline(scan, earlier)));
  } catch (err) {
    sendServerError(res, err);
  }
});

router.post('/auth/login', async (req, res) => {
  try {
    const cleanUser = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    if (!cleanUser || !password) {
      return res.status(400).json({ error: 'Username and password are required.' });
    }

    const [rows] = await pool.execute(
      'SELECT id, username, password_hash, role, is_active FROM users WHERE username = ? LIMIT 1',
      [cleanUser]
    );
    const user = rows[0];
    if (!user || !user.is_active || !verifyPassword(password, user.password_hash)) {
      return res.status(401).json({ error: 'Invalid username or password.' });
    }

    const token = `zeno_${crypto.randomBytes(32).toString('hex')}`;
    const tokenHash = hashToken(token);
    const nowSql = toMysqlDate();
    const expiresSql = toMysqlDate(new Date(Date.now() + 24 * 60 * 60 * 1000));

    await pool.execute(
      `INSERT INTO user_sessions (token_hash, user_id, username, role, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [tokenHash, user.id, user.username, user.role, nowSql, expiresSql]
    );
    await pool.execute('UPDATE users SET last_login_at = ? WHERE id = ?', [nowSql, user.id]);
    await recordAudit(user.username, 'user_login', user.username, `Session issued for ${user.username}`);

    res.json({ ok: true, actor: user.username, role: user.role, token });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.post('/auth/auto-session', async (_req, res) => {
  // Hands out a session with no password, so it must be switched on deliberately (local installs only).
  if (process.env.AUTO_LOGIN !== 'true') {
    return res.status(404).json({ error: 'Automatic sign-in is disabled.' });
  }
  try {
    const [rows] = await pool.execute(
      'SELECT id, username, role FROM users WHERE is_active = TRUE ORDER BY id ASC LIMIT 1'
    );
    const user = rows[0];
    if (!user) {
      return res.status(503).json({ error: 'Default workspace user is initializing.' });
    }
    const token = `zeno_${crypto.randomBytes(32).toString('hex')}`;
    const tokenHash = hashToken(token);
    const nowSql = toMysqlDate();
    const expiresSql = toMysqlDate(new Date(Date.now() + 7 * 24 * 60 * 60 * 1000));
    await pool.execute(
      `INSERT INTO user_sessions (token_hash, user_id, username, role, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?)`,
      [tokenHash, user.id, user.username, user.role, nowSql, expiresSql]
    );
    res.json({ ok: true, actor: user.username, role: user.role, token });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.use(requireAdminAuth);
router.use(enterpriseRouter);
router.use(importsRouter);

router.post('/auth/verify', (req, res) => {
  res.json({ ok: true, actor: req.actor, role: req.user?.role || 'admin' });
});

// A signed-in user changes their own password (current password required; new one meets the policy).
router.post('/auth/change-password', async (req, res) => {
  try {
    const r = await changeOwnPassword(pool, req.user, req.tokenHash, req.body || {});
    res.status(r.code).json(r.body);
  } catch (err) {
    sendServerError(res, err);
  }
});

router.post('/auth/logout', async (req, res) => {
  try {
    if (req.tokenHash) {
      await pool.execute('UPDATE user_sessions SET revoked_at = ? WHERE token_hash = ?', [toMysqlDate(), req.tokenHash]);
    }
    await recordAudit(req.actor || 'user', 'user_logout', req.actor || 'user', 'Session revoked');
    res.json({ ok: true });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.post('/scans', requireAdminAuth, requirePermission('write:scans'), async (req, res) => {
  try {
    if (!req.body?.authorized) {
      return res.status(400).json({ error: 'Confirm authorization before starting a scan.' });
    }
    const created = await queueAssetScan(req.body);
    res.status(202).json(created);
  } catch (err) {
    sendError(res, err, 400);
  }
});

router.post('/scans/:id/rescan', requireAdminAuth, requirePermission('write:scans'), async (req, res) => {
  try {
    const [rows] = await pool.execute('SELECT id, host, port, request_json FROM scans WHERE id = ?', [req.params.id]);
    if (!rows.length) {
      return res.status(404).json({ error: 'Original scan not found.' });
    }
    const orig = rows[0];
    const reqObj = parseRequestJson(orig.request_json);
    const payload = buildRescanPayload(orig, reqObj, {
      assigned_scanner_id: req.body?.scanner_id || reqObj.assigned_scanner_id,
      run_group: newRunGroup({
        kind: 'rescan',
        label: (reqObj.asset_metadata || {}).application_name || orig.host,
        scope_id: runGroupOf(reqObj)?.scope_id || null,
        of_run: runGroupOf(reqObj)?.id || orig.id,
      }),
    });
    const created = await queueAssetScan(payload);
    await recordAudit(req.actor || 'dashboard-user', 'request_requeued', created.id, `Re-sent from scan ${orig.id} (${created.host}:${created.port})`);
    res.status(202).json(created);
  } catch (err) {
    sendError(res, err, 400);
  }
});

// Scan one host of an earlier scan again, this time with a read-only login, so the
// host-side checks (config files, keys, certificates on disk, device crypto) run too.
router.post('/scans/:id/rescan-with-login', requireAdminAuth, requirePermission('write:scans'), async (req, res) => {
  try {
    const loginParams = loginParamsFrom({ login: req.body?.login });
    const { created } = await queueRescanWithLogin({
      scanId: req.params.id,
      host: req.body?.host,
      assetType: req.body?.asset_type,
      loginParams,
      scannerId: req.body?.scanner_id,
    });
    const who = loginParams.ssh_credential ? `saved login '${loginParams.ssh_credential}'` : `login '${loginParams.ssh_login_user || 'user'}'`;
    await recordAudit(req.actor || 'dashboard-user', 'request_requeued_with_login', created.id, `Re-scan of ${created.host} from scan ${req.params.id} with ${who}`);
    res.status(202).json(created);
  } catch (err) {
    sendError(res, err, 400);
  }
});

// Many discovered hosts, one login: a typed login (encrypted in the browser), a login saved in the
// app (saved_login_id) or a login in the scanner's credentials.json (login.ssh_credential).
router.post('/scans/login-scan', requireAdminAuth, requirePermission('write:scans'), async (req, res) => {
  try {
    const b = req.body || {};
    let loginParams;
    let scannerId = b.scanner_id ? String(b.scanner_id) : null;
    let saved = null;
    if (b.saved_login_id) {
      saved = await resolveSavedLogin(b.saved_login_id);
      if (scannerId && scannerId !== saved.scannerId) {
        return res.status(400).json({ error: `Login "${saved.row.name}" is encrypted for scanner ${saved.scannerId}; it cannot be used by ${scannerId}.` });
      }
      scannerId = saved.scannerId;
      loginParams = saved.params;
    } else {
      loginParams = loginParamsFrom({ login: b.login, system: b.system, deviceOs: b.device_os });
    }
    const result = await queueLoginScans({ targets: b.targets, loginParams, scannerId });
    if (!result.queued.length) {
      return res.status(400).json({ error: result.failed[0]?.error || 'No host could be queued.', failed: result.failed });
    }
    if (saved) await markSavedLoginUsed(saved.row.id, result.queued.length);
    const who = saved ? `saved login '${saved.row.name}'` : loginParams.ssh_credential ? `scanner login '${loginParams.ssh_credential}'` : `login '${loginParams.ssh_login_user || 'user'}'`;
    await recordAudit(req.actor || 'dashboard-user', 'login_scan_queued', result.run_group.id,
      `${result.queued.length} host(s) queued with ${who}${result.failed.length ? `; ${result.failed.length} skipped` : ''}`);
    res.status(202).json(result);
  } catch (err) {
    sendError(res, err, 400);
  }
});

// Named logins (ciphertext only) that can be reused on many hosts.
router.get('/saved-logins', requireAdminAuth, requirePermission('write:scans'), async (_req, res) => {
  try {
    res.json({ logins: await listSavedLogins() });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.post('/saved-logins', requireAdminAuth, requirePermission('write:scans'), async (req, res) => {
  try {
    const login = await createSavedLogin(req.body, req.actor);
    await recordAudit(req.actor || 'dashboard-user', 'saved_login_created', login.id, `Saved login '${login.name}' for scanner ${login.scanner_id} (user ${login.username || '?'})`);
    res.status(201).json(login);
  } catch (err) {
    sendError(res, err, 400);
  }
});

router.delete('/saved-logins/:id', requireAdminAuth, requirePermission('write:scans'), async (req, res) => {
  try {
    const gone = await deleteSavedLogin(req.params.id);
    await recordAudit(req.actor || 'dashboard-user', 'saved_login_deleted', gone.id, `Deleted saved login '${gone.name}'`);
    res.json({ ok: true });
  } catch (err) {
    sendError(res, err, 400);
  }
});

// "Scan again" for a whole run: every target of the run is queued again as one new run,
// and the new run points back to the one it repeats, so Scan History keeps both.
router.post('/scans/rescan-run', requireAdminAuth, requirePermission('write:scans'), async (req, res) => {
  try {
    const result = await queueRunAgain(req.body?.scan_ids, { scannerId: req.body?.scanner_id, actor: req.actor || 'dashboard-user' });
    res.status(202).json(result);
  } catch (err) {
    sendError(res, err, 400);
  }
});

// Scans are evidence of the assessment: once run they are kept and cannot be deleted through the API.
router.delete('/scans/:id', requireAdminAuth, (_req, res) => {
  res.status(403).json({ error: 'Scans are kept as assessment evidence and cannot be deleted.' });
});

function expandScopeItems(items) {
  const expandedItems = [];
  const sourceRows = []; // 1-based input row of each expanded item, so later errors name the row the user sent
  const errors = [];
  for (let i = 0; i < items.length; i++) {
    const item = items[i] || {};
    const rawTarget = String(item.host || item.hostname || item.ip_address || '').trim();
    if (rawTarget.includes('/') && !rawTarget.includes('://')) {
      try {
        if (!isValidIpv4Cidr(rawTarget)) {
          throw new Error(`Invalid IPv4 CIDR subnet: ${rawTarget}`);
        }
        const exclusions = cleanExclusions(item.exclusions);
        expandedItems.push({ ...item, host: rawTarget, hostname: rawTarget, ip_address: rawTarget, port: 0, exclusions });
        sourceRows.push(i + 1);
      } catch (err) {
        errors.push({ row: i + 1, error: err.message });
      }
      continue;
    }
    expandedItems.push(item);
    sourceRows.push(i + 1);
  }
  return { expandedItems, sourceRows, errors };
}

router.get('/scopes', async (_req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT id, application_name, environment, deployment_model, items_json,
              target_count, status, created_by, created_at, last_started_at
       FROM scan_scopes
       ORDER BY created_at DESC`
    );
    res.json(
      rows.map((r) => ({
        ...r,
        items: typeof r.items_json === 'string' ? JSON.parse(r.items_json) : (r.items_json || []),
      }))
    );
  } catch (err) {
    sendServerError(res, err);
  }
});

async function syncScopeApplicationContext(applicationName, environment, deploymentModel, items) {
  const cleanApp = String(applicationName || '').trim();
  if (!cleanApp) return;
  const first = (Array.isArray(items) && items[0]) || {};
  const appId = `app:${crypto.createHash('sha256').update(cleanApp.toLowerCase()).digest('hex').slice(0, 12)}`;
  const nowSql = toMysqlDate();
  await pool.execute(
    `INSERT INTO applications
     (id, org_id, name, criticality, data_classification, confidentiality_lifetime, deployment_model, environments_json, created_at, updated_at)
     VALUES (?, 'org-default', ?, ?, ?, ?, ?, ?, ?, ?)
     ON DUPLICATE KEY UPDATE
       criticality = VALUES(criticality),
       data_classification = VALUES(data_classification),
       confidentiality_lifetime = VALUES(confidentiality_lifetime),
       deployment_model = VALUES(deployment_model),
       updated_at = VALUES(updated_at)`,
    [
      appId,
      cleanApp,
      first.application_criticality || 'Unknown',
      first.data_classification || 'Unknown',
      first.confidentiality_period || 'Unknown',
      String(deploymentModel || 'Hybrid').trim(),
      JSON.stringify([String(environment || 'Production').trim()]),
      nowSql,
      nowSql,
    ]
  );
}

// First target of a scope that parseTarget rejects, as a 400 body; null when all are valid.
function firstInvalidTarget(expandedItems, sourceRows = []) {
  for (let i = 0; i < expandedItems.length; i++) {
    const item = expandedItems[i];
    const scanMode = String(item.scan_mode || 'tls').trim().toLowerCase();
    if (scanMode === 'cbom-lens') continue;
    const target = item.host || item.hostname || item.ip_address;
    try {
      parseTarget(target, item.port ?? 0);
    } catch (err) {
      const row = sourceRows[i] || i + 1;
      const error = `Row ${row} (${String(target || '').slice(0, 120) || 'empty'}): ${err.message}`;
      return { error, errors: [{ row, error }] };
    }
  }
  return null;
}

router.post('/scopes', requireAdminAuth, requirePermission('write:scans'), async (req, res) => {
  const {
    application_name: applicationName = '',
    environment = 'Production',
    deployment_model: deploymentModel = 'Hybrid',
    items,
    authorized = false,
  } = req.body || {};
  if (!authorized) {
    return res.status(400).json({ error: 'Confirm authorization before saving a scan scope.' });
  }
  if (!String(applicationName).trim()) {
    return res.status(400).json({ error: 'Application / System Name is required.' });
  }
  if (!Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'Provide at least one target or subnet.' });
  }

  const { expandedItems, sourceRows, errors } = expandScopeItems(items);
  if (expandedItems.length === 0 && errors.length > 0) {
    return res.status(400).json({ error: errors[0].error, errors });
  }
  if (expandedItems.length > 500) {
    return res.status(400).json({ error: 'Maximum 500 targets per scope.' });
  }

  // Validate each target up front without queueing
  const targetError = firstInvalidTarget(expandedItems, sourceRows);
  if (targetError) return res.status(400).json(targetError);

  const id = crypto.randomBytes(6).toString('hex');
  const nowSql = toMysqlDate();
  try {
    await pool.execute(
      `INSERT INTO scan_scopes
       (id, application_name, environment, deployment_model, items_json, target_count, status, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, 'Saved', ?, ?)`,
      [
        id,
        String(applicationName).trim(),
        String(environment).trim(),
        String(deploymentModel).trim(),
        JSON.stringify(expandedItems),
        expandedItems.length,
        req.actor || 'admin',
        nowSql,
      ]
    );
    await syncScopeApplicationContext(applicationName, environment, deploymentModel, expandedItems);
    await recordAudit(req.actor || 'admin', 'scope_saved', id, `Saved scope "${applicationName}" (${expandedItems.length} target(s))`);
    res.status(201).json({ ok: true, id, target_count: expandedItems.length, status: 'Saved' });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.put('/scopes/:id', requireAdminAuth, requirePermission('write:scans'), async (req, res) => {
  try {
    const [[existing]] = await pool.query('SELECT status, last_started_at FROM scan_scopes WHERE id = ?', [req.params.id]);
    if (existing && (String(existing.status || '').toLowerCase() === 'started' || existing.last_started_at)) {
      return res.status(403).json({ error: 'This scope has been scanned, so it cannot be edited. Use Scan again in Scan History, or create a new scope.' });
    }
  } catch (err) {
    return sendServerError(res, err);
  }
  const {
    application_name: applicationName = '',
    environment = 'Production',
    deployment_model: deploymentModel = 'Hybrid',
    items,
  } = req.body || {};
  if (!String(applicationName).trim()) {
    return res.status(400).json({ error: 'Application / System Name is required.' });
  }
  if (!Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'Provide at least one target or subnet.' });
  }

  const { expandedItems, sourceRows, errors } = expandScopeItems(items);
  if (expandedItems.length === 0 && errors.length > 0) {
    return res.status(400).json({ error: errors[0].error, errors });
  }
  if (expandedItems.length > 500) {
    return res.status(400).json({ error: 'Maximum 500 targets per scope.' });
  }

  const targetError = firstInvalidTarget(expandedItems, sourceRows);
  if (targetError) return res.status(400).json(targetError);

  try {
    const [result] = await pool.execute(
      `UPDATE scan_scopes
       SET application_name = ?, environment = ?, deployment_model = ?, items_json = ?, target_count = ?, status = 'Saved'
       WHERE id = ?`,
      [
        String(applicationName).trim(),
        String(environment).trim(),
        String(deploymentModel).trim(),
        JSON.stringify(expandedItems),
        expandedItems.length,
        req.params.id,
      ]
    );
    if (!result.affectedRows) {
      return res.status(404).json({ error: 'Scope not found.' });
    }
    await syncScopeApplicationContext(applicationName, environment, deploymentModel, expandedItems);
    await recordAudit(req.actor || 'admin', 'scope_updated', req.params.id, `Updated scope "${applicationName}" (${expandedItems.length} target(s))`);
    res.json({ ok: true, id: req.params.id, target_count: expandedItems.length, status: 'Updated' });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.post('/scopes/start', requireAdminAuth, requirePermission('write:scans'), async (req, res) => {
  const scopeIds = Array.isArray(req.body?.scope_ids) ? req.body.scope_ids.filter(Boolean) : [];
  if (scopeIds.length === 0) {
    return res.status(400).json({ error: 'Select at least one saved scope to start.' });
  }
  const scannerId = String(req.body?.scanner_id || '').trim() || null;
  const authorizedAtStart = req.body?.authorized === true;

  const conn = await pool.getConnection();
  try {
    const placeholders = scopeIds.map(() => '?').join(',');
    const [scopeRows] = await conn.execute(
      `SELECT id, application_name, status, items_json FROM scan_scopes WHERE id IN (${placeholders})`,
      scopeIds
    );
    if (!scopeRows.length) {
      return res.status(404).json({ error: 'Selected scope(s) not found.' });
    }

    await conn.beginTransaction();
    const queued = [];
    const errors = [];
    const nowSql = toMysqlDate();

    for (const s of scopeRows) {
      if (String(s.status || '').toLowerCase() === 'started') {
        errors.push({ scope_id: s.id, row: 0, error: `Scope "${s.application_name}" has already been scanned. Edit the scope or use Re-scan from Scan History.` });
        continue;
      }
      // Ready = authorization recorded on Business Priorities; otherwise the start request must confirm it.
      const ready = String(s.status || '').toLowerCase() === 'ready';
      if (!ready && !authorizedAtStart) {
        errors.push({ scope_id: s.id, row: 0, error: `Scope "${s.application_name}" has no authorization recorded. Confirm it on Business Priorities or in the Start review.` });
        continue;
      }
      const scopeItems = typeof s.items_json === 'string' ? JSON.parse(s.items_json) : (s.items_json || []);
      const runGroup = newRunGroup({ kind: 'scope', label: s.application_name, scope_id: s.id });
      for (let i = 0; i < scopeItems.length; i++) {
        try {
          const created = await queueAssetScan({ ...scopeItems[i], assigned_scanner_id: scannerId || scopeItems[i].assigned_scanner_id, run_group: runGroup }, conn);
          queued.push(created);
        } catch (err) {
          errors.push({ scope_id: s.id, row: i + 1, error: err.message });
        }
      }
      await conn.execute(
        `UPDATE scan_scopes SET status = 'Started', last_started_at = ? WHERE id = ?`,
        [nowSql, s.id]
      );
      await recordAudit(req.actor || 'admin', 'scope_started', s.id, `Started ${scopeItems.length} scan(s) from scope "${s.application_name}"${ready ? '' : ' (authorization confirmed at start)'}`, conn);
    }

    if (queued.length === 0 && errors.length > 0) {
      await conn.rollback();
      return res.status(400).json({ error: errors[0].error, errors });
    }

    await conn.commit();
    res.status(202).json({
      queued_count: queued.length,
      error_count: errors.length,
      scans: queued,
      errors,
    });
  } catch (err) {
    await conn.rollback();
    sendServerError(res, err);
  } finally {
    conn.release();
  }
});

router.put('/scopes/:id/priorities', requireAdminAuth, requirePermission('write:assessments'), async (req, res) => {
  const {
    application_criticality: appCrit = 'Unknown',
    data_classification: dataClass = 'Unknown',
    confidentiality_period: confPeriod = 'Unknown',
    authorized = false,
  } = req.body || {};

  if (!authorized) {
    return res.status(400).json({ error: 'Please confirm that all specified assets and networks are authorized for scanning.' });
  }

  try {
    const [rows] = await pool.execute('SELECT id, application_name, items_json FROM scan_scopes WHERE id = ?', [req.params.id]);
    if (!rows.length) {
      return res.status(404).json({ error: 'Saved scope not found.' });
    }
    const row = rows[0];
    const items = typeof row.items_json === 'string' ? JSON.parse(row.items_json) : (row.items_json || []);
    const updatedItems = items.map((item) => ({
      ...item,
      application_criticality: String(appCrit).trim(),
      data_classification: String(dataClass).trim(),
      confidentiality_period: String(confPeriod).trim(),
    }));

    await pool.execute(
      `UPDATE scan_scopes SET items_json = ?, status = 'Ready' WHERE id = ?`,
      [JSON.stringify(updatedItems), req.params.id]
    );
    await recordAudit(
      req.actor || 'admin',
      'scope_priorities_saved',
      req.params.id,
      `Saved business priorities (${appCrit} / ${dataClass} / ${confPeriod}) for "${row.application_name}"`
    );
    res.json({ ok: true, id: req.params.id, status: 'Ready' });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.delete('/scopes/:id', requireAdminAuth, requirePermission('write:scans'), async (req, res) => {
  try {
    const [[scope]] = await pool.query('SELECT status, last_started_at FROM scan_scopes WHERE id = ?', [req.params.id]);
    if (!scope) {
      return res.status(404).json({ error: 'Scope not found.' });
    }
    if (String(scope.status || '').toLowerCase() === 'started' || scope.last_started_at) {
      return res.status(403).json({ error: 'This scope has been scanned; it is kept with its scans and cannot be deleted.' });
    }
    const [result] = await pool.execute('DELETE FROM scan_scopes WHERE id = ?', [req.params.id]);
    if (!result.affectedRows) {
      return res.status(404).json({ error: 'Scope not found.' });
    }
    await recordAudit(req.actor || 'admin', 'scope_deleted', req.params.id, `Deleted saved scope ${req.params.id}`);
    res.json({ ok: true, id: req.params.id });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.get('/assets', async (_req, res) => {
  try {
    const [rows] = await pool.query(
      'SELECT id, host, port, first_observed, last_observed, latest_scan_id, latest_json, context_json, context_revision, manual_overrides_json, verified_by, verified_at FROM assets ORDER BY last_observed DESC'
    );
    res.json(
      rows.map(({ manual_overrides_json: mo, ...r }) => ({
        ...r,
        latest: r.latest_json ? JSON.parse(r.latest_json) : null,
        context: r.context_json ? (typeof r.context_json === 'string' ? JSON.parse(r.context_json) : r.context_json) : null,
        manual_overrides: mo ? (typeof mo === 'string' ? JSON.parse(mo) : mo) : null,
      }))
    );
  } catch (err) {
    sendServerError(res, err);
  }
});

// A person corrects the host type the scanner guessed (one host or several). asset_type '' = back to the scanner's.
router.put('/assets/type', requirePermission('write:assets_verify'), async (req, res) => {
  try {
    const hosts = cleanTypeHosts(req.body?.hosts ?? req.body?.host);
    const assetType = cleanAssetType(req.body?.asset_type);
    const updated = await setHostTypes(pool, hosts, assetType, req.actor || 'dashboard-user');
    if (!updated.length) return res.status(404).json({ error: 'No scanned host matches.' });
    res.json({ ok: true, asset_type: assetType, updated, not_found: hosts.filter((h) => !updated.includes(h)) });
  } catch (err) {
    sendError(res, err);
  }
});

router.get('/risk/overview', async (req, res) => {
  try {
    const assetId = req.query.asset_id || '';
    const mode = req.query.mode === 'automated' ? 'automated' : 'effective';

    const [[scanStats]] = await pool.query(
      `SELECT COUNT(*) AS total_scans,
              SUM(status IN ('Request Created', 'Request Sent', 'Queued', 'Running', 'Assessing')) AS active_scans,
              SUM(status = 'Failed') AS failed_scans
       FROM scans`
    );

    const [assetRows] = await pool.query(
      'SELECT id, host, port, latest_json, last_observed FROM assets'
    );

    let riskSql = `SELECT id, asset_id, rule_id, component, state, observed, automated_severity,
                          effective_severity, payload_json, severity_override_json
                   FROM risks WHERE observed = TRUE AND state = 'Open'`;
    const params = [];
    if (assetId) {
      riskSql += ' AND asset_id = ?';
      params.push(assetId);
    }
    const [riskRows] = await pool.execute(riskSql, params);

    const heatmap = Array.from({ length: 5 }, (_, rIdx) => {
      const impact = 5 - rIdx;
      return {
        impact,
        cells: Array.from({ length: 5 }, (_, cIdx) => ({
          likelihood: cIdx + 1,
          count: 0,
          band: matrixSeverity(impact, cIdx + 1),
        })),
      };
    });

    const exposure = {};
    for (const s of SEVERITIES) {
      exposure[s] = { classical: 0, quantum: 0 };
    }

    let criticalFindings = 0;
    let highFindings = 0;
    let classicalFindings = 0;
    let activeOverrides = 0;
    const quantumVulnerableAssets = new Set();
    const priorityFindings = [];

    for (const r of riskRows) {
      const payload = r.payload_json ? JSON.parse(r.payload_json) : {};
      const sev = normalizeSeverity(mode === 'automated' ? r.automated_severity : r.effective_severity);
      if (sev === 'Critical') criticalFindings++;
      if (sev === 'High') highFindings++;
      if (r.severity_override_json) activeOverrides++;

      const channel = String(payload.channel || payload.category || '').toLowerCase();
      const isQuantum = channel.includes('quantum') || channel.includes('pqc') || channel.includes('hndl') || String(r.rule_id).toLowerCase().includes('pqc');

      if (isQuantum) {
        exposure[sev].quantum++;
        quantumVulnerableAssets.add(r.asset_id);
      } else {
        exposure[sev].classical++;
        classicalFindings++;
      }

      const impact = Math.min(5, Math.max(1, Number(payload.impact || payload.business_impact || 3)));
      const likelihood = Math.min(5, Math.max(1, Number(payload.likelihood || payload.residual_likelihood || 3)));
      const rowObj = heatmap.find((h) => h.impact === impact);
      if (rowObj) {
        rowObj.cells[likelihood - 1].count++;
      }

      priorityFindings.push({
        id: r.id,
        asset_id: r.asset_id,
        rule_id: r.rule_id,
        component: r.component,
        severity: sev,
        channel: isQuantum ? 'Quantum' : 'Classical',
        summary: payload.title || payload.summary || payload.message || r.rule_id,
      });
    }

    const sevRank = { Critical: 0, High: 1, Medium: 2, Low: 3, Unknown: 4 };
    priorityFindings.sort((a, b) => (sevRank[a.severity] ?? 9) - (sevRank[b.severity] ?? 9));

    const filteredAssets = assetId ? assetRows.filter((a) => a.id === assetId) : assetRows;
    let readyCount = 0;
    for (const a of filteredAssets) {
      const latest = a.latest_json ? JSON.parse(a.latest_json) : null;
      if (latest?.hybrid_groups?.length) readyCount++;
    }

    const quantumReadiness =
      filteredAssets.length === 0
        ? 'Unavailable'
        : `${readyCount}/${filteredAssets.length} Ready`;

    const [recentScanRows] = await pool.query(
      'SELECT id, host, port, status, exit_code, result_json, worker_id, duration_seconds, created_at FROM scans ORDER BY created_at DESC LIMIT 8'
    );
    const recentScans = recentScanRows.map((s) => {
      const rObj = s.result_json ? (typeof s.result_json === 'string' ? JSON.parse(s.result_json) : s.result_json) : null;
      const w = deriveScanWarnings(rObj, s.exit_code, s.host);
      const { result_json: _r, exit_code: _e, ...keep } = s;
      return { ...keep, status: normalizeScanStatus(s.status, w), warnings_count: w.length };
    });

    res.json({
      scans: scanStats,
      assessed_assets: filteredAssets.length,
      critical_findings: criticalFindings,
      high_findings: highFindings,
      quantum_vulnerable_assets: quantumVulnerableAssets.size,
      quantum_readiness: quantumReadiness,
      total_findings: riskRows.length,
      open_classical_findings: classicalFindings,
      active_overrides: activeOverrides,
      heatmap,
      exposure,
      priority_findings: priorityFindings.slice(0, 10),
      recent_scans: recentScans,
    });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.get('/risk/register', async (req, res) => {
  try {
    const assetId = req.query.asset_id;
    let sql = `SELECT id, asset_id, rule_id, component, state, observed, automated_severity,
                      effective_severity, first_seen, last_seen, payload_json, treatment_json, severity_override_json
               FROM risks`;
    const params = [];
    if (assetId) {
      sql += ' WHERE asset_id = ?';
      params.push(assetId);
    }
    sql += ' ORDER BY observed DESC, last_seen DESC';

    const [rows] = await pool.execute(sql, params);
    res.json(
      rows.map((r) => ({
        ...r,
        payload: r.payload_json ? JSON.parse(r.payload_json) : null,
        treatment: r.treatment_json ? (typeof r.treatment_json === 'string' ? JSON.parse(r.treatment_json) : r.treatment_json) : null,
        severity_override: r.severity_override_json ? (typeof r.severity_override_json === 'string' ? JSON.parse(r.severity_override_json) : r.severity_override_json) : null,
      }))
    );
  } catch (err) {
    sendServerError(res, err);
  }
});

router.post('/risk/treatment', requireAdminAuth, requirePermission('write:assessments'), async (req, res) => {
  const { risk_id: riskId, state = 'Open', owner = '', target_date: targetDate = '', notes = '' } = req.body || {};
  if (!riskId) return res.status(400).json({ error: 'risk_id is required.' });
  try {
    // Prompt 21: keep what the change replaces, and ask for a reason to reopen a decided finding.
    const [[cur]] = await pool.execute('SELECT state, treatment_json FROM risks WHERE id = ?', [riskId]);
    if (!cur) return res.status(404).json({ error: 'Risk not found.' });
    const reason = cleanReason(req.body?.reason);
    const change = treatmentChange(cur, { state, owner, target_date: targetDate, notes });
    if (change.reasonRequired && !reason) return res.status(400).json({ error: change.reasonText });
    const treatment = { owner, target_date: targetDate, notes, updated_at: new Date().toISOString(), actor: req.actor };
    await pool.execute('UPDATE risks SET state = ?, treatment_json = ? WHERE id = ?', [
      state,
      JSON.stringify(treatment),
      riskId,
    ]);
    await recordAudit(req.actor, 'risk_treatment', riskId, { state, owner, target_date: targetDate, from: change.from, to: change.to, ...(reason ? { reason } : {}) });
    res.json({ ok: true });
  } catch (err) {
    sendServerError(res, err);
  }
});

// Risk scenarios (prompt 11): separate from the rule findings above, which keep their ids and
// treatment. Reading needs a login; creating or editing needs write:assessments and is audited.
router.get('/risk/scenarios', requireAdminAuth, async (_req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT id, title, description, rating, likelihood, impact, state, owner, created_by, created_at, updated_by, updated_at
       FROM risk_scenarios ORDER BY updated_at DESC`
    );
    const [links] = await pool.query('SELECT scenario_id, risk_id FROM risk_scenario_findings');
    res.json(shapeScenarios(rows, links));
  } catch (err) {
    sendServerError(res, err);
  }
});

async function findingsMissing(conn, ids) {
  const [found] = await conn.query(`SELECT id FROM risks WHERE id IN (${ids.map(() => '?').join(',')})`, ids);
  return unknownIds(ids, found.map((r) => r.id));
}

router.post('/risk/scenarios', requireAdminAuth, requirePermission('write:assessments'), async (req, res) => {
  const v = validateScenario(req.body);
  if (v.error) return res.status(400).json({ error: v.error });
  const s = v.value;
  const conn = await pool.getConnection();
  try {
    const missing = await findingsMissing(conn, s.finding_ids);
    if (missing.length) return res.status(400).json({ error: `Not in the findings register: ${missing.slice(0, 5).join(', ')}${missing.length > 5 ? '…' : ''}` });
    const id = `RS-${crypto.randomUUID().slice(0, 8).toUpperCase()}`;
    const now = toMysqlDate();
    const actor = req.actor || 'admin';
    await conn.beginTransaction();
    await conn.execute(
      `INSERT INTO risk_scenarios (id, title, description, rating, likelihood, impact, state, owner, created_by, created_at, updated_by, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [id, s.title, s.description, s.rating, s.likelihood, s.impact, s.state, s.owner || null, actor, now, actor, now]
    );
    for (const rid of s.finding_ids) {
      await conn.execute('INSERT INTO risk_scenario_findings (scenario_id, risk_id, linked_by, linked_at) VALUES (?, ?, ?, ?)', [id, rid, actor, now]);
    }
    await recordAudit(actor, 'risk_scenario_created', id, { title: s.title, rating: s.rating, findings: s.finding_ids }, conn);
    await conn.commit();
    res.status(201).json({ ok: true, id });
  } catch (err) {
    await conn.rollback().catch(() => {});
    sendServerError(res, err);
  } finally {
    conn.release();
  }
});

router.patch('/risk/scenarios/:id', requireAdminAuth, requirePermission('write:assessments'), async (req, res) => {
  const v = validateScenario(req.body, { partial: true });
  if (v.error) return res.status(400).json({ error: v.error });
  const s = v.value;
  const conn = await pool.getConnection();
  try {
    const [[cur]] = await conn.query('SELECT id, title, description, rating, likelihood, impact, state, owner FROM risk_scenarios WHERE id = ?', [req.params.id]);
    if (!cur) return res.status(404).json({ error: 'Risk scenario not found.' });
    let linkedBefore = null;
    if (s.finding_ids) {
      // A finding already linked stays allowed even if the register no longer lists it.
      const [linked] = await conn.query('SELECT risk_id FROM risk_scenario_findings WHERE scenario_id = ?', [req.params.id]);
      linkedBefore = linked.map((r) => r.risk_id);
      const kept = new Set(linkedBefore);
      const missing = (await findingsMissing(conn, s.finding_ids)).filter((id) => !kept.has(id));
      if (missing.length) return res.status(400).json({ error: `Not in the findings register: ${missing.slice(0, 5).join(', ')}${missing.length > 5 ? '…' : ''}` });
    }
    // Prompt 21: an assessed scenario changes its decision only with a reason; the audit keeps both values.
    const reason = cleanReason(req.body?.reason);
    const change = scenarioChange(cur, s, linkedBefore ? { before: linkedBefore, after: s.finding_ids } : null);
    if (change.reasonRequired && !reason) return res.status(400).json({ error: change.reasonText });
    const now = toMysqlDate();
    const actor = req.actor || 'admin';
    const fields = ['title', 'description', 'rating', 'likelihood', 'impact', 'state', 'owner'].filter((k) => k in s);
    await conn.beginTransaction();
    await conn.execute(
      `UPDATE risk_scenarios SET ${fields.map((k) => `${k} = ?, `).join('')}updated_by = ?, updated_at = ? WHERE id = ?`,
      [...fields.map((k) => (k === 'owner' ? s.owner || null : s[k])), actor, now, req.params.id]
    );
    let diff = null;
    if (s.finding_ids) {
      const [before] = await conn.query('SELECT risk_id FROM risk_scenario_findings WHERE scenario_id = ?', [req.params.id]);
      diff = linkDiff(before.map((r) => r.risk_id), s.finding_ids);
      for (const rid of diff.removed) await conn.execute('DELETE FROM risk_scenario_findings WHERE scenario_id = ? AND risk_id = ?', [req.params.id, rid]);
      for (const rid of diff.added) await conn.execute('INSERT INTO risk_scenario_findings (scenario_id, risk_id, linked_by, linked_at) VALUES (?, ?, ?, ?)', [req.params.id, rid, actor, now]);
    }
    await recordAudit(actor, 'risk_scenario_updated', req.params.id, { fields, from: change.from, to: change.to, ...(diff ? { findings_added: diff.added, findings_removed: diff.removed } : {}), ...(reason ? { reason } : {}) }, conn);
    await conn.commit();
    res.json({ ok: true, id: req.params.id });
  } catch (err) {
    await conn.rollback().catch(() => {});
    sendServerError(res, err);
  } finally {
    conn.release();
  }
});

router.get('/analytics/overview', async (_req, res) => {
  try {
    const [assets] = await pool.query('SELECT id, latest_json FROM assets');
    const protocolCounts = {};
    let hybridReady = 0;

    for (const a of assets) {
      const latest = a.latest_json ? JSON.parse(a.latest_json) : null;
      if (!latest) continue;
      if (latest.hybrid_groups?.length) hybridReady++;
      for (const p of latest.protocols || []) {
        if (p.enabled) {
          const key = `${p.type} ${p.version}`;
          protocolCounts[key] = (protocolCounts[key] || 0) + 1;
        }
      }
    }

    res.json({
      total_assets: assets.length,
      hybrid_ready_assets: hybridReady,
      protocol_counts: protocolCounts,
    });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.get('/reports/export', async (req, res) => {
  try {
    const dateBasis = req.query.date_basis === 'observation' ? 'observation' : 'report';
    const [analytics, [risks], [scans]] = await Promise.all([
      loadEnterpriseAnalytics(pool, { dateBasis }),
      pool.query(
        'SELECT id, asset_id, rule_id, component, state, automated_severity, effective_severity, first_seen, last_seen FROM risks ORDER BY last_seen DESC'
      ),
      pool.query('SELECT id, host, port, status, created_at, completed_at FROM scans ORDER BY created_at DESC LIMIT 50'),
    ]);
    const canonical = buildEnterpriseReport('executive_readiness', {
      analytics,
      dateBasis,
    });
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="zeno-executive-risk-report.json"');
    res.send(
      JSON.stringify(
        {
          generated_at: canonical.generated_at_utc,
          scope: canonical.scope,
          methodology: canonical.methodology,
          reconciliation_manifest: canonical.reconciliation_manifest,
          risks,
        },
        null,
        2
      )
    );
  } catch (err) {
    sendServerError(res, err);
  }
});

router.get('/scans/:id/cbom', async (req, res) => {
  try {
    const version = req.query.version === '1.6' ? '1.6' : '1.7';
    const [rows] = await pool.execute(
      'SELECT id, host, port, request_json, result_json FROM scans WHERE id = ?',
      [req.params.id]
    );
    if (!rows.length) {
      return res.status(404).json({ error: 'Scan not found.' });
    }
    const row = rows[0];
    const result = row.result_json
      ? (typeof row.result_json === 'string' ? JSON.parse(row.result_json) : row.result_json)
      : null;

    const cbom = version === '1.7' && result?.cbom_document
      ? result.cbom_document
      : buildCycloneDxCbom([row], version);
    if (req.query.download === '1') {
      res.setHeader('Content-Disposition', `attachment; filename="cbom-${row.id}-${version}.json"`);
    }
    res.setHeader('Content-Type', 'application/json');
    res.send(JSON.stringify(cbom, null, 2));
  } catch (err) {
    sendServerError(res, err);
  }
});

router.get('/cbom', async (req, res) => {
  try {
    const version = req.query.version === '1.6' ? '1.6' : '1.7';
    const [assets] = await pool.query(
      'SELECT id, host, port, context_json, latest_json FROM assets WHERE latest_json IS NOT NULL'
    );
    const records = assets.map((a) => ({
      host: a.host,
      port: a.port,
      context: a.context_json ? JSON.parse(a.context_json) : {},
      result_json: a.latest_json,
    }));
    const cbom = buildCycloneDxCbom(records, version);
    if (req.query.download === '1') {
      res.setHeader('Content-Disposition', `attachment; filename="zeno-cbom-${version}.json"`);
    }
    res.setHeader('Content-Type', 'application/json');
    res.send(JSON.stringify(cbom, null, 2));
  } catch (err) {
    sendServerError(res, err);
  }
});

function resolvePublicSaasApiUrl(req) {
  if (process.env.PUBLIC_API_URL && process.env.PUBLIC_API_URL.trim()) {
    return process.env.PUBLIC_API_URL.trim().replace(/\/+$/, '');
  }
  const forwardedProto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim();
  const proto = forwardedProto || req.protocol || 'http';
  const host = req.get('host') || 'localhost:8010';
  const base = (req.baseUrl || '/api').replace(/\/+$/, '');
  return `${proto}://${host}${base}`;
}

function containerApiUrl(url) {
  // Inside the container, localhost is the container itself: reach the host instead.
  return url.replace(/^(https?:\/\/)(localhost|127\.0\.0\.1|\[::1\])(?=[:/]|$)/i, '$1host.docker.internal');
}

router.get('/workers/setup-info', requireAdminAuth, (req, res) => {
  const bundle = bundleStatus();
  const apiUrl = resolvePublicSaasApiUrl(req);
  res.json({
    saas_api_url: apiUrl,
    container_api_url: containerApiUrl(apiUrl),
    token_configured: Boolean((process.env.WORKER_TOKEN || '').trim()),
    bundle_ready: bundle.ready,
    bundle_files: bundle.fileCount,
    bundle_source: bundle.source,
    bundle_searched: bundle.ready ? undefined : bundle.searched,
    poll_interval: 60,
    default_windows_dir: 'C:\\ZenoWorker',
    default_linux_dir: '/opt/zeno-worker',
  });
});

// The installer embeds WORKER_TOKEN, so only the admin role may download it.
router.get('/workers/download-installer', requireAdminAuth, requirePermission('admin'), async (req, res) => {
  const osType = String(req.query.os || 'windows').toLowerCase() === 'linux' ? 'linux' : 'windows';
  const rawWorkerId = String(req.query.worker_id || 'zeno-worker-01').trim();
  const workerId = rawWorkerId.replace(/[^A-Za-z0-9._-]/g, '').slice(0, 64) || 'zeno-worker-01';
  const saasApiUrl = String(req.query.api_url || resolvePublicSaasApiUrl(req)).trim().replace(/\/+$/, '');
  if (!/^https?:\/\/[A-Za-z0-9.\-_:[\]]+(\/[A-Za-z0-9._~\-/]*)?$/.test(saasApiUrl)) {
    return res.status(400).json({ error: 'Server URL must look like https://server.example.com/api (letters, digits, dots, dashes, slashes only).' });
  }
  const workerToken = (process.env.WORKER_TOKEN || '').trim();
  if (!workerToken) {
    return res.status(409).json({ error: 'WORKER_TOKEN is not set on the server, so a scanner cannot sign in. Set it in backend/.env and restart the backend.' });
  }
  const bundle = bundleStatus();
  if (!bundle.ready) {
    return res.status(409).json({
      error: `The scanner package is not on the server. Upload the worker folder to ${bundle.searched[0]}, or run "npm run pack-worker" and upload backend/worker-bundle.tar.gz, then restart the backend.`,
    });
  }
  const defaultDir = osType === 'linux' ? '/opt/zeno-worker' : 'C:\\ZenoWorker';
  const unsafe = osType === 'linux' ? /[;&|`$<>"'\\!*?(){}\s]/g : /[;&|`$<>"'%^!()*?]/g;
  const installDir = String(req.query.install_dir || defaultDir).trim().replace(unsafe, '') || defaultDir;
  const containerUrl = containerApiUrl(saasApiUrl);
  const container = (/^zeno[-_]/i.test(workerId) ? workerId : `zeno-${workerId}`).slice(0, 63);

  await recordAudit(req.actor || 'admin', 'worker_installer_downloaded', workerId,
    `Downloaded ${osType} scanner setup for ${workerId} -> ${saasApiUrl}`);

  const compose = [
    'services:',
    '  zeno-worker:',
    '    build: .',
    `    container_name: ${container}`,
    '    restart: unless-stopped',
    '    env_file: .env',
    '    extra_hosts:',
    '      - "host.docker.internal:host-gateway"',
    '    volumes:',
    '      - ./scans:/app/scans',
    '      # Source code to scan: put project folders in ./code. Read only; nothing is built or run.',
    '      - ./code:/app/code:ro',
    '      - ./config:/app/config:ro',
    // Least privilege: the scanner only opens outgoing connections. DAC_OVERRIDE keeps a host-owned
    // ./scans folder writable for root in the container.
    '    security_opt:',
    '      - no-new-privileges:true',
    '    cap_drop:',
    '      - ALL',
    '    cap_add:',
    '      - DAC_OVERRIDE',
    '    mem_limit: 1g',
    '    cpus: 2',
    '    pids_limit: 256',
  ];

  if (osType === 'linux') {
    const sh = `#!/usr/bin/env bash
# Zeno scanner setup for Linux (Docker). Generated by Collection Setup.
# Scanner ID: ${workerId}   Folder: ${installDir}   Server: ${saasApiUrl}
# This file contains the scanner sign-in token. Keep it private and delete it after setup.
set -euo pipefail

INSTALL_DIR="${installDir}"
SERVER_URL="${saasApiUrl}"
CONTAINER_API_URL="${containerUrl}"
WORKER_TOKEN="${workerToken}"
WORKER_ID="${workerId}"
CONTAINER="${container}"

fail() { echo; echo "[ERROR] $1"; exit 1; }

echo "Zeno scanner setup  |  ID: \${WORKER_ID}  |  Folder: \${INSTALL_DIR}"
echo

echo "[1/6] Checking Docker..."
command -v docker >/dev/null 2>&1 || fail "Docker is not installed. Ubuntu/Debian: curl -fsSL https://get.docker.com -o get-docker.sh && sudo sh get-docker.sh && sudo systemctl enable --now docker   (RHEL/Rocky/Alma: see User Guide > Connect scanner > Install Docker). Then run this file again."
docker info >/dev/null 2>&1 || fail "Docker is installed but not running, or this user cannot use it. Start Docker, or run: sudo bash $0"
docker compose version >/dev/null 2>&1 || fail "The Docker Compose plugin is missing (the 'docker compose' command). Install docker-compose-plugin."
command -v curl >/dev/null 2>&1 || fail "curl is not installed."
command -v tar >/dev/null 2>&1 || fail "tar is not installed."

echo "[2/6] Checking the server at \${SERVER_URL} ..."
curl -fsS --max-time 15 "\${SERVER_URL}/health" >/dev/null || fail "Cannot reach \${SERVER_URL}. Check the URL, DNS and that outbound HTTPS from this machine is allowed."

echo "[3/6] Downloading the scanner..."
mkdir -p "\${INSTALL_DIR}/scans" "\${INSTALL_DIR}/config" || fail "Cannot create \${INSTALL_DIR}. Run with sudo, or choose a folder you own."
curl -fsS --max-time 300 -H "Authorization: Bearer \${WORKER_TOKEN}" -o "\${INSTALL_DIR}/zeno-worker.tar.gz" "\${SERVER_URL}/worker/bundle" \\
  || fail "Download failed. The server refused the token or the download stopped. Download a new setup file and try again."
tar -xzf "\${INSTALL_DIR}/zeno-worker.tar.gz" -C "\${INSTALL_DIR}" || fail "The downloaded scanner file is damaged. Try again."
rm -f "\${INSTALL_DIR}/zeno-worker.tar.gz"

echo "[4/6] Writing the configuration..."
umask 077
cat > "\${INSTALL_DIR}/.env" <<ENV
SSLSCAN_API_URL=\${CONTAINER_API_URL}
WORKER_TOKEN=\${WORKER_TOKEN}
WORKER_ID=\${WORKER_ID}
POLL_INTERVAL=60
ENV
umask 022
cat > "\${INSTALL_DIR}/docker-compose.yml" <<'YML'
${compose.join('\n')}
YML

echo "[5/6] Building and starting the scanner (the first build takes a few minutes)..."
cd "\${INSTALL_DIR}"
docker compose up -d --build || fail "Docker could not build or start the scanner. See the messages above."

echo "[6/6] Waiting for the scanner to sign in..."
for i in $(seq 1 24); do
  if docker logs "\${CONTAINER}" 2>&1 | grep -q "Heartbeat sent"; then
    echo
    echo "[OK] Scanner '\${WORKER_ID}' is running and connected. It shows as Connected in Collection Setup."
    echo "     Logs:  docker logs -f \${CONTAINER}"
    echo "     Tools: docker exec \${CONTAINER} python worker.py --doctor"
    exit 0
  fi
  if docker logs "\${CONTAINER}" 2>&1 | grep -q "HEARTBEAT_ERROR"; then break; fi
  sleep 5
done
echo
echo "[WARN] The scanner started but has not signed in yet. Last log lines:"
docker logs --tail 15 "\${CONTAINER}" 2>&1 || true
echo
echo "If it says it cannot connect: the container uses \${CONTAINER_API_URL}."
echo "Fix SSLSCAN_API_URL in \${INSTALL_DIR}/.env, then run: cd \${INSTALL_DIR} && docker compose up -d"
exit 1
`;
    res.setHeader('Content-Type', 'text/x-shellscript; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="zeno-worker-setup-${workerId}.sh"`);
    return res.send(sh);
  }

  const composeEcho = compose.map((l) => `  echo ${l}`).join('\n');
  const bat = `@echo off
setlocal
title Zeno scanner setup - ${workerId}
REM Zeno scanner setup for Windows (Docker Desktop). Generated by Collection Setup.
REM Scanner ID: ${workerId}   Folder: ${installDir}   Server: ${saasApiUrl}
REM This file contains the scanner sign-in token. Keep it private and delete it after setup.

set "INSTALL_DIR=${installDir}"
set "SERVER_URL=${saasApiUrl}"
set "CONTAINER_API_URL=${containerUrl}"
set "WORKER_TOKEN=${workerToken}"
set "WORKER_ID=${workerId}"
set "CONTAINER=${container}"

echo Zeno scanner setup  ^|  ID: %WORKER_ID%  ^|  Folder: %INSTALL_DIR%
echo.

echo [1/6] Checking Docker...
where docker >nul 2>&1 || goto :no_docker
docker info >nul 2>&1 || goto :docker_off
docker compose version >nul 2>&1 || goto :no_compose
where curl.exe >nul 2>&1 || goto :no_tools
where tar.exe >nul 2>&1 || goto :no_tools

echo [2/6] Checking the server at %SERVER_URL% ...
curl.exe -fsS --max-time 15 "%SERVER_URL%/health" >nul || goto :no_server

echo [3/6] Downloading the scanner...
if not exist "%INSTALL_DIR%\\scans" mkdir "%INSTALL_DIR%\\scans" || goto :no_folder
if not exist "%INSTALL_DIR%\\config" mkdir "%INSTALL_DIR%\\config"
curl.exe -fsS --max-time 300 -H "Authorization: Bearer %WORKER_TOKEN%" -o "%INSTALL_DIR%\\zeno-worker.tar.gz" "%SERVER_URL%/worker/bundle" || goto :no_bundle
tar.exe -xzf "%INSTALL_DIR%\\zeno-worker.tar.gz" -C "%INSTALL_DIR%" || goto :bad_bundle
del /q "%INSTALL_DIR%\\zeno-worker.tar.gz"

echo [4/6] Writing the configuration...
> "%INSTALL_DIR%\\.env" (
  echo SSLSCAN_API_URL=%CONTAINER_API_URL%
  echo WORKER_TOKEN=%WORKER_TOKEN%
  echo WORKER_ID=%WORKER_ID%
  echo POLL_INTERVAL=60
)
> "%INSTALL_DIR%\\docker-compose.yml" (
${composeEcho}
)

echo [5/6] Building and starting the scanner - the first build takes a few minutes...
cd /d "%INSTALL_DIR%"
docker compose up -d --build || goto :build_failed

echo [6/6] Waiting for the scanner to sign in...
for /l %%i in (1,1,24) do (
  docker logs %CONTAINER% 2>&1 | findstr /c:"Heartbeat sent" >nul && goto :connected
  docker logs %CONTAINER% 2>&1 | findstr /c:"HEARTBEAT_ERROR" >nul && goto :not_connected
  timeout /t 5 /nobreak >nul
)
goto :not_connected

:connected
echo.
echo [OK] Scanner "%WORKER_ID%" is running and connected. It shows as Connected in Collection Setup.
echo      Logs:  docker logs -f %CONTAINER%
echo      Tools: docker exec %CONTAINER% python worker.py --doctor
goto :end

:not_connected
echo.
echo [WARN] The scanner started but has not signed in yet. Last log lines:
docker logs --tail 15 %CONTAINER%
echo.
echo If it says it cannot connect: the container uses %CONTAINER_API_URL%
echo Fix SSLSCAN_API_URL in "%INSTALL_DIR%\\.env", then run: docker compose up -d   in that folder.
goto :end

:no_docker
echo [ERROR] Docker is not installed.
echo   1. In PowerShell as Administrator run:  wsl --install   then restart the computer.
echo   2. Install Docker Desktop:  winget install -e --id Docker.DockerDesktop
echo      or download it from https://www.docker.com/products/docker-desktop/
echo   3. Start Docker Desktop, wait for "Engine running", then run this file again.
echo   Full steps: User Guide - Connect scanner - Install Docker.
goto :end
:docker_off
echo [ERROR] Docker Desktop is installed but not running. Start Docker Desktop, wait until it says running, then run this file again.
goto :end
:no_compose
echo [ERROR] "docker compose" is not available. Update Docker Desktop.
goto :end
:no_tools
echo [ERROR] curl.exe or tar.exe is missing. They come with Windows 10 version 1803 or later.
goto :end
:no_server
echo [ERROR] Cannot reach %SERVER_URL%. Check the URL, DNS and that outbound HTTPS from this machine is allowed.
goto :end
:no_folder
echo [ERROR] Cannot create "%INSTALL_DIR%". Choose a folder you can write to.
goto :end
:no_bundle
echo [ERROR] Download failed. The server refused the token or the download stopped. Download a new setup file and try again.
goto :end
:bad_bundle
echo [ERROR] The downloaded scanner file is damaged. Try again.
goto :end
:build_failed
echo [ERROR] Docker could not build or start the scanner. See the messages above.
goto :end

:end
echo.
pause
endlocal
`;
  res.setHeader('Content-Type', 'application/x-bat; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="zeno-worker-setup-${workerId}.bat"`);
  return res.send(bat.replace(/\r?\n/g, '\r\n'));
});

router.get('/worker-logs', async (_req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT id, worker_id, scan_id, direction, event_type, status, message, payload_json, created_at
       FROM worker_logs
       ORDER BY id DESC
       LIMIT 100`
    );
    res.json(
      rows.map((r) => ({
        ...r,
        payload: r.payload_json ? JSON.parse(r.payload_json) : null,
      }))
    );
  } catch (err) {
    sendServerError(res, err);
  }
});

router.get('/audit', async (req, res) => {
  try {
    const limit = Math.max(1, Math.min(1000, Number.parseInt(req.query.limit, 10) || 100));
    // Optional ?subject=a,b (prompt 21): the change history of named records only. Read-only.
    const subjects = auditSubjects(req.query.subject);
    const [rows] = subjects.length
      ? await pool.query('SELECT * FROM audit_logs WHERE subject IN (?) ORDER BY id DESC LIMIT ?', [subjects, limit])
      : await pool.query('SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?', [limit]);
    res.json(rows);
  } catch (err) {
    sendServerError(res, err);
  }
});

export default router;
