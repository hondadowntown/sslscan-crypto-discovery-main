import crypto from 'node:crypto';
import express from 'express';
import pool, { recordAudit, recordWorkerLog, toMysqlDate } from '../db.js';
import { cleanRiskComponent, riskIdFor } from '../services/riskStore.js';
import { requireWorkerAuth } from '../auth.js';
import { buildWorkerBundle } from '../services/workerBundle.js';
import { loadEnterpriseAnalytics, syncEnterpriseCatalogAfterScan } from '../services/evidenceProcessor.js';
import {
  checkIdempotencyLedger,
  computeTenantNetworkAssetId,
  persistCanonicalEntitiesInTx,
  recordIdempotencyLedger,
} from '../services/canonicalPersistence.js';
import {
  evaluateApiCompatibility,
  loadScannerSaasContract,
  validateContractOperation,
} from '../services/scannerContractValidator.js';
import { canDispatchJobToScanner, sanitizeUntrustedPayload } from '../services/securityGuard.js';
import { isCloudScanRequest } from '../services/cloudScan.js';
import { isCodeScanRequest } from '../services/codeScan.js';
import { parseRequestJson } from '../services/scanQueue.js';
import { sendServerError } from '../services/httpErrors.js';

const router = express.Router();

router.use(requireWorkerAuth);

// Scanner source for the Collection Setup scripts (needs the scanner token).
router.get('/bundle', async (req, res) => {
  try {
    const { gz, fileCount } = buildWorkerBundle();
    await recordAudit(req.scanner?.id || 'scanner', 'worker_bundle_downloaded', req.scanner?.id || 'shared-token', `Scanner bundle downloaded (${fileCount} files)`);
    res.setHeader('Content-Type', 'application/gzip');
    res.setHeader('Content-Disposition', 'attachment; filename="zeno-worker.tar.gz"');
    res.setHeader('Cache-Control', 'no-store');
    res.send(gz);
  } catch (err) {
    sendServerError(res, err);
  }
});

router.post('/register', async (req, res) => {
  try {
    const { sanitized } = sanitizeUntrustedPayload(req.body || {});
    const val = validateContractOperation('register', sanitized, 'request');
    if (!val.valid) return res.status(400).json({ error: val.errors.join(' ') });

    const workerId = req.scanner?.credential_mode === 'per_scanner_enrolled' ? req.scanner.id : sanitized.worker_id;
    const orgId = req.scanner?.org_id || sanitized.org_id || 'org-default';
    const compat = evaluateApiCompatibility(sanitized.schema_version || req.headers['x-schema-version'] || '2.0');
    const nowSql = toMysqlDate();

    const [existing] = await pool.execute('SELECT registration_state, is_active FROM workers WHERE id = ?', [workerId]);
    const regState = existing.length ? existing[0].registration_state : (req.scanner?.credential_mode === 'per_scanner_enrolled' ? 'pending_approval' : 'approved');

    await pool.execute(
      `INSERT INTO workers
       (id, org_id, network_zone, display_name, hostname, location, hosting_provider, scanner_version,
        docker_available, status, last_seen, available_engines_json, max_concurrent_jobs,
        api_schema_version, registration_state, is_active, metadata)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'online', ?, ?, ?, ?, ?, TRUE, ?)
       ON DUPLICATE KEY UPDATE
         hostname = VALUES(hostname),
         location = COALESCE(VALUES(location), location),
         hosting_provider = COALESCE(VALUES(hosting_provider), hosting_provider),
         scanner_version = COALESCE(VALUES(scanner_version), scanner_version),
         available_engines_json = COALESCE(VALUES(available_engines_json), available_engines_json),
         api_schema_version = VALUES(api_schema_version),
         status = 'online',
         last_seen = VALUES(last_seen)`,
      [
        workerId,
        orgId,
        sanitized.network_zone || 'default',
        sanitized.display_name || sanitized.hostname || workerId,
        sanitized.hostname,
        sanitized.location || null,
        sanitized.hosting_provider || null,
        sanitized.scanner_version || null,
        Boolean(sanitized.docker_available),
        nowSql,
        JSON.stringify(sanitized.capabilities || Object.keys(sanitized.tools || {})),
        Number(sanitized.max_concurrent_jobs || 2),
        compat.schema_version,
        regState,
        JSON.stringify({ tools: sanitized.tools || {}, registered_at: nowSql }),
      ]
    );

    await recordAudit(workerId, 'scanner_registered', workerId, `Scanner ${workerId} registered (state=${regState}, schema=${compat.schema_version})`);
    res.json({
      ok: true,
      worker_id: workerId,
      org_id: orgId,
      registration_state: regState,
      api_compatibility: compat,
      contract_version: loadScannerSaasContract().contract_version,
    });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.post('/heartbeat', async (req, res) => {
  try {
    const { sanitized } = sanitizeUntrustedPayload(req.body || {});
    const {
      worker_id: rawWorkerId,
      hostname = 'remote-worker',
      scanner_version: scannerVersion = null,
      docker_available: dockerAvailable = false,
      metadata = {},
    } = sanitized;

    const workerId = req.scanner?.credential_mode === 'per_scanner_enrolled' ? req.scanner.id : rawWorkerId;
    if (!workerId) {
      return res.status(400).json({ error: 'worker_id is required.' });
    }
    const orgId = req.scanner?.org_id || 'org-default';
    const compat = evaluateApiCompatibility(sanitized.schema_version || req.headers['x-schema-version'] || '2.0');

    await pool.execute(
      `INSERT INTO workers (id, org_id, hostname, scanner_version, docker_available, status, api_schema_version, last_seen, metadata)
       VALUES (?, ?, ?, ?, ?, 'online', ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         hostname = VALUES(hostname),
         scanner_version = VALUES(scanner_version),
         docker_available = VALUES(docker_available),
         api_schema_version = VALUES(api_schema_version),
         status = 'online',
         last_seen = VALUES(last_seen),
         metadata = VALUES(metadata)`,
      [workerId, orgId, hostname, scannerVersion, Boolean(dockerAvailable), compat.schema_version, toMysqlDate(), JSON.stringify(metadata)]
    );

    const [wRows] = await pool.execute('SELECT registration_state, is_active FROM workers WHERE id = ?', [workerId]);
    const regState = wRows[0]?.registration_state || 'approved';

    await recordWorkerLog(workerId, null, 'outgoing', 'heartbeat', 'ok', `Heartbeat from ${hostname} (${scannerVersion || 'unknown'})`, {
      hostname,
      scanner_version: scannerVersion,
      docker_available: Boolean(dockerAvailable),
    });

    res.json({
      ok: true,
      server_time: new Date().toISOString(),
      registration_state: regState,
      is_active: wRows[0]?.is_active !== 0,
      api_compatibility: compat,
    });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.get('/jobs', async (req, res) => {
  const workerId = req.scanner?.credential_mode === 'per_scanner_enrolled'
    ? req.scanner.id
    : String(req.query.worker_id || req.scanner?.id || 'remote-worker');
  const orgId = req.scanner?.org_id || 'org-default';
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();

    // 1a. A stop was asked for but the scanner stopped renewing its lease (crashed, switched off):
    //     finish the stop here instead of leaving the job in "Cancel Requested" for ever.
    await conn.execute(
      `UPDATE scans
       SET status = 'Cancelled', control_action = 'cancelled', control_ack_at = ?, completed_at = COALESCE(completed_at, ?),
           lease_id = NULL, lease_expires_at = NULL,
           message = 'Stopped. The scanner did not confirm the stop before its lease ran out.'
       WHERE status = 'Cancel Requested' AND lease_expires_at IS NOT NULL AND lease_expires_at < UTC_TIMESTAMP(3)`,
      [toMysqlDate(), toMysqlDate()]
    );

    // 1. Reclaim stale expired job leases safely back to Queued (Section 26)
    await conn.execute(
      `UPDATE scans
       SET status = 'Queued', worker_id = NULL, lease_id = NULL, lease_expires_at = NULL,
           message = 'Previous scanner lease expired; re-queued automatically.'
       WHERE status = 'Running' AND lease_expires_at IS NOT NULL AND lease_expires_at < UTC_TIMESTAMP(3)`
    );

    // 2. Load scanner fleet profile & active job load
    const [wRows] = await conn.execute('SELECT * FROM workers WHERE id = ? LIMIT 1', [workerId]);
    const [[loadRow]] = await conn.execute(
      `SELECT COUNT(*) AS cnt FROM scans WHERE worker_id = ? AND status IN ('Running', 'Request Sent', 'Pause Requested')`,
      [workerId]
    );
    const scannerProfile = wRows.length
      ? { ...wRows[0], active_jobs_count: Number(loadRow?.cnt || 0) }
      : {
          id: workerId,
          org_id: orgId,
          registration_state: req.scanner?.registration_state || 'approved',
          is_active: req.scanner?.is_active !== false,
          max_concurrent_jobs: 4,
          active_jobs_count: Number(loadRow?.cnt || 0),
          api_schema_version: req.scanner?.api_schema_version || '2.0',
        };

    // 3. Find first candidate queued job in the same tenant that passes Authorized + Compatible Dispatch Gate
    const [candidates] = await conn.execute(
      `SELECT id, host, port, org_id, network_zone, request_json, created_at
       FROM scans
       WHERE status IN ('Request Created', 'Queued') AND org_id = ?
       ORDER BY created_at ASC
       LIMIT 25
       FOR UPDATE`,
      [orgId]
    );

    let chosenJob = null;
    for (const cand of candidates) {
      const check = canDispatchJobToScanner(cand, scannerProfile);
      if (check.allowed) {
        chosenJob = cand;
        break;
      }
    }

    if (!chosenJob) {
      await conn.commit();
      return res.json({ job: null });
    }

    const job = chosenJob;
    const startedAt = toMysqlDate();
    const leaseId = `lease_${crypto.randomBytes(12).toString('hex')}`;
    const ttlSec = loadScannerSaasContract().lease_defaults?.lease_ttl_seconds || 300;
    const leaseExpIso = new Date(Date.now() + ttlSec * 1000).toISOString();
    const leaseExpSql = toMysqlDate(leaseExpIso);

    await conn.execute(
      `UPDATE scans
       SET status = 'Running', current_stage = 'scope_validation', worker_id = ?,
           lease_id = ?, lease_expires_at = ?, started_at = ?, message = ?
       WHERE id = ?`,
      [workerId, leaseId, leaseExpSql, startedAt, `Leased (${leaseId.slice(0, 12)}) to authorized scanner (${workerId}).`, job.id]
    );
    await recordAudit(workerId, 'job_leased', job.id, `Leased scan ${job.id} to ${workerId} until ${leaseExpIso}`, conn);
    await recordWorkerLog(
      workerId,
      job.id,
      'incoming',
      'job_dispatched',
      'ok',
      `Dispatched scan ${job.id} (${job.host}${Number(job.port) > 0 ? `:${job.port}` : ''}) with lease ${leaseId}`,
      typeof job.request_json === 'string' ? JSON.parse(job.request_json) : job.request_json,
      conn
    );

    const assetId = computeTenantNetworkAssetId({ orgId: job.org_id, networkZone: job.network_zone, host: job.host, port: job.port });
    const [assetRows] = await conn.execute(
      'SELECT context_json, context_revision FROM assets WHERE id = ?',
      [assetId]
    );

    await conn.commit();

    const request = typeof job.request_json === 'string' ? JSON.parse(job.request_json) : job.request_json;
    const context = assetRows.length && assetRows[0].context_json
      ? (typeof assetRows[0].context_json === 'string' ? JSON.parse(assetRows[0].context_json) : assetRows[0].context_json)
      : null;

    res.json({
      job: {
        id: job.id,
        host: job.host,
        port: job.port,
        org_id: job.org_id || 'org-default',
        network_zone: job.network_zone || 'default',
        lease_id: leaseId,
        lease_expires_at: leaseExpIso,
        request,
        context,
        context_revision: assetRows.length ? assetRows[0].context_revision : 0,
      },
    });
  } catch (err) {
    await conn.rollback();
    sendServerError(res, err);
  } finally {
    conn.release();
  }
});

router.post('/jobs/:id/lease', async (req, res) => {
  try {
    const scanId = req.params.id;
    const { worker_id: rawWorkerId, lease_id: leaseId } = req.body || {};
    const workerId = req.scanner?.credential_mode === 'per_scanner_enrolled' ? req.scanner.id : rawWorkerId;
    if (!workerId || !leaseId) return res.status(400).json({ error: 'worker_id and lease_id are required.' });

    const [rows] = await pool.execute('SELECT worker_id, lease_id, status, control_action FROM scans WHERE id = ?', [scanId]);
    if (!rows.length) return res.status(404).json({ error: 'Scan job not found.' });
    if (rows[0].worker_id !== workerId || rows[0].lease_id !== leaseId) {
      return res.status(409).json({ error: 'Lease ownership mismatch; job lease is no longer held by this scanner.' });
    }
    const ttlSec = loadScannerSaasContract().lease_defaults?.lease_ttl_seconds || 300;
    const nextExpIso = new Date(Date.now() + ttlSec * 1000).toISOString();
    await pool.execute('UPDATE scans SET lease_expires_at = ? WHERE id = ?', [toMysqlDate(nextExpIso), scanId]);
    res.json({
      ok: true,
      scan_id: scanId,
      lease_id: leaseId,
      lease_expires_at: nextExpIso,
      control_action: rows[0].control_action || 'none',
    });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.get('/asset-decisions', async (req, res) => {
  try {
    const orgId = req.scanner?.org_id || 'org-default';
    const [assetRows] = await pool.execute(
      'SELECT id, host, network_zone, manual_overrides_json, verified_by, verified_at FROM assets WHERE org_id = ? AND verified_by IS NOT NULL ORDER BY verified_at DESC LIMIT 200',
      [orgId]
    );
    const [scopeRows] = await pool.execute('SELECT items_json FROM scan_scopes WHERE org_id = ?', [orgId]);
    const exclSet = new Set();
    for (const s of scopeRows) {
      const items = typeof s.items_json === 'string' ? JSON.parse(s.items_json) : (s.items_json || []);
      for (const it of items) (it.exclusions || []).forEach((e) => exclSet.add(e));
    }
    res.json({
      ok: true,
      org_id: orgId,
      decisions: assetRows.map((a) => ({
        asset_id: a.id,
        host: a.host,
        network_zone: a.network_zone,
        verified_by: a.verified_by,
        verified_at: a.verified_at,
        manual_overrides: typeof a.manual_overrides_json === 'string' ? JSON.parse(a.manual_overrides_json) : a.manual_overrides_json,
      })),
      exclusions: Array.from(exclSet),
    });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.post('/progress', async (req, res) => {
  try {
    const b = req.body || {};
    const scanId = b.scan_id;
    const workerId = b.worker_id || 'remote-worker';
    if (!scanId) return res.status(400).json({ error: 'scan_id is required.' });

    const [rows] = await pool.execute('SELECT status, control_action, progress_json FROM scans WHERE id = ?', [scanId]);
    if (!rows.length) return res.status(404).json({ error: 'Scan not found.' });
    const cur = rows[0];
    const prevProg = cur.progress_json ? (typeof cur.progress_json === 'string' ? JSON.parse(cur.progress_json) : cur.progress_json) : {};
    const completedStages = Array.from(new Set([...(prevProg.completed_stages || []), ...(b.completed_stages || [])]));
    const nextProg = {
      ...prevProg,
      ...b.counters,
      current_stage: b.current_stage || prevProg.current_stage || 'scope_validation',
      completed_stages: completedStages,
      updated_at: new Date().toISOString(),
    };

    const keepStatus = ['Pause Requested', 'Paused', 'Resume Requested', 'Cancel Requested', 'Cancelled'].includes(cur.status);
    await pool.execute(
      `UPDATE scans
       SET status = ?, worker_id = ?, current_stage = ?, progress_json = ?, message = COALESCE(?, message)
       WHERE id = ?`,
      [
        keepStatus ? cur.status : 'Running',
        workerId,
        nextProg.current_stage,
        JSON.stringify(nextProg),
        b.message || null,
        scanId,
      ]
    );
    res.json({ ok: true, control_action: cur.control_action || 'none', status: cur.status });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.get('/control/:id', async (req, res) => {
  try {
    const [rows] = await pool.execute('SELECT status, control_action FROM scans WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ error: 'Scan not found.' });
    res.json({ ok: true, status: rows[0].status, control_action: rows[0].control_action || 'none' });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.post('/control-ack', async (req, res) => {
  try {
    const { scan_id: scanId, worker_id: workerId = 'remote-worker', ack_state: ackState } = req.body || {};
    if (!scanId || !['paused', 'running', 'cancelled'].includes(ackState)) {
      return res.status(400).json({ error: 'scan_id and valid ack_state (paused|running|cancelled) are required.' });
    }
    const nowSql = toMysqlDate();
    let status = 'Running';
    let ctrl = 'none';
    let completedSql = null;
    if (ackState === 'paused') {
      status = 'Paused';
      ctrl = 'paused';
    } else if (ackState === 'cancelled') {
      status = 'Cancelled';
      ctrl = 'cancelled';
      completedSql = nowSql;
    }

    await pool.execute(
      `UPDATE scans
       SET status = ?, control_action = ?, control_ack_at = ?, completed_at = COALESCE(?, completed_at),
           message = ?
       WHERE id = ?`,
      [status, ctrl, nowSql, completedSql, `Independent worker (${workerId}) acknowledged ${ackState}.`, scanId]
    );
    await recordAudit(workerId, `worker_ack_${ackState}`, scanId, `Worker ${workerId} acknowledged ${ackState}.`);
    res.json({ ok: true, scan_id: scanId, status, control_action: ctrl, acknowledged_at: nowSql });
  } catch (err) {
    sendServerError(res, err);
  }
});

// Shared by POST /results and by the last piece of a chunked upload (POST /results/chunk).
// Uses only req.body, req.headers and req.scanner.
async function handleResults(req, res) {
  // Section 28: Treat ALL inbound scanner payloads as untrusted & sanitize before validation/storage!
  const { sanitized: body, stats: secStats } = sanitizeUntrustedPayload(req.body || {});
  const contractVal = validateContractOperation('submit_results', { ...body, scan_id: body.scan_id || 'direct', worker_id: body.worker_id || req.scanner?.id || 'remote-worker' }, 'request');
  if (!contractVal.valid) {
    return res.status(400).json({ error: `Contract validation failed: ${contractVal.errors.join(' ')}` });
  }

  const workerId = req.scanner?.credential_mode === 'per_scanner_enrolled' ? req.scanner.id : (body.worker_id || 'remote-worker');
  const orgId = req.scanner?.org_id || 'org-default';
  const networkZone = req.scanner?.network_zone || body.request?.network_zone || 'default';
  const idempotencyKey = req.headers['idempotency-key'] || body.idempotency_key || null;
  const result = body.result;

  const scanId = body.scan_id || crypto.randomBytes(6).toString('hex');
  const host = result.target.host;
  const port = Number(result.target.port || 0);
  const assetId = computeTenantNetworkAssetId({ orgId, networkZone, host, port });
  const completedAt = toMysqlDate(body.completed_at);
  const startedAt = toMysqlDate(body.started_at || body.completed_at);
  const hasWarnings = Array.isArray(result.warnings) && result.warnings.length > 0;
  const discoveryStatus = result.partial_scan
    ? 'Partially Completed'
    : hasWarnings
      ? 'Completed with Warnings'
      : (body.discovery_status && body.discovery_status !== 'Completed with Warnings' ? body.discovery_status : 'Completed');
  const assessment = body.assessment || null;

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();

    // Section 24 & 26: Durable Server-Side Idempotency Replay Guard
    const idemCheck = await checkIdempotencyLedger(conn, {
      idempotencyKey,
      endpoint: '/api/worker/results',
      payload: body,
      orgId,
    });
    if (idemCheck.conflict) {
      await conn.rollback();
      return res.status(409).json({ error: 'Idempotency-Key conflict: payload differs from previously accepted receipt.' });
    }
    if (idemCheck.hit && idemCheck.cachedResponse) {
      await conn.commit();
      return res.json({ ...idemCheck.cachedResponse, idempotent_replay: true });
    }

    const [existing] = await conn.execute('SELECT id, worker_id, org_id, status, request_json FROM scans WHERE id = ?', [scanId]);
    if (existing.length && existing[0].status === 'Cancelled') {
      // The operator stopped this scan. Late results (a scan that finished anyway, or a spooled
      // retry) are acknowledged so the scanner drops them, but they do not reopen the scan.
      await conn.rollback();
      return res.json({ ok: true, scan_id: scanId, ignored: true, reason: 'Scan was stopped by an operator; results were not stored.' });
    }
    if (existing.length && existing[0].org_id && existing[0].org_id !== orgId) {
      await conn.rollback();
      return res.status(403).json({ error: 'Tenant isolation violation: scanner cannot submit results for another organization.' });
    }
    if (existing.length && req.scanner?.credential_mode === 'per_scanner_enrolled' && existing[0].worker_id && existing[0].worker_id !== workerId) {
      await conn.rollback();
      return res.status(403).json({ error: `Scanner identity mismatch: job ${scanId} is assigned to ${existing[0].worker_id}.` });
    }
    // Source code and cloud results belong to the scan only: no asset, risk or catalogue entry. Decided by what was
    // requested, not by what the scanner says it sent.
    const requested = existing.length ? parseRequestJson(existing[0].request_json) : null;
    if (isCodeScanRequest(requested) || isCloudScanRequest(requested)) {
      const kind = isCloudScanRequest(requested) ? 'cloud' : 'code';
      await conn.execute(
        `UPDATE scans SET status = ?, discovery_status = ?, assessment_status = 'complete', worker_id = ?, result_json = ?,
             message = ?, exit_code = ?, duration_seconds = ?, completed_at = ?, lease_id = NULL, lease_expires_at = NULL
         WHERE id = ?`,
        [discoveryStatus, discoveryStatus, workerId, JSON.stringify(result), body.message || 'Scan completed.', body.exit_code ?? 0,
          body.duration_seconds ?? null, completedAt, scanId]
      );
      const response = { ok: true, ingestion_accepted: true, receipt_id: `${kind}-${scanId}`, scan_id: scanId, asset_id: null, final_status: discoveryStatus, processed_counts: {} };
      await recordIdempotencyLedger(conn, { idempotencyKey, endpoint: '/api/worker/results', payloadHash: idemCheck.payloadHash, receiptId: response.receipt_id, responseObj: response, orgId });
      await conn.commit();
      return res.json(response);
    }

    if (existing.length) {
      await conn.execute(
        `UPDATE scans
         SET status = ?, discovery_status = ?, assessment_status = ?, worker_id = ?,
             result_json = ?, raw_xml = ?, message = ?, exit_code = ?,
             duration_seconds = ?, completed_at = ?
         WHERE id = ?`,
        [
          discoveryStatus,
          discoveryStatus,
          assessment ? 'complete' : 'pending',
          workerId,
          JSON.stringify(result),
          body.raw_xml || null,
          body.message || 'Results received from remote Python worker.',
          body.exit_code ?? 0,
          body.duration_seconds ?? null,
          completedAt,
          scanId,
        ]
      );
    } else {
      await conn.execute(
        `INSERT INTO scans
         (id, host, port, status, discovery_status, assessment_status, worker_id, request_json,
          result_json, raw_xml, message, exit_code, duration_seconds, created_at, started_at, completed_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        [
          scanId,
          host,
          port,
          discoveryStatus,
          discoveryStatus,
          assessment ? 'complete' : 'pending',
          workerId,
          JSON.stringify(body.request || { host, port }),
          JSON.stringify(result),
          body.raw_xml || null,
          body.message || 'Direct push from remote Python worker.',
          body.exit_code ?? 0,
          body.duration_seconds ?? null,
          startedAt,
          startedAt,
          completedAt,
        ]
      );
    }

    const parentMeta = body.request?.asset_metadata || {};
    const actualName = String(result.actual_asset_name || '').trim();
    const detectedType = String(result.detected_asset_type || '').trim();
    const updatedParentMeta = {
      ...parentMeta,
      ...(actualName && (!parentMeta.asset_name || parentMeta.asset_name === host || parentMeta.asset_name === parentMeta.application_name)
        ? { asset_name: actualName, hostname: actualName }
        : {}),
      ...(detectedType && (!parentMeta.asset_type || parentMeta.asset_type === 'Auto-detect')
        ? { asset_type: detectedType }
        : {}),
    };

    await conn.execute(
      `INSERT INTO assets (id, host, port, first_observed, last_observed, latest_scan_id, latest_json, context_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         first_observed = LEAST(first_observed, VALUES(first_observed)),
         last_observed = IF(VALUES(last_observed) >= last_observed, VALUES(last_observed), last_observed),
         latest_scan_id = IF(VALUES(last_observed) >= last_observed, VALUES(latest_scan_id), latest_scan_id),
         latest_json = IF(VALUES(last_observed) >= last_observed, VALUES(latest_json), latest_json),
         context_json = COALESCE(VALUES(context_json), context_json)`,
      [assetId, host, port, startedAt, completedAt, scanId, JSON.stringify(result), JSON.stringify(updatedParentMeta)]
    );

    if (port > 0 && !String(host || '').includes('/')) {
      await conn.execute(
        'DELETE FROM assets WHERE host = ? AND port = 0 AND latest_scan_id IS NULL',
        [host]
      );
    }

    if (Array.isArray(result.discovered_hosts) && result.discovered_hosts.length > 0) {
      for (const dh of result.discovered_hosts) {
        const dhHost = String(dh.host || '').trim();
        if (!dhHost) continue;
        const dhPort = Number(dh.tls_ports?.[0] || dh.open_ports?.[0] || 0);
        const dhAssetId = dhHost;
        const dhName = String(dh.actual_name || dhHost).trim();
        const dhType = String(dh.asset_type || 'Server').trim();
        const dhContext = {
          ...parentMeta,
          asset_name: dhName,
          ip_address: dhHost,
          hostname: dhName,
          asset_type: dhType,
          service_ports: (dh.open_ports || []).join(', '),
          subnet: result.subnet || host,
        };
        const dhResult = {
          scan_id: scanId,
          target: { host: dhHost, port: dhPort },
          actual_asset_name: dhName,
          detected_asset_type: dhType,
          discovered_open_ports: dh.open_ports || [],
          tls_ports: dh.tls_ports || [],
          protocols: dh.protocols || [],
          ciphers: dh.ciphers || [],
          groups: dh.groups || [],
          hybrid_groups: dh.hybrid_groups || [],
          certificates: dh.certificates || [],
          findings: dh.findings || [],
          crypto_summary: dh.crypto_summary || null,
          // Per-port / per-protocol evidence so each service keeps its own crypto (SSH + plaintext HTTP included).
          per_port: dh.per_port || {},
          port_probes: dh.port_probes || {},
          ssh_banners: dh.ssh_banners || {},
          ssh_algorithms: dh.ssh_algorithms || {},
          http_banners: dh.http_banners || {},
        };
        await conn.execute(
          `INSERT INTO assets (id, host, port, first_observed, last_observed, latest_scan_id, latest_json, context_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE
             first_observed = LEAST(first_observed, VALUES(first_observed)),
             last_observed = IF(VALUES(last_observed) >= last_observed, VALUES(last_observed), last_observed),
             latest_scan_id = IF(VALUES(last_observed) >= last_observed, VALUES(latest_scan_id), latest_scan_id),
             latest_json = IF(VALUES(last_observed) >= last_observed, VALUES(latest_json), latest_json),
             context_json = COALESCE(context_json, VALUES(context_json))`,
          [dhAssetId, dhHost, dhPort, startedAt, completedAt, scanId, JSON.stringify(dhResult), JSON.stringify(dhContext)]
        );
      }
    }

    if (assessment) {
      const ruleVersion = String(assessment.rule_version || '1.0');
      const contextRevision = Number(assessment.context_revision || 0);
      const [assessInsert] = await conn.execute(
        `INSERT INTO assessments (asset_id, scan_id, rule_version, context_revision, assessed_at, payload_json)
         VALUES (?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE payload_json = VALUES(payload_json), assessed_at = VALUES(assessed_at)`,
        [assetId, scanId, ruleVersion, contextRevision, completedAt, JSON.stringify(assessment)]
      );

      let assessmentId = assessInsert.insertId;
      if (!assessmentId) {
        const [aRows] = await conn.execute(
          'SELECT id FROM assessments WHERE scan_id = ? AND rule_version = ? AND context_revision = ?',
          [scanId, ruleVersion, contextRevision]
        );
        assessmentId = aRows[0]?.id;
      }

      await conn.execute('UPDATE risks SET observed = FALSE WHERE asset_id = ?', [assetId]);

      const risks = Array.isArray(assessment.risks) ? assessment.risks : [];
      for (const r of risks) {
        const ruleId = r.rule || r.rule_id || 'unknown';
        const component = cleanRiskComponent(r.component);
        const riskId = riskIdFor(assetId, ruleId, component);
        const autoSev = r.severity || r.automated_severity || 'Unscored';

        await conn.execute(
          `INSERT INTO risks
           (id, asset_id, rule_id, component, state, observed, automated_severity, effective_severity,
            first_seen, last_seen, assessment_id, payload_json)
           VALUES (?, ?, ?, ?, 'Open', TRUE, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE
             observed = TRUE,
             automated_severity = VALUES(automated_severity),
             effective_severity = IF(severity_override_json IS NULL, VALUES(automated_severity), effective_severity),
             last_seen = VALUES(last_seen),
             assessment_id = VALUES(assessment_id),
             payload_json = VALUES(payload_json)`,
          [riskId, assetId, ruleId, component, autoSev, autoSev, completedAt, completedAt, assessmentId, JSON.stringify(r)]
        );
      }
    }

    await syncEnterpriseCatalogAfterScan(conn, {
      scanId,
      host,
      port,
      result,
      request: body.request || {},
      completedAt,
    });

    // Section 24: Persist all 17 separate canonical normalized entities inside this ACID transaction!
    const processedCounts = await persistCanonicalEntitiesInTx(conn, {
      orgId,
      networkZone,
      scanId,
      host,
      port,
      result,
      request: body.request || {},
      completedAt,
    });

    if (secStats.secretsRedactedCount > 0 || secStats.xssStrippedCount > 0) {
      await recordAudit(
        workerId,
        'untrusted_payload_sanitized',
        scanId,
        `SaaS sanitizer redacted ${secStats.secretsRedactedCount} secret(s) and stripped ${secStats.xssStrippedCount} active content item(s).`,
        conn
      );
    }

    // Mark SaaS ingestion, quantum assessment & reporting stages completed on the scan record
    await conn.execute(
      `UPDATE scans
       SET current_stage = 'reporting',
           assessment_status = 'complete',
           progress_json = JSON_SET(
             COALESCE(progress_json, JSON_OBJECT()),
             '$.current_stage', 'reporting',
             '$.completed_stages', JSON_ARRAY(
               'scope_validation', 'asset_discovery_identification', 'services',
               'network_crypto', 'pqc', 'key_management', 'evidence',
               'cbom_validation', 'ingestion', 'quantum_assessment', 'reporting'
             )
           )
       WHERE id = ?`,
      [scanId]
    );

    // Persist structured operational warnings into `warnings_register` (Section 18)
    for (const w of result.warnings || []) {
      const wid = `WARN-${crypto.createHash('sha256').update(`${scanId}|${w.target || host}|${w.code || w.message}`).digest('hex').slice(0, 10).toUpperCase()}`;
      const code = String(w.code || 'OPERATIONAL_WARNING');
      await conn.execute(
        `INSERT IGNORE INTO warnings_register
         (id, scan_id, asset_id, endpoint, stage, collector, category, description, assessment_impact, resolution_status, created_at)
         VALUES (?, ?, ?, ?, ?, 'sslscan', ?, ?, ?, 'open', ?)`,
        [
          wid,
          scanId,
          assetId,
          w.target || host,
          w.stage || 'collect',
          code.includes('UNSUPPORTED') ? 'protocol_support' : code.includes('NO_OPEN') ? 'reachability' : 'collector_execution',
          w.message || code,
          code.includes('UNSUPPORTED')
            ? 'Service remains unverified for transport encryption; excluded from validated quantum-ready count.'
            : 'Partial telemetry; overall readiness score gate suppresses composite claim until re-verified.',
          completedAt,
        ]
      );
    }

    await recordAudit(workerId, 'scan_completed', scanId, `Scan ${scanId} (${assetId}) completed via Python worker.`, conn);
    await recordWorkerLog(
      workerId,
      scanId,
      'outgoing',
      'result_received',
      discoveryStatus,
      body.message || `Scan ${scanId} (${assetId}) completed`,
      {
        host,
        port,
        actual_asset_name: result.actual_asset_name || null,
        detected_asset_type: result.detected_asset_type || null,
        discovered_open_ports: result.discovered_open_ports || [],
        live_hosts_count: result.live_hosts_count ?? (result.discovered_hosts || []).length,
        duration_seconds: body.duration_seconds ?? null,
      },
      conn
    );
    const receiptId = `rcpt_${crypto.randomBytes(8).toString('hex')}`;
    const responsePayload = {
      ok: true,
      ingestion_accepted: true,
      receipt_id: receiptId,
      scan_id: scanId,
      asset_id: assetId,
      org_id: orgId,
      network_zone: networkZone,
      final_status: discoveryStatus,
      processed_counts: processedCounts,
    };

    await recordIdempotencyLedger(conn, {
      idempotencyKey,
      endpoint: '/api/worker/results',
      payloadHash: idemCheck.payloadHash,
      receiptId,
      responseObj: responsePayload,
      orgId,
    });

    await conn.commit();

    // Capture historical posture snapshot asynchronously without blocking worker response
    loadEnterpriseAnalytics(pool)
      .then((an) =>
        pool.execute(
          'INSERT INTO posture_snapshots (scope_ref, scan_id, captured_at, metrics_json) VALUES (?, ?, ?, ?)',
          [
            orgId,
            scanId,
            completedAt,
            JSON.stringify({
              assessed_assets: an.kpis.assessed_assets.value,
              discovered_assets: an.kpis.discovered_assets.value,
              vulnerable_implementations: an.kpis.vulnerable_implementations.value,
              hybrid_implementations: an.kpis.hybrid_implementations.value,
              coverage_pct: an.kpis.discovery_coverage_pct.value,
            }),
          ]
        )
      )
      .catch(() => {});

    res.json(responsePayload);
  } catch (err) {
    await conn.rollback();
    sendServerError(res, err);
  } finally {
    conn.release();
  }
}

router.post('/results', handleResults);


router.post('/token/exchange', async (req, res) => {
  try {
    const workerId = req.scanner?.id || String(req.body?.worker_id || '').trim();
    const orgId = req.scanner?.org_id || 'org-default';
    if (!workerId) return res.status(400).json({ error: 'worker_id is required.' });

    const rawMachineToken = `zscn_mtok_${crypto.randomBytes(24).toString('hex')}`;
    const tokenHash = crypto.createHash('sha256').update(rawMachineToken).digest('hex');
    const nowSql = toMysqlDate();
    const expiresDate = new Date(Date.now() + 60 * 60 * 1000); // 1-hour short-lived machine token
    const expiresSql = toMysqlDate(expiresDate);
    const credId = `mtok-${crypto.randomBytes(6).toString('hex')}`;

    await pool.execute(
      `INSERT INTO scanner_credentials (id, worker_id, org_id, token_hash, token_prefix, status, token_type, created_by, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, 'active', 'machine_short_lived', ?, ?, ?)`,
      [credId, workerId, orgId, tokenHash, rawMachineToken.slice(0, 14), workerId, nowSql, expiresSql]
    );
    await recordAudit(workerId, 'scanner_machine_token_issued', workerId, `Issued 1h short-lived machine token ${rawMachineToken.slice(0, 14)}`);
    res.status(201).json({
      ok: true,
      worker_id: workerId,
      machine_token: rawMachineToken,
      token_type: 'machine_short_lived',
      expires_at_utc: expiresDate.toISOString(),
    });
  } catch (err) {
    sendServerError(res, err);
  }
});

// A result too big for one request is sent as pieces of its JSON text (domain "transport"):
// { scan_id, worker_id, upload_id, chunk_index, total_chunks, sha256, data }. When the last piece
// arrives the text is joined, checked against sha256 and handled exactly like POST /results.
const MAX_TRANSPORT_CHUNKS = 64;
async function handleTransportChunk(req, res) {
  const b = req.body || {};
  const scanId = String(b.scan_id || '').trim();
  const uploadId = String(b.upload_id || '').trim();
  const chunkIndex = Number(b.chunk_index);
  const totalChunks = Number(b.total_chunks);
  const sha = String(b.sha256 || '').toLowerCase();
  if (!scanId || !/^[A-Za-z0-9_-]{8,100}$/.test(uploadId) || !/^[0-9a-f]{64}$/.test(sha) || typeof b.data !== 'string'
    || !Number.isInteger(totalChunks) || totalChunks < 1 || totalChunks > MAX_TRANSPORT_CHUNKS
    || !Number.isInteger(chunkIndex) || chunkIndex < 0 || chunkIndex >= totalChunks) {
    return res.status(400).json({ error: `scan_id, upload_id, sha256, data and a valid chunk_index / total_chunks (at most ${MAX_TRANSPORT_CHUNKS}) are required.` });
  }
  const workerId = req.scanner?.credential_mode === 'per_scanner_enrolled' ? req.scanner.id : String(b.worker_id || req.scanner?.id || 'remote-worker');
  const orgId = req.scanner?.org_id || 'org-default';
  const [scanRows] = await pool.query('SELECT org_id FROM scans WHERE id = ? LIMIT 1', [scanId]);
  if (scanRows.length && scanRows[0].org_id && scanRows[0].org_id !== orgId) {
    return res.status(403).json({ error: 'Tenant mismatch on chunk submission.' });
  }
  const keyPrefix = `${uploadId}:`;
  await pool.execute(
    `INSERT INTO scan_result_chunks
     (id, scan_id, worker_id, org_id, domain, chunk_index, total_chunks, idempotency_key, collected_at_utc, payload_json, received_at)
     VALUES (?, ?, ?, ?, 'transport', ?, ?, ?, ?, ?, ?)
     ON DUPLICATE KEY UPDATE received_at = received_at`,
    [`chk-${crypto.randomBytes(6).toString('hex')}`, scanId, workerId, orgId, chunkIndex, totalChunks, `${keyPrefix}${chunkIndex}`, toMysqlDate(), b.data, toMysqlDate()]
  );
  const [have] = await pool.query(
    "SELECT chunk_index, payload_json FROM scan_result_chunks WHERE domain = 'transport' AND scan_id = ? AND idempotency_key LIKE ? ORDER BY chunk_index",
    [scanId, `${keyPrefix}%`]
  );
  if (have.length < totalChunks) {
    return res.json({ ok: true, chunk_accepted: true, scan_id: scanId, upload_id: uploadId, chunk_index: chunkIndex, total_chunks: totalChunks, received: have.length });
  }
  // All pieces are here. Only the request whose DELETE removes them assembles the result.
  const [del] = await pool.execute("DELETE FROM scan_result_chunks WHERE domain = 'transport' AND scan_id = ? AND idempotency_key LIKE ?", [scanId, `${keyPrefix}%`]);
  if (del.affectedRows < totalChunks) {
    return res.json({ ok: true, chunk_accepted: true, scan_id: scanId, upload_id: uploadId, chunk_index: chunkIndex, total_chunks: totalChunks, assembling: true });
  }
  const text = have.map((r) => r.payload_json).join('');
  if (crypto.createHash('sha256').update(text, 'utf8').digest('hex') !== sha) {
    return res.status(422).json({ error: 'Chunked upload is corrupt: sha256 does not match. Send all pieces again.' });
  }
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    return res.status(422).json({ error: 'Chunked upload is not valid JSON. Send all pieces again.' });
  }
  return handleResults({ body, headers: { 'idempotency-key': uploadId }, scanner: req.scanner }, res);
}

router.post('/results/chunk', async (req, res) => {
  try {
    if (req.body?.domain === 'transport') return await handleTransportChunk(req, res);
    const b = req.body || {};
    const scanId = String(b.scan_id || '').trim();
    const workerId = req.scanner?.id || String(b.worker_id || '').trim();
    const orgId = req.scanner?.org_id || 'org-default';
    const domain = String(b.domain || 'observations').trim();
    const chunkIndex = Number(b.chunk_index ?? 0);
    const totalChunks = Math.max(1, Number(b.total_chunks ?? 1));
    const collectedAt = b.collected_at_utc ? toMysqlDate(new Date(b.collected_at_utc)) : toMysqlDate();
    const ikey = String(req.headers['idempotency-key'] || `${scanId}:${domain}:${chunkIndex}`).trim();

    if (!scanId || !workerId) {
      return res.status(400).json({ error: 'scan_id and worker_id are required.' });
    }

    // Separate execution lease validity from controlled delivery of evidence collected during authorized execution!
    const [scanRows] = await pool.query('SELECT id, org_id, worker_id, lease_expires_at FROM scans WHERE id = ? LIMIT 1', [scanId]);
    if (scanRows.length) {
      const scanRec = scanRows[0];
      if (scanRec.org_id && scanRec.org_id !== orgId) {
        return res.status(403).json({ error: 'Tenant mismatch on chunk submission.' });
      }
      if (scanRec.lease_expires_at && b.collected_at_utc) {
        const collectedMs = Date.parse(b.collected_at_utc);
        const leaseMs = new Date(scanRec.lease_expires_at).getTime();
        if (!Number.isNaN(collectedMs) && collectedMs > leaseMs + 60_000) {
          return res.status(403).json({
            error: 'Evidence collection timestamp exceeds authorized execution lease window; post-expiration scanning is prohibited.',
          });
        }
      }
    }

    const { sanitized } = sanitizeUntrustedPayload(b.records || []);
    const chunkId = `chk-${crypto.randomBytes(6).toString('hex')}`;
    const nowSql = toMysqlDate();

    await pool.execute(
      `INSERT INTO scan_result_chunks
       (id, scan_id, worker_id, org_id, domain, chunk_index, total_chunks, idempotency_key, collected_at_utc, payload_json, received_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE received_at = received_at`,
      [chunkId, scanId, workerId, orgId, domain, chunkIndex, totalChunks, ikey, collectedAt, JSON.stringify(sanitized), nowSql]
    );

    await pool
      .execute(
        `UPDATE scans SET execution_status = ?, delivery_status = 'in_progress', ingestion_status = 'chunk_received' WHERE id = ?`,
        [String(b.execution_status || 'completed'), scanId]
      )
      .catch(() => {});

    res.json({
      ok: true,
      chunk_accepted: true,
      scan_id: scanId,
      domain,
      chunk_index: chunkIndex,
      total_chunks: totalChunks,
      idempotency_key: ikey,
      delivery_status: 'chunk_accepted',
    });
  } catch (err) {
    sendServerError(res, err);
  }
});

router.post('/fail', async (req, res) => {
  const { scan_id: scanId, worker_id: workerId = 'remote-worker', message = 'Scan failed', exit_code: exitCode = 1, duration_seconds: duration = null } = req.body || {};
  if (!scanId) {
    return res.status(400).json({ error: 'scan_id is required.' });
  }
  try {
    await pool.execute(
      `UPDATE scans
       SET status = 'Failed', worker_id = ?, message = ?, exit_code = ?, duration_seconds = ?, completed_at = ?
       WHERE id = ?`,
      [workerId, message, exitCode, duration, toMysqlDate(), scanId]
    );
    await recordAudit(workerId, 'scan_failed', scanId, message);
    await recordWorkerLog(workerId, scanId, 'outgoing', 'scan_failed', 'error', message, {
      exit_code: exitCode,
      duration_seconds: duration,
    });
    res.json({ ok: true, scan_id: scanId, final_status: 'Failed' });
  } catch (err) {
    sendServerError(res, err);
  }
});

export default router;
