import crypto from 'node:crypto';
import express from 'express';
import pool, { recordAudit, recordWorkerLog, toMysqlDate } from '../db.js';
import { requireWorkerAuth } from '../auth.js';

const router = express.Router();
router.use(requireWorkerAuth);

router.post('/heartbeat', async (req, res) => {
  try {
    const {
      worker_id: workerId,
      hostname = 'remote-worker',
      scanner_version: scannerVersion = null,
      docker_available: dockerAvailable = false,
      metadata = {},
    } = req.body || {};

    if (!workerId) {
      return res.status(400).json({ error: 'worker_id is required.' });
    }

    await pool.execute(
      `INSERT INTO workers (id, hostname, scanner_version, docker_available, status, last_seen, metadata)
       VALUES (?, ?, ?, ?, 'online', ?, ?)
       ON DUPLICATE KEY UPDATE
         hostname = VALUES(hostname),
         scanner_version = VALUES(scanner_version),
         docker_available = VALUES(docker_available),
         status = 'online',
         last_seen = VALUES(last_seen),
         metadata = VALUES(metadata)`,
      [workerId, hostname, scannerVersion, Boolean(dockerAvailable), toMysqlDate(), JSON.stringify(metadata)]
    );

    await recordWorkerLog(workerId, null, 'outgoing', 'heartbeat', 'ok', `Heartbeat from ${hostname} (${scannerVersion || 'unknown'})`, {
      hostname,
      scanner_version: scannerVersion,
      docker_available: Boolean(dockerAvailable),
    });

    res.json({ ok: true, server_time: new Date().toISOString() });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.get('/jobs', async (req, res) => {
  const workerId = String(req.query.worker_id || 'remote-worker');
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const [rows] = await conn.execute(
      `SELECT id, host, port, request_json, created_at
       FROM scans
       WHERE status IN ('Request Created', 'Queued')
       ORDER BY created_at ASC
       LIMIT 1
       FOR UPDATE`
    );

    if (!rows.length) {
      await conn.commit();
      return res.json({ job: null });
    }

    const job = rows[0];
    const startedAt = toMysqlDate();
    await conn.execute(
      `UPDATE scans
       SET status = 'Request Sent', worker_id = ?, started_at = ?, message = ?
       WHERE id = ?`,
      [workerId, startedAt, `Request sent to local Docker worker (${workerId}).`, job.id]
    );
    await recordAudit(workerId, 'request_sent', job.id, `Request sent to local Docker worker (${workerId}).`, conn);
    await recordWorkerLog(
      workerId,
      job.id,
      'incoming',
      'job_dispatched',
      'ok',
      `Dispatched scan ${job.id} (${job.host}${Number(job.port) > 0 ? `:${job.port}` : ''}) to worker`,
      typeof job.request_json === 'string' ? JSON.parse(job.request_json) : job.request_json,
      conn
    );

    const assetId = Number(job.port) > 0 ? `${job.host}:${job.port}` : job.host;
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
        request,
        context,
        context_revision: assetRows.length ? assetRows[0].context_revision : 0,
      },
    });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    conn.release();
  }
});

router.post('/results', async (req, res) => {
  const body = req.body || {};
  const workerId = body.worker_id || 'remote-worker';
  const result = body.result;
  if (!result || !result.target) {
    return res.status(400).json({ error: 'result.target is required.' });
  }

  const scanId = body.scan_id || crypto.randomBytes(6).toString('hex');
  const host = result.target.host;
  const port = Number(result.target.port || 0);
  const assetId = port > 0 ? `${host}:${port}` : host;
  const completedAt = toMysqlDate(body.completed_at);
  const startedAt = toMysqlDate(body.started_at || body.completed_at);
  const hasWarnings = Array.isArray(result.warnings) && result.warnings.length > 0;
  const discoveryStatus = hasWarnings
    ? 'Completed with Warnings'
    : (body.discovery_status && body.discovery_status !== 'Completed with Warnings' ? body.discovery_status : 'Completed');
  const assessment = body.assessment || null;

  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();

    const [existing] = await conn.execute('SELECT id FROM scans WHERE id = ?', [scanId]);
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
        };
        await conn.execute(
          `INSERT INTO assets (id, host, port, first_observed, last_observed, latest_scan_id, latest_json, context_json)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE
             first_observed = LEAST(first_observed, VALUES(first_observed)),
             last_observed = IF(VALUES(last_observed) >= last_observed, VALUES(last_observed), last_observed),
             latest_scan_id = IF(VALUES(last_observed) >= last_observed, VALUES(latest_scan_id), latest_scan_id),
             latest_json = IF(VALUES(last_observed) >= last_observed, VALUES(latest_json), latest_json),
             context_json = VALUES(context_json)`,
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
        const component = r.component || 'endpoint';
        const riskId = crypto
          .createHash('sha256')
          .update(`${assetId}|${ruleId}|${component}`)
          .digest('hex')
          .slice(0, 24);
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
    await conn.commit();

    res.json({ ok: true, scan_id: scanId, asset_id: assetId });
  } catch (err) {
    await conn.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    conn.release();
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
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

export default router;
