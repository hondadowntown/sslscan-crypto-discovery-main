import crypto from 'node:crypto';
import express from 'express';
import pool, { hashPassword, hashToken, recordAudit, toMysqlDate, verifyPassword } from '../db.js';
import { requireAdminAuth } from '../auth.js';
import { buildCycloneDxCbom } from '../cbom.js';
import { loadEnterpriseAnalytics } from '../services/evidenceProcessor.js';
import { buildEnterpriseReport } from '../services/reportingEngine.js';
import enterpriseRouter from './enterprise.js';

const router = express.Router();

const TARGET_RE = /^(?=.{1,253}$)[A-Za-z0-9][A-Za-z0-9_.-]*$/;
const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Unknown'];

const CIDR_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;

function isValidIpv4Cidr(value) {
  const m = String(value || '').trim().match(CIDR_RE);
  if (!m) return false;
  const octets = m.slice(1, 5).map(Number);
  const prefix = Number(m[5]);
  if (octets.some((o) => o < 0 || o > 255) || prefix < 0 || prefix > 32) return false;
  if (prefix < 24) {
    throw new Error(`Subnet ${value} is too large; maximum supported CIDR size is /24.`);
  }
  return true;
}

function parseTarget(rawHost, rawPort = 0) {
  let host = String(rawHost || '').trim();
  let port = rawPort === '' || rawPort === null || rawPort === undefined ? 0 : rawPort;
  if (!host) throw new Error('Enter a hostname or IP address.');

  if (host.includes('/') && !host.includes('://')) {
    if (!isValidIpv4Cidr(host)) {
      throw new Error(`Invalid IPv4 CIDR subnet: ${host}`);
    }
    return { host, port: 0 };
  }

  if (host.includes('://')) {
    const u = new URL(host);
    if (!['http:', 'https:', 'tls:'].includes(u.protocol)) {
      throw new Error('Only http://, https://, or tls:// prefixes are supported.');
    }
    host = u.hostname;
    if (u.port) port = u.port;
  } else if (host.startsWith('[')) {
    const end = host.indexOf(']');
    if (end < 0) throw new Error('IPv6 targets must use brackets, e.g. [::1]:443.');
    const suffix = host.slice(end + 1);
    host = host.slice(1, end);
    if (suffix.startsWith(':')) port = suffix.slice(1);
  } else if ((host.match(/:/g) || []).length === 1) {
    const [h, p] = host.split(':');
    if (/^\d+$/.test(p)) {
      host = h;
      port = p;
    }
  }

  host = host.replace(/\.+$/, '');
  const portNum = Number(port);
  if (!Number.isInteger(portNum) || portNum < 0 || portNum > 65535) {
    throw new Error('Enter a valid port from 0 (auto) to 65535.');
  }
  if (!TARGET_RE.test(host) && !host.includes(':')) {
    throw new Error('Enter a valid hostname or IP address.');
  }
  return { host, port: portNum };
}

function expandIpv4Cidr(rawTarget) {
  const value = String(rawTarget || '').trim();
  const match = value.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/);
  if (!match) return null;

  const octets = match.slice(1, 5).map(Number);
  const prefix = Number(match[5]);
  if (octets.some((o) => o < 0 || o > 255) || prefix < 0 || prefix > 32) {
    throw new Error(`Invalid IPv4 CIDR: ${value}`);
  }
  if (prefix < 24) {
    throw new Error(`Subnet ${value} is too large; maximum supported CIDR size is /24 (254 hosts).`);
  }

  const ipInt = (((octets[0] << 24) >>> 0) | (octets[1] << 16) | (octets[2] << 8) | octets[3]) >>> 0;
  const hostBits = 32 - prefix;
  const total = 2 ** hostBits;
  const network = (ipInt & (~((total - 1) >>> 0) >>> 0)) >>> 0;

  const start = prefix <= 30 ? 1 : 0;
  const end = prefix <= 30 ? total - 1 : total;
  const hosts = [];
  for (let i = start; i < end; i++) {
    const addr = (network + i) >>> 0;
    hosts.push(`${(addr >>> 24) & 255}.${(addr >>> 16) & 255}.${(addr >>> 8) & 255}.${addr & 255}`);
  }
  return hosts;
}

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
    res.status(503).json({ status: 'error', error: err.message });
  }
});

router.get('/workers', async (_req, res) => {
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
    res.status(500).json({ error: err.message });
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

router.get('/scans', async (_req, res) => {
  try {
    const [rows] = await pool.query(
      `SELECT id, host, port, status, discovery_status, assessment_status, worker_id,
              request_json, result_json, message, exit_code, duration_seconds, created_at, started_at, completed_at
       FROM scans
       ORDER BY created_at DESC
       LIMIT 100`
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
    res.status(500).json({ error: err.message });
  }
});

router.get('/scans/:id', async (req, res) => {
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
    res.status(500).json({ error: err.message });
  }
});

function normalizeAssetMetadata(body = {}) {
  const ipOrHost = String(body.ip_address || body.hostname || body.host || '').trim();
  const isSubnet = ipOrHost.includes('/') && !ipOrHost.includes('://');
  return {
    application_name: String(body.application_name || '').trim(),
    application_id: String(body.application_id || '').trim(),
    business_owner: String(body.business_owner || '').trim(),
    technical_owner: String(body.technical_owner || '').trim(),
    description: String(body.description || '').trim(),
    application_url: String(body.application_url || '').trim(),
    environment: String(body.environment || 'Production').trim(),
    deployment_type: String(body.deployment_type || 'Hybrid').trim(),
    hosting_type: String(body.hosting_type || 'On-premises').trim(),
    cloud_provider: String(body.cloud_provider || '').trim(),
    cloud_providers: Array.isArray(body.cloud_providers) ? body.cloud_providers : [],
    location: String(body.location || '').trim(),
    asset_name: String(body.asset_name || body.application_name || ipOrHost).trim(),
    asset_type: String(body.asset_type || (isSubnet ? 'Subnet' : 'Auto-detect')).trim(),
    ip_address: ipOrHost,
    hostname: String(body.hostname || ipOrHost).trim(),
    discovery_method: String(body.discovery_method || (isSubnet ? 'subnet' : 'individual')).trim(),
    application_criticality: String(body.application_criticality || 'Unknown').trim(),
    data_classification: String(body.data_classification || 'Unknown').trim(),
    confidentiality_period: String(body.confidentiality_period || 'Unknown').trim(),
  };
}

function generateAppScanId(appName, fallback = 'scan') {
  const raw = String(appName || fallback || 'scan').trim();
  const clean = raw
    .replace(/[^A-Za-z0-9]+/g, '')
    .slice(0, 24) || 'Scan';
  const digits = crypto.randomInt(1000, 10000);
  return `${clean}-${digits}`;
}

async function queueAssetScan(body, conn = pool) {
  const metadata = normalizeAssetMetadata(body);
  const rawHost = body.host || metadata.hostname || metadata.ip_address;
  const { host, port } = parseTarget(rawHost, body.port ?? 0);
  const isSubnet = host.includes('/') && !host.includes('://');
  const scanMode = isSubnet ? 'subnet' : 'host';

  const id = generateAppScanId(metadata.application_name || body.application_name || body.application, metadata.asset_name || host);
  const assetKey = port > 0 ? `${host}:${port}` : host;
  const nowSql = toMysqlDate();

  const requestPayload = {
    host,
    port,
    target_type: isSubnet ? 'subnet' : 'host',
    scan_mode: scanMode,
    timeout: Math.min(Math.max(Number(body.timeout) || 10, 2), 60),
    certificate: body.certificate !== undefined ? Boolean(body.certificate) : true,
    groups: body.groups !== undefined ? Boolean(body.groups) : true,
    signatures: body.signatures !== undefined ? Boolean(body.signatures) : true,
    quantum_risk_context: {
      application_criticality: metadata.application_criticality,
      data_classification: metadata.data_classification,
      confidentiality_period: metadata.confidentiality_period,
    },
    assigned_scanner_id: body.assigned_scanner_id || null,
    discovery_engines: Array.isArray(body.discovery_engines) ? body.discovery_engines : ['tls_handshake', 'x509_certificates', 'pqc_groups'],
    authorized_engines: Array.isArray(body.authorized_engines)
      ? body.authorized_engines
      : ['infrastructure', 'network_cryptography', 'post_quantum'],
    engine_configs: body.engine_configs && typeof body.engine_configs === 'object' ? body.engine_configs : {},
    exclusions: Array.isArray(body.exclusions) ? body.exclusions : [],
    asset_metadata: metadata,
  };

  await conn.execute(
    `INSERT INTO assets (id, host, port, first_observed, last_observed, context_json, context_revision)
     VALUES (?, ?, ?, ?, ?, ?, 1)
     ON DUPLICATE KEY UPDATE
       context_json = VALUES(context_json),
       context_revision = context_revision + 1`,
    [assetKey, host, port, nowSql, nowSql, JSON.stringify(metadata)]
  );

  await conn.execute(
    `INSERT INTO scans (id, host, port, status, assessment_status, request_json, message, created_at)
     VALUES (?, ?, ?, 'Request Created', 'pending', ?, 'Request created. Waiting for local Docker worker.', ?)`,
    [id, host, port, JSON.stringify(requestPayload), nowSql]
  );

  await recordAudit('dashboard-user', 'request_created', id, `Request created for ${assetKey} (${metadata.asset_name || metadata.asset_id || host})`, conn);
  return { id, host, port, asset_id: metadata.asset_id || assetKey, status: 'Request Created' };
}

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
    res.status(500).json({ error: err.message });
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
    res.status(500).json({ error: err.message });
  }
});

router.use(requireAdminAuth);
router.use(enterpriseRouter);

router.post('/auth/verify', (req, res) => {
  res.json({ ok: true, actor: req.actor, role: req.user?.role || 'admin' });
});

router.post('/auth/logout', async (req, res) => {
  try {
    if (req.tokenHash) {
      await pool.execute('UPDATE user_sessions SET revoked_at = ? WHERE token_hash = ?', [toMysqlDate(), req.tokenHash]);
    }
    await recordAudit(req.actor || 'user', 'user_logout', req.actor || 'user', 'Session revoked');
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/auth/register', async (req, res) => {
  try {
    if (req.user?.role !== 'admin') {
      return res.status(403).json({ error: 'Only admins can create new users.' });
    }
    const username = String(req.body?.username || '').trim();
    const password = String(req.body?.password || '');
    const role = String(req.body?.role || 'analyst').trim();
    if (!username || password.length < 6) {
      return res.status(400).json({ error: 'Username and password (min 6 chars) are required.' });
    }
    const [existing] = await pool.execute('SELECT id FROM users WHERE username = ?', [username]);
    if (existing.length) {
      return res.status(409).json({ error: 'Username already exists.' });
    }
    await pool.execute(
      'INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?, ?, ?, TRUE, ?)',
      [username, hashPassword(password), role, toMysqlDate()]
    );
    await recordAudit(req.actor, 'user_created', username, `Created user ${username} (${role})`);
    res.status(201).json({ ok: true, username, role });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/scans', requireAdminAuth, async (req, res) => {
  try {
    if (!req.body?.authorized) {
      return res.status(400).json({ error: 'Confirm authorization before starting a scan.' });
    }
    const created = await queueAssetScan(req.body);
    res.status(202).json(created);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.post('/scans/:id/rescan', requireAdminAuth, async (req, res) => {
  try {
    const [rows] = await pool.execute('SELECT id, host, port, request_json FROM scans WHERE id = ?', [req.params.id]);
    if (!rows.length) {
      return res.status(404).json({ error: 'Original scan not found.' });
    }
    const orig = rows[0];
    const reqObj = typeof orig.request_json === 'string' ? JSON.parse(orig.request_json) : (orig.request_json || {});
    const payload = {
      ...(reqObj.asset_metadata || {}),
      host: reqObj.host || orig.host,
      port: reqObj.port || orig.port,
      timeout: reqObj.timeout ?? 10,
      certificate: reqObj.certificate ?? true,
      groups: reqObj.groups ?? true,
      signatures: reqObj.signatures ?? true,
      // Keep the checks, approvals and limits of the original scan.
      assigned_scanner_id: reqObj.assigned_scanner_id,
      discovery_engines: reqObj.discovery_engines,
      authorized_engines: reqObj.authorized_engines,
      engine_configs: reqObj.engine_configs,
      exclusions: reqObj.exclusions,
      authorized: true,
    };
    const created = await queueAssetScan(payload);
    await recordAudit(req.actor || 'dashboard-user', 'request_requeued', created.id, `Re-sent from scan ${orig.id} (${created.host}:${created.port})`);
    res.status(202).json(created);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

router.delete('/scans/:id', requireAdminAuth, async (req, res) => {
  try {
    const [result] = await pool.execute('DELETE FROM scans WHERE id = ?', [req.params.id]);
    if (!result.affectedRows) {
      return res.status(404).json({ error: 'Scan not found.' });
    }
    await recordAudit(req.actor || 'dashboard-user', 'scan_deleted', req.params.id, `Deleted scan ${req.params.id}`);
    res.json({ ok: true, id: req.params.id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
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
        expandedItems.push({ ...item, host: rawTarget, hostname: rawTarget, ip_address: rawTarget, port: 0 });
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
    res.status(500).json({ error: err.message });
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

router.post('/scopes', requireAdminAuth, async (req, res) => {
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

  const { expandedItems, errors } = expandScopeItems(items);
  if (expandedItems.length === 0 && errors.length > 0) {
    return res.status(400).json({ error: errors[0].error, errors });
  }
  if (expandedItems.length > 500) {
    return res.status(400).json({ error: 'Maximum 500 targets per scope.' });
  }

  // Validate each target up front without queueing
  for (const item of expandedItems) {
    const scanMode = String(item.scan_mode || 'tls').trim().toLowerCase();
    if (scanMode !== 'cbom-lens') {
      parseTarget(item.host || item.hostname || item.ip_address, item.port ?? 0);
    }
  }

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
    res.status(500).json({ error: err.message });
  }
});

router.put('/scopes/:id', requireAdminAuth, async (req, res) => {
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

  const { expandedItems, errors } = expandScopeItems(items);
  if (expandedItems.length === 0 && errors.length > 0) {
    return res.status(400).json({ error: errors[0].error, errors });
  }
  if (expandedItems.length > 500) {
    return res.status(400).json({ error: 'Maximum 500 targets per scope.' });
  }

  for (const item of expandedItems) {
    const scanMode = String(item.scan_mode || 'tls').trim().toLowerCase();
    if (scanMode !== 'cbom-lens') {
      parseTarget(item.host || item.hostname || item.ip_address, item.port ?? 0);
    }
  }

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
    res.status(500).json({ error: err.message });
  }
});

router.post('/scopes/start', requireAdminAuth, async (req, res) => {
  const scopeIds = Array.isArray(req.body?.scope_ids) ? req.body.scope_ids.filter(Boolean) : [];
  if (scopeIds.length === 0) {
    return res.status(400).json({ error: 'Select at least one saved scope to start.' });
  }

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
      const scopeItems = typeof s.items_json === 'string' ? JSON.parse(s.items_json) : (s.items_json || []);
      for (let i = 0; i < scopeItems.length; i++) {
        try {
          const created = await queueAssetScan(scopeItems[i], conn);
          queued.push(created);
        } catch (err) {
          errors.push({ scope_id: s.id, row: i + 1, error: err.message });
        }
      }
      await conn.execute(
        `UPDATE scan_scopes SET status = 'Started', last_started_at = ? WHERE id = ?`,
        [nowSql, s.id]
      );
      await recordAudit(req.actor || 'admin', 'scope_started', s.id, `Started ${scopeItems.length} scan(s) from scope "${s.application_name}"`, conn);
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
    res.status(500).json({ error: err.message });
  } finally {
    conn.release();
  }
});

router.put('/scopes/:id/priorities', requireAdminAuth, async (req, res) => {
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
    res.status(500).json({ error: err.message });
  }
});

router.delete('/scopes/:id', requireAdminAuth, async (req, res) => {
  try {
    const [result] = await pool.execute('DELETE FROM scan_scopes WHERE id = ?', [req.params.id]);
    if (!result.affectedRows) {
      return res.status(404).json({ error: 'Scope not found.' });
    }
    await recordAudit(req.actor || 'admin', 'scope_deleted', req.params.id, `Deleted saved scope ${req.params.id}`);
    res.json({ ok: true, id: req.params.id });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/scans/bulk', requireAdminAuth, async (req, res) => {
  const { items, authorized = false } = req.body || {};
  if (!authorized) {
    return res.status(400).json({ error: 'Confirm authorization before importing and scanning assets.' });
  }
  if (!Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'Provide at least one asset row.' });
  }

  const { expandedItems, sourceRows, errors } = expandScopeItems(items);

  if (expandedItems.length > 500) {
    return res.status(400).json({ error: 'Maximum 500 targets per request.' });
  }

  const conn = await pool.getConnection();
  const queued = [];
  try {
    await conn.beginTransaction();
    for (let i = 0; i < expandedItems.length; i++) {
      try {
        const created = await queueAssetScan(expandedItems[i], conn);
        queued.push(created);
      } catch (err) {
        errors.push({ row: sourceRows[i], error: err.message });
      }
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
    res.status(500).json({ error: err.message });
  } finally {
    conn.release();
  }
});

router.get('/assets', async (_req, res) => {
  try {
    const [rows] = await pool.query(
      'SELECT id, host, port, first_observed, last_observed, latest_scan_id, latest_json, context_json, context_revision FROM assets ORDER BY last_observed DESC'
    );
    res.json(
      rows.map((r) => ({
        ...r,
        latest: r.latest_json ? JSON.parse(r.latest_json) : null,
        context: r.context_json ? (typeof r.context_json === 'string' ? JSON.parse(r.context_json) : r.context_json) : null,
      }))
    );
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/risk/context', requireAdminAuth, async (req, res) => {
  const { asset_id: assetId, context } = req.body || {};
  if (!assetId || !context) {
    return res.status(400).json({ error: 'asset_id and context are required.' });
  }
  try {
    await pool.execute(
      `UPDATE assets SET context_json = ?, context_revision = context_revision + 1 WHERE id = ?`,
      [JSON.stringify(context), assetId]
    );
    await recordAudit(req.actor, 'context_updated', assetId, context);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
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
    res.status(500).json({ error: err.message });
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
    res.status(500).json({ error: err.message });
  }
});

router.post('/risk/treatment', requireAdminAuth, async (req, res) => {
  const { risk_id: riskId, state = 'Open', owner = '', target_date: targetDate = '', notes = '' } = req.body || {};
  if (!riskId) return res.status(400).json({ error: 'risk_id is required.' });
  try {
    const treatment = { owner, target_date: targetDate, notes, updated_at: new Date().toISOString(), actor: req.actor };
    await pool.execute('UPDATE risks SET state = ?, treatment_json = ? WHERE id = ?', [
      state,
      JSON.stringify(treatment),
      riskId,
    ]);
    await recordAudit(req.actor, 'risk_treatment', riskId, { state, owner, target_date: targetDate });
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

router.post('/risk/override', requireAdminAuth, async (req, res) => {
  const { risk_id: riskId, severity, justification, expires_at: expiresAt } = req.body || {};
  if (!riskId || !severity || !justification || !expiresAt) {
    return res.status(400).json({ error: 'risk_id, severity, justification, and expires_at are required.' });
  }
  try {
    const override = { severity, justification, expires_at: expiresAt, actor: req.actor, updated_at: new Date().toISOString() };
    await pool.execute('UPDATE risks SET effective_severity = ?, severity_override_json = ? WHERE id = ?', [
      severity,
      JSON.stringify(override),
      riskId,
    ]);
    await recordAudit(req.actor, 'severity_override', riskId, override);
    res.json({ ok: true });
  } catch (err) {
    res.status(500).json({ error: err.message });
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
    res.status(500).json({ error: err.message });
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
    res.status(500).json({ error: err.message });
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
    res.status(500).json({ error: err.message });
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
    res.status(500).json({ error: err.message });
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

router.get('/workers/setup-info', requireAdminAuth, (req, res) => {
  res.json({
    saas_api_url: resolvePublicSaasApiUrl(req),
    token_configured: Boolean((process.env.WORKER_TOKEN || '').trim()),
    poll_interval: 120,
    agent_version: '2.1.0',
    cbom_schema_version: '1.7',
    rules_version: '1.0.0',
    default_windows_dir: 'C:\\ZenoWorker',
    default_linux_dir: '/opt/zeno-worker',
  });
});

router.get('/workers/download-installer', requireAdminAuth, async (req, res) => {
  const osType = String(req.query.os || 'windows').toLowerCase() === 'linux' ? 'linux' : 'windows';
  const rawWorkerId = String(req.query.worker_id || 'zeno-worker-01').trim();
  const workerId = rawWorkerId.replace(/[^A-Za-z0-9._-]/g, '').slice(0, 64) || 'zeno-worker-01';
  const saasApiUrl = String(req.query.api_url || resolvePublicSaasApiUrl(req)).trim().replace(/\/+$/, '');
  const workerToken = (process.env.WORKER_TOKEN || '').trim();
  const defaultDir = osType === 'linux' ? '/opt/zeno-worker' : 'C:\\ZenoWorker';
  const installDir = String(req.query.install_dir || defaultDir).trim().replace(/[;&|`$<>]/g, '') || defaultDir;
  const heartbeatUrl = `${saasApiUrl}/worker/heartbeat`;

  await recordAudit(
    req.actor || 'admin',
    'worker_installer_downloaded',
    workerId,
    `Downloaded ${osType} worker v2.1.0 setup script for ${workerId} -> ${saasApiUrl}`
  );

  if (osType === 'linux') {
    const sh = `#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Zeno Quantum Clarity — Linux / Ubuntu Scanner Worker Setup (v2.1.0)
# CycloneDX 1.7 CBOM + Findings Rules v1.0.0 + SSLScan/OpenSSL/testssl/pqcscan
# SaaS API Server: ${saasApiUrl}
# Worker ID:       ${workerId}
# Install Folder:  ${installDir}
# ==============================================================================

INSTALL_DIR="${installDir}"
SAAS_API_URL="${saasApiUrl}"
WORKER_TOKEN="${workerToken}"
WORKER_ID="${workerId}"
POLL_INTERVAL="120"
NETWORK_ID="lan-default"

echo "================================================================"
echo "  Zeno Quantum Clarity — Distributed Scanner Worker v2.1.0"
echo "================================================================"
echo "  SaaS API:       \${SAAS_API_URL}"
echo "  Worker ID:      \${WORKER_ID}"
echo "  Install Folder: \${INSTALL_DIR}"
echo "  CBOM Standard:  CycloneDX 1.7 (Offline Validated)"
echo "================================================================"

mkdir -p "\${INSTALL_DIR}/scans"
cd "\${INSTALL_DIR}"

cat > "\${INSTALL_DIR}/.env" <<EOF
SSLSCAN_API_URL=\${SAAS_API_URL}
WORKER_TOKEN=\${WORKER_TOKEN}
WORKER_ID=\${WORKER_ID}
POLL_INTERVAL=\${POLL_INTERVAL}
SCANNER_NETWORK_ID=\${NETWORK_ID}
EOF
chmod 600 "\${INSTALL_DIR}/.env"

if [ ! -f "\${INSTALL_DIR}/docker-compose.yml" ]; then
cat > "\${INSTALL_DIR}/docker-compose.yml" <<EOF
services:
  sslscan-worker:
    build: .
    container_name: sslscan-worker
    restart: unless-stopped
    env_file:
      - .env
    environment:
      SSLSCAN_API_URL: \${SSLSCAN_API_URL:-${saasApiUrl}}
      WORKER_TOKEN: \${WORKER_TOKEN}
      POLL_INTERVAL: "\${POLL_INTERVAL:-120}"
      WORKER_ID: \${WORKER_ID:-${workerId}}
    volumes:
      - ./scans:/app/scans
EOF
fi

echo "[1/4] Testing connection & registering worker with Zeno SaaS..."
HOSTNAME_VAL="$(hostname)"
DOCKER_OK="false"
if command -v docker >/dev/null 2>&1; then
  DOCKER_OK="true"
fi

curl -fsSL -X POST "${heartbeatUrl}" \\
  -H "Authorization: Bearer \${WORKER_TOKEN}" \\
  -H "Content-Type: application/json" \\
  -d "{\\"worker_id\\":\\"\${WORKER_ID}\\",\\"hostname\\":\\"\${HOSTNAME_VAL}\\",\\"docker_available\\":\${DOCKER_OK},\\"scanner_version\\":\\"cryptoinv-agent-2.1.0\\",\\"metadata\\":{\\"install_dir\\":\\"\${INSTALL_DIR}\\",\\"os\\":\\"linux\\",\\"cbom_schema\\":\\"1.7\\",\\"rules_version\\":\\"1.0.0\\",\\"setup_connected\\":true}}" \\
  && echo "" && echo "[OK] Worker '\${WORKER_ID}' is now CONNECTED to Zeno SaaS!" \\
  || echo "[WARN] Could not reach \${SAAS_API_URL}. Check firewall/outbound HTTPS 443."

echo "[2/4] Checking Docker / Python runtime..."
if command -v docker >/dev/null 2>&1 && [ -f "\${INSTALL_DIR}/Dockerfile" ]; then
  echo "[3/4] Building & starting Docker worker container (v2.1.0)..."
  docker compose up -d --build
  echo "[4/4] Running tool capability doctor check..."
  docker exec sslscan-worker python3 worker.py --doctor || true
  echo "[OK] Worker container running. View logs: docker logs -f sslscan-worker"
elif [ -f "\${INSTALL_DIR}/worker.py" ] && command -v python3 >/dev/null 2>&1; then
  echo "[3/4] Starting Python worker..."
  python3 "\${INSTALL_DIR}/worker.py" --doctor || true
  python3 "\${INSTALL_DIR}/worker.py"
else
  echo "[INFO] Configuration saved to \${INSTALL_DIR}/.env"
  echo "       Copy the worker/ files (Dockerfile, worker.py, scanner_spec.py, cryptoinv_agent/) into \${INSTALL_DIR}"
  echo "       and run: docker compose up -d --build"
fi
`;
    res.setHeader('Content-Type', 'text/x-shellscript; charset=utf-8');
    res.setHeader('Content-Disposition', `attachment; filename="zeno-worker-setup-${workerId}.sh"`);
    return res.send(sh);
  }

  const bat = `@echo off
setlocal enabledelayedexpansion
title Zeno Quantum Clarity - Worker Setup v2.1.0 (${workerId})

REM ==============================================================================
REM  Zeno Quantum Clarity — Windows Scanner Worker Setup Batch File (v2.1.0)
REM  CycloneDX 1.7 CBOM + Findings Rules v1.0.0 + SSLScan/OpenSSL/testssl/pqcscan
REM  SaaS API Server: ${saasApiUrl}
REM  Worker ID:       ${workerId}
REM  Install Folder:  ${installDir}
REM ==============================================================================

set "INSTALL_DIR=${installDir}"
set "SAAS_API_URL=${saasApiUrl}"
set "WORKER_TOKEN=${workerToken}"
set "WORKER_ID=${workerId}"
set "POLL_INTERVAL=120"
set "NETWORK_ID=lan-default"

echo ====================================================================
echo   Zeno Quantum Clarity - Distributed Scanner Worker Setup v2.1.0
echo ====================================================================
echo   SaaS API URL:   %SAAS_API_URL%
echo   Worker ID:      %WORKER_ID%
echo   Install Folder: %INSTALL_DIR%
echo   CBOM Standard:  CycloneDX 1.7 (Offline Validated)
echo   Disk Needed:    ~5 GB free space recommended
echo ====================================================================
echo.

echo [1/5] Creating install folder "%INSTALL_DIR%"...
if not exist "%INSTALL_DIR%" mkdir "%INSTALL_DIR%"
if not exist "%INSTALL_DIR%\\scans" mkdir "%INSTALL_DIR%\\scans"

echo [2/5] Writing worker configuration (.env)...
(
  echo SSLSCAN_API_URL=%SAAS_API_URL%
  echo WORKER_TOKEN=%WORKER_TOKEN%
  echo WORKER_ID=%WORKER_ID%
  echo POLL_INTERVAL=%POLL_INTERVAL%
  echo SCANNER_NETWORK_ID=%NETWORK_ID%
) > "%INSTALL_DIR%\\.env"

echo [3/5] Connecting worker "%WORKER_ID%" to Zeno SaaS server...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$dockerOk = [bool](Get-Command docker -ErrorAction SilentlyContinue); " ^
  "$body = @{ worker_id = '%WORKER_ID%'; hostname = $env:COMPUTERNAME; docker_available = $dockerOk; scanner_version = 'cryptoinv-agent-2.1.0'; metadata = @{ install_dir = '%INSTALL_DIR%'; os = 'windows'; cbom_schema = '1.7'; rules_version = '1.0.0'; setup_connected = $true } } | ConvertTo-Json -Depth 3; " ^
  "try { " ^
  "  $resp = Invoke-RestMethod -Method Post -Uri '${heartbeatUrl}' -Headers @{ Authorization = 'Bearer %WORKER_TOKEN%' } -ContentType 'application/json' -Body $body -TimeoutSec 20; " ^
  "  Write-Host '[SUCCESS] Connected to Zeno SaaS! Refresh Collection Setup page to see Online status.' -ForegroundColor Green " ^
  "} catch { " ^
  "  Write-Host ('[ERROR] Could not connect to Zeno SaaS: ' + $_.Exception.Message) -ForegroundColor Red " ^
  "}"

echo.
echo [4/5] Checking Docker & starting worker container (v2.1.0)...
where docker >nul 2>&1
if %ERRORLEVEL% EQU 0 (
  if exist "%INSTALL_DIR%\\docker-compose.yml" (
    cd /d "%INSTALL_DIR%"
    docker compose up -d --build
    echo [5/5] Verifying installed cryptographic tools...
    docker exec sslscan-worker python3 worker.py --doctor
    echo [OK] Worker container started! View live logs: docker logs -f sslscan-worker
  ) else if exist "%~dp0docker-compose.yml" (
    copy /Y "%INSTALL_DIR%\\.env" "%~dp0.env" >nul
    cd /d "%~dp0"
    docker compose up -d --build
    echo [5/5] Verifying installed cryptographic tools...
    docker exec sslscan-worker python3 worker.py --doctor
    echo [OK] Worker container started from current worker folder!
  ) else (
    echo [INFO] .env saved in "%INSTALL_DIR%\\.env" and worker registered with SaaS.
    echo        Copy worker files (Dockerfile, docker-compose.yml, worker.py, scanner_spec.py, cryptoinv_agent/)
    echo        into "%INSTALL_DIR%" and run:  docker compose up -d --build
  )
) else (
  echo [WARN] Docker Desktop not found in PATH.
  echo        Install Docker Desktop for Windows, then run "docker compose up -d --build" in "%INSTALL_DIR%".
)

echo.
pause
endlocal
`;
  res.setHeader('Content-Type', 'application/x-bat; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="zeno-worker-setup-${workerId}.bat"`);
  return res.send(bat);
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
    res.status(500).json({ error: err.message });
  }
});

router.get('/audit', async (_req, res) => {
  try {
    const [rows] = await pool.query('SELECT * FROM audit_logs ORDER BY id DESC LIMIT 100');
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

export default router;
