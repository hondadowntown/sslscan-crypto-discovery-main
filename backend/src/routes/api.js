import crypto from 'node:crypto';
import express from 'express';
import pool, { hashPassword, hashToken, recordAudit, toMysqlDate, verifyPassword } from '../db.js';
import { requireAdminAuth } from '../auth.js';
import { buildCycloneDxCbom } from '../cbom.js';
import { loadEnterpriseAnalytics } from '../services/evidenceProcessor.js';
import { buildEnterpriseReport } from '../services/reportingEngine.js';
import enterpriseRouter from './enterprise.js';
import { bundleStatus } from '../services/workerBundle.js';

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

// Ports chosen for the host's type in the scope form (max 40, 1-65535).
function cleanProbePorts(value) {
  const list = Array.isArray(value) ? value : String(value || '').split(/[\s,;]+/);
  const ports = list.map((p) => Number(p)).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
  return [...new Set(ports)].slice(0, 40);
}

// Optional per-type inputs: JWKS URL (API gateway), DNS zone (DNS server), database engine, SSH login name.
function cleanTypeParams(value) {
  const v = value && typeof value === 'object' ? value : {};
  const out = {};
  const url = String(v.jwks_url || '').trim();
  if (/^https?:\/\/[^\s]{3,}$/i.test(url) && url.length <= 300) out.jwks_url = url;
  const zone = String(v.dns_zone || '').trim().replace(/\.$/, '');
  if (/^[a-z0-9.-]{1,253}$/i.test(zone) && zone.includes('.')) out.dns_zone = zone.toLowerCase();
  const DEVICE_OS = ['Cisco IOS / IOS-XE', 'Cisco ASA', 'FortiGate (FortiOS)', 'Palo Alto (PAN-OS)', 'Juniper (Junos)', 'MikroTik (RouterOS)', 'Linux'];
  if (DEVICE_OS.includes(String(v.device_os || ''))) out.device_os = String(v.device_os);
  if (v.host_os === 'windows') out.host_os = 'windows';
  const engine = String(v.db_engine || '').trim();
  if (engine && engine.length <= 40) out.db_engine = engine;
  // Name of a read-only SSH login set up on the scanner. Only the name travels; the secret stays on the scanner.
  const sshLogin = String(v.ssh_credential || '').trim();
  if (/^[A-Za-z0-9._-]{1,64}$/.test(sshLogin)) out.ssh_credential = sshLogin;
  // A login typed in the scope form, encrypted in the browser for one scanner. The app keeps only ciphertext.
  const enc = v.ssh_login_enc && typeof v.ssh_login_enc === 'object' ? v.ssh_login_enc : null;
  const b64 = (x, max) => typeof x === 'string' && x.length <= max && /^[A-Za-z0-9+/]+={0,2}$/.test(x);
  if (enc && /^[a-f0-9]{16}$/.test(String(enc.key_id || '')) && b64(enc.ek, 1024) && b64(enc.iv, 32)
      && b64(enc.ct, 16384) && b64(enc.mac, 64)) {
    out.ssh_login_enc = { v: 1, key_id: enc.key_id, ek: enc.ek, iv: enc.iv, ct: enc.ct, mac: enc.mac };
    const user = String(v.ssh_login_user || '').trim();
    if (/^[A-Za-z0-9._@\\-]{1,64}$/.test(user)) out.ssh_login_user = user;
  }
  return out;
}

// Which scanner a job goes to. A chosen scanner must be known; a login encrypted in the browser can only be
// opened by the scanner whose key was used, and a login saved on a scanner only exists there, so those jobs
// are tied to that scanner. Returns the scanner id, or null for "any connected scanner".
async function pickScannerForJob(conn, requested, typeParams = {}) {
  const [rows] = await conn.query(
    'SELECT id, metadata, TIMESTAMPDIFF(SECOND, last_seen, UTC_TIMESTAMP()) AS secs FROM workers'
  );
  const workers = rows.map((r) => ({
    id: r.id,
    meta: (typeof r.metadata === 'string' ? (() => { try { return JSON.parse(r.metadata); } catch { return {}; } })() : r.metadata) || {},
  }));
  let id = requested && requested !== 'auto' ? String(requested).trim() : null;
  if (id && !workers.some((w) => w.id === id)) throw new Error(`Scanner "${id}" is not known to this server.`);

  const keyId = typeParams?.ssh_login_enc?.key_id;
  const keyOwner = keyId ? workers.find((w) => w.meta.cred_key_id === keyId) : null;
  if (keyOwner) {
    if (id && id !== keyOwner.id) {
      throw new Error(`The login for this host was encrypted for scanner "${keyOwner.id}", so only that scanner can use it. Choose "${keyOwner.id}", or enter the login again.`);
    }
    id = keyOwner.id;
  }
  const cred = typeParams?.ssh_credential;
  if (cred) {
    const owners = workers.filter((w) => Array.isArray(w.meta.ssh_credentials) && w.meta.ssh_credentials.includes(cred));
    if (id && owners.length && !owners.some((w) => w.id === id)) {
      throw new Error(`The login "${cred}" is saved on ${owners.map((w) => w.id).join(', ')}, not on "${id}".`);
    }
    if (!id && owners.length === 1) id = owners[0].id;
  }
  return id;
}

function newRunGroup(extra = {}) {
  return { id: `RG-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`, created_at: new Date().toISOString(), ...extra };
}

function cleanRunGroup(g) {
  if (!g || typeof g !== 'object' || !g.id) return null;
  const pick = (v, n = 128) => (v == null ? null : String(v).slice(0, n));
  return {
    id: pick(g.id, 64),
    kind: pick(g.kind, 16) || 'scope',
    label: pick(g.label, 160),
    scope_id: pick(g.scope_id, 64),
    of_run: pick(g.of_run, 64),
    created_at: pick(g.created_at, 40),
  };
}

function runGroupOf(reqObj) {
  return reqObj && reqObj.run_group && reqObj.run_group.id ? reqObj.run_group : null;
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
    assigned_scanner_id: await pickScannerForJob(conn, body.assigned_scanner_id, cleanTypeParams(body.type_params)),
    // Only the network checks are run. The scanner has no working host-login, cloud-API,
    // software or PKI/KMS collector yet, so those engines are dropped here (old saved scopes
    // and re-sent scans included) instead of producing warnings and made-up key records.
    discovery_engines: ['tls_handshake', 'x509_certificates', 'pqc_groups', 'service_banners'],
    authorized_engines: ['infrastructure', 'network_cryptography', 'post_quantum'],
    engine_configs: {},
    asset_type: metadata.asset_type,
    probe_ports: cleanProbePorts(body.probe_ports),
    type_params: cleanTypeParams(body.type_params),
    exclusions: Array.isArray(body.exclusions) ? body.exclusions : [],
    asset_metadata: metadata,
    // Targets started together form one run in Scan History; "Scan again" points back to the run it repeats.
    run_group: cleanRunGroup(body.run_group),
    rescan_of: body.rescan_of ? String(body.rescan_of).slice(0, 128) : null,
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
      assigned_scanner_id: req.body?.scanner_id || reqObj.assigned_scanner_id,
      discovery_engines: reqObj.discovery_engines,
      authorized_engines: reqObj.authorized_engines,
      engine_configs: reqObj.engine_configs,
      probe_ports: reqObj.probe_ports,
      type_params: reqObj.type_params,
      exclusions: reqObj.exclusions,
      authorized: true,
      rescan_of: orig.id,
      run_group: newRunGroup({
        kind: 'rescan',
        label: (reqObj.asset_metadata || {}).application_name || orig.host,
        scope_id: runGroupOf(reqObj)?.scope_id || null,
        of_run: runGroupOf(reqObj)?.id || orig.id,
      }),
    };
    const created = await queueAssetScan(payload);
    await recordAudit(req.actor || 'dashboard-user', 'request_requeued', created.id, `Re-sent from scan ${orig.id} (${created.host}:${created.port})`);
    res.status(202).json(created);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

function ipv4ToInt(ip) {
  const m = String(ip || '').trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) return null;
  return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
}

function ipInCidr(ip, cidr) {
  const [base, bits] = String(cidr).split('/');
  const a = ipv4ToInt(ip);
  const b = ipv4ToInt(base);
  const n = Number(bits);
  if (a === null || b === null || !(n >= 0 && n <= 32)) return false;
  const mask = n === 0 ? 0 : (0xffffffff << (32 - n)) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}

const LOGIN_PARAM_KEYS = ['ssh_credential', 'ssh_login_enc', 'ssh_login_user', 'host_os', 'device_os'];
const NETWORK_DEVICE_TYPES = ['VPN Gateway', 'Firewall', 'Router / Switch'];

// Scan one host of an earlier scan again, this time with a read-only login, so the
// host-side checks (config files, keys, certificates on disk, device crypto) run too.
// The host must be the scanned host itself or a host inside the scanned subnet.
router.post('/scans/:id/rescan-with-login', requireAdminAuth, async (req, res) => {
  try {
    const [rows] = await pool.execute('SELECT id, host, port, request_json FROM scans WHERE id = ?', [req.params.id]);
    if (!rows.length) return res.status(404).json({ error: 'Original scan not found.' });
    const orig = rows[0];
    const reqObj = typeof orig.request_json === 'string' ? JSON.parse(orig.request_json) : (orig.request_json || {});
    const origHost = String(reqObj.host || orig.host || '');
    const host = String(req.body?.host || origHost).trim();
    const origIsSubnet = origHost.includes('/');
    if (host.includes('/')) return res.status(400).json({ error: 'Choose one host; a login is used on one machine at a time.' });
    if (origIsSubnet ? !ipInCidr(host, origHost) : host !== origHost) {
      return res.status(400).json({ error: `${host} is not part of the original scan (${origHost}).` });
    }

    const login = req.body?.login && typeof req.body.login === 'object' ? req.body.login : {};
    const loginParams = cleanTypeParams(login);
    if (!loginParams.ssh_credential && !loginParams.ssh_login_enc) {
      return res.status(400).json({ error: 'Add a login: a username with a password or private key, or the name of a login saved on the scanner.' });
    }
    const assetType = String(req.body?.asset_type || '').trim();
    if (assetType && !/^[A-Za-z0-9 /&().-]{2,40}$/.test(assetType)) return res.status(400).json({ error: 'Invalid host type.' });
    if (NETWORK_DEVICE_TYPES.includes(assetType) && !loginParams.device_os) {
      return res.status(400).json({ error: 'Choose the Device OS so the scanner knows which read-only commands to run.' });
    }

    const base = Object.fromEntries(Object.entries(cleanTypeParams(reqObj.type_params)).filter(([k]) => !LOGIN_PARAM_KEYS.includes(k)));
    const keep = Object.fromEntries(Object.entries(loginParams).filter(([k]) => LOGIN_PARAM_KEYS.includes(k)));
    const meta = reqObj.asset_metadata || {};
    const origType = String(meta.asset_type || '');
    const payload = {
      ...meta,
      host,
      hostname: host,
      ip_address: host,
      asset_name: origIsSubnet ? host : (meta.asset_name || host),
      asset_type: assetType || (origType && !['Subnet', 'Auto-detect'].includes(origType) ? origType : 'Server'),
      discovery_method: 'individual',
      port: origIsSubnet ? 0 : (reqObj.port || orig.port || 0),
      timeout: reqObj.timeout ?? 10,
      certificate: reqObj.certificate ?? true,
      groups: reqObj.groups ?? true,
      signatures: reqObj.signatures ?? true,
      assigned_scanner_id: req.body?.scanner_id || reqObj.assigned_scanner_id,
      probe_ports: reqObj.probe_ports,
      type_params: { ...base, ...keep },
      exclusions: reqObj.exclusions,
      authorized: true,
      rescan_of: orig.id,
      run_group: newRunGroup({
        kind: 'rescan',
        label: meta.application_name || host,
        scope_id: runGroupOf(reqObj)?.scope_id || null,
        of_run: runGroupOf(reqObj)?.id || orig.id,
      }),
    };
    const created = await queueAssetScan(payload);
    const who = loginParams.ssh_credential ? `saved login '${loginParams.ssh_credential}'` : `login '${loginParams.ssh_login_user || 'user'}'`;
    await recordAudit(req.actor || 'dashboard-user', 'request_requeued_with_login', created.id, `Re-scan of ${host} from scan ${orig.id} with ${who}`);
    res.status(202).json(created);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// "Scan again" for a whole run: every target of the run is queued again as one new run,
// and the new run points back to the one it repeats, so Scan History keeps both.
router.post('/scans/rescan-run', requireAdminAuth, async (req, res) => {
  const ids = Array.isArray(req.body?.scan_ids) ? [...new Set(req.body.scan_ids.map(String).filter(Boolean))].slice(0, 500) : [];
  if (!ids.length) return res.status(400).json({ error: 'scan_ids is required.' });
  const conn = await pool.getConnection();
  try {
    const [rows] = await conn.query(`SELECT id, host, port, status, request_json FROM scans WHERE id IN (${ids.map(() => '?').join(',')})`, ids);
    if (!rows.length) return res.status(404).json({ error: 'Scans not found.' });
    const busy = rows.filter((r) => ['Request Created', 'Request Sent', 'Queued', 'Running', 'Assessing'].includes(r.status));
    if (busy.length) return res.status(409).json({ error: `${busy.length} scan(s) of this run are still running. Wait until they finish.` });
    const first = typeof rows[0].request_json === 'string' ? JSON.parse(rows[0].request_json) : (rows[0].request_json || {});
    const oldRun = runGroupOf(first);
    const runGroup = newRunGroup({
      kind: 'rescan',
      label: oldRun?.label || (first.asset_metadata || {}).application_name || rows[0].host,
      scope_id: oldRun?.scope_id || null,
      of_run: oldRun?.id || rows[0].id,
    });
    await conn.beginTransaction();
    const queued = [];
    for (const orig of rows) {
      const reqObj = typeof orig.request_json === 'string' ? JSON.parse(orig.request_json) : (orig.request_json || {});
      const scannerId = req.body?.scanner_id && req.body.scanner_id !== 'auto' ? req.body.scanner_id : null;
      queued.push(await queueAssetScan({
        ...(reqObj.asset_metadata || {}),
        host: reqObj.host || orig.host,
        port: reqObj.port || orig.port,
        timeout: reqObj.timeout ?? 10,
        certificate: reqObj.certificate ?? true,
        groups: reqObj.groups ?? true,
        signatures: reqObj.signatures ?? true,
        assigned_scanner_id: scannerId || reqObj.assigned_scanner_id,
        probe_ports: reqObj.probe_ports,
        type_params: reqObj.type_params,
        exclusions: reqObj.exclusions,
        authorized: true,
        rescan_of: orig.id,
        run_group: runGroup,
      }, conn));
    }
    await conn.commit();
    await recordAudit(req.actor || 'dashboard-user', 'run_requeued', runGroup.id, `Re-sent run ${runGroup.of_run} (${queued.length} target(s))`);
    res.status(202).json({ run_group: runGroup, queued });
  } catch (err) {
    try { await conn.rollback(); } catch { /* not started */ }
    res.status(400).json({ error: err.message });
  } finally {
    conn.release();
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
  try {
    const [[existing]] = await pool.query('SELECT status, last_started_at FROM scan_scopes WHERE id = ?', [req.params.id]);
    if (existing && (String(existing.status || '').toLowerCase() === 'started' || existing.last_started_at)) {
      return res.status(403).json({ error: 'This scope has been scanned, so it cannot be edited. Use Scan again in Scan History, or create a new scope.' });
    }
  } catch (err) {
    return res.status(500).json({ error: err.message });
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
  const scannerId = String(req.body?.scanner_id || '').trim() || null;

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

router.get('/workers/download-installer', requireAdminAuth, async (req, res) => {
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
    '      - ./config:/app/config:ro',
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
    res.status(500).json({ error: err.message });
  }
});

router.get('/audit', async (req, res) => {
  try {
    const limit = Math.max(1, Math.min(1000, Number.parseInt(req.query.limit, 10) || 100));
    const [rows] = await pool.query('SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?', [limit]);
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

export default router;
