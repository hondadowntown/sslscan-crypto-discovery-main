// Creating scan requests: one place for the scan id, the request payload, scanner choice and
// run grouping. Used by the dashboard API (routes/api.js), /enterprise/reassess and the scheduler.
import crypto from 'node:crypto';
import { isCloudScanRequest, planCloudScan } from './cloudScan.js';
import { isCodeScanRequest, planCodeScan } from './codeScan.js';
import pool, { recordAudit, toMysqlDate } from '../db.js';

// Statuses of a scan that is waiting or running. Keep in step with frontend/src/utils/scanStatus.js.
export const ACTIVE_SCAN_STATUSES = ['Request Created', 'Request Sent', 'Queued', 'Running', 'Assessing', 'Pause Requested', 'Paused', 'Resume Requested', 'Cancel Requested'];

export const TARGET_RE = /^(?=.{1,253}$)[A-Za-z0-9][A-Za-z0-9_.-]*$/;

const CIDR_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;

export function isValidIpv4Cidr(value) {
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

export function parseTarget(rawHost, rawPort = 0) {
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

export function normalizeAssetMetadata(body = {}) {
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

function scanIdPrefix(appName, fallback = 'scan') {
  const raw = String(appName || fallback || 'scan').trim();
  return raw.replace(/[^A-Za-z0-9]+/g, '').slice(0, 24) || 'Scan';
}

// Scan ids stay readable (<App>-<4 digits>), but are checked against the scans table. When the
// 4-digit space of one application gets crowded the id grows to 6 digits, then falls back to hex.
// queueAssetScan also retries on a duplicate key, so two requests racing for the same id cannot fail.
export async function generateAppScanId(conn, appName, fallback = 'scan') {
  const prefix = scanIdPrefix(appName, fallback);
  const attempts = [[1000, 10000, 12], [100000, 1000000, 12]];
  for (const [min, max, tries] of attempts) {
    for (let i = 0; i < tries; i++) {
      const id = `${prefix}-${crypto.randomInt(min, max)}`;
      const [rows] = await conn.query('SELECT 1 FROM scans WHERE id = ? LIMIT 1', [id]);
      if (!rows.length) return id;
    }
  }
  return `${prefix}-${crypto.randomBytes(5).toString('hex')}`;
}

// Ports chosen for the host's type in the scope form (max 40, 1-65535).
// Addresses a subnet scan must leave alone: IPv4 addresses or IPv4 CIDRs (/16 to /32), at most 256 entries.
// Accepts an array or text separated by commas, spaces or new lines. Throws on an entry that is not an address,
// so a typo is reported instead of silently scanning a host that was meant to be skipped.
export const MAX_EXCLUSIONS = 256;
export function cleanExclusions(value) {
  const list = Array.isArray(value) ? value : String(value || '').split(/[\s,;]+/);
  const out = [];
  for (const raw of list) {
    const e = String(raw || '').trim();
    if (!e) continue;
    const m = e.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/);
    const bits = m && m[5] !== undefined ? Number(m[5]) : 32;
    if (!m || m.slice(1, 5).some((o) => Number(o) > 255) || bits < 16 || bits > 32) {
      throw Object.assign(new Error(`Exclusion "${e.slice(0, 40)}" is not an IPv4 address or CIDR (/16 to /32).`), { status: 400 });
    }
    const norm = m.slice(1, 5).map(Number).join('.') + (bits < 32 ? `/${bits}` : '');
    if (!out.includes(norm)) out.push(norm);
  }
  if (out.length > MAX_EXCLUSIONS) {
    throw Object.assign(new Error(`At most ${MAX_EXCLUSIONS} exclusions per target.`), { status: 400 });
  }
  return out;
}

export function cleanProbePorts(value) {
  const list = Array.isArray(value) ? value : String(value || '').split(/[\s,;]+/);
  const ports = list.map((p) => Number(p)).filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
  return [...new Set(ports)].slice(0, 40);
}

// Optional per-type inputs: JWKS URL (API gateway), DNS zone (DNS server), database engine, SSH login name.
export function cleanTypeParams(value) {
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
  // Read-only database login (MySQL / PostgreSQL): a name saved on the scanner, or ciphertext typed in the form.
  const dbLogin = String(v.db_credential || '').trim();
  if (/^[A-Za-z0-9._-]{1,64}$/.test(dbLogin)) out.db_credential = dbLogin;
  const dbEnc = v.db_login_enc && typeof v.db_login_enc === 'object' ? v.db_login_enc : null;
  if (dbEnc && /^[a-f0-9]{16}$/.test(String(dbEnc.key_id || '')) && b64(dbEnc.ek, 1024) && b64(dbEnc.iv, 32)
      && b64(dbEnc.ct, 16384) && b64(dbEnc.mac, 64)) {
    out.db_login_enc = { v: 1, key_id: dbEnc.key_id, ek: dbEnc.ek, iv: dbEnc.iv, ct: dbEnc.ct, mac: dbEnc.mac };
    const user = String(v.db_login_user || '').trim();
    if (/^[A-Za-z0-9._@\\-]{1,64}$/.test(user)) out.db_login_user = user;
  }
  if (out.db_credential || out.db_login_enc) {
    const port = Number(v.db_port);
    if (Number.isInteger(port) && port >= 1 && port <= 65535) out.db_port = port;
    const name = String(v.db_name || '').trim();
    if (/^[A-Za-z0-9_$-]{1,63}$/.test(name)) out.db_name = name;
  }
  return out;
}

// Which scanner a job goes to. A chosen scanner must be known; a login encrypted in the browser can only be
// opened by the scanner whose key was used, and a login saved on a scanner only exists there, so those jobs
// are tied to that scanner. Returns the scanner id, or null for "any connected scanner".
export async function pickScannerForJob(conn, requested, typeParams = {}) {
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
  const dbKeyId = typeParams?.db_login_enc?.key_id;
  const dbKeyOwner = dbKeyId ? workers.find((w) => w.meta.cred_key_id === dbKeyId) : null;
  if (dbKeyOwner) {
    if (id && id !== dbKeyOwner.id) {
      throw new Error(`The database login for this host can only be used by scanner "${dbKeyOwner.id}". Choose it, or enter the login again.`);
    }
    id = dbKeyOwner.id;
  }
  const dbCred = typeParams?.db_credential;
  if (dbCred) {
    const owners = workers.filter((w) => Array.isArray(w.meta.db_credentials) && w.meta.db_credentials.includes(dbCred));
    if (id && owners.length && !owners.some((w) => w.id === id)) {
      throw new Error(`The database login "${dbCred}" is saved on ${owners.map((w) => w.id).join(', ')}, not on "${id}".`);
    }
    if (!id && owners.length === 1) id = owners[0].id;
  }
  if (dbCred || dbKeyId) {
    const chosen = id ? workers.find((w) => w.id === id) : null;
    if (chosen && !chosen.meta.db_checks) {
      throw new Error(`Scanner "${id}" cannot check database logins yet. Update the scanner, then try again.`);
    }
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

export function newRunGroup(extra = {}) {
  return { id: `RG-${Date.now().toString(36)}-${crypto.randomBytes(3).toString('hex')}`, created_at: new Date().toISOString(), ...extra };
}

export function cleanRunGroup(g) {
  if (!g || typeof g !== 'object' || !g.id) return null;
  const pick = (v, n = 128) => (v == null ? null : String(v).slice(0, n));
  return {
    id: pick(g.id, 64),
    kind: pick(g.kind, 16) || 'scope',
    label: pick(g.label, 160),
    scope_id: pick(g.scope_id, 64),
    of_run: pick(g.of_run, 64),
    schedule_id: pick(g.schedule_id, 64),
    created_at: pick(g.created_at, 40),
  };
}

export function runGroupOf(reqObj) {
  return reqObj && reqObj.run_group && reqObj.run_group.id ? reqObj.run_group : null;
}

// A source code scan has a folder and a cloud scan an account instead of a host; neither has an asset.
async function queueStandaloneScan(body, conn, { plan, kind, nameOf, label }) {
  const [workers] = await conn.query('SELECT id, metadata FROM workers WHERE is_active IS NOT FALSE ORDER BY last_seen DESC');
  const planned = plan(body, workers);
  const { host, request } = planned;
  const requestPayload = { ...request, host, port: 0, run_group: cleanRunGroup(body.run_group), rescan_of: body.rescan_of ? String(body.rescan_of).slice(0, 128) : null };
  const nowSql = toMysqlDate();
  let id = await generateAppScanId(conn, kind, nameOf(planned));
  for (let attempt = 0; ; attempt++) {
    try {
      await conn.execute(
        `INSERT INTO scans (id, host, port, status, assessment_status, request_json, message, created_at)
         VALUES (?, ?, 0, 'Request Created', 'pending', ?, 'Request created. Waiting for the scanner.', ?)`,
        [id, host, JSON.stringify(requestPayload), nowSql]
      );
      break;
    } catch (err) {
      if (err?.code !== 'ER_DUP_ENTRY' || attempt >= 4) throw err;
      id = await generateAppScanId(conn, kind, nameOf(planned));
    }
  }
  await recordAudit('dashboard-user', 'request_created', id, `${label} requested (${host})`, conn);
  return { id, host, port: 0, status: 'Request Created' };
}

export const queueCodeScan = (body, conn = pool) => queueStandaloneScan(body, conn,
  { plan: planCodeScan, kind: 'code', nameOf: (p) => p.request.code_folder || 'all', label: 'Source code scan' });

export const queueCloudScan = (body, conn = pool) => queueStandaloneScan(body, conn,
  { plan: planCloudScan, kind: 'cloud', nameOf: (p) => p.name, label: 'Cloud scan' });

export async function queueAssetScan(body, conn = pool) {
  if (isCodeScanRequest(body)) return queueCodeScan(body, conn);
  if (isCloudScanRequest(body)) return queueCloudScan(body, conn);
  // File / container CBOM scans need the cbom-lens tool, which no scanner image ships. Without this check
  // the request was silently turned into a network scan of the file path.
  if (String(body.scan_mode || body.discovery_method || '').toLowerCase() === 'cbom-lens') {
    throw Object.assign(new Error('CBOM-Lens (file / container) scans are not available: the scanner image does not include cbom-lens.'), { status: 400 });
  }
  const metadata = normalizeAssetMetadata(body);
  const rawHost = body.host || metadata.hostname || metadata.ip_address;
  const { host, port } = parseTarget(rawHost, body.port ?? 0);
  const isSubnet = host.includes('/') && !host.includes('://');
  const scanMode = isSubnet ? 'subnet' : 'host';

  let id = await generateAppScanId(conn, metadata.application_name || body.application_name || body.application, metadata.asset_name || host);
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
    exclusions: isSubnet ? cleanExclusions(body.exclusions) : [],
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

  for (let attempt = 0; ; attempt++) {
    try {
      await conn.execute(
        `INSERT INTO scans (id, host, port, status, assessment_status, request_json, message, created_at)
         VALUES (?, ?, ?, 'Request Created', 'pending', ?, 'Request created. Waiting for local Docker worker.', ?)`,
        [id, host, port, JSON.stringify(requestPayload), nowSql]
      );
      break;
    } catch (err) {
      if (err?.code !== 'ER_DUP_ENTRY' || attempt >= 4) throw err;
      id = await generateAppScanId(conn, metadata.application_name || body.application_name || body.application, metadata.asset_name || host);
    }
  }

  await recordAudit('dashboard-user', 'request_created', id, `Request created for ${assetKey} (${metadata.asset_name || metadata.asset_id || host})`, conn);
  return { id, host, port, asset_id: metadata.asset_id || assetKey, status: 'Request Created' };
}

// The request of an earlier scan, sent again: same target, checks, ports and limits.
// `overrides` replaces fields (scanner, login, run group).
export function buildRescanPayload(orig, reqObj, overrides = {}) {
  if (isCloudScanRequest(reqObj)) {
    return { scan_mode: 'cloud', cloud_account: reqObj.cloud_account, cloud_regions: reqObj.cloud_regions, assigned_scanner_id: reqObj.assigned_scanner_id, authorized: true, rescan_of: orig.id, ...overrides };
  }
  if (isCodeScanRequest(reqObj)) {
    return { scan_mode: 'source_code', folder: reqObj.code_folder, assigned_scanner_id: reqObj.assigned_scanner_id, authorized: true, rescan_of: orig.id, ...overrides };
  }
  return {
    ...(reqObj.asset_metadata || {}),
    host: reqObj.host || orig.host,
    port: reqObj.port || orig.port,
    timeout: reqObj.timeout ?? 10,
    certificate: reqObj.certificate ?? true,
    groups: reqObj.groups ?? true,
    signatures: reqObj.signatures ?? true,
    assigned_scanner_id: reqObj.assigned_scanner_id,
    discovery_engines: reqObj.discovery_engines,
    authorized_engines: reqObj.authorized_engines,
    engine_configs: reqObj.engine_configs,
    probe_ports: reqObj.probe_ports,
    type_params: reqObj.type_params,
    exclusions: reqObj.exclusions,
    authorized: true,
    rescan_of: orig.id,
    ...overrides,
  };
}

export function parseRequestJson(value) {
  if (!value) return {};
  return typeof value === 'string' ? JSON.parse(value) : value;
}

// Queue every scan of a run again as one new run. Used by "Scan again" on a run and by schedules.
// Returns { run_group, queued }. Throws when a scan of the run is still active.
export async function queueRunAgain(scanIds, { scannerId = null, actor = 'dashboard-user', extraGroup = {} } = {}) {
  const ids = [...new Set((scanIds || []).map(String).filter(Boolean))].slice(0, 500);
  if (!ids.length) throw Object.assign(new Error('scan_ids is required.'), { status: 400 });
  const conn = await pool.getConnection();
  try {
    const [rows] = await conn.query(`SELECT id, host, port, status, request_json FROM scans WHERE id IN (${ids.map(() => '?').join(',')})`, ids);
    if (!rows.length) throw Object.assign(new Error('Scans not found.'), { status: 404 });
    const busy = rows.filter((r) => ACTIVE_SCAN_STATUSES.includes(r.status));
    if (busy.length) throw Object.assign(new Error(`${busy.length} scan(s) of this run are still running. Wait until they finish.`), { status: 409 });
    const first = parseRequestJson(rows[0].request_json);
    const oldRun = runGroupOf(first);
    const runGroup = newRunGroup({
      kind: 'rescan',
      label: oldRun?.label || (first.asset_metadata || {}).application_name || rows[0].host,
      scope_id: oldRun?.scope_id || null,
      of_run: oldRun?.id || rows[0].id,
      ...extraGroup,
    });
    const chosen = scannerId && scannerId !== 'auto' ? scannerId : null;
    await conn.beginTransaction();
    const queued = [];
    for (const orig of rows) {
      const reqObj = parseRequestJson(orig.request_json);
      queued.push(await queueAssetScan(buildRescanPayload(orig, reqObj, {
        assigned_scanner_id: chosen || reqObj.assigned_scanner_id,
        run_group: runGroup,
      }), conn));
    }
    await conn.commit();
    await recordAudit(actor, 'run_requeued', runGroup.id, `Re-sent run ${runGroup.of_run} (${queued.length} target(s))`);
    return { run_group: runGroup, queued };
  } catch (err) {
    try { await conn.rollback(); } catch { /* no transaction */ }
    throw err;
  } finally {
    conn.release();
  }
}
