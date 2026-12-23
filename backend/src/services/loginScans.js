// Login scans: scan discovered hosts again with a read-only login, one host or many at once,
// and named logins that can be reused on many hosts.
//
// A named login stores only what the browser sent: the login encrypted for one scanner
// (RSA-OAEP-256 wrapping AES-256-CBC + HMAC-SHA256). The app and its database never hold the
// password or key in clear text, and only that scanner can open it.

import crypto from 'node:crypto';
import pool, { toMysqlDate } from '../db.js';
import { buildRescanPayload, cleanTypeParams, newRunGroup, parseRequestJson, queueAssetScan, runGroupOf } from './scanQueue.js';

export const LOGIN_PARAM_KEYS = ['ssh_credential', 'ssh_login_enc', 'ssh_login_user', 'host_os', 'device_os'];
export const NETWORK_DEVICE_TYPES = ['VPN Gateway', 'Firewall', 'Router / Switch'];
export const LOGIN_SYSTEMS = ['linux', 'windows', 'device'];
export const MAX_LOGIN_TARGETS = 200;

const fail = (status, message) => Object.assign(new Error(message), { status });

function ipv4ToInt(ip) {
  const m = String(ip || '').trim().match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) return null;
  return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
}

export function ipInCidr(ip, cidr) {
  const [base, bits] = String(cidr).split('/');
  const a = ipv4ToInt(ip);
  const b = ipv4ToInt(base);
  const n = Number(bits);
  if (a === null || b === null || !(n >= 0 && n <= 32)) return false;
  const mask = n === 0 ? 0 : (0xffffffff << (32 - n)) >>> 0;
  return ((a & mask) >>> 0) === ((b & mask) >>> 0);
}

export function cleanLoginName(value) {
  const name = String(value || '').trim();
  if (!/^[A-Za-z0-9._-]{2,64}$/.test(name)) {
    throw fail(400, 'Login name: 2 to 64 letters, digits, dots, dashes or underscores (for example linux-readonly).');
  }
  return name;
}

// The login fields of a request (typed + encrypted, or the name of a login in the scanner's credentials.json),
// plus the system: Windows sets host_os, a network device needs device_os.
export function loginParamsFrom({ login, system, deviceOs }) {
  const sys = LOGIN_SYSTEMS.includes(system) ? system : null;
  const params = cleanTypeParams({
    ...(login && typeof login === 'object' ? login : {}),
    ...(sys === 'windows' ? { host_os: 'windows' } : {}),
    ...(sys === 'device' && deviceOs ? { device_os: deviceOs } : {}),
  });
  const keep = Object.fromEntries(Object.entries(params).filter(([k]) => LOGIN_PARAM_KEYS.includes(k)));
  if (sys !== 'windows') delete keep.host_os;
  if (sys && sys !== 'device') delete keep.device_os;
  return keep;
}

async function scannerKeyId(scannerId, conn) {
  const [rows] = await conn.execute('SELECT metadata FROM workers WHERE id = ?', [scannerId]);
  if (!rows.length) return null;
  const meta = typeof rows[0].metadata === 'string' ? JSON.parse(rows[0].metadata || '{}') : (rows[0].metadata || {});
  return meta?.cred_key_id ? String(meta.cred_key_id) : null;
}

const publicLogin = (r) => ({
  id: r.id,
  name: r.name,
  scanner_id: r.scanner_id,
  system: r.platform,
  device_os: r.device_os,
  username: r.username,
  created_by: r.created_by,
  created_at: r.created_at,
  last_used_at: r.last_used_at,
  use_count: Number(r.use_count || 0),
});

export async function listSavedLogins(conn = pool) {
  const [rows] = await conn.query(
    'SELECT id, name, scanner_id, key_id, platform, device_os, username, created_by, created_at, last_used_at, use_count FROM saved_logins ORDER BY name',
  );
  const keys = new Map();
  const out = [];
  for (const r of rows) {
    if (!keys.has(r.scanner_id)) keys.set(r.scanner_id, await scannerKeyId(r.scanner_id, conn));
    const current = keys.get(r.scanner_id);
    // A scanner that made a new key (reinstalled, key file deleted) can no longer open logins saved for the old one.
    out.push({ ...publicLogin(r), usable: Boolean(current) && current === r.key_id });
  }
  return out;
}

export async function createSavedLogin(body, actor, conn = pool) {
  const name = cleanLoginName(body?.name);
  const scannerId = String(body?.scanner_id || '').trim();
  if (!scannerId) throw fail(400, 'Choose the scanner the login is encrypted for.');
  const system = LOGIN_SYSTEMS.includes(body?.system) ? body.system : null;
  if (!system) throw fail(400, 'System must be linux, windows or device.');
  const params = loginParamsFrom({ login: body, system, deviceOs: body?.device_os });
  if (!params.ssh_login_enc) throw fail(400, 'Only a login encrypted in the browser can be saved (username with a password or private key).');
  if (system === 'device' && !params.device_os) throw fail(400, 'Choose the Device OS for a network device login.');
  const keyId = await scannerKeyId(scannerId, conn);
  if (!keyId) throw fail(400, `Scanner ${scannerId} has no login key. Start the scanner and try again.`);
  if (keyId !== params.ssh_login_enc.key_id) throw fail(400, `The login was not encrypted for scanner ${scannerId}.`);
  const id = `LGN-${crypto.randomBytes(6).toString('hex')}`;
  try {
    await conn.execute(
      `INSERT INTO saved_logins (id, name, scanner_id, key_id, platform, device_os, username, enc_json, created_by, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [id, name, scannerId, keyId, system, params.device_os || null, params.ssh_login_user || null,
        JSON.stringify(params.ssh_login_enc), String(actor || 'dashboard-user').slice(0, 128), toMysqlDate()],
    );
  } catch (err) {
    if (err?.code === 'ER_DUP_ENTRY') throw fail(409, `A login named "${name}" already exists. Choose another name.`);
    throw err;
  }
  const [rows] = await conn.execute('SELECT * FROM saved_logins WHERE id = ?', [id]);
  return { ...publicLogin(rows[0]), usable: true };
}

export async function deleteSavedLogin(id, conn = pool) {
  const [rows] = await conn.execute('SELECT id, name FROM saved_logins WHERE id = ?', [String(id || '')]);
  if (!rows.length) throw fail(404, 'Saved login not found.');
  await conn.execute('DELETE FROM saved_logins WHERE id = ?', [rows[0].id]);
  return rows[0];
}

// A named login, ready to put in a scan request. Fails when the scanner's key changed since it was saved.
export async function resolveSavedLogin(id, conn = pool) {
  const [rows] = await conn.execute('SELECT * FROM saved_logins WHERE id = ?', [String(id || '')]);
  if (!rows.length) throw fail(404, 'Saved login not found.');
  const r = rows[0];
  const current = await scannerKeyId(r.scanner_id, conn);
  if (!current || current !== r.key_id) {
    throw fail(409, `Scanner ${r.scanner_id} has a new login key since "${r.name}" was saved. Delete it and save the login again.`);
  }
  const enc = typeof r.enc_json === 'string' ? JSON.parse(r.enc_json) : r.enc_json;
  const params = loginParamsFrom({
    login: { ssh_login_enc: enc, ssh_login_user: r.username || undefined },
    system: r.platform,
    deviceOs: r.device_os,
  });
  if (!params.ssh_login_enc) throw fail(409, `Saved login "${r.name}" is damaged. Delete it and save it again.`);
  return { row: r, params, scannerId: r.scanner_id };
}

export async function markSavedLoginUsed(id, count, conn = pool) {
  await conn.execute('UPDATE saved_logins SET last_used_at = ?, use_count = use_count + ? WHERE id = ?', [toMysqlDate(), count, id]);
}

// Queue one host of an earlier scan again with the login. The host must be the scan's own target
// or an address inside the scan's subnet.
export async function queueRescanWithLogin({ scanId, host: wantedHost, assetType: wantedType, loginParams, scannerId, runGroup }, conn = pool) {
  const [rows] = await conn.execute('SELECT id, host, port, request_json FROM scans WHERE id = ?', [String(scanId || '')]);
  if (!rows.length) throw fail(404, 'Original scan not found.');
  const orig = rows[0];
  const reqObj = parseRequestJson(orig.request_json);
  const origHost = String(reqObj.host || orig.host || '');
  const host = String(wantedHost || origHost).trim();
  const origIsSubnet = origHost.includes('/');
  if (host.includes('/')) throw fail(400, 'Choose one host; a login is used on one machine at a time.');
  if (origIsSubnet ? !ipInCidr(host, origHost) : host !== origHost) {
    throw fail(400, `${host} is not part of the original scan (${origHost}).`);
  }
  if (!loginParams?.ssh_credential && !loginParams?.ssh_login_enc) {
    throw fail(400, 'Add a login: a username with a password or private key, or the name of a saved login.');
  }
  const assetType = String(wantedType || '').trim();
  if (assetType && !/^[A-Za-z0-9 /&().-]{2,40}$/.test(assetType)) throw fail(400, 'Invalid host type.');
  if (NETWORK_DEVICE_TYPES.includes(assetType) && !loginParams.device_os) {
    throw fail(400, 'Choose the Device OS so the scanner knows which read-only commands to run.');
  }

  const base = Object.fromEntries(Object.entries(cleanTypeParams(reqObj.type_params)).filter(([k]) => !LOGIN_PARAM_KEYS.includes(k)));
  const meta = reqObj.asset_metadata || {};
  const origType = String(meta.asset_type || '');
  const payload = buildRescanPayload(orig, reqObj, {
    host,
    hostname: host,
    ip_address: host,
    asset_name: origIsSubnet ? host : (meta.asset_name || host),
    asset_type: assetType || (origType && !['Subnet', 'Auto-detect'].includes(origType) ? origType : 'Server'),
    discovery_method: 'individual',
    port: origIsSubnet ? 0 : (reqObj.port || orig.port || 0),
    assigned_scanner_id: scannerId || reqObj.assigned_scanner_id,
    type_params: { ...base, ...loginParams },
    run_group: runGroup || newRunGroup({
      kind: 'rescan',
      label: meta.application_name || host,
      scope_id: runGroupOf(reqObj)?.scope_id || null,
      of_run: runGroupOf(reqObj)?.id || orig.id,
    }),
  });
  return { created: await queueAssetScan(payload, conn), orig, reqObj };
}

// Many hosts, one login. Returns { run_group, queued: [{id, host}], failed: [{host, error}] }.
export async function queueLoginScans({ targets, loginParams, scannerId, label }, conn = pool) {
  const list = Array.isArray(targets) ? targets : [];
  const seen = new Set();
  const clean = [];
  for (const t of list) {
    const host = String(t?.host || '').trim();
    const scanId = String(t?.scan_id || '').trim();
    if (!host || !scanId || seen.has(host)) continue;
    seen.add(host);
    clean.push({ host, scanId, assetType: String(t?.asset_type || '').trim() });
  }
  if (!clean.length) throw fail(400, 'Choose at least one host.');
  if (clean.length > MAX_LOGIN_TARGETS) throw fail(400, `Choose at most ${MAX_LOGIN_TARGETS} hosts at a time.`);
  if (!loginParams?.ssh_credential && !loginParams?.ssh_login_enc) {
    throw fail(400, 'Add a login: a username with a password or private key, or the name of a saved login.');
  }

  // One run for the whole batch, so Scan History shows it as one "scan again with login".
  const [first] = await conn.execute('SELECT request_json FROM scans WHERE id = ?', [clean[0].scanId]);
  const firstReq = first.length ? parseRequestJson(first[0].request_json) : {};
  const runGroup = newRunGroup({
    kind: 'rescan',
    label: String(label || `Login scan · ${clean.length} host${clean.length === 1 ? '' : 's'}`).slice(0, 160),
    scope_id: runGroupOf(firstReq)?.scope_id || null,
    of_run: runGroupOf(firstReq)?.id || clean[0].scanId,
  });

  const queued = [];
  const failed = [];
  for (const t of clean) {
    try {
      const { created } = await queueRescanWithLogin({ ...t, loginParams, scannerId, runGroup }, conn);
      queued.push({ id: created.id, host: t.host });
    } catch (err) {
      if (!err?.status) throw err; // a database or server fault: stop and report it, not per host
      failed.push({ host: t.host, error: err.message });
    }
  }
  return { run_group: runGroup, queued, failed };
}
