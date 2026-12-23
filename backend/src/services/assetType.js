// Host type set by a person. The scanner's type is a guess from ports, certificates and banners;
// a person who knows the network can correct it. The choice is kept in assets.manual_overrides_json
// (asset_type), which every later scan leaves alone, and the evidence processor already prefers it.
import { recordAudit, toMysqlDate } from '../db.js';

// Same list as ASSET_TYPE_PROFILES in frontend/src/utils/uiHelpers.js (the scanner only uses names from it).
export const ASSET_TYPES = [
  'Web / App Server', 'Server', 'VPN Gateway', 'Load Balancer / Proxy', 'API Gateway', 'Firewall', 'Router / Switch',
  'Database', 'Mail Server', 'Message Broker', 'File Transfer (SFTP / FTPS)', 'DNS Server', 'VoIP / Unified Comms',
  'Directory / Identity', 'PKI / HSM / KMS', 'Container / Kubernetes', 'Virtualization', 'Storage / File Server',
  'Endpoint / Workstation', 'IoT / Camera', 'OT / ICS / SCADA', 'Payment / POS / ATM',
];
export const MAX_TYPE_HOSTS = 256;

function badRequest(message) {
  const err = new Error(message);
  err.status = 400;
  return err;
}

// '' or null means "use the scanner's type again".
export function cleanAssetType(value) {
  const t = String(value ?? '').trim();
  if (!t) return null;
  if (!ASSET_TYPES.includes(t)) throw badRequest(`Unknown host type "${t.slice(0, 60)}".`);
  return t;
}

export function cleanTypeHosts(value) {
  const list = Array.isArray(value) ? value : [value];
  const hosts = [...new Set(list.map((h) => String(h ?? '').trim()).filter(Boolean))];
  if (!hosts.length) throw badRequest('Give at least one host.');
  if (hosts.length > MAX_TYPE_HOSTS) throw badRequest(`At most ${MAX_TYPE_HOSTS} hosts at a time.`);
  for (const h of hosts) {
    if (h.length > 255 || h.includes('/') || !/^[A-Za-z0-9.:_-]+$/.test(h)) throw badRequest(`"${h.slice(0, 60)}" is not a host.`);
  }
  return hosts;
}

// Sets (or clears) the type on every asset row of each host. Returns the hosts that had rows.
export async function setHostTypes(pool, hosts, assetType, actor) {
  const now = toMysqlDate();
  const updated = [];
  for (const host of hosts) {
    const [r] = assetType
      ? await pool.execute(
        `UPDATE assets SET manual_overrides_json = JSON_SET(COALESCE(manual_overrides_json, JSON_OBJECT()), '$.asset_type', ?),
                verified_by = ?, verified_at = ? WHERE host = ?`,
        [assetType, actor, now, host],
      )
      : await pool.execute(
        `UPDATE assets SET manual_overrides_json = JSON_REMOVE(COALESCE(manual_overrides_json, JSON_OBJECT()), '$.asset_type')
         WHERE host = ?`,
        [host],
      );
    if (r.affectedRows > 0) updated.push(host);
  }
  if (updated.length) {
    await recordAudit(actor, assetType ? 'asset_type_set' : 'asset_type_cleared', updated.length === 1 ? updated[0] : `${updated.length} hosts`,
      `${assetType ? `Host type set to "${assetType}"` : 'Host type back to the scanner\'s'}: ${updated.join(', ').slice(0, 900)}`);
  }
  return updated;
}
