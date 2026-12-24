// What one scope covers: its targets, the hosts its scans found, and their posture.
// Shared by Architecture & DIWs and Run Scan.

// Key-exchange posture of one discovered host, from its latest scan.
export const POSTURE = {
  pqc: { label: 'PQC hybrid', cls: 'arx-p-pqc' },
  classical: { label: 'Classical only', cls: 'arx-p-classical' },
  notls: { label: 'No TLS found', cls: 'arx-p-notls' },
};

function hostPosture(latest) {
  if (!latest) return 'notls';
  if ((latest.hybrid_groups || []).length > 0) return 'pqc';
  const tls = (latest.tls_ports || []).length > 0 || (latest.protocols || []).some((p) => p.enabled);
  return tls ? 'classical' : 'notls';
}

// Scanner names that are only hashes or numbers are not useful to show.
function readableName(name, host) {
  const n = String(name || '').trim();
  if (!n || n === host) return '';
  if (/^-?\d{8,}$/.test(n) || /^[0-9a-f]{16,}$/i.test(n)) return '';
  return n;
}

export function scanKey(name) {
  return String(name || '').replace(/[^a-z0-9]/gi, '').toLowerCase();
}

export function fmtDate(v) {
  if (!v) return '';
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleDateString(undefined, { day: '2-digit', month: 'short', year: 'numeric' });
}

// Host types set by a person, by host address (see PUT /api/assets/type).
export function manualTypesByHost(assets) {
  const map = new Map();
  for (const a of assets || []) {
    const t = a.manual_overrides?.asset_type;
    if (t && !map.has(a.host)) map.set(a.host, t);
  }
  return map;
}

// One entry per host, merged across ports. Asset rows of subnet targets are skipped.
// The last row of a host decides its scanId (callers put the preferred row last).
export function mergeHosts(assetRows) {
  const hostMap = new Map();
  for (const a of assetRows || []) {
    if (String(a.host).includes('/')) continue;
    const latest = a.latest || {};
    const prev = hostMap.get(a.host);
    const ports = new Set([...(prev?.ports || []), ...(latest.tls_ports || []), ...(a.port > 0 ? [a.port] : [])]);
    const protos = new Set([
      ...(prev?.protocols || []),
      ...(latest.protocols || []).filter((p) => p.enabled).map((p) => `${String(p.type).toUpperCase()} ${p.version}`),
    ]);
    const groups = new Set([...(prev?.groups || []), ...(latest.hybrid_groups || [])]);
    const posture = groups.size > 0 ? 'pqc' : prev?.posture === 'classical' ? 'classical' : hostPosture(latest);
    // A type set by a person wins over the scanner's guess (kept on every asset row of the host).
    const manualType = prev?.manualType || a.manual_overrides?.asset_type || '';
    const detectedType = prev?.detectedType || latest.detected_asset_type || 'Unknown';
    hostMap.set(a.host, {
      host: a.host,
      name: prev?.name || readableName(latest.actual_asset_name, a.host),
      type: manualType || detectedType,
      manualType,
      detectedType,
      ports: [...ports].sort((x, y) => x - y),
      protocols: [...protos].sort(),
      groups: [...groups],
      posture,
      login: prev?.login?.state === 'ok' ? prev.login : loginState(latest) || prev?.login || { state: 'none' },
      scanId: a.latest_scan_id,
    });
  }
  return [...hostMap.values()].sort((a, b) =>
    a.host.localeCompare(b.host, undefined, { numeric: true }),
  );
}

export function buildScopeView(scope, scans, assets) {
  const items = scope.items || scope.items_json || [];
  const key = scanKey(scope.application_name);
  const scopeScans = (scans || [])
    .filter((s) => {
      const app = s.asset_metadata?.application_name;
      if (app) return app === scope.application_name;
      return scanKey(String(s.id).replace(/-\d+$/, '')) === key;
    })
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
  const scanIds = new Set(scopeScans.map((s) => s.id));

  const hosts = mergeHosts((assets || []).filter((a) => scanIds.has(a.latest_scan_id)));

  // Hosting zones and the targets the user put in the scope.
  const zoneMap = new Map();
  for (const it of items) {
    const hosting = it.hosting_type || scope.deployment_model || 'On-premises';
    const location = it.location || '';
    const zk = `${hosting}::${location}`;
    if (!zoneMap.has(zk)) zoneMap.set(zk, { hosting, location, targets: [] });
    const address = it.ip_address || it.hostname || it.host || '';
    const scan = scopeScans.find((s) => s.host === address) || null;
    zoneMap.get(zk).targets.push({
      address,
      name: it.asset_name || '',
      type: String(address).includes('/') ? 'Subnet' : it.asset_type || 'Auto-detect',
      scan,
    });
  }

  // Discovered services grouped by detected type.
  const typeMap = new Map();
  for (const h of hosts) {
    if (!typeMap.has(h.type)) typeMap.set(h.type, { type: h.type, total: 0, pqc: 0, classical: 0, notls: 0, withLogin: 0, manual: 0 });
    const g = typeMap.get(h.type);
    g.total += 1;
    g[h.posture] += 1;
    if (h.login?.state === 'ok') g.withLogin += 1;
    if (h.manualType) g.manual += 1;
  }
  const types = [...typeMap.values()].sort((a, b) => b.total - a.total);

  const counts = { pqc: 0, classical: 0, notls: 0 };
  for (const h of hosts) counts[h.posture] += 1;

  const first = items[0] || {};
  return {
    scope,
    items,
    zones: [...zoneMap.values()],
    hosts,
    types,
    counts,
    scans: scopeScans,
    latestScan: scopeScans[0] || null,
    criticality: first.application_criticality || 'Unknown',
    classification: first.data_classification || 'Unknown',
    lifetime: first.confidentiality_period || 'Unknown',
  };
}


// Was a read-only login used on this host in its latest scan, and did it work?
export function loginState(latest) {
  const items = latest?.type_checks?.items || [];
  const it = items.find((x) => x.check === 'ssh_login' || x.check === 'device_login');
  if (!it) return null;
  return { state: it.status === 'ok' ? 'ok' : 'failed', title: it.title, summary: it.summary };
}
