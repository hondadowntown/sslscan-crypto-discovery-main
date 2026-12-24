// Checks for the Engagement & Scope form and the scope import, before anything is saved.
// The rules follow the server (backend/src/services/scanQueue.js: parseTarget, isValidIpv4Cidr,
// cleanExclusions), so a target accepted here is accepted there. One extra check: a dotted
// four-number address with a part above 255 is refused, because no scanner can reach it.

const HOST_RE = /^(?=.{1,253}$)[A-Za-z0-9][A-Za-z0-9_.-]*$/; // = server TARGET_RE
const CIDR_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;
const IPV4_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
export const MAX_SUBNET_PREFIX = 24; // largest subnet the server takes: /24
export const MAX_EXCLUSIONS = 256; // = server MAX_EXCLUSIONS
export const MAX_TARGETS = 500; // = server limit per scope

// One target: IPv4, IPv6, host name, URL or subnet.
// Returns { ok, kind: 'subnet' | 'ipv4' | 'ipv6' | 'host', host, port, error }.
export function checkTarget(raw) {
  let host = String(raw ?? '').trim();
  if (!host) return { ok: false, error: 'Enter an IP address or host name.' };
  if (/\s/.test(host)) return { ok: false, error: 'Remove the spaces: one address or name per field.' };

  if (host.includes('/') && !host.includes('://')) {
    const m = host.match(CIDR_RE);
    if (!m) return { ok: false, error: `"${host}" is not a subnet. Use IPv4/prefix, for example 10.0.0.0/24.` };
    if (m.slice(1, 5).some((o) => Number(o) > 255)) return { ok: false, error: `"${host}": each part must be 0–255.` };
    const prefix = Number(m[5]);
    if (prefix > 32) return { ok: false, error: `"${host}": the prefix must be /24 to /32.` };
    if (prefix < MAX_SUBNET_PREFIX) return { ok: false, error: `${host} is too large. The largest subnet is /24 (256 addresses); split it into /24 ranges.` };
    return { ok: true, kind: 'subnet', host, port: 0, size: 2 ** (32 - prefix) };
  }

  let port = 0;
  if (host.includes('://')) {
    let u;
    try { u = new URL(host); } catch { return { ok: false, error: `"${host}" is not a valid URL.` }; }
    if (!['http:', 'https:', 'tls:'].includes(u.protocol)) return { ok: false, error: 'Only http://, https:// or tls:// can be used before an address.' };
    host = u.hostname;
    if (u.port) port = Number(u.port);
  } else if (host.startsWith('[')) {
    const end = host.indexOf(']');
    if (end < 0) return { ok: false, error: 'Put an IPv6 address in brackets, for example [2001:db8::1]:443.' };
    const suffix = host.slice(end + 1);
    host = host.slice(1, end);
    if (suffix.startsWith(':')) port = Number(suffix.slice(1));
  } else if ((host.match(/:/g) || []).length === 1) {
    const [h, p] = host.split(':');
    if (/^\d+$/.test(p)) { host = h; port = Number(p); }
  }
  host = host.replace(/\.+$/, '');
  if (!Number.isInteger(port) || port < 0 || port > 65535) return { ok: false, error: 'The port after ":" must be 1–65535.' };
  const v4 = host.match(IPV4_RE);
  if (v4) {
    if (v4.slice(1).some((o) => Number(o) > 255)) return { ok: false, error: `"${host}" is not an IPv4 address: each part must be 0–255.` };
    return { ok: true, kind: 'ipv4', host, port };
  }
  if (host.includes(':')) return { ok: true, kind: 'ipv6', host, port };
  if (!HOST_RE.test(host)) return { ok: false, error: `"${host}" is not a valid host name. Use letters, digits, "-" and ".".` };
  return { ok: true, kind: 'host', host, port };
}

// Ports typed for a host: "443, 8443". Returns { ports, invalid }.
export function checkPorts(raw) {
  const ports = [];
  const invalid = [];
  for (const t of String(raw ?? '').split(/[\s,;]+/).filter(Boolean)) {
    const n = Number(t);
    if (/^\d+$/.test(t) && n >= 1 && n <= 65535) { if (!ports.includes(n)) ports.push(n); } else invalid.push(t);
  }
  return { ports, invalid, error: invalid.length ? `Not a port (1–65535): ${invalid.join(', ')}.` : '' };
}

// "Do not scan" entries under a subnet (server: cleanExclusions). Returns { list, invalid, error }.
export function checkExclusions(raw) {
  const list = [];
  const invalid = [];
  for (const e of String(raw ?? '').split(/[\s,;]+/).filter(Boolean)) {
    const m = e.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/);
    const bits = m && m[5] !== undefined ? Number(m[5]) : 32;
    if (!m || m.slice(1, 5).some((o) => Number(o) > 255) || bits < 16 || bits > 32) invalid.push(e);
    else if (!list.includes(e)) list.push(e);
  }
  let error = invalid.length ? `Not an IPv4 address or range (/16 to /32): ${invalid.join(', ')}.` : '';
  if (!error && list.length > MAX_EXCLUSIONS) error = `At most ${MAX_EXCLUSIONS} entries.`;
  return { list, invalid, error };
}

// Subnet box: one entry per line or comma (the save handler splits the same way).
export function splitTargets(raw) {
  return String(raw ?? '').split(/[\n,]+/).map((t) => t.trim()).filter(Boolean);
}

function ipv4ToInt(ip) {
  return ip.split('.').reduce((n, o) => (n * 256) + Number(o), 0);
}
function inSubnet(ip, cidr) {
  const [base, bits] = cidr.split('/');
  const size = 2 ** (32 - Number(bits));
  const start = Math.floor(ipv4ToInt(base) / size) * size;
  const n = ipv4ToInt(ip);
  return n >= start && n < start + size;
}

const usesSubnets = (m) => m === 'subnet' || m === 'both';
const usesHosts = (m) => m === 'individual' || m === 'both';

// Everything the form would save, exactly as the save handler builds it, plus the problems that
// must be fixed first. Field ids match the ones NewScanPage gives its inputs.
export function reviewScope(scopeForm, scopes) {
  const problems = [];
  const targets = [];
  // required: the field is empty. The page shows those only after a save attempt, the rest at once.
  const add = (fieldId, message, zone, required = false) => problems.push({ fieldId, message, zone, required });

  if (!String(scopeForm?.application_name || '').trim()) add('esx-app-name', 'Enter the application / system name.', null, true);

  (scopes || []).forEach((sc, zi) => {
    const zone = zi + 1;
    if (usesHosts(sc.discovery_method)) {
      (sc.assets || []).forEach((a, hi) => {
        const base = `esx-z${zi}-h${hi}`;
        const raw = String(a.ip_address || '').trim();
        const t = checkTarget(raw);
        if (!raw) add(`${base}-target`, `Zone ${zone}, host ${hi + 1}: enter an IP or host name, or remove the row.`, zone, true);
        else if (!t.ok) add(`${base}-target`, `Zone ${zone}: ${t.error}`, zone);
        else if (t.kind === 'subnet') add(`${base}-target`, `Zone ${zone}: ${raw} is a subnet. Choose "Subnets" or "Both" and put it in the subnet box.`, zone);
        const p = checkPorts(a.service_ports);
        if (p.error) add(`${base}-ports`, `Zone ${zone}, ${raw || `host ${hi + 1}`}: ${p.error}`, zone);
        if (raw) targets.push({ zone, target: raw, host: t.host || raw, key: raw.toLowerCase(), kind: t.ok ? t.kind : 'invalid', ports: p.ports, assetType: a.asset_type, name: a.asset_name || '', fieldId: `${base}-target` });
      });
    }
    if (usesSubnets(sc.discovery_method)) {
      const entries = splitTargets(sc.subnet_cidr);
      if (!entries.length) add(`esx-z${zi}-cidr`, `Zone ${zone}: enter at least one subnet, or choose "Hosts".`, zone, true);
      const ex = checkExclusions(sc.subnet_exclude);
      if (ex.error) add(`esx-z${zi}-excl`, `Zone ${zone}, do not scan: ${ex.error}`, zone);
      for (const raw of entries) {
        const t = checkTarget(raw);
        if (!t.ok) add(`esx-z${zi}-cidr`, `Zone ${zone}: ${t.error}`, zone);
        targets.push({ zone, target: raw, host: t.host || raw, key: raw.toLowerCase(), kind: t.ok ? t.kind : 'invalid', ports: [], exclusions: ex.list.length, size: t.size, fieldId: `esx-z${zi}-cidr` });
      }
    }
  });

  // Exact duplicates are saved and scanned once per entry; hosts inside a listed subnet are scanned twice.
  const byKey = new Map();
  for (const t of targets) {
    if (!byKey.has(t.key)) byKey.set(t.key, []);
    byKey.get(t.key).push(t);
  }
  const duplicates = [...byKey.values()].filter((g) => g.length > 1)
    .map((g) => ({ target: g[0].target, count: g.length, zones: [...new Set(g.map((t) => t.zone))] }));
  const subnets = targets.filter((t) => t.kind === 'subnet');
  const overlaps = [];
  for (const t of targets) {
    if (t.kind !== 'ipv4') continue;
    const hit = subnets.find((s) => inSubnet(t.host, s.target));
    if (hit && !overlaps.some((o) => o.target === t.target && o.subnet === hit.target)) overlaps.push({ target: t.target, subnet: hit.target, zone: t.zone, subnetZone: hit.zone });
  }
  if (targets.length > MAX_TARGETS) add(null, `A scope can have at most ${MAX_TARGETS} targets; this one has ${targets.length}.`, null);

  const hasName = !problems.some((p) => p.fieldId === 'esx-app-name');
  return {
    targets,
    count: targets.length,
    duplicates,
    overlaps,
    problems,
    hasName,
    ready: hasName && targets.length > 0 && problems.length === 0,
  };
}
