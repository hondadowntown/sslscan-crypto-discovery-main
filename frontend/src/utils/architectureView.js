// Architecture & DIWs: which evidence a scope's map is drawn from.
//
// An asset row only keeps the scan that last touched it (latest_scan_id). When two scopes cover the
// same addresses (for example two scopes on one /24), the newer scan takes the row over and the
// older scope's map used to show 0 hosts even though its own scan found them. Here a host belongs to
// a scope when its latest scan is one of the scope's scans, or when its address is inside the scope's
// targets. Each host then says where its evidence came from.
import { buildScopeView, mergeHosts, scanKey } from './scopeView.js';
import { scanStatusGroup } from './scanStatus.js';

// Where a host's latest evidence came from, most trusted first.
export const EVIDENCE = {
  latest: { label: "This scope's latest scan", short: 'Latest scan', cls: 'arx-e-latest' },
  earlier: { label: 'An earlier scan of this scope', short: 'Earlier scan', cls: 'arx-e-earlier' },
  other: { label: "Another scope's scan of the same address", short: 'Other scope', cls: 'arx-e-other' },
  unlisted: { label: 'A scan of this scope that is not loaded', short: 'Not loaded', cls: 'arx-e-unlisted' },
};
const RANK = { latest: 4, earlier: 3, unlisted: 2, other: 1 };

// What the scope's map can show, from the scope's own scans.
export const SCOPE_STATE = {
  none: { label: 'Not scanned', cls: 'arx-tag' },
  running: { label: 'Scan running', cls: 'arx-tag arx-tag-run' },
  failed: { label: 'Last scan failed', cls: 'arx-tag arx-tag-bad' },
  stopped: { label: 'Last scan stopped', cls: 'arx-tag arx-tag-bad' },
  empty: { label: 'No services found', cls: 'arx-tag arx-tag-warn' },
  ok: { label: 'Scanned', cls: 'arx-tag arx-tag-ok' },
  unknown: { label: 'Scan not loaded', cls: 'arx-tag arx-tag-warn' },
};

function ipv4(v) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(v || '').trim());
  if (!m) return null;
  const o = m.slice(1).map(Number);
  if (o.some((x) => x > 255)) return null;
  return ((o[0] << 24) >>> 0) + (o[1] << 16) + (o[2] << 8) + o[3];
}

// Host part of a scope target: "https://h:8443/x", "h:443", "[::1]:443", "10.0.0.0/24".
export function targetHost(raw) {
  let t = String(raw || '').trim().toLowerCase();
  t = t.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/[/?#].*$/, (rest) => (/^\/\d{1,2}$/.test(rest) ? rest : ''));
  if (t.startsWith('[')) return t.slice(1, t.indexOf(']') > 0 ? t.indexOf(']') : undefined);
  if (/^[^:]+:\d+$/.test(t)) t = t.replace(/:\d+$/, '');
  return t;
}

// Is a host address inside one target (exact name or IP, or an IPv4 CIDR)?
export function targetCovers(target, host) {
  const t = targetHost(target);
  const h = String(host || '').trim().toLowerCase();
  if (!t || !h) return false;
  if (t === h) return true;
  const m = /^(.+)\/(\d{1,2})$/.exec(t);
  if (!m) return false;
  const base = ipv4(m[1]);
  const ip = ipv4(h);
  const bits = Number(m[2]);
  if (base === null || ip === null || bits > 32) return false;
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return ((base & mask) >>> 0) === ((ip & mask) >>> 0);
}

function excluded(item, host) {
  return (item.exclusions || []).some((ex) => targetCovers(ex, host));
}

// Is the host inside any of the scope's targets and not excluded there?
export function scopeCovers(items, host) {
  return (items || []).some((it) => {
    const target = it.ip_address || it.hostname || it.host || '';
    return targetCovers(target, host) && !excluded(it, host);
  });
}

function scanApp(scan) {
  return scan?.asset_metadata?.application_name || '';
}

const time = (v) => {
  const t = new Date(v || 0).getTime();
  return Number.isNaN(t) ? 0 : t;
};

// The scope's map: buildScopeView plus host provenance and a state for empty/unknown/stale cases.
// `scansTruncated`: the scan list holds only the newest page, so older scans may be missing.
export function buildArchitectureView(scope, scans, assets, { scansTruncated = false } = {}) {
  const base = buildScopeView(scope, scans, assets);
  const items = base.items;
  const key = scanKey(scope.application_name);
  const byId = new Map((scans || []).map((s) => [s.id, s]));
  const ownIds = new Set(base.scans.map((s) => s.id));
  const latestScan = base.latestScan;
  const latestDone = base.scans.find((s) => scanStatusGroup(s) === 'COMPLETED') || null;

  // Pick the evidence kind of each asset row of the scope.
  const rows = [];
  for (const a of assets || []) {
    const id = a.latest_scan_id;
    if (!id || String(a.host).includes('/')) continue;
    let kind = null;
    if (ownIds.has(id)) kind = latestScan && id === latestScan.id ? 'latest' : 'earlier';
    else if (!byId.has(id) && scanKey(String(id).replace(/-\d+$/, '')) === key) kind = 'unlisted';
    else if (scopeCovers(items, a.host)) kind = 'other';
    if (kind) rows.push({ a, kind });
  }

  // A host keeps its most trusted row's scan: put that row last for mergeHosts.
  const best = new Map();
  for (const r of rows) {
    const cur = best.get(r.a.host);
    if (!cur || RANK[r.kind] > RANK[cur.kind] || (RANK[r.kind] === RANK[cur.kind] && time(r.a.last_observed) > time(cur.a.last_observed))) best.set(r.a.host, r);
  }
  rows.sort((x, y) => (x === best.get(x.a.host) ? 1 : 0) - (y === best.get(y.a.host) ? 1 : 0));
  const hosts = mergeHosts(rows.map((r) => r.a)).map((h) => {
    const r = best.get(h.host);
    const scan = byId.get(r.a.latest_scan_id) || null;
    return {
      ...h,
      evidence: {
        kind: r.kind,
        scanId: r.a.latest_scan_id,
        app: scan ? scanApp(scan) : r.kind === 'unlisted' ? scope.application_name : '',
        at: r.a.last_observed || scan?.completed_at || scan?.created_at || '',
      },
    };
  });

  const typeMap = new Map();
  for (const h of hosts) {
    if (!typeMap.has(h.type)) typeMap.set(h.type, { type: h.type, total: 0, pqc: 0, classical: 0, notls: 0, withLogin: 0, manual: 0 });
    const g = typeMap.get(h.type);
    g.total += 1;
    g[h.posture] += 1;
    if (h.login?.state === 'ok') g.withLogin += 1;
    if (h.manualType) g.manual += 1;
  }
  const counts = { pqc: 0, classical: 0, notls: 0 };
  const evidenceCounts = { latest: 0, earlier: 0, other: 0, unlisted: 0 };
  for (const h of hosts) {
    counts[h.posture] += 1;
    evidenceCounts[h.evidence.kind] += 1;
  }

  // What the scope's own scans say, newest first.
  let state;
  const group = latestScan ? scanStatusGroup(latestScan) : null;
  if (group === 'ACTIVE') state = 'running';
  else if (group === 'FAILED') state = 'failed';
  else if (group === 'STOPPED') state = 'stopped';
  else if (group === 'COMPLETED') state = hosts.length ? 'ok' : 'empty';
  else if (latestScan) state = hosts.length ? 'ok' : 'empty';
  else if (evidenceCounts.unlisted > 0 || (scope.last_started_at && scansTruncated)) state = 'unknown';
  else state = 'none';

  // Hosts whose evidence is newer than the scope's own latest finished scan came from another scope.
  const doneAt = time(latestDone?.created_at);
  const rescannedElsewhere = hosts.filter((h) => h.evidence.kind === 'other' && time(h.evidence.at) > doneAt).length;

  return {
    ...base,
    hosts,
    types: [...typeMap.values()].sort((a, b) => b.total - a.total),
    counts,
    evidenceCounts,
    rescannedElsewhere,
    latestScan,
    latestDone,
    state,
    scansTruncated,
  };
}
