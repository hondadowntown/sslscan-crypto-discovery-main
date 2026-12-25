import { isActiveScan, scanStatusGroup } from './scanStatus.js';

// PAGE-024 Inventory Refresh: pure view logic (no JSX, so node tests can load it).
// Freshness = age of an asset's last successful observation: assets.last_observed, written when a
// scan result is stored (backend routes/worker.js). An asset with no stored result (latest = null) was
// never scanned, whatever its last_observed says. Thresholds are fixed in the app (not configurable);
// ages are measured from "now" in UTC, so they do not depend on the browser's time zone.

export const THRESHOLD_DAYS = { fresh: 7, aging: 30 };
export const FRESHNESS = {
  fresh: { label: 'Fresh', rule: `Last successful scan ${THRESHOLD_DAYS.fresh} days ago or less`, tone: 'pass' },
  aging: { label: 'Aging', rule: `Last successful scan more than ${THRESHOLD_DAYS.fresh} and up to ${THRESHOLD_DAYS.aging} days ago`, tone: 'part' },
  stale: { label: 'Stale', rule: `Last successful scan more than ${THRESHOLD_DAYS.aging} days ago`, tone: 'fail' },
  never: { label: 'Never scanned', rule: 'No scan result has been stored for this asset', tone: 'none' },
  unknown: { label: 'Unknown', rule: 'The stored scan time cannot be read', tone: 'none' },
};
export const FRESHNESS_ORDER = ['never', 'stale', 'aging', 'fresh', 'unknown'];

const DAY = 86400000;
const time = (v) => { const t = Date.parse(v); return Number.isFinite(t) ? t : null; };

export function ageLabel(ms) {
  if (ms === null || ms === undefined) return '—';
  const m = Math.floor(Math.max(0, ms) / 60000);
  if (m < 60) return `${m} min ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h} h ago`;
  return `${Math.floor(h / 24)} days ago`;
}

export function freshnessOf(asset, now = Date.now()) {
  if (!asset?.latest) return { key: 'never', at: null, ageMs: null };
  const t = time(asset.last_observed);
  if (t === null) return { key: 'unknown', at: null, ageMs: null };
  const ageMs = Math.max(0, now - t);
  const days = ageMs / DAY;
  return { key: days <= THRESHOLD_DAYS.fresh ? 'fresh' : days <= THRESHOLD_DAYS.aging ? 'aging' : 'stale', at: new Date(t).toISOString(), ageMs };
}

const sameTarget = (scan, asset) => String(scan.host || '') === String(asset.host || asset.id || '')
  && (!Number(scan.port) || !Number(asset.port) || Number(scan.port) === Number(asset.port));
const newest = (list, key) => list.reduce((m, s) => ((time(s[key]) || 0) > (time(m?.[key]) || 0) ? s : m), null);

// scans: the scans the app has loaded (the most recent page). Attempts are matched on host and port.
export function assetRows(assets = [], scans = [], now = Date.now()) {
  return (assets || []).map((a) => {
    const ctx = a.context || {};
    const latest = a.latest || null;
    const fr = freshnessOf(a, now);
    const mine = (scans || []).filter((s) => sameTarget(s, a));
    const pending = mine.filter(isActiveScan);
    const failed = newest(mine.filter((s) => scanStatusGroup(s) === 'FAILED' && (fr.at === null || (time(s.created_at) || 0) > (time(fr.at) || 0))), 'created_at');
    return {
      id: a.id,
      name: latest?.actual_asset_name || ctx.asset_name || ctx.application_name || a.id,
      application: ctx.application_name || 'Not recorded',
      environment: ctx.environment || 'Not recorded',
      hosting: ctx.hosting_type || 'Not recorded',
      host_count: (latest?.discovered_hosts || []).length,
      freshness: fr.key, last_success: fr.at, age_ms: fr.ageMs, age: ageLabel(fr.ageMs),
      latest_scan_id: latest ? a.latest_scan_id || null : null,
      pending_count: pending.length, pending_status: pending[0]?.status || '',
      failed_scan_id: failed?.id || '', failed_at: failed?.created_at || null, failed_message: failed?.message || '',
      attempt: pending.length ? `Scan ${pending[0].status.toLowerCase()}` : failed ? 'Last attempt failed' : '',
    };
  });
}

export const FILTER_DEFAULTS = { freshness: 'ALL', q: '' };
const match = (r, f, skip) => {
  if (skip !== 'freshness' && f.freshness !== 'ALL' && r.freshness !== f.freshness) return false;
  const q = String(f.q || '').trim().toLowerCase();
  if (q && ![r.id, r.name, r.application, r.environment, r.hosting].join(' ').toLowerCase().includes(q)) return false;
  return true;
};
export function filterAssets(rows, f = FILTER_DEFAULTS) { const ff = { ...FILTER_DEFAULTS, ...f }; return rows.filter((r) => match(r, ff)); }
export function freshnessCounts(rows, f = FILTER_DEFAULTS) {
  const ff = { ...FILTER_DEFAULTS, ...f };
  const out = { ALL: 0 };
  for (const r of rows.filter((x) => match(x, ff, 'freshness'))) { out.ALL++; out[r.freshness] = (out[r.freshness] || 0) + 1; }
  return out;
}
export function sortAssets(rows) {
  return [...rows].sort((a, b) => FRESHNESS_ORDER.indexOf(a.freshness) - FRESHNESS_ORDER.indexOf(b.freshness)
    || (b.age_ms ?? 0) - (a.age_ms ?? 0) || String(a.id).localeCompare(String(b.id)));
}

// Saved scopes. The server (POST /api/scopes/start, write:scans) starts a scope only once, and only when
// its authorization is recorded (status Ready); a started scope is refused.
export const SCOPE_STATES = {
  ready: { label: 'Ready, not scanned yet', tone: 'part', note: 'Authorization recorded. Starting queues one scan per target on a collector.' },
  started: { label: 'Already scanned', tone: 'pass', note: 'The server starts a scope only once, so it cannot be started again from here.' },
  other: { label: 'Authorization not recorded', tone: 'none', note: 'Record the authorization on Business Priorities before it can start.' },
};
export const scopeState = (s) => { const v = String(s?.status || '').toLowerCase(); return v === 'ready' ? 'ready' : v === 'started' || s?.last_started_at ? 'started' : 'other'; };

export function scopeRows(scopes = [], scans = []) {
  return (scopes || []).map((s) => {
    const items = s.items || [];
    const runs = (scans || []).filter((x) => x.run_group?.scope_id === s.id);
    const last = newest(runs, 'created_at');
    return {
      id: s.id, name: s.application_name || 'Untitled scope', environment: s.environment || 'Not recorded', raw_status: s.status || '',
      state: scopeState(s), targets: items.map((it) => it.ip_address || it.hostname || it.host).filter(Boolean),
      target_count: Number(s.target_count) || items.length, last_started_at: s.last_started_at || null,
      active: runs.filter(isActiveScan).length, failed: runs.filter((x) => scanStatusGroup(x) === 'FAILED').length,
      last_scan_id: last?.id || '', last_scan_status: last?.status || '', last_scan_done: last?.completed_at || null,
    };
  });
}

export function refreshSummary(rows, scopes) {
  const n = (k) => rows.filter((r) => r.freshness === k).length;
  return {
    total: rows.length, fresh: n('fresh'), aging: n('aging'), stale: n('stale'), never: n('never'), unknown: n('unknown'),
    pending: rows.filter((r) => r.pending_count).length, failed: rows.filter((r) => r.failed_scan_id).length,
    scopes: scopes.length, ready: scopes.filter((s) => s.state === 'ready').length,
  };
}

export const ASSET_EXPORT_COLUMNS = [
  { key: 'id', label: 'Asset' }, { key: 'name', label: 'Name' }, { key: 'application', label: 'Application' },
  { key: 'environment', label: 'Environment' }, { key: 'hosting', label: 'Hosting' },
  { key: 'freshness', label: 'Freshness', exportValue: (r) => FRESHNESS[r.freshness].label },
  { key: 'last_success', label: 'Last Successful Scan (UTC)' }, { key: 'age', label: 'Age' },
  { key: 'latest_scan_id', label: 'Latest Scan' }, { key: 'attempt', label: 'Latest Attempt' }, { key: 'failed_message', label: 'Failure Message' },
];
