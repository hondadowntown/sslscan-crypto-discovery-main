// Changes since the previous scan (Scan History): which earlier scan a scan is compared with, and the
// asset changes in words a reader can act on. The comparison itself is compareScansEnterprise, which
// never treats a host that did not answer as removed (state not_rediscovered).
import { compareScansEnterprise } from './governanceOperationsEngine.js';

const parse = (v) => {
  if (!v) return {};
  if (typeof v === 'object') return v;
  try { return JSON.parse(v); } catch { return {}; }
};

const ms = (v) => { const t = v instanceof Date ? v.getTime() : Date.parse(v || ''); return Number.isFinite(t) ? t : 0; };
const FINISHED_OK = /^completed/i; // Completed, Completed with Warnings

// Whether two scans belong to the same scope: by the scope id of their runs when both have one
// (a re-scan may not carry it), else by application name.
const scopeOf = (scan) => {
  const req = parse(scan?.request_json ?? scan?.request);
  return { id: req.run_group?.scope_id || req.scope_id || null, app: req.asset_metadata?.application_name || null };
};
export function sameScope(a, b) {
  const x = scopeOf(a); const y = scopeOf(b);
  if (x.id && y.id) return x.id === y.id;
  return Boolean(x.app) && x.app === y.app;
}

// The scan to compare with: the latest earlier scan of the same target and scope that completed.
// Failed or stopped scans have no full result, so they are skipped.
export function pickBaseline(scan, candidates) {
  const at = ms(scan?.created_at);
  return (candidates || [])
    .filter((c) => c && c.id !== scan.id && c.host === scan.host && Number(c.port || 0) === Number(scan.port || 0))
    .filter((c) => ms(c.created_at) < at)
    .filter((c) => FINISHED_OK.test(String(c.status || '')))
    .filter((c) => sameScope(c, scan))
    .sort((a, b) => ms(b.created_at) - ms(a.created_at))[0] || null;
}

// Asset states shown in Scan History, from the comparison states. "not_rediscovered" is said as
// "not observed this time": the host did not answer, which does not show it was removed.
export const ASSET_STATES = [
  { state: 'new', label: 'Newly discovered' },
  { state: 'changed', label: 'Modified' },
  { state: 'unchanged', label: 'Unchanged' },
  { state: 'not_rediscovered', label: 'Not observed this time' },
  { state: 'confirmed_removed', label: 'Confirmed removed' },
  { state: 'not_comparable', label: 'Not comparable' },
];

export const MAX_ITEMS = 200;

export function scanChanges(scan, baseline) {
  if (!FINISHED_OK.test(String(scan?.status || ''))) {
    return { scan_id: scan?.id || null, previous: null, state: 'not_finished', note: 'Changes are shown for completed scans only.' };
  }
  if (!baseline) {
    return { scan_id: scan.id, previous: null, state: 'first_scan', note: 'No earlier completed scan of this target in this scope to compare with.' };
  }
  const cmp = compareScansEnterprise(baseline, scan);
  const assets = cmp.domains?.assets || [];
  const counts = Object.fromEntries(ASSET_STATES.map((s) => [s.state, 0]));
  for (const a of assets) counts[a.state] = (counts[a.state] || 0) + 1;
  // Unchanged hosts are only counted; the others are listed with the comparison's own detail.
  const items = assets.filter((a) => a.state !== 'unchanged').slice(0, MAX_ITEMS)
    .map((a) => ({ host: a.item, state: a.state, detail: a.detail || '' }));
  return {
    scan_id: scan.id,
    previous: { id: baseline.id, created_at: baseline.created_at || null, status: baseline.status || null },
    state: 'compared',
    compatibility: cmp.compatibility,
    counts,
    total: assets.length,
    items,
    items_truncated: assets.filter((a) => a.state !== 'unchanged').length > items.length,
  };
}
