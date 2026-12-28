// Scan History: runs, their result state, and filters whose counts agree with the list.
import { isStopping, scanStatusGroup as statusGroup, scanStatusLabel } from './scanStatus.js';

export function fmtWhen(v) {
  if (!v) return '—';
  const d = new Date(v);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString(undefined, { day: '2-digit', month: 'short', hour: '2-digit', minute: '2-digit' });
}

const num = (re, text) => { const m = String(text || '').match(re); return m ? Number(m[1]) : null; };

// The server keeps "Completed with Warnings" in step with the scan's warnings (normalizeScanStatus).
export const warningCount = (s) => Math.max(Number(s?.warnings_count) || 0, Array.isArray(s?.warnings) ? s.warnings.length : 0);
export const hasWarnings = (s) => s?.status === 'Completed with Warnings' || (statusGroup(s) === 'COMPLETED' && warningCount(s) > 0);

// Result state of one run, from its scans.
export const RESULT = {
  ACTIVE: { label: 'In progress', filter: 'In progress' },
  COMPLETED: { label: 'Completed', filter: 'Completed' },
  WARNINGS: { label: 'Completed with warnings', filter: 'With warnings' },
  PARTIAL: { label: 'Partly completed', filter: 'Partly completed' },
  FAILED: { label: 'Failed', filter: 'Failed' },
  STOPPED: { label: 'Stopped', filter: 'Stopped' },
};
export const FILTER_ORDER = ['ALL', 'COMPLETED', 'WARNINGS', 'PARTIAL', 'ACTIVE', 'FAILED', 'STOPPED'];

const KIND = { scope: 'Scope start', rescan: 'Re-scan', schedule: 'Scheduled run', reassess: 'Reassessment' };
export const runKind = (r) => KIND[r.scans[0]?.run_group?.kind] || (r.of_run ? 'Re-scan' : 'Scan');

// Group scans into runs. New scans carry run_group from the server; older scans are grouped
// when they belong to the same application and were created within the same few seconds.
export function buildRuns(scans) {
  const byKey = new Map();
  const sorted = [...(scans || [])].sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)));
  let legacy = null;
  for (const s of sorted) {
    const app = s.asset_metadata?.application_name || 'Without application';
    let key = s.run_group?.id;
    if (!key) {
      const t = Date.parse(s.created_at || '') || 0;
      if (legacy && legacy.app === app && t - legacy.t <= 5000) key = legacy.key;
      else key = `legacy-${s.id}`;
      legacy = { app, t, key };
    }
    if (!byKey.has(key)) byKey.set(key, { key, app, scans: [], of_run: s.run_group?.of_run || s.rescan_of || null });
    byKey.get(key).scans.push(s);
  }
  const runs = [...byKey.values()];
  const runOfScan = new Map();
  for (const r of runs) for (const s of r.scans) runOfScan.set(s.id, r);
  const runByKey = new Map(runs.map((r) => [r.key, r]));
  for (const r of runs) {
    const first = r.scans[0];
    r.created_at = first.created_at;
    const prev = r.of_run ? (runByKey.get(r.of_run) || runOfScan.get(r.of_run)) : null;
    r.repeats = prev && prev !== r ? prev.scans[0].created_at : null; // when the run it repeats started
    r.workers = [...new Set(r.scans.map((s) => s.worker_id).filter(Boolean))];
    const groups = r.scans.map(statusGroup);
    r.done = groups.filter((g) => g !== 'ACTIVE').length;
    r.failed = groups.filter((g) => g === 'FAILED').length;
    r.stopped = groups.filter((g) => g === 'STOPPED').length;
    r.completed = groups.filter((g) => g === 'COMPLETED').length;
    r.withWarnings = r.scans.filter(hasWarnings).length;
    r.warnings = r.scans.reduce((n, s) => n + warningCount(s), 0);
    r.activeIds = r.scans.filter((s, i) => groups[i] === 'ACTIVE' && !isStopping(s)).map((s) => s.id);
    r.stopping = r.scans.some(isStopping);
    if (groups.includes('ACTIVE')) r.group = 'ACTIVE';
    else if (r.failed === r.scans.length) r.group = 'FAILED';
    else if (!r.completed && r.stopped) r.group = 'STOPPED';
    else if (r.completed < r.scans.length) r.group = 'PARTIAL';
    else if (r.withWarnings > 0) r.group = 'WARNINGS';
    else r.group = 'COMPLETED';
    r.status = r.scans.length === 1 ? scanStatusLabel(first.status)
      : r.group === 'PARTIAL' ? `${r.completed} of ${r.scans.length} completed`
        : r.group === 'WARNINGS' ? 'Completed with Warnings' : RESULT[r.group].label;
    const starts = r.scans.map((s) => Date.parse(s.started_at || s.created_at || '')).filter((v) => !Number.isNaN(v));
    const ends = r.scans.map((s) => Date.parse(s.completed_at || '')).filter((v) => !Number.isNaN(v));
    r.startMs = starts.length ? Math.min(...starts) : null;
    r.endMs = ends.length === r.scans.length && ends.length ? Math.max(...ends) : null;
    r.duration = r.startMs && r.endMs ? (r.endMs - r.startMs) / 1000
      : Math.max(0, ...r.scans.map((s) => Number(s.duration_seconds) || 0)) || null;
    const risks = r.scans.map((s) => num(/(\d+) risk finding/i, s.message));
    const obs = r.scans.map((s) => num(/(\d+) observation/i, s.message));
    r.risks = risks.some((v) => v != null) ? risks.reduce((a, v) => a + (v || 0), 0) : null;
    r.observations = obs.reduce((a, v) => a + (v || 0), 0);
    r.scopeId = first.run_group?.scope_id || null;
    r.runId = first.run_group?.id || null;
  }
  return runs.sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)));
}

export function matchesSearch(r, q) {
  if (!q) return true;
  if (r.app.toLowerCase().includes(q) || String(r.runId || '').toLowerCase().includes(q) || String(r.scopeId || '').toLowerCase().includes(q)) return true;
  return r.scans.some((s) => {
    const m = s.asset_metadata || {};
    return [s.id, s.host, String(s.port), s.status, s.worker_id, m.asset_name, m.asset_type]
      .filter(Boolean).some((v) => String(v).toLowerCase().includes(q));
  });
}

// Filters combine (status AND application AND search). Each facet's counts apply the other two,
// so the number on a chip is the number of rows you get by pressing it.
export function filterRuns(runs, { status = 'ALL', app = '', search = '' } = {}) {
  const q = String(search || '').trim().toLowerCase();
  const bySearch = runs.filter((r) => matchesSearch(r, q));
  const byApp = bySearch.filter((r) => !app || r.app === app);
  const rows = byApp.filter((r) => status === 'ALL' || r.group === status);
  const statusCounts = Object.fromEntries(FILTER_ORDER.map((k) => [k, k === 'ALL' ? byApp.length : byApp.filter((r) => r.group === k).length]));
  const byStatus = bySearch.filter((r) => status === 'ALL' || r.group === status);
  const appCounts = new Map();
  for (const r of runs) if (!appCounts.has(r.app)) appCounts.set(r.app, 0);
  for (const r of byStatus) appCounts.set(r.app, appCounts.get(r.app) + 1);
  return {
    rows,
    statusCounts,
    apps: [...appCounts.entries()].sort((a, b) => a[0].localeCompare(b[0])),
    allApps: byStatus.length,
  };
}

export function paginate(rows, page, size) {
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const p = Math.min(Math.max(1, page), pages);
  return { page: p, pages, items: rows.slice((p - 1) * size, p * size), from: rows.length ? (p - 1) * size + 1 : 0, to: Math.min(p * size, rows.length) };
}

// Which page a scan sits on, so returning from Inspect shows it.
export function pageOfScan(rows, scanId, size) {
  const i = rows.findIndex((r) => r.scans.some((s) => s.id === scanId));
  return i < 0 ? null : Math.floor(i / size) + 1;
}

// "23 Dec, 01:00 pm → 01:10 pm": the end shows its date only when it falls on another day.
export function fmtRange(start, end) {
  if (!start) return '—';
  if (!end) return fmtWhen(start);
  const a = new Date(start); const b = new Date(end);
  if (Number.isNaN(b.getTime())) return fmtWhen(start);
  const sameDay = a.toDateString() === b.toDateString();
  return `${fmtWhen(start)} → ${sameDay ? b.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) : fmtWhen(end)}`;
}

// Prompt 09. Grouped by scope: runs of one scope together (scopes A–Z), newest run first in each.
export function sortByScope(rows) {
  return [...rows].sort((a, b) => a.app.localeCompare(b.app) || String(b.created_at).localeCompare(String(a.created_at)));
}

// A scope heading before the first run of each scope on the page, with the scope's run count in
// the whole (filtered) list, not just on this page.
export function withScopeHeads(items, allRows) {
  const total = new Map();
  for (const r of allRows) total.set(r.app, (total.get(r.app) || 0) + 1);
  const out = [];
  let last = null;
  for (const r of items) {
    if (r.app !== last) { out.push({ head: true, app: r.app, runs: total.get(r.app) || 0 }); last = r.app; }
    out.push(r);
  }
  return out;
}

// Changes since the previous scan (GET /api/scans/:id/changes), in the words the page uses.
// "Not observed this time" is not removal: the host did not answer in this scan.
export const CHANGE_STATES = [
  { state: 'new', label: 'Newly discovered', cls: 'is-new' },
  { state: 'changed', label: 'Modified', cls: 'is-changed' },
  { state: 'unchanged', label: 'Unchanged', cls: 'is-same' },
  { state: 'not_rediscovered', label: 'Not observed this time', cls: 'is-missing' },
  { state: 'confirmed_removed', label: 'Confirmed removed', cls: 'is-removed' },
  { state: 'not_comparable', label: 'Not comparable', cls: 'is-na' },
];
export const changeLabel = (state) => CHANGE_STATES.find((s) => s.state === state)?.label || state;

// Counts to show: the four main states always, the others only when present.
export function changeChips(counts = {}) {
  return CHANGE_STATES.filter((s) => ['new', 'changed', 'unchanged', 'not_rediscovered'].includes(s.state) || (counts[s.state] || 0) > 0)
    .map((s) => ({ ...s, count: counts[s.state] || 0 }));
}
