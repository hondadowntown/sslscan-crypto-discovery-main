// Run Scan / Start: which scopes can start, what a start will queue, and why a scan shows what it shows.
// Host lists come from buildArchitectureView, so Run Scan and Architecture & DIWs count the same hosts.
import { scopeAuthState } from './prioritiesView.js';

// "Start selected" counts scopes. A scope can start only before its first scan: the server refuses
// scopes whose status is Started (POST /api/scopes/start) and re-scans go through Scan History.
export function canStart(view) {
  if (!view) return false;
  if (view.latestScan) return false;
  if (view.scope.last_started_at) return false;
  return String(view.scope.status || '').toLowerCase() !== 'started';
}

// What one start will do, for the review step before anything is queued.
export function startReview(views, selectedIds, workers, isOnline) {
  const chosen = (views || []).filter((v) => (selectedIds || []).includes(v.scope.id) && canStart(v));
  const scopes = chosen.map((v) => ({
    id: v.scope.id,
    name: v.scope.application_name,
    environment: v.scope.environment,
    targets: v.items.length,
    addresses: v.items.map((it) => it.ip_address || it.hostname || it.host || '').filter(Boolean),
    auth: scopeAuthState(v.scope),
  }));
  const online = (workers || []).filter((w) => isOnline(w));
  const pending = scopes.filter((s) => s.auth.key !== 'confirmed');
  return {
    scopes,
    targets: scopes.reduce((n, s) => n + s.targets, 0),
    pending,
    online: online.map((w) => w.id),
    scannerText: online.length === 0
      ? 'No scanner is connected. The scans wait in the queue until a scanner signs in (see Collection Setup).'
      : online.length === 1
        ? `Runs on ${online[0].id}, the only connected scanner.`
        : `${online.length} scanners are connected; you choose one after Start.`,
    skipped: (selectedIds || []).filter((id) => !chosen.some((v) => v.scope.id === id)),
  };
}

// Warnings the server attached to a scan (GET /api/scans → warnings, warnings_count).
export function scanWarnings(scan) {
  const list = Array.isArray(scan?.warnings) ? scan.warnings : [];
  const count = Math.max(Number(scan?.warnings_count) || 0, list.length);
  const seen = new Set();
  const items = [];
  for (const w of list) {
    const text = String(w?.message || w?.code || '').trim();
    if (!text || seen.has(text)) continue;
    seen.add(text);
    items.push({ code: w?.code || '', target: w?.target || '', text });
  }
  return { count, items: items.slice(0, 5), more: Math.max(0, items.length - 5) };
}

// Why the host list is empty, from the scope's own scans.
export function emptyHostsText(view) {
  const s = view?.latestScan;
  switch (view?.state) {
    case 'running': return `Scan ${s.id} is still running. Hosts appear when it finishes.`;
    case 'failed': return `The latest scan ${s.id} failed${s.message ? `: ${s.message}` : ''}. Re-scan it from Scan History.`;
    case 'stopped': return `The latest scan ${s.id} was stopped before it finished. Re-scan it from Scan History.`;
    case 'empty': return `Scan ${s.id} finished and found no host with an open port in these targets.`;
    case 'unknown': return "This scope's scan is older than the scans loaded. Load older scans in Scan History.";
    default: return 'Not scanned yet.';
  }
}

// The scan a login re-scan is based on: the host's own scan of this scope, else the scope's latest finished one.
export function baseScanFor(view, host) {
  const own = (view?.scans || []).find((s) => s.id === host.scanId);
  if (own) return own.id;
  return view?.latestDone?.id || view?.latestScan?.id;
}

// Scope list (prompt 07): the state each scope shows, the same as its status tag.
// A scope that can still start counts as Not scanned; otherwise the view's own state.
export const SCOPE_STATE_ORDER = ['none', 'running', 'failed', 'stopped', 'empty', 'unknown', 'ok'];
export function scopeStateKey(view) {
  if (canStart(view)) return 'none';
  return SCOPE_STATE_ORDER.includes(view?.state) ? view.state : 'ok';
}

// One search over what identifies a scope: name, environment, deployment model and target addresses.
export function scopeMatches(view, query = '', state = '') {
  if (state && scopeStateKey(view) !== state) return false;
  const q = String(query || '').trim().toLowerCase();
  if (!q) return true;
  const s = view.scope || {};
  const addresses = (view.zones || []).flatMap((z) => z.targets || []).map((t) => t.address);
  return [s.application_name, s.environment, s.deployment_model, ...addresses]
    .some((v) => String(v ?? '').toLowerCase().includes(q));
}

// The states present in the list, with counts, in a fixed order: the state filter offers only these.
export function scopeStateCounts(views) {
  const counts = new Map();
  for (const v of views || []) { const k = scopeStateKey(v); counts.set(k, (counts.get(k) || 0) + 1); }
  return SCOPE_STATE_ORDER.filter((k) => counts.has(k)).map((k) => ({ key: k, count: counts.get(k) }));
}

// The selected scope at a glance. Hosts are split by where their evidence comes from, so hosts
// collected by this scope are never counted together with hosts inherited from another scope's scan.
export function scopeHeadline(view) {
  if (!view) return null;
  const targets = (view.zones || []).flatMap((z) => z.targets || []);
  const ev = view.evidenceCounts || {};
  return {
    state: scopeStateKey(view),
    latestScan: view.latestScan ? { id: view.latestScan.id, at: view.latestScan.created_at || null } : null,
    scans: (view.scans || []).length,
    targets: targets.length,
    targetsScanned: targets.filter((t) => t.scan).length,
    hosts: (view.hosts || []).length,
    evidence: ['latest', 'earlier', 'other', 'unlisted'].map((k) => ({ kind: k, count: ev[k] || 0 })).filter((e) => e.count > 0),
  };
}
