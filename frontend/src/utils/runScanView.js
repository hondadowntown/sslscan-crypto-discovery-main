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
