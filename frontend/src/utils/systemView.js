// PAGE-038 System Settings: theme choice, server check and recorded database updates. Pure logic only.
import { formatEvidenceUtc } from './uiHelpers.js';

// App.jsx keeps the theme in this browser under this key and applies it as <html data-theme>.
export const THEME_KEY = 'zeno_ui_theme';
export const THEMES = [
  { id: 'light', label: 'Light' },
  { id: 'dark', label: 'Dark' },
];
export const THEME_NOTE = 'Saved in this browser only and applied straight away. Other browsers and users keep their own choice; nothing is sent to the server.';
export const themeLabel = (t) => (THEMES.find((x) => x.id === t) || THEMES[0]).label;

const unknown = (text) => ({ tone: 'unknown', text });

// GET /api/health: 200 {status:'ok', database, workers_online, time}; 503 {error:'Database unavailable.'} when the
// database check fails. Without an HTTP status the request never reached a server.
export function healthView(load) {
  if (!load || load.state === 'loading') return { api: unknown('Checking…'), db: unknown('Checking…'), scanners: unknown('Checking…'), time: unknown('Checking…') };
  if (load.state === 'error') {
    const { status, message } = load;
    if (status === 503 && /database/i.test(message || '')) {
      return { api: { tone: 'ok', text: 'Answering' }, db: { tone: 'bad', text: `Not connected: ${message}` }, scanners: unknown('Unknown: needs the database'), time: unknown('Unknown: not returned when the database is down') };
    }
    const api = status ? { tone: 'bad', text: `Error: the server answered HTTP ${status}${message ? ` (${message})` : ''}` } : { tone: 'bad', text: `Not reachable${message ? ` (${message})` : ''}` };
    return { api, db: unknown('Unknown: the check did not complete'), scanners: unknown('Unknown'), time: unknown('Unknown') };
  }
  const h = load.data || {};
  if (h.status !== 'ok') return { api: { tone: 'bad', text: 'Answered without a status' }, db: unknown('Unknown'), scanners: unknown('Unknown'), time: unknown('Unknown') };
  const n = Number(h.workers_online);
  return {
    api: { tone: 'ok', text: 'Answering' },
    db: { tone: 'ok', text: `Connected${h.database ? ` (${h.database})` : ''}` },
    scanners: Number.isFinite(n) ? { tone: 'plain', text: `${n} signed in during the last 5 minutes` } : unknown('Not reported'),
    time: h.time ? { tone: 'plain', text: formatEvidenceUtc(h.time) || 'Not reported' } : unknown('Not reported'),
  };
}

// GET /api/workers/setup-info.
export function setupView(load) {
  if (!load || load.state === 'loading') return { address: unknown('Checking…'), token: unknown('Checking…'), bundle: unknown('Checking…') };
  if (load.state === 'error') {
    const t = `Unknown: the setup details could not be loaded${load.message ? ` (${load.message})` : ''}`;
    return { address: unknown(t), token: unknown(t), bundle: unknown(t) };
  }
  const s = load.data || {};
  return {
    address: s.saas_api_url ? { tone: 'code', text: s.saas_api_url } : unknown('Not reported'),
    token: s.token_configured ? { tone: 'ok', text: 'Set' } : { tone: 'bad', text: 'Not set: scanners cannot connect' },
    bundle: s.bundle_ready ? { tone: 'ok', text: `Ready (${Number(s.bundle_files) || 0} files)` } : { tone: 'bad', text: 'Missing' },
  };
}

export function signedInText(username, role) {
  const who = username ? username : 'Not known';
  return role ? `${who} (${role})` : who;
}

export function checkedText(state, at) {
  if (state === 'loading') return 'Checking the server…';
  return at ? `Last checked at ${formatEvidenceUtc(at)}.` : 'Not checked yet.';
}

// Version strings like v2.10.0 sort numerically, newest first.
const parts = (v) => String(v || '').replace(/^v/i, '').split('.').map((x) => Number.parseInt(x, 10) || 0);
export function compareVersions(a, b) {
  const x = parts(a); const y = parts(b);
  for (let i = 0; i < Math.max(x.length, y.length); i += 1) { const d = (x[i] || 0) - (y[i] || 0); if (d) return d; }
  return 0;
}

export function migrationRows(list) {
  return (Array.isArray(list) ? list : []).map((m) => ({ version: m.version || 'Not recorded', description: m.description || 'Not recorded', at: m.applied_at || null, utc: formatEvidenceUtc(m.applied_at) }))
    .sort((a, b) => compareVersions(b.version, a.version));
}

// backend/src/db.js ensureSchema() writes this list with INSERT IGNORE each time the server starts.
export const MIGRATION_NOTE = 'The server adds each update to this list the first time it starts with that version, so "Recorded" is when this database first saw it. The list comes from the server, newest version first.';
