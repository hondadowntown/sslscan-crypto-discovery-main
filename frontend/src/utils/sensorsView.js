import { PREREQS, DEFAULT_DIR } from './setupView.js';
import { isScannerOnline } from './uiHelpers.js';
import { formatEvidenceUtc } from './uiHelpers.js';

// PAGE-035 Sensor Packages: pure view logic (no JSX, so node tests can load it).
// Package catalogue: GET /api/workers/setup-info (backend routes/api.js, services/workerBundle.js).
// Observed installations: GET /api/workers, as each scanner last reported in its heartbeat
// (worker/worker.py send_heartbeat, worker/scanner_spec.py detect_tools). Nothing here downloads
// or changes anything; downloads stay on Collection Setup.

// What each tool does (moved unchanged from AdminConsolePage, without claims about the image).
export const TOOL_TEXT = {
  sslscan: 'TLS versions and cipher suites',
  openssl: 'TLS handshakes and ML-KEM groups',
  pqcscan: 'Post-quantum key exchange checks',
  'ssh-audit': 'SSH algorithms',
  'testssl.sh': 'Extra TLS checks',
  nmap: 'Port discovery',
  'cbom-lens': 'Source / file CBOM',
};

// The scanner's own used_by_worker field (scanner_spec.detect_tools).
export const USE = {
  yes: 'Run in scans',
  fallback: 'Fallback only (when the built-in check fails)',
  no: 'Not run in scans; installed for manual use',
};

// Strips ANSI colours, comments and library notes from a reported version string.
export const cleanVersion = (v, tool = '') => {
  const s = String(v || '').replace(/\u001b\[[0-9;]*m/g, '').replace(/#\s*/, '').replace(/,\s*https?:\S+/, '').replace(/\(Library:.*\)/, '').replace(/\s+/g, ' ').trim();
  return tool ? s.replace(new RegExp(`^${tool.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*`, 'i'), '').trim() : s;
};

export const NO_VERSION = 'Not reported: the server gives the scanner package no version number.';
export const NO_CHECKSUM = 'None: the server sends no checksum for the setup file or the scanner bundle.';
export const COMPAT_NOTE = 'Each scanner reports the schema version it speaks. The server checks it when the scanner reports, but does not return the result, so compatibility shows as Unknown here.';

// Package catalogue from setup-info. load: 'loading' | 'ok' | 'error'.
export function packageOf(setup, load) {
  if (load !== 'ok') {
    const why = load === 'loading' ? 'Checking…' : 'Unknown: the package details could not be loaded';
    return { known: false, bundle: { state: 'unknown', text: why }, token: { state: 'unknown', text: why }, files: null, source: '', searched: [], poll: null, dirs: { ...DEFAULT_DIR, reported: false } };
  }
  const s = setup || {};
  const bundle = s.bundle_ready === true ? { state: 'yes', text: 'Ready to download' }
    : s.bundle_ready === false ? { state: 'no', text: 'Missing: the scanner package is not on the server' }
      : { state: 'unknown', text: 'Unknown: the server did not say' };
  const token = s.token_configured === true ? { state: 'yes', text: 'Set on the server' }
    : s.token_configured === false ? { state: 'no', text: 'Not set: no scanner can sign in until WORKER_TOKEN is set' }
      : { state: 'unknown', text: 'Unknown: the server did not say' };
  const source = s.bundle_source === 'prebuilt' ? 'Prebuilt bundle file on the server' : s.bundle_source === 'folder' ? 'Scanner source folder on the server' : '';
  return {
    known: true, bundle, token,
    files: s.bundle_ready ? (Number(s.bundle_files) || null) : null,
    source, searched: Array.isArray(s.bundle_searched) ? s.bundle_searched : [],
    poll: Number(s.poll_interval) || null,
    dirs: { windows: s.default_windows_dir || DEFAULT_DIR.windows, linux: s.default_linux_dir || DEFAULT_DIR.linux, reported: Boolean(s.default_windows_dir || s.default_linux_dir) },
  };
}

// One entry per supported platform: the two setup files the server can build.
export function platformsOf(pkg) {
  return [
    { id: 'windows', name: 'Windows', file: 'Setup file (.bat)', dir: pkg.dirs.windows, prereqs: PREREQS.windows },
    { id: 'linux', name: 'Linux', file: 'Setup file (.sh)', dir: pkg.dirs.linux, prereqs: PREREQS.linux },
  ];
}

// How one scanner reported a tool. A scanner that sent no tool list is "Not reported", not "Not installed".
export function toolCell(worker, tool) {
  const tools = worker?.metadata?.tools;
  if (!tools || typeof tools !== 'object' || !Object.keys(tools).length) return { state: 'unknown', text: 'Not reported' };
  const t = tools[tool];
  if (!t) return { state: 'unknown', text: 'Not reported' };
  if (!t.available) return { state: 'no', text: 'Not installed' };
  const v = cleanVersion(t.version, tool);
  return v ? { state: 'yes', text: v } : { state: 'yes', text: 'Installed, version not reported' };
}

// What the scanners say about a tool's role. Different answers are shown as such.
export function toolUse(workers, tool) {
  const vals = [...new Set((workers || []).map((w) => w?.metadata?.tools?.[tool]?.used_by_worker).filter(Boolean))];
  if (!vals.length) return 'Not reported';
  if (vals.length > 1) return `Varies by scanner (${vals.map((v) => USE[v] || v).join(' / ')})`;
  return USE[vals[0]] || vals[0];
}

export function toolNames(workers) {
  return [...new Set((workers || []).flatMap((w) => Object.keys(w?.metadata?.tools || {})))]
    .sort((a, b) => (Object.keys(TOOL_TEXT).indexOf(a) + 1 || 99) - (Object.keys(TOOL_TEXT).indexOf(b) + 1 || 99) || a.localeCompare(b));
}

// One row per scanner: connection, data age, engine readiness and reported schema version.
export function scannerRows(workers) {
  return (Array.isArray(workers) ? workers : []).map((w) => {
    const m = w?.metadata || {};
    const online = isScannerOnline(w);
    const reported = Boolean(m.tools && Object.keys(m.tools).length);
    // The database default (docker_available = false) is not a report: without any report it stays unknown.
    const engine = typeof m.scan_engine_available === 'boolean' ? m.scan_engine_available
      : (!w.last_seen || w.docker_available === null || w.docker_available === undefined ? null : Boolean(w.docker_available));
    return {
      id: w.id || w.worker_id || '',
      host: w.hostname || '',
      online,
      lastSeen: w.last_seen ? (formatEvidenceUtc(w.last_seen) || w.last_seen) : '',
      connection: online ? 'Online' : 'Offline',
      age: !w.last_seen ? 'Never reported' : online ? `Reported ${formatEvidenceUtc(w.last_seen) || w.last_seen}` : `Last report ${formatEvidenceUtc(w.last_seen) || w.last_seen}; may be out of date`,
      engine: engine === true ? { state: 'yes', text: 'Ready' } : engine === false ? { state: 'no', text: 'Not ready: the scan engine (sslscan) cannot run' } : { state: 'unknown', text: 'Not reported' },
      engineVersion: cleanVersion(w.scanner_version) || '',
      schema: m.schema_version ? String(m.schema_version) : '',
      reported,
    };
  });
}

export function scannerSummary(workers, load) {
  if (load === 'loading') return 'Loading the scanners…';
  if (load === 'error') return 'Unknown: the scanner list could not be loaded.';
  const list = Array.isArray(workers) ? workers : [];
  if (!list.length) return 'No scanner has registered yet, so there is nothing observed. Install one from Collection Setup.';
  const on = list.filter(isScannerOnline).length;
  return `${list.length} scanner${list.length === 1 ? '' : 's'} registered, ${on} online. Each row is what that scanner last reported.`;
}
