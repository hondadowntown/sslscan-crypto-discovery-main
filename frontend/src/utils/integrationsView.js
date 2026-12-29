import { isScannerOnline } from './uiHelpers.js';
import { DONE_SCAN_STATUSES } from './scanStatus.js';
import { EXPORTS } from './reportingView.js';
import { ROLE_PERMS } from './usersView.js';

// PAGE-034 Integrations: pure view logic (no JSX, so node tests can load it).
// Only pathways the code really has are listed, each with the server route it uses and the screen
// that runs it. Status comes from data the app already loads: GET /api/workers, GET /api/scans
// (newest page) and GET /api/workers/setup-info. Nothing on this page sends or changes anything.

export const SCAN_PAGE_SIZE = 100; // App.jsx loads the newest 100 scans first.

// load: 'loading' | 'ok' | 'error' (App's workersLoad / scansLoad). Unknown is said, never zero.
export function scannerStatus(workers, load) {
  if (load === 'loading') return { tone: 'none', text: 'Checking scanners…', known: false };
  if (load === 'error') return { tone: 'none', text: 'Unknown: the scanner list could not be loaded', known: false };
  const list = Array.isArray(workers) ? workers : [];
  const online = list.filter(isScannerOnline).length;
  if (!list.length) return { tone: 'off', text: 'No scanner registered', known: true };
  return { tone: online ? 'on' : 'off', text: `${online} of ${list.length} scanner${list.length === 1 ? '' : 's'} online`, known: true };
}

export function exportStatus(scans, load, hasOlder) {
  if (load === 'loading') return { tone: 'none', text: 'Counting finished scans…', known: false };
  if (load === 'error') return { tone: 'none', text: 'Unknown: the scan list could not be loaded', known: false };
  const n = (Array.isArray(scans) ? scans : []).filter((s) => DONE_SCAN_STATUSES.includes(s?.status)).length;
  if (hasOlder) return { tone: n ? 'on' : 'off', text: `At least ${n} finished scan${n === 1 ? '' : 's'} with a CBOM (only the newest ${SCAN_PAGE_SIZE} scans are loaded)`, known: true };
  return { tone: n ? 'on' : 'off', text: n ? `${n} finished scan${n === 1 ? '' : 's'} with a CBOM` : 'No finished scan yet, so no CBOM to download', known: true };
}

// Setup facts the server reports for scanners. A missing answer is Unknown.
export function setupChecks(setup) {
  const yn = (v, yes, no) => (v === true ? { state: 'yes', text: yes } : v === false ? { state: 'no', text: no } : { state: 'unknown', text: 'Unknown: the server did not say' });
  return [
    { label: 'Scanner token set on the server', ...yn(setup?.token_configured, 'Yes', 'No: set WORKER_TOKEN in the backend settings, or no scanner can sign in') },
    { label: 'Scanner installer ready to download', ...yn(setup?.bundle_ready, 'Yes', 'No: the scanner package is not on the server') },
  ];
}

export function apiBase(setup, origin) {
  if (setup?.saas_api_url) return { url: setup.saas_api_url, note: 'Reported by the server.' };
  return { url: `${origin}/api`, note: 'The server did not report its address; this is the address this browser uses.' };
}

export const rolesWith = (perm) => Object.entries(ROLE_PERMS).filter(([, p]) => p.includes('*') || p.includes(perm)).map(([r]) => r);

// Real screens only (tab ids from App.jsx navigate()).
export const LINKS = {
  run: { tab: 'start', menu: 'disc-run', label: 'Run Scan / Import' },
  setup: { tab: 'setup', menu: 'disc-setup', label: 'Collection Setup' },
  history: { tab: 'history', menu: 'disc-history', label: 'Scan History' },
  reporting: { tab: 'reporting', menu: 'drv-prog', label: 'Progress & Reporting' },
  documentation: { tab: 'documentation', menu: 'help-docs', label: 'Documentation (API list)' },
};

export const reportList = () => EXPORTS.map((e) => `${e.title} (${e.format})`);

// Every pathway, grouped by how it can be used today.
export function pathways({ workers, workersLoad, scans, scansLoad, hasOlderScans, setup, setupLoad, origin }) {
  const base = apiBase(setupLoad === 'ok' ? setup : null, origin);
  return {
    available: [
      {
        id: 'scanners', name: 'Scanners', dir: 'Into Zeno',
        how: 'A scanner you install calls this server over HTTPS with the scanner token, takes scan jobs and sends results back.',
        status: scannerStatus(workers, workersLoad),
        checks: setupLoad === 'loading' ? [{ label: 'Server setup', state: 'unknown', text: 'Checking…' }]
          : setupLoad === 'error' ? [{ label: 'Server setup', state: 'unknown', text: 'Unknown: the setup details could not be loaded' }]
            : setupChecks(setup),
        api: 'Scanner job and result calls (/api/worker/…)',
        links: [LINKS.setup],
      },
      {
        id: 'cbom-export', name: 'CBOM export (CycloneDX 1.6 / 1.7)', dir: 'Out of Zeno',
        how: 'Download a CycloneDX CBOM for one finished scan (Scan History → Inspect), or one file for all assets (Progress & Reporting).',
        status: exportStatus(scans, scansLoad, hasOlderScans),
        checks: [],
        api: 'GET /api/scans/{id}/cbom · GET /api/cbom',
        links: [LINKS.history, LINKS.reporting],
      },
      {
        id: 'file-import', name: 'Result file import', dir: 'Into Zeno',
        how: 'Upload an sslscan or Nmap XML, a testssl.sh JSON or CSV, or a CycloneDX JSON CBOM on Run Scan / Import. You see what the file holds before anything is saved, and imported hosts are marked as imported.',
        status: { tone: 'on', text: 'On demand: when you upload a file', known: true },
        checks: [{ label: 'Who may import', state: 'yes', text: `Roles ${rolesWith('write:scans').join(', ')} (checked by the server)` }],
        api: 'POST /api/imports/preview · POST /api/imports/commit',
        links: [LINKS.run],
      },
      {
        id: 'reports', name: 'Report downloads', dir: 'Out of Zeno',
        how: `Made by the server when you download them from Progress & Reporting: ${reportList().join('; ')}.`,
        status: { tone: 'on', text: 'On demand: made when you download', known: true },
        checks: [],
        api: 'GET /api/reports/export · GET /api/cbom',
        links: [LINKS.reporting],
      },
      {
        id: 'rest', name: 'REST API', dir: 'Into and out of Zeno',
        how: 'Every screen uses this API. Each request needs a sign-in token sent as “Authorization: Bearer …”; the server checks that token\'s role, the same as on screen.',
        status: { tone: 'on', text: base.url, known: setupLoad === 'ok' && Boolean(setup?.saas_api_url), mono: true, note: base.note },
        checks: [],
        api: '',
        links: [LINKS.documentation],
      },
    ],
    apiOnly: [
      {
        id: 'cbom-import', name: 'CBOM snapshot (CycloneDX)', dir: 'Into Zeno',
        how: 'This older call stores a CBOM made by another tool as a snapshot. It does not add anything to the inventory; use Result file import for that.',
        status: { tone: 'off', text: 'Snapshot only, no upload screen', known: true },
        checks: [{ label: 'Who may send it', state: 'yes', text: `Roles ${rolesWith('write:cbom_ingest').join(', ')} (checked by the server)` }],
        api: 'POST /api/cbom/ingest',
        links: [],
      },
    ],
  };
}

// Tools with no connector in this code. Nothing is sent to them and none can be set up here.
export const NOT_BUILT = [
  'SIEM (Splunk, Sentinel, QRadar)',
  'Ticketing (Jira, ServiceNow)',
  'Email, Slack or Teams alerts',
  'Cloud key stores (AWS KMS, Azure Key Vault)',
  'Certificate managers (Venafi, AppViewX)',
];
