// PAGE-039 User Guide: setup progress from real app state, menu reference and FAQ. Pure logic only.
import { isScannerOnline } from './uiHelpers.js';
import { DONE_SCAN_STATUSES, isActiveScan } from './scanStatus.js';

export const TABS = [
  ['start', 'Getting started'],
  ['scanner', 'Connect scanner'],
  ['scan', 'Run a scan'],
  ['results', 'Read the results'],
  ['menus', 'Menu reference'],
];

// Arrow keys, Home and End move between tabs (automatic activation), wrapping at the ends.
export function tabMove(key, i, n) {
  const next = { ArrowRight: i + 1, ArrowLeft: i - 1, Home: 0, End: n - 1 }[key];
  return next === undefined ? null : (next + n) % n;
}

export const MENU = [
  {
    group: 'Overview',
    items: [
      ['Executive Dashboard', 'Summary of the last scan: key findings and a TLS check for every service.', 'overview', 'ov-exec'],
      ['Executive Intelligence', 'Eight perspectives and 24 metrics scored on your evidence. A score is withheld when evidence is missing, thin or old.', 'ov_executive_intelligence', 'ov-intel'],
      ['Quantum Readiness Dashboard', 'Which services offer quantum-safe (ML-KEM) key exchange, certificate keys, and score by area.', 'ov_quantum_readiness', 'ov-qreadiness'],
      ['Assessment Coverage Dashboard', 'Hosts and ports scanned, plain HTTP ports, and ports that could not be checked.', 'ov_assessment_coverage', 'ov-coverage'],
    ],
  },
  {
    group: '01 Define',
    items: [
      ['Engagement & Scope', 'Create a scope: application, environment, hosts or subnets, and the checks to run.', 'new', 'define-scope'],
      ['Business Priorities', 'Set criticality and how long data must stay confidential. Used for long-term data risk.', 'priorities', 'define-priorities'],
      ['Architecture & DIWs', 'Hosting model, providers and data flows for each application.', 'architecture', 'define-arch'],
    ],
  },
  {
    group: '02 Discover',
    items: [
      ['Collection Setup', 'Scanner status and setup instructions.', 'setup', 'disc-setup'],
      ['Run Scan / Import', 'Start a scan for one or more saved scopes.', 'start', 'disc-run'],
      ['Scan History', 'Every scan with its status, by date or grouped by scope. Inspect a finished scan, see what changed since the previous scan, or stop a schedule.', 'history', 'disc-history'],
      ['CBOM Library', 'Download the CycloneDX cryptographic bill of materials per asset.', 'assets', 'disc-cbom'],
      ['Cryptographic Inventory', 'Hosts, cryptographic assets, algorithms, certificates, keys and dependencies; switch between them with the links at the top of the page.', 'inventory', 'disc-inv'],
      ['Coverage & Evidence', 'What has been assessed, what remains unassessed and how reliable the evidence is, each with what it is counted over; then every host and its evidence.', 'analytics', 'disc-cov'],
    ],
  },
  {
    group: '03 Diagnose',
    items: [
      ['PQC Readiness', 'Post-quantum and hybrid key exchange found per service.', 'readiness', 'diag-pqc'],
      ['Compatibility Assessment', 'Each versioned classical and PQC criterion with its sources, and its outcome on every host: Pass, Fail, Partial, Unknown or Not applicable. A failed criterion can be developed into a risk scenario.', 'compatibility', 'diag-compat'],
      ['Quantum Risk Register', 'Cryptographic findings raised by the rules, and the risk scenarios people write from them. Group related findings into one scenario and rate it.', 'register', 'diag-risk'],
      ['Coverage Gaps', 'Ports and services that could not be checked, and why.', 'analytics', 'diag-gaps'],
    ],
  },
  {
    group: '04 Design',
    items: [
      ['Target Requirements', 'Policy baselines the results are checked against (NIST, FIPS 203–205 and others).', 'requirements', 'des-req'],
      ['Migration Roadmap', 'Fixes grouped into waves: clean-up, TLS 1.3, hybrid key exchange, PQC certificates.', 'roadmap', 'des-road'],
      ['Validation Plan', 'Tests to run before a change goes to production.', 'validation', 'des-val'],
    ],
  },
  {
    group: '05 Drive',
    items: [
      ['Actions & Milestones', 'Track each finding: Open, In progress, Mitigated or Accepted.', 'treatment', 'drv-act'],
      ['Inventory Refresh', 'Re-scan fixed assets to confirm the fix.', 'refresh', 'drv-ref'],
      ['Progress & Reporting', 'Progress over time and report / CBOM / CSV downloads.', 'reporting', 'drv-prog'],
    ],
  },
  {
    group: '06 Administration',
    items: [
      ['Organization', 'Organization details, data location and retention.', 'admin_org', 'admin-org'],
      ['Users & Permissions', 'User accounts and what each role can do.', 'users', 'admin-users'],
      ['Groups & Owners', 'Team and owners for each application.', 'admin_groups', 'admin-groups'],
      ['Cryptographic Policies', 'The rules scan results are checked against.', 'admin_policies', 'admin-policies'],
      ['Assessment Methodology', 'Readiness areas and when a score is shown.', 'admin_methodology', 'admin-method'],
      ['Risk Management Settings', 'Certificate expiry window and quantum horizon.', 'admin_risk', 'admin-risk'],
      ['Remediation Catalogue', 'The fix for each finding and how many are open.', 'admin_remediation', 'admin-remed'],
      ['Compliance Frameworks', 'Turn NIST, NCA and SAMA frameworks on or off.', 'admin_compliance', 'admin-comp'],
      ['Integrations', 'Scanner, CBOM import/export, reports and REST API.', 'admin_integrations', 'admin-integ'],
      ['Sensor Packages', 'Scanner setup files and the tools inside.', 'admin_sensors', 'admin-sensors'],
      ['Notifications', 'Which pop-up messages to show.', 'admin_notifications', 'admin-notify'],
      ['Audit Logs', 'Every change and scan event.', 'audit_logs', 'admin-audit'],
      ['System Settings', 'Theme and server status.', 'settings', 'admin-settings'],
    ],
  },
  {
    group: 'Help & Support',
    items: [
      ['User Guide', 'How to connect a scanner, run a scan and read the results.', 'user_guide', 'help-guide'],
      ['Methodology', 'What the scanner checks and how each finding is scored.', 'methodology', 'help-method'],
      ['Documentation', 'API, exports, scanner settings and files.', 'documentation', 'help-docs'],
      ['Support', 'System status, common problems and what to send when asking for help.', 'support', 'help-support'],
    ],
  },
];

export const FAQ = [
  [
    'The scanner shows offline',
    'Run `docker ps` and check that sslscan-worker is Up. Then run `docker logs -f sslscan-worker`. A 401 error means WORKER_TOKEN does not match the backend. A connection error means SSLSCAN_API_URL is wrong. For a backend on the same PC, use http://host.docker.internal:8010.',
  ],
  [
    'My scan stays in "queued"',
    'The scanner checks for new jobs every POLL_INTERVAL seconds. The setup file from Collection Setup sets 60; a scanner started without it uses 120. Wait one interval, or lower POLL_INTERVAL in the scanner settings file and restart the container.',
  ],
  [
    'A port shows "Could not check"',
    'The port is open, but no direct TLS handshake was possible. SMB (445) and MySQL (3306) do not use direct TLS. SSH on port 22 needs ssh-audit in the scanner. Use Re-scan on the Assessment Coverage page after fixing the cause.',
  ],
  [
    'Key exchange shows "Not reported"',
    'The scanner did not return the list of key-exchange groups for that service, so quantum readiness cannot be decided. The post-quantum check is part of every scan, so re-scan the service; if it stays Not reported, check the scanner tool versions on Sensor Packages.',
  ],
  [
    'A certificate shows "Invalid dates"',
    'The certificate has 1970-era or otherwise impossible validity dates. This is common on factory-default device certificates. Replace it with a properly issued certificate.',
  ],
  [
    'Numbers did not change after a fix',
    'Dashboards show the latest completed scan. Run the scope again (Run Scan / Import) or use Inventory Refresh, then wait for the scan to finish.',
  ],
];

// Sidebar name of a route, so every contextual link says exactly where it goes.
export function linkTo(key) {
  for (const g of MENU) {
    const it = g.items.find(([, , , k]) => k === key);
    if (it) return { label: it[0], tab: it[2], key: it[3] };
  }
  return null;
}

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const pending = (load, what) => (load === 'error'
  ? { state: 'unknown', text: `Unknown: ${what} could not be loaded.` }
  : load === 'ok' ? null : { state: 'loading', text: `Checking ${what}…` });

// The four setup steps, each from data the app already loaded. Nothing here is saved or changed.
export function setupSteps({ workers, workersLoad, savedScopes, scopesLoad, scans, scansLoad, hasOlderScans, kpis, dashboardLoad }) {
  const w = Array.isArray(workers) ? workers : [];
  const online = w.filter(isScannerOnline).length;
  const scanner = pending(workersLoad, 'the scanner list') || (online > 0
    ? { state: 'done', text: `${online} of ${plural(w.length, 'scanner')} online now.` }
    : w.length ? { state: 'todo', text: `${plural(w.length, 'scanner')} registered, none online now.` }
      : { state: 'todo', text: 'No scanner has registered yet.' });

  const sc = Array.isArray(savedScopes) ? savedScopes : [];
  const scope = pending(scopesLoad, 'the saved scopes') || (sc.length
    ? { state: 'done', text: `${plural(sc.length, 'scope')} saved.` }
    : { state: 'todo', text: 'No scope saved yet.' });

  const list = Array.isArray(scans) ? scans : [];
  const done = list.filter((s) => DONE_SCAN_STATUSES.includes(s.status)).length;
  const active = list.filter(isActiveScan).length;
  const failed = list.filter((s) => s.status === 'Failed' || s.status === 'Cancelled').length;
  const assessed = dashboardLoad === 'ok' ? Number(kpis?.assessed_assets?.value) || 0 : 0;
  let scan = pending(scansLoad, 'the scans');
  if (!scan) {
    if (done) scan = { state: 'done', text: `${plural(done, 'finished scan')} among the latest ${list.length} loaded.` };
    else if (assessed) scan = { state: 'done', text: `${plural(assessed, 'host')} ${assessed === 1 ? 'has' : 'have'} scan results.` };
    else if (active) scan = { state: 'todo', text: `${plural(active, 'scan')} running, none finished yet.` };
    else if (hasOlderScans) scan = { state: 'unknown', text: `No finished scan among the latest ${list.length}; older scans were not checked.` };
    else if (failed) scan = { state: 'todo', text: `${plural(failed, 'scan')} ended without results; none finished yet.` };
    else scan = { state: 'todo', text: 'No scan has run yet.' };
  }

  return [
    { id: 'scanner', title: 'Connect a scanner', ...scanner, link: linkTo('disc-setup'), guideTab: 'scanner' },
    { id: 'scope', title: 'Save a scope', ...scope, link: linkTo('define-scope'), guideTab: 'scan' },
    { id: 'scan', title: 'Finish a scan', ...scan, link: linkTo('disc-run'), guideTab: 'scan' },
    { id: 'review', title: 'Review the results and fix', state: 'untracked', text: 'Not tracked: the app does not record whether results were reviewed.', link: linkTo('ov-exec'), guideTab: 'results' },
  ];
}

export const STATE_LABEL = { done: 'Done', todo: 'To do', unknown: 'Unknown', loading: 'Checking', untracked: 'Not tracked' };

export function progressOf(steps) {
  const tracked = steps.filter((s) => s.state !== 'untracked');
  if (tracked.some((s) => s.state === 'loading')) return { text: 'Checking your setup…', next: null };
  const n = tracked.filter((s) => s.state === 'done').length;
  const unknown = tracked.filter((s) => s.state === 'unknown').length;
  const next = tracked.find((s) => s.state === 'todo') || null;
  const parts = [`${n} of ${tracked.length} tracked steps done`];
  if (unknown) parts.push(`${unknown} unknown`);
  return { text: `${parts.join(', ')}.${next ? ` Next: ${next.title.toLowerCase()}.` : ''}`, next: next ? next.id : null };
}
