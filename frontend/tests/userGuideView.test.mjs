import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { MENU, FAQ, TABS, tabMove, linkTo, setupSteps, progressOf, STATE_LABEL } from '../src/utils/userGuideView.js';

const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
// Synthetic, redacted data only.
const w = (id, on) => ({ id, connected: on, status: on ? 'online' : 'offline' });
const sc = (id, status) => ({ id, status });
const base = { workers: [w('zz-1', true), w('zz-2', false)], workersLoad: 'ok', savedScopes: [{ id: 's1' }], scopesLoad: 'ok', scans: [sc('a', 'Running'), sc('b', 'Completed')], scansLoad: 'ok', hasOlderScans: false, kpis: {}, dashboardLoad: 'ok' };

test('menu reference matches the sidebar: same groups, names and routes, nothing missing', () => {
  const sb = read('../src/components/Sidebar.jsx');
  const side = [...sb.matchAll(/\{ key: '([^']+)', tab: '([^']+)', label: '([^']+)'/g)].map((m) => ({ key: m[1], tab: m[2], label: m[3] }));
  const menu = MENU.flatMap((g) => g.items.map(([label, , tab, key]) => ({ key, tab, label })));
  assert.equal(menu.length, side.length);
  for (const s of side) assert.deepEqual(menu.find((m) => m.key === s.key), s, s.key);
  const titles = [...sb.matchAll(/title: '([^']+)'/g)].map((m) => m[1]);
  assert.deepEqual(MENU.map((g) => g.group), titles);
  assert.deepEqual(linkTo('disc-run'), { label: 'Run Scan / Import', tab: 'start', key: 'disc-run' });
  assert.equal(linkTo('nope'), null);
});

test('instructions match the current UI and server', () => {
  const page = read('../src/pages/UserGuideView.jsx');
  const all = `${page} ${JSON.stringify(MENU)} ${JSON.stringify(FAQ)}`;
  assert.doesNotMatch(all, /check 03|engine 03/i, 'the scope page has no numbered checks to turn on');
  assert.match(read('../src/pages/NewScanPage.jsx'), /<span className="esx-covers-tick" aria-hidden="true">✓<\/span>/);
  const history = read('../src/pages/ScanHistoryPage.jsx');
  const buttons = [...new Set([...history.matchAll(/>([A-Z][A-Za-z ]{2,30})<\/button>/g)].map((m) => m[1]))].sort();
  assert.deepEqual(buttons, ['Changes', 'Clear filters', 'Group by scope', 'Inspect', 'Stop schedule']);
  const hist = MENU.flatMap((g) => g.items).find(([, , , k]) => k === 'disc-history');
  assert.equal(hist[1], 'Every scan with its status, by date or grouped by scope. Inspect a finished scan, see what changed since the previous scan, or stop a schedule.');
  const poll = FAQ.find(([q]) => /queued/.test(q))[1];
  assert.match(read('../../backend/src/routes/api.js'), /\nPOLL_INTERVAL=60\n/);
  assert.match(read('../../worker/worker.py'), /os\.environ\.get\("POLL_INTERVAL", "120"\)/);
  assert.match(poll, /The setup file from Collection Setup sets 60; a scanner started without it uses 120\./);
  assert.match(read('../src/pages/HelpPages.jsx'), /import \{ FAQ \} from '\.\/UserGuideView\.jsx';/);
  assert.match(page, /export \{ FAQ \};/);
});

test('setup steps come from loaded data; loading and errors are never shown as not done', () => {
  const s = setupSteps(base);
  assert.deepEqual(s.map((x) => x.state), ['done', 'done', 'done', 'untracked']);
  assert.equal(s[0].text, '1 of 2 scanners online now.');
  assert.equal(s[2].text, '1 finished scan among the latest 2 loaded.');
  assert.deepEqual(s.map((x) => x.link.label), ['Collection Setup', 'Engagement & Scope', 'Run Scan / Import', 'Executive Dashboard']);
  const loading = setupSteps({});
  assert.deepEqual(loading.map((x) => x.state), ['loading', 'loading', 'loading', 'untracked']);
  assert.equal(progressOf(loading).text, 'Checking your setup…');
  const err = setupSteps({ ...base, workersLoad: 'error', scopesLoad: 'error', scansLoad: 'error' });
  assert.deepEqual(err.map((x) => x.state), ['unknown', 'unknown', 'unknown', 'untracked']);
  assert.equal(err[0].text, 'Unknown: the scanner list could not be loaded.');
  assert.equal(progressOf(err).text, '0 of 3 tracked steps done, 3 unknown.');
});

test('step detail: registered but offline, failed only, running, older scans unknown, dashboard evidence', () => {
  const off = setupSteps({ ...base, workers: [w('zz-1', false)], scans: [sc('a', 'Failed')] });
  assert.equal(off[0].state, 'todo');
  assert.equal(off[0].text, '1 scanner registered, none online now.');
  assert.equal(off[2].text, '1 scan ended without results; none finished yet.');
  assert.equal(progressOf(off).text, '1 of 3 tracked steps done. Next: connect a scanner.');
  assert.equal(progressOf(off).next, 'scanner');
  assert.equal(setupSteps({ ...base, scans: [sc('a', 'Queued')] })[2].text, '1 scan running, none finished yet.');
  const older = setupSteps({ ...base, scans: [sc('a', 'Failed')], hasOlderScans: true });
  assert.equal(older[2].state, 'unknown');
  assert.match(older[2].text, /older scans were not checked/);
  const kp = setupSteps({ ...base, scans: [sc('a', 'Failed')], hasOlderScans: true, kpis: { assessed_assets: { value: 4 } } });
  assert.equal(kp[2].state, 'done');
  assert.equal(kp[2].text, '4 hosts have scan results.');
  assert.equal(setupSteps({ ...base, scans: [sc('a', 'Failed')], kpis: { assessed_assets: { value: 4 } }, dashboardLoad: 'error' })[2].state, 'todo');
  const fresh = setupSteps({ ...base, workers: [], savedScopes: [], scans: [] });
  assert.deepEqual(fresh.map((x) => x.text).slice(0, 3), ['No scanner has registered yet.', 'No scope saved yet.', 'No scan has run yet.']);
  assert.equal(STATE_LABEL.untracked, 'Not tracked');
  assert.match(fresh[3].text, /^Not tracked: the app does not record whether results were reviewed\.$/);
});

test('tabs: keyboard model and markup', () => {
  assert.equal(tabMove('ArrowRight', 4, 5), 0);
  assert.equal(tabMove('ArrowLeft', 0, 5), 4);
  assert.equal(tabMove('Home', 3, 5), 0);
  assert.equal(tabMove('End', 0, 5), 4);
  assert.equal(tabMove('Enter', 0, 5), null);
  assert.equal(TABS.length, 5);
  const page = read('../src/pages/UserGuideView.jsx');
  assert.match(page, /role="tablist" aria-label="User Guide topics"/);
  assert.match(page, /aria-selected=\{tab === key\} aria-controls="ugx-panel" tabIndex=\{tab === key \? 0 : -1\}/);
  assert.match(page, /role="tabpanel" id="ugx-panel" aria-labelledby=\{`ugx-tab-\$\{tab\}`\}/);
  assert.doesNotMatch(page, /Segmented|isOnline/);
  assert.doesNotMatch(page, /method:\s*['"](POST|PUT|PATCH|DELETE)/);
  const app = read('../src/App.jsx');
  assert.match(app, /<UserGuideView\s+enterpriseData=\{enterpriseDashboard\}\s+dashboardLoad=\{dashboardLoad\}\s+workers=\{workers\}\s+workersLoad=\{workersLoad\}\s+savedScopes=\{savedScopes\}\s+scopesLoad=\{scopesLoad\}\s+scans=\{scans\}\s+scansLoad=\{scansLoad\}\s+hasOlderScans=\{hasOlderScans\}/);
});
