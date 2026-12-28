import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { buildSync } from 'esbuild';
import {
  cleanWorkerId, containerName, cleanInstallDir, serverUrlProblem, scannerStatus, isWorkerConnected,
  PREREQS, INSTALL_STEPS, troubleshooting, runCommand, scannerCommands, CONNECTED_WINDOW_SECONDS, SERVER_URL_RE, UNSAFE_DIR,
  SETUP_STEPS, setupProgress,
} from '../src/utils/setupView.js';

const apiPath = new URL('../../backend/src/routes/api.js', import.meta.url);
const api = fs.existsSync(apiPath) ? fs.readFileSync(apiPath, 'utf8') : null;

test('cleaning matches what the installer writes', () => {
  assert.equal(cleanWorkerId(' dc1 scanner/01 '), 'dc1scanner01');
  assert.equal(cleanWorkerId('***'), 'zeno-worker-01');
  assert.equal(cleanWorkerId('a'.repeat(80)).length, 64);
  assert.equal(containerName('dc1-01'), 'zeno-dc1-01');
  assert.equal(containerName('zeno_dc1'), 'zeno_dc1');
  assert.equal(containerName('x'.repeat(64)).length, 63);
  assert.equal(cleanInstallDir('linux', '/opt/zeno worker;rm'), '/opt/zenoworkerrm');
  assert.equal(cleanInstallDir('windows', 'C:\\Zeno Worker%x%'), 'C:\\Zeno Workerx');
  assert.equal(cleanInstallDir('linux', '   '), '/opt/zeno-worker');
  assert.equal(serverUrlProblem('https://zeno.example.test/api'), null);
  assert.equal(serverUrlProblem('http://10.0.0.5:8010/api/'), null);
  assert.match(serverUrlProblem(''), /Enter the server URL/);
  assert.match(serverUrlProblem('zeno.example.test'), /http\(s\):\/\//);
  assert.match(serverUrlProblem('https://zeno.example.test/api?x=1'), /letters, digits/);
});

test('connection status comes from the server heartbeat record', () => {
  const w = [
    { id: 'zz-a', connected: true, seconds_ago: 40 },
    { id: 'zz-b', connected: false, seconds_ago: 90000 },
  ];
  assert.equal(scannerStatus(w, 'zz-a').state, 'connected');
  assert.equal(scannerStatus(w, 'zz-a').ago, '40s ago');
  assert.equal(scannerStatus(w, 'zz-b').state, 'offline');
  assert.equal(scannerStatus(w, 'zz-new').state, 'waiting');
  assert.equal(scannerStatus([], 'zz-new', 'loading').state, 'checking');
  assert.equal(scannerStatus([], 'zz-new', 'error').state, 'unknown');
  assert.equal(scannerStatus(w, 'zz-a', 'error').state, 'connected'); // last known record still shown
  // The server's own flag wins; seconds_ago only when the flag is missing.
  assert.equal(isWorkerConnected({ connected: false, seconds_ago: 5 }), false);
  assert.equal(isWorkerConnected({ seconds_ago: CONNECTED_WINDOW_SECONDS }), true);
  assert.equal(isWorkerConnected({ seconds_ago: CONNECTED_WINDOW_SECONDS + 1 }), false);
  assert.equal(isWorkerConnected({}), false);
});

test('parity with the installer and the heartbeat rule on the server', { skip: !api && 'backend source not present' }, () => {
  // Same cleaning and URL rules.
  assert.ok(api.includes(String.raw`.replace(/[^A-Za-z0-9._-]/g, '').slice(0, 64) || 'zeno-worker-01'`));
  assert.ok(api.includes(`/${UNSAFE_DIR.linux.source}/g : /${UNSAFE_DIR.windows.source}/g`), 'install folder rules');
  assert.ok(api.includes(`/${SERVER_URL_RE.source}/`), 'server URL rule');
  assert.ok(api.includes('.slice(0, 63)'));
  // Connected = heartbeat within 300 s; installer heartbeat every 60 s.
  assert.match(api, /const connected = secs !== null && secs >= -60 && secs <= 300;/);
  assert.ok(api.includes('echo POLL_INTERVAL=60') || api.includes('POLL_INTERVAL=60'));
  // Six steps in both scripts.
  for (let i = 1; i <= 6; i += 1) assert.equal((api.match(new RegExp(String.raw`\[${i}/6\]`, 'g')) || []).length, 2, `step ${i}/6 in .sh and .bat`);
  assert.equal(INSTALL_STEPS.length, 6);
  // Install commands shown on the page are the ones the installer prints.
  for (const os of ['windows', 'linux']) {
    for (const p of PREREQS[os]) if (p.cmd) assert.ok(api.includes(p.cmd), `${os} prerequisite command is in the installer: ${p.cmd}`);
  }
  // Every troubleshooting message is one the setup file can print.
  const fill = { serverUrl: '%SERVER_URL%', container: 'c', installDir: '%INSTALL_DIR%', containerApiUrl: 'u' };
  for (const os of ['windows', 'linux']) {
    for (const h of troubleshooting(os, fill)) {
      if (!h.match) continue;
      let fixed = h.match.split(/%SERVER_URL%|%INSTALL_DIR%|"%INSTALL_DIR%"/)[0];
      // The .sh prints errors through fail(), which adds the "[ERROR] " prefix.
      if (os === 'linux') fixed = fixed.replace(/^\[ERROR\] /, '');
      assert.ok(api.includes(fixed), `${os}: "${fixed}" is printed by the installer`);
    }
  }
  assert.ok(api.includes('fail() { echo; echo "[ERROR] $1"; exit 1; }'));
  assert.ok(api.includes("router.get('/workers/download-installer', requireAdminAuth"));
});

test('commands use the cleaned values', () => {
  assert.equal(runCommand('linux', 'zeno-worker-setup-a.sh').cmd, 'sudo bash ./zeno-worker-setup-a.sh');
  assert.equal(runCommand('windows', 'zeno-worker-setup-a.bat').cmd, '.\\zeno-worker-setup-a.bat');
  const cmds = scannerCommands('linux', { container: 'zeno-a', installDir: '/opt/zeno-worker' });
  assert.deepEqual(cmds.map((c) => c.cmd), ['docker logs -f zeno-a', 'docker exec zeno-a python worker.py --doctor', 'cd /opt/zeno-worker && docker compose up -d', 'docker stop zeno-a']);
  assert.equal(scannerCommands('windows', { container: 'zeno-a', installDir: 'C:\\ZenoWorker' })[2].cmd, 'cd C:\\ZenoWorker\ndocker compose up -d');
  // No secrets: nothing the page builds mentions the token value.
  const all = JSON.stringify([PREREQS, troubleshooting('linux', { serverUrl: 's', container: 'c', installDir: 'd', containerApiUrl: 'u' }), cmds]);
  assert.doesNotMatch(all, /WORKER_TOKEN=|Bearer /);
});

test('page wiring: named copy buttons, OS toggle state, heartbeat status, load states', () => {
  const page = fs.readFileSync(new URL('../src/pages/ScannerSetupPage.jsx', import.meta.url), 'utf8');
  const app = fs.readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(page, /aria-label=\{`Copy command: \$\{label\}`\}/);
  assert.match(page, /aria-pressed=\{!isLinux\}/);
  assert.match(page, /scannerStatus\(list, cleanId, workersLoad\)/);
  assert.match(page, /install_dir: dir, api_url: url/);
  assert.match(page, /aria-live="polite"/);
  assert.doesNotMatch(page, /token_value|WORKER_TOKEN=/);
  assert.match(app, /<ScannerSetupPage\s+workers=\{workers\}\s+workersLoad=\{workersLoad\}/);
  assert.match(app, /setWorkers\(d\); setWorkersLoad\('ok'\)/);
});

test('06: four steps; each state comes from the server checks, the download and the heartbeat', () => {
  assert.deepEqual(SETUP_STEPS.map((x) => x.title), ['Check prerequisites', 'Configure scanner', 'Install scanner', 'Verify connectivity']);
  const at = (o) => Object.fromEntries(setupProgress(o).map((x) => [x.id, `${x.state}:${x.label}${x.current ? '*' : ''}`]));
  // Nothing installed yet, server ready: prerequisites cannot be checked from here, so they are the next step.
  assert.deepEqual(at({ status: { state: 'waiting' } }), {
    prereq: 'todo:Check on the scanner machine*', configure: 'done:Ready to download', install: 'todo:To do', verify: 'todo:Waiting for a heartbeat',
  });
  // A blocker on the server stops step 2, and step 3 waits for it.
  const b = at({ blockers: ['WORKER_TOKEN is not set on the server.'], status: { state: 'waiting' } });
  assert.equal(b.configure, 'blocked:Needs attention');
  assert.equal(b.install, 'todo:After step 2');
  // Server not checked is not reported as ready.
  assert.equal(at({ infoLoad: 'error', status: { state: 'waiting' } }).configure, 'todo:Server not checked');
  assert.equal(at({ infoLoad: 'loading', status: { state: 'checking' } }).verify, 'todo:Checking…');
  assert.equal(at({ downloaded: 'x.bat', status: { state: 'waiting' } }).install, 'todo:Downloaded; run it');
  // Signed in and connected: all four done, no current step.
  const c = setupProgress({ status: { state: 'connected' } });
  assert.ok(c.every((x) => x.state === 'done' && !x.current));
  // Signed in before but offline now: only step 4 is open, and it is a problem.
  assert.deepEqual(at({ status: { state: 'offline' } }), { prereq: 'done:Met', configure: 'done:Ready to download', install: 'done:Installed', verify: 'blocked:Offline*' });
  assert.equal(at({ status: { state: 'unknown' } }).verify, 'blocked:Status unavailable');
});

test('06: page renders the stepper, four step cards in order, and installed scanners on their own', async () => {
  const dir = new URL('../src/pages/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const out = buildSync({
    stdin: {
      contents: `import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server'; import Page from './ScannerSetupPage.jsx';
        export const render = (p) => renderToStaticMarkup(React.createElement(Page, p));`,
      resolveDir: dir, loader: 'jsx',
    },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    loader: { '.css': 'empty' }, define: { 'import.meta.env': '{}' },
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(dir + 'x.js')});` },
  });
  const { render } = await import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
  const now = new Date().toISOString();
  const html = render({ workers: [{ id: 'zeno-worker-01', hostname: 'zz-host', last_seen: now, seconds_ago: 5, connected: true, metadata: {} }], workersLoad: 'ok' });
  assert.match(html, /<nav class="esx-card csx-stepper" aria-label="Setup steps">/);
  assert.equal((html.match(/class="csx-st /g) || []).length, 4);
  const heads = [...html.matchAll(/<h3 id="csx-h(\d)"[^>]*>([^<]+)<\/h3>/g)].map((m) => `${m[1]} ${m[2]}`);
  assert.deepEqual(heads, ['1 Check prerequisites', '2 Configure scanner', '3 Install scanner', '4 Verify connectivity', '5 Installed scanners']);
  // Install has its own card: the download is after the step 3 heading, not inside step 2.
  const card = (n) => html.slice(html.indexOf(`id="csx-h${n}"`), html.indexOf(`id="csx-h${n + 1}"`));
  assert.doesNotMatch(card(2), /csx-download/);
  assert.match(card(3), /csx-download/);
  // Verify keeps status and troubleshooting; the scanner list and manage commands moved below.
  assert.match(card(4), /Troubleshooting/);
  assert.doesNotMatch(card(4), /Manage the scanner|csx-workers/);
  const after = html.slice(html.indexOf('id="csx-h5"'));
  assert.match(after, /zz-host/);
  assert.match(after, /Manage the scanner/);
  // The heartbeat decides steps 1, 3 and 4 (this scanner is connected); the server check has not
  // answered yet in a first render, so step 2 is not called ready and is the current step.
  assert.equal((html.match(/csx-st-done/g) || []).length, 3);
  assert.match(html, /csx-st csx-st-todo is-current"><button type="button" aria-current="step"><span class="csx-st-n" aria-hidden="true">2</);
  assert.match(html, /Checking the server…/);
});

test('06: stepper buttons move focus to the step heading without changing the page route', () => {
  const page = fs.readFileSync(new URL('../src/pages/ScannerSetupPage.jsx', import.meta.url), 'utf8');
  assert.match(page, /setupProgress\(\{ blockers, infoLoad, downloaded, status \}\)/);
  assert.match(page, /onClick=\{\(\) => goStep\(s\.n\)\} aria-current=\{s\.current \? 'step' : undefined\}/);
  assert.match(page, /h\.focus\(\{ preventScroll: true \}\)/);
  assert.doesNotMatch(page, /href="#csx-/);
  for (let n = 1; n <= 4; n += 1) assert.match(page, new RegExp(`id="csx-h${n}" tabIndex=\\{-1\\}`));
});
