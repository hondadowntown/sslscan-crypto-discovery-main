import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  cleanWorkerId, containerName, cleanInstallDir, serverUrlProblem, scannerStatus, isWorkerConnected,
  PREREQS, INSTALL_STEPS, troubleshooting, runCommand, scannerCommands, CONNECTED_WINDOW_SECONDS, SERVER_URL_RE, UNSAFE_DIR,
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
