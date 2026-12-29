import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  LINKS, NOT_BUILT, apiBase, exportStatus, pathways, rolesWith, scannerStatus, setupChecks,
} from '../src/utils/integrationsView.js';

const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
const workers = [{ worker_id: 'zz-1', connected: true }, { worker_id: 'zz-2', connected: false }];
const scans = [{ status: 'Completed' }, { status: 'Completed with Warnings' }, { status: 'Failed' }, { status: 'Running' }, { status: 'Cancelled' }];
const ctx = { workers, workersLoad: 'ok', scans, scansLoad: 'ok', hasOlderScans: false, setup: { saas_api_url: 'https://zz.example/api', token_configured: true, bundle_ready: false }, setupLoad: 'ok', origin: 'http://zz.local' };

test('scanner status: loading and errors are not zero', () => {
  assert.equal(scannerStatus(workers, 'loading').text, 'Checking scanners…');
  assert.match(scannerStatus(workers, 'error').text, /^Unknown/);
  assert.equal(scannerStatus([], 'ok').text, 'No scanner registered');
  assert.equal(scannerStatus(workers, 'ok').text, '1 of 2 scanners online');
});

test('CBOM export status: finished scans only, and a capped list says "at least"', () => {
  assert.equal(exportStatus(scans, 'ok', false).text, '2 finished scans with a CBOM');
  assert.match(exportStatus(scans, 'ok', true).text, /^At least 2 finished scans .*newest 100/);
  assert.equal(exportStatus(scans, 'loading', false).known, false);
  assert.match(exportStatus([], 'ok', false).text, /No finished scan yet/);
});

test('setup checks: yes / no / unknown from the server answer', () => {
  assert.deepEqual(setupChecks(ctx.setup).map((c) => c.state), ['yes', 'no']);
  assert.deepEqual(setupChecks({}).map((c) => c.state), ['unknown', 'unknown']);
  assert.equal(apiBase(ctx.setup, 'http://zz.local').url, 'https://zz.example/api');
  assert.match(apiBase(null, 'http://zz.local').note, /did not report/);
  const p = pathways({ ...ctx, setupLoad: 'error' });
  assert.equal(p.available.find((x) => x.id === 'rest').status.known, false);
  assert.match(p.available.find((x) => x.id === 'scanners').checks[0].text, /^Unknown/);
});

test('files are imported on Run Scan / Import; the older CBOM snapshot call stays API-only', () => {
  const p = pathways(ctx);
  const imp = p.apiOnly.find((x) => x.id === 'cbom-import');
  assert.ok(imp && imp.links.length === 0);
  assert.deepEqual(p.available.find((x) => x.id === 'file-import').links.map((l) => l.tab), ['start']);
  assert.deepEqual(rolesWith('write:cbom_ingest'), ['admin', 'architect', 'analyst']);
  const app = read('../src/App.jsx');
  const start = read('../src/pages/StartScansPage.jsx');
  assert.ok(!app.includes('CbomLifecycleView'), 'if the upload view gets a route, move CBOM import to Available');
  assert.match(start, /<ImportResultsPanel /);
  assert.match(read('../src/components/ImportResultsPanel.jsx'), /\/api\/imports\/preview[\s\S]*\/api\/imports\/commit/);
});

test('every link goes to a real screen and every route shown exists on the server', () => {
  const app = read('../src/App.jsx');
  for (const l of Object.values(LINKS)) assert.ok(app.includes(`tab === '${l.tab}'`), `${l.tab} is a rendered tab`);
  const server = read('../../backend/src/routes/api.js') + read('../../backend/src/routes/enterprise.js') + read('../../backend/src/routes/imports.js');
  const p = pathways(ctx);
  const routes = [...p.available, ...p.apiOnly].flatMap((x) => [...x.api.matchAll(/(GET|POST) \/api(\/[^\s·]+)/g)].map((m) => [m[1], m[2].replace('{id}', ':id')]));
  assert.ok(routes.length >= 5);
  for (const [m, path] of routes) assert.ok(server.includes(`router.${m.toLowerCase()}('${path}'`), `${m} ${path}`);
});

test('not built: no connector code or library exists for any listed tool', () => {
  const pkg = JSON.parse(read('../../backend/package.json'));
  assert.deepEqual(Object.keys(pkg.dependencies).sort(), ['cors', 'dotenv', 'express', 'mysql2']);
  const dir = new URL('../../backend/src/', import.meta.url);
  const files = fs.readdirSync(dir, { recursive: true }).filter((f) => f.endsWith('.js'));
  const code = files.map((f) => fs.readFileSync(new URL(f.replace(/\\/g, '/'), dir), 'utf8')).join('\n');
  assert.ok(!/splunk|qradar|jira|servicenow|slack|webhook|venafi|appviewx|nodemailer/i.test(code));
  assert.equal(NOT_BUILT.length, 5);
});

test('route: section renders the new read-only component; App passes the load states', () => {
  const page = read('../src/pages/AdminConsolePage.jsx');
  assert.match(page, /admin_integrations: IntegrationsSection/);
  assert.match(page, /<IntegrationsOverview ctx=\{ctx\} \/>/);
  const app = read('../src/App.jsx');
  for (const k of ['scansLoad={scansLoad}', 'hasOlderScans={hasOlderScans}', 'workersLoad={workersLoad}']) assert.ok(app.includes(k), k);
  const comp = read('../src/components/IntegrationsOverview.jsx');
  assert.ok(!/method:/.test(comp), 'sends nothing');
});
