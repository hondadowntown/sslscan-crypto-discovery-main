import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  THEME_KEY, THEMES, themeLabel, healthView, setupView, signedInText, checkedText, compareVersions, migrationRows, MIGRATION_NOTE,
} from '../src/utils/systemView.js';

const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
// Synthetic, redacted data only.

test('theme: one key in this browser, applied as data-theme, nothing else written', () => {
  const app = read('../src/App.jsx');
  assert.equal(THEME_KEY, 'zeno_ui_theme');
  assert.match(app, /localStorage\.getItem\('zeno_ui_theme'\) === 'dark' \? 'dark' : 'light'/);
  assert.match(app, /document\.documentElement\.setAttribute\('data-theme', theme\);\s*try \{\s*localStorage\.setItem\('zeno_ui_theme', theme\);/);
  assert.deepEqual(THEMES.map((t) => t.id), ['light', 'dark']);
  assert.equal(themeLabel('dark'), 'Dark');
  assert.equal(themeLabel('weird'), 'Light');
  const src = read('../src/components/SystemSettings.jsx');
  assert.doesNotMatch(src, /localStorage/);
  assert.equal((src.match(/ctx\.setTheme\?\.\(/g) || []).length, 1);
  assert.match(src, /type="radio" name="syx-theme"/);
  assert.match(src, /<legend className="syx-legend">Theme<\/legend>/);
  assert.doesNotMatch(src, /method:\s*['"](POST|PUT|PATCH|DELETE)/);
});

test('health: answering, database down and unreachable are told apart', () => {
  const api = read('../../backend/src/routes/api.js');
  assert.match(api, /res\.status\(503\)\.json\(\{ status: 'error', error: 'Database unavailable\.' \}\)/);
  assert.match(api, /INTERVAL 5 MINUTE/);
  assert.match(read('../src/api.js'), /err\.status = res\.status;\s*throw err;/);
  assert.equal(healthView({ state: 'loading' }).api.text, 'Checking…');
  const ok = healthView({ state: 'ok', data: { status: 'ok', database: 'mysql', workers_online: 2, time: '2026-12-24T10:00:00.000Z' } });
  assert.deepEqual([ok.api.text, ok.db.text, ok.scanners.text, ok.time.text], ['Answering', 'Connected (mysql)', '2 signed in during the last 5 minutes', '2026-12-24 10:00 UTC']);
  const db = healthView({ state: 'error', status: 503, message: 'Database unavailable.' });
  assert.equal(db.api.tone, 'ok');
  assert.equal(db.db.text, 'Not connected: Database unavailable.');
  const e500 = healthView({ state: 'error', status: 500, message: 'Request failed (500)' });
  assert.match(e500.api.text, /^Error: the server answered HTTP 500/);
  assert.equal(e500.db.tone, 'unknown');
  const down = healthView({ state: 'error', status: null, message: 'Failed to fetch' });
  assert.equal(down.api.text, 'Not reachable (Failed to fetch)');
  assert.match(down.db.text, /^Unknown/);
  assert.equal(healthView({ state: 'ok', data: { status: 'ok' } }).scanners.text, 'Not reported');
});

test('setup facts: unknown on error, never a stuck placeholder', () => {
  assert.equal(setupView({ state: 'loading' }).token.text, 'Checking…');
  const err = setupView({ state: 'error', message: 'down' });
  assert.ok(Object.values(err).every((v) => v.tone === 'unknown' && /could not be loaded \(down\)/.test(v.text)));
  const ok = setupView({ state: 'ok', data: { saas_api_url: 'https://zz.example/api', token_configured: false, bundle_ready: true, bundle_files: 42 } });
  assert.deepEqual([ok.address.text, ok.token.text, ok.bundle.text], ['https://zz.example/api', 'Not set: scanners cannot connect', 'Ready (42 files)']);
  assert.equal(setupView({ state: 'ok', data: {} }).address.text, 'Not reported');
});

test('signed-in name is never invented', () => {
  assert.equal(signedInText('', null), 'Not known');
  assert.equal(signedInText('zz-user', 'auditor'), 'zz-user (auditor)');
  assert.equal(checkedText('loading', null), 'Checking the server…');
  assert.equal(checkedText('ok', '2026-12-24T10:00:05.000Z'), 'Last checked at 2026-12-24 10:00 UTC.');
  assert.equal(checkedText('ok', null), 'Not checked yet.');
});

test('update history: numeric version order, recorded time, source stated', () => {
  assert.ok(compareVersions('v2.10.0', 'v2.5.0') > 0);
  assert.equal(compareVersions('v2.4.0', 'v2.4'), 0);
  const rows = migrationRows([
    { version: 'v2.4.0', description: 'a', applied_at: '2026-11-01T08:30:00.000Z' },
    { version: 'v2.10.0', description: 'b', applied_at: '2026-12-01T09:00:00.000Z' },
    { version: 'v2.5.0', description: '', applied_at: null },
  ]);
  assert.deepEqual(rows.map((r) => r.version), ['v2.10.0', 'v2.5.0', 'v2.4.0']);
  assert.equal(rows[0].utc, '2026-12-01 09:00 UTC');
  assert.equal(rows[1].description, 'Not recorded');
  assert.equal(rows[1].at, null);
  assert.deepEqual(migrationRows(undefined), []);
  const db = read('../../backend/src/db.js');
  assert.match(db, /INSERT IGNORE INTO schema_migrations \(version, description, applied_at\) VALUES \(\?, \?, \?\)/);
  assert.match(MIGRATION_NOTE, /first time it starts with that version/);
  assert.match(read('../../backend/src/routes/enterprise.js'), /SELECT version, description, applied_at FROM schema_migrations ORDER BY version ASC/);
});

test('route maps to the new component; old local helpers are gone', () => {
  const page = read('../src/pages/AdminConsolePage.jsx');
  assert.match(page, /settings: SystemSection/);
  assert.match(page, /function SystemSection\(\{ ctx \}\) \{\s*return <SystemSettings ctx=\{ctx\} \/>;/);
  assert.doesNotMatch(page, /function useApi|function Loading|const fmtTime|downloadCsv/);
});
