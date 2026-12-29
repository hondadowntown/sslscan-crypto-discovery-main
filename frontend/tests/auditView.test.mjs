import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  AUDIT_LIMIT, GROUPS, groupOf, actionLabel, outcomeOf, prepare, NO_FILTER, isFiltered, filterRows, groupCounts, actorsOf,
  filterText, coverageText, CSV_COLUMNS, csvName, csvNote, SUMMARY_MAX,
} from '../src/utils/auditView.js';
import { redact } from '../src/utils/redact.js';
import { rowsToCsv } from '../src/utils/tableExport.js';

const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
const lines = (s) => s.split(/\r?\n/);
// Synthetic, redacted data only.
const at = (m) => new Date(Date.UTC(2026, 11, 24, 10, 0) - m * 60000).toISOString();
const AUDIT = [
  { id: 6, created_at: at(1), actor: 'zz-scanner', action: 'scan_failed', subject: 'zz-scan-1', details: `${'x'.repeat(110)} password=zzS3cretValue tail` },
  { id: 5, created_at: at(2), actor: 'zz-admin', action: 'user_created', subject: 'zz-u', details: JSON.stringify({ role: 'analyst', db_password: 'zzDbPass', note: 'secret_key: zzKey' }) },
  { id: 4, created_at: at(3), actor: 'zz-admin', action: 'scope_saved', subject: '=HYPERLINK("http://zz.example","x")', details: 'Saved' },
  { id: 3, created_at: at(4), actor: 'zz-scanner', action: 'scan_completed', subject: 'zz-scan-2', details: 'done' },
  { id: 2, created_at: at(5), actor: 'zz-system', action: 'schedule_skipped', subject: 'zz-s', details: '' },
  { id: 1, created_at: at(6), actor: 'zz-admin', action: 'user_login', subject: 'zz-admin', details: 'Signed in.' },
];

test('the API facts the page states: newest first, at most 1000, no paging or date filter, UTC times; optional subject filter (prompt 21)', () => {
  const api = read('../../backend/src/routes/api.js');
  const route = api.slice(api.indexOf("router.get('/audit'"), api.indexOf("router.get('/audit'") + 900);
  assert.match(route, /Math\.min\(1000,/);
  assert.match(route, /SELECT \* FROM audit_logs ORDER BY id DESC LIMIT \?/);
  const body = route.slice(0, route.indexOf('res.json(rows)'));
  assert.deepEqual([...new Set([...body.matchAll(/req\.query\.([a-z_]+)/gi)].map((m) => m[1]))], ['limit', 'subject'], 'limit, and since prompt 21 an optional subject filter; no paging or dates');
  assert.match(route, /WHERE subject IN \(\?\) ORDER BY id DESC LIMIT \?/);
  assert.equal(AUDIT_LIMIT, 1000);
  assert.match(read('../../backend/src/db.js'), /timezone: 'Z'/);
  // Every signed-in role can read it today: the read:audit permission is defined but not enforced here.
  assert.ok(api.indexOf('router.use(requireAdminAuth)') < api.indexOf("router.get('/audit'"));
  assert.doesNotMatch(route, /requirePermission/);
  assert.match(read('../../backend/src/services/securityGuard.js'), /auditor: \['read:all', 'read:audit', 'export:reports'\]/);
});

test('masking follows the server sanitiser rules exactly', () => {
  const guard = lines(read('../../backend/src/services/securityGuard.js'));
  const mine = read('../src/utils/redact.js');
  for (const name of ['PRIVATE_KEY_RE', 'AWS_KEY_RE', 'SECRET_ASSIGN_RE']) {
    const line = guard.find((l) => l.startsWith(`const ${name} =`));
    assert.ok(line && mine.includes(line), `${name} must match backend`);
  }
  const start = guard.findIndex((l) => l.startsWith('const FORBIDDEN_SECRET_FIELD_NAMES'));
  const names = guard.slice(start + 1, guard.indexOf(']);', start)).map((l) => l.trim().replace(/[',]/g, ''));
  for (const n of names) assert.ok(mine.includes(`'${n}',`), `field ${n} must be masked`);
  const j = redact(JSON.stringify({ role: 'analyst', DB_Password: 'zzDbPass', nested: [{ client_secret: 'zzC' }], note: 'password: zzP' }));
  assert.equal(j.count, 3);
  assert.deepEqual(j.json, { role: 'analyst', DB_Password: '[hidden]', nested: [{ client_secret: '[hidden]' }], note: 'password: [hidden]' });
  assert.doesNotMatch(j.text, /zzDbPass|zzC"|zzP/);
  assert.deepEqual(redact('{not json'), { text: '{not json', count: 0, json: null });
});

test('rows: masked before truncation, outcome only where the event name states it', () => {
  const rows = prepare(AUDIT);
  const failed = rows[0];
  assert.equal(failed.summary.length, SUMMARY_MAX);
  assert.ok(failed.truncated);
  assert.doesNotMatch(`${failed.summary} ${failed.details} ${failed.search}`, /zzS3cretValue/);
  assert.match(failed.details, /password=\[hidden\] tail/);
  assert.equal(failed.hidden, 1);
  assert.deepEqual(rows.map((r) => r.outcome.label), ['Failed', 'Not stated', 'Not stated', 'Completed', 'Skipped', 'Not stated']);
  assert.equal(rows[1].hidden, 2);
  assert.ok(rows[1].json && rows[1].json.db_password === '[hidden]');
  assert.equal(rows[0].utc, '2026-12-24 09:59 UTC');
  assert.equal(actionLabel('scan_failed'), 'Scan failed');
  assert.equal(actionLabel(''), 'Not recorded');
  assert.deepEqual(prepare(null), []);
  // Every action the backend writes gets a group, and only failed/skipped/scan_completed get an outcome.
  const src = ['routes/worker.js', 'routes/api.js', 'routes/enterprise.js', 'services/assetType.js'].map((p) => read(`../../backend/src/${p}`)).join('\n');
  const written = [...new Set([...src.matchAll(/recordAudit\([^,]+,\s*'([a-z_]+)'/g)].map((m) => m[1]))];
  assert.ok(written.length > 30);
  for (const a of written) {
    const o = outcomeOf(a).label;
    assert.equal(o !== 'Not stated', /_failed$|_skipped$/.test(a) || a === 'scan_completed', a);
    assert.ok(['scan', 'scope', 'scanner', 'admin', 'other'].includes(groupOf(a)));
  }
  assert.deepEqual(GROUPS.map((g) => g.key), ['scan', 'scope', 'scanner', 'admin']);
});

test('filter totals add up and follow actor and search', () => {
  const rows = prepare(AUDIT);
  const c0 = groupCounts(rows, NO_FILTER);
  assert.equal(c0.all, 6);
  assert.equal(c0.scan + c0.scope + c0.scanner + c0.admin + c0.other, c0.all);
  const f = { group: '', actor: 'zz-admin', q: '' };
  const c1 = groupCounts(rows, f);
  assert.deepEqual(c1, { all: 3, scan: 0, scope: 1, scanner: 0, admin: 2, other: 0 });
  assert.equal(filterRows(rows, f).length, c1.all);
  assert.equal(filterRows(rows, { ...f, group: 'admin' }).length, c1.admin);
  assert.equal(filterRows(rows, { group: '', actor: '', q: 'zzS3cret' }).length, 0, 'hidden secrets are not searchable');
  assert.equal(filterRows(rows, { group: '', actor: '', q: '  SIGNED ' }).length, 1);
  assert.deepEqual(actorsOf(rows), ['zz-admin', 'zz-scanner', 'zz-system']);
  assert.equal(isFiltered(NO_FILTER), false);
  assert.equal(isFiltered({ ...NO_FILTER, q: '  ' }), false);
  assert.equal(filterText({ group: 'admin', actor: 'zz-admin', q: 'x' }), 'event type Settings & users, actor zz-admin, search "x"');
});

test('coverage states the 1000-entry ceiling', () => {
  assert.equal(coverageText(6, at(0)), '6 entries loaded at 2026-12-24 10:00 UTC, newest first. This is the whole log the server returned.');
  assert.match(coverageText(1000, null), /^1000 entries loaded, newest first\. The server returns at most 1000 entries and has no paging or date filter/);
  assert.match(coverageText(1, null), /^1 entry loaded/);
});

test('CSV export: shown rows only, masked, formula-safe, provenance stated', () => {
  const rows = filterRows(prepare(AUDIT), { group: '', actor: 'zz-admin', q: '' });
  const csv = rowsToCsv(CSV_COLUMNS, rows);
  const out = lines(csv);
  assert.equal(out[0], '"Time (UTC)","Actor","Action","Outcome","Subject","Details (secrets hidden)"');
  assert.equal(out.length, 1 + rows.length);
  assert.doesNotMatch(csv, /zzDbPass|zzKey|zzS3cret/);
  assert.match(csv, /"'=HYPERLINK/);
  assert.match(out[1], /^"2026-12-24T09:58:00\.000Z","zz-admin","user_created","Not stated"/);
  assert.equal(csvName(new Date(Date.UTC(2026, 11, 24, 9, 5))), 'audit-log_20261224-0905Z.csv');
  assert.equal(csvNote(3, 6, at(0), { group: '', actor: 'zz-admin', q: '' }).split('.')[0], 'The CSV holds the 3 entries shown (all event types, actor zz-admin, no search) out of 6 loaded at 2026-12-24 10:00 UTC');
});

test('read-only page: no write calls, shared guarded export, route mapped', () => {
  const src = read('../src/components/AuditLog.jsx');
  assert.doesNotMatch(src, /method:\s*['"](POST|PUT|PATCH|DELETE)/);
  assert.match(src, /exportRowsCsv\(csvName\(\), CSV_COLUMNS, rows\)/);
  assert.match(src, /aria-pressed=\{f\.group === g\.key\}/);
  assert.match(src, /<label className="aux-field">\s*<span className="aux-label">Actor<\/span>/);
  const page = read('../src/pages/AdminConsolePage.jsx');
  assert.match(page, /audit_logs: AuditSection/);
  assert.match(page, /function AuditSection\(\) \{\s*return <AuditLog \/>;/);
  assert.doesNotMatch(page, /downloadCsv|ACTION_GROUPS/);
});
