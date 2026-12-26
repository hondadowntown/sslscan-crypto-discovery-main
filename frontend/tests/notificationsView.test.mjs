import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  NOTIFY_ROWS, PREF_SCOPE, prefsStatus, changedPrefs, unsavedText, EVENT_ACTIONS, AUDIT_LIMIT, EVENT_LIMIT,
  NOT_RECORDED, redact, severityOf, summaryOf, eventRows, coverageText,
} from '../src/utils/notificationsView.js';
import { NOTIFY_DEFAULTS } from '../src/utils/notifyPrefs.js';

const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
// Synthetic, redacted data only.
const iso = (m) => new Date(Date.UTC(2026, 11, 24, 12, 0) - m * 60000).toISOString();

test('every preference row is a real pop-up switch read by App.jsx', () => {
  assert.deepEqual(NOTIFY_ROWS.map((r) => r.key).sort(), Object.keys(NOTIFY_DEFAULTS).sort());
  const app = read('../src/App.jsx');
  for (const k of Object.keys(NOTIFY_DEFAULTS)) assert.match(app, new RegExp(`prefs\\.${k}\\b`), `${k} must drive a pop-up`);
  // The row texts state exactly what starts each pop-up.
  assert.match(app, /const TERMINAL_SCAN_STATUSES = \['Completed', 'Completed with Warnings', 'Partially Completed', 'Failed', 'Cancelled'\]/);
  assert.match(app, /s\.status === 'Failed' \|\| s\.status === 'Cancelled'/);
  assert.match(NOTIFY_ROWS[0].about, /Completed, Completed with Warnings or Partially Completed/);
  assert.match(read('../../backend/src/routes/api.js'), /secs <= 300/);
  assert.match(NOTIFY_ROWS[2].about, /5 minutes/);
  assert.ok(PREF_SCOPE.some((t) => /this browser only/.test(t)) && PREF_SCOPE.some((t) => /do not change what the server records/.test(t)));
});

test('preference changes are counted and stay unsaved until Save', () => {
  const saved = { ...NOTIFY_DEFAULTS };
  assert.deepEqual(changedPrefs(saved, saved), []);
  assert.equal(unsavedText([]), 'No unsaved changes.');
  const draft = { ...saved, scanner_online: true, scan_failed: false };
  assert.deepEqual(changedPrefs(saved, draft), ['scan_failed', 'scanner_online']);
  assert.match(unsavedText(['a', 'b']), /^2 unsaved changes: nothing applies until you save\.$/);
  assert.match(prefsStatus(false), /default choices/);
  assert.match(prefsStatus(true), /saved choices/);
  // The component writes preferences only inside save(), never on a toggle.
  const src = read('../src/components/NotificationSettings.jsx');
  assert.equal((src.match(/setNotifyPrefs\(/g) || []).length, 1);
  assert.match(src, /const save = \(\) => \{\s*setNotifyPrefs\(draft\)/);
  assert.match(src, /const flip = \(k\) => \{ setStatus\(''\); setDraft\(/);
  assert.match(src, /aria-labelledby=\{`ntx-l-\$\{r\.key\}`\}/);
  assert.doesNotMatch(src, /method:\s*['"](POST|PUT|PATCH|DELETE)/);
});

test('masking uses the same patterns as the server sanitiser', () => {
  const guard = read('../../backend/src/services/securityGuard.js');
  const mine = read('../src/utils/redact.js');
  for (const name of ['PRIVATE_KEY_RE', 'AWS_KEY_RE', 'SECRET_ASSIGN_RE']) {
    const line = guard.split(/\r?\n/).find((l) => l.startsWith(`const ${name} =`));
    assert.ok(line && mine.includes(line), `${name} must match backend`);
  }
  const r = redact('login failed: password=zzS3cret key AKIAZZZZZZZZZZZZZZZZ -----BEGIN RSA PRIVATE KEY----- zz -----END RSA PRIVATE KEY----- done');
  assert.equal(r.count, 3);
  assert.doesNotMatch(r.text, /zzS3cret|AKIAZZZZ|BEGIN RSA/);
  assert.match(r.text, /password=\[hidden\] key \[cloud key hidden\] \[private key hidden\] done/);
  assert.deepEqual(redact('Scan failed'), { text: 'Scan failed', count: 0, json: null });
  assert.deepEqual(redact(null), { text: '', count: 0, json: null });
  assert.equal(redact({ a: 1 }).text, '{"a":1}');
});

test('the server does not sanitise scan-failure messages (why the page masks them)', () => {
  const worker = read('../../backend/src/routes/worker.js');
  const fail = worker.slice(worker.indexOf("router.post('/fail'"), worker.indexOf("router.post('/fail'") + 900);
  assert.match(fail, /recordAudit\(workerId, 'scan_failed', scanId, message\)/);
  assert.doesNotMatch(fail, /sanitizeUntrustedPayload/);
});

test('only scan_completed and scan_failed are written today, so the gap is stated', () => {
  const src = ['routes/worker.js', 'routes/api.js', 'routes/enterprise.js'].map((p) => read(`../../backend/src/${p}`)).join('\n');
  const written = EVENT_ACTIONS.filter((a) => new RegExp(`recordAudit\\([^,]+,\\s*'${a}'`).test(src));
  assert.deepEqual(written, ['scan_completed', 'scan_failed']);
  assert.match(NOT_RECORDED, /Cancelled scans and scanner connections are not written/);
  assert.equal(AUDIT_LIMIT, 200);
});

test('severity and summary come from the event type and the scan record', () => {
  assert.equal(severityOf('scan_failed', null).label, 'Failed');
  assert.equal(severityOf('scan_completed', { status: 'Completed with Warnings' }).tone, 'warn');
  assert.equal(severityOf('scan_completed', { status: 'Partially Completed' }).label, 'Partially completed');
  assert.equal(severityOf('scan_completed', { status: 'Completed' }).label, 'Completed');
  assert.match(severityOf('scan_completed', null).basis, /not in the loaded scan list/);
  const long = `sslscan exited with status 1 ${'x'.repeat(200)}`;
  const s = summaryOf({ action: 'scan_failed', subject: 'zz-1', details: long }, { host: 'zz-h', port: 8443 });
  assert.equal(s.title, 'Scan zz-1 on zz-h:8443 failed');
  assert.ok(s.reason.length <= 90 && s.reason.endsWith('…'));
  assert.equal(summaryOf({ action: 'scan_failed', subject: 'zz-2', details: 'Scan failed' }, null).reason, '');
  assert.equal(summaryOf({ action: 'scan_completed', subject: 'zz-3', details: 'Scan zz-3 (a) completed via Python worker.' }, { host: 'zz-h', port: 0 }).title, 'Scan zz-3 on zz-h finished');
  assert.doesNotMatch(summaryOf({ action: 'scan_failed', subject: 'z', details: 'password=zzS3cret' }, null).reason, /zzS3cret/);
});

test('event rows: filtering, limits and coverage are stated from the data read', () => {
  const audit = [
    { id: 3, created_at: iso(1), actor: 'zz-s', action: 'scan_failed', subject: 'zz-9', details: 'passwd: zzS3cret' },
    { id: 2, created_at: iso(2), actor: 'zz-a', action: 'user_login', subject: 'zz-a', details: 'x' },
    { id: 1, created_at: iso(3), actor: 'zz-s', action: 'scan_completed', subject: 'zz-8', details: 'ok' },
  ];
  const ev = eventRows(audit, [{ id: 'zz-8', host: 'h', port: 443, status: 'Completed with Warnings' }]);
  assert.deepEqual(ev.rows.map((r) => r.id), [3, 1]);
  assert.equal(ev.rows[0].hidden, 1);
  assert.doesNotMatch(ev.rows[0].details, /zzS3cret/);
  assert.equal(ev.rows[1].severity.tone, 'warn');
  assert.equal(coverageText(ev), 'Showing 2 of 2 scan events found in the latest 3 audit log entries.');
  const full = Array.from({ length: AUDIT_LIMIT }, (_, i) => ({ id: i, created_at: iso(i), action: 'scan_completed', subject: `s${i}` }));
  const f = eventRows(full, []);
  assert.equal(f.rows.length, EVENT_LIMIT);
  assert.match(coverageText(f), /^Showing 40 of 200 scan events found in the latest 200 audit log entries\. Older events may exist: see Audit Logs\.$/);
  assert.equal(coverageText(eventRows([], [])), 'The audit log returned no entries, so no scan events have been recorded yet.');
  assert.equal(coverageText(eventRows([audit[1]], [])), 'Showing 0 of 0 scan events found in the latest 1 audit log entry.');
  assert.deepEqual(eventRows(null, null).rows, []);
});

test('route maps to the new component', () => {
  const page = read('../src/pages/AdminConsolePage.jsx');
  assert.match(page, /admin_notifications: NotificationsSection/);
  assert.match(page, /function NotificationsSection\(\{ ctx \}\) \{\s*return <NotificationSettings ctx=\{ctx\} \/>;/);
  assert.doesNotMatch(page, /NOTIFY_ROWS|setNotifyPrefs/);
});
