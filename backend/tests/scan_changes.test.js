// Changes since the previous scan (Scan History, prompt 09). Synthetic data only (documentation ranges).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { ASSET_STATES, pickBaseline, sameScope, scanChanges } from '../src/services/scanChanges.js';

const host = (ip, ports, extra = {}) => ({ host: ip, open_ports: ports, tls_ports: ports.filter((p) => p === 443), protocols: [], ciphers: [], groups: [], certificates: [], ...extra });
const scan = (id, at, hosts, { app = 'Alpha Net', scopeId = 'zz-scope-a', status = 'Completed', exit = 0 } = {}) => ({
  id,
  host: '198.51.100.0/24',
  port: 0,
  status,
  exit_code: exit,
  created_at: new Date(at),
  request_json: JSON.stringify({ asset_metadata: { application_name: app }, run_group: scopeId ? { id: `run-${id}`, scope_id: scopeId } : undefined }),
  result_json: JSON.stringify({ scanner_version: '2.2.3', subnet: '198.51.100.0/24', discovered_hosts: hosts }),
});

const before = scan('zz-scan-1', '2026-12-20T08:00:00Z', [host('198.51.100.10', [443]), host('198.51.100.11', [22]), host('198.51.100.12', [443])]);
const after = scan('zz-scan-2', '2026-12-27T08:00:00Z', [host('198.51.100.10', [443]), host('198.51.100.11', [22, 443]), host('198.51.100.13', [443])]);

test('the previous scan is the latest earlier completed scan of the same target and scope', () => {
  const failed = scan('zz-scan-f', '2026-12-25T08:00:00Z', [], { status: 'Failed' });
  const other = scan('zz-scan-o', '2026-12-26T08:00:00Z', [], { app: 'Beta Net', scopeId: 'zz-scope-b' });
  const older = scan('zz-scan-0', '2026-12-10T08:00:00Z', []);
  const later = scan('zz-scan-3', '2026-12-28T08:00:00Z', []);
  assert.equal(pickBaseline(after, [failed, other, older, before, later, after]).id, 'zz-scan-1');
  assert.equal(pickBaseline(before, [after, later]), null);
  // A re-scan without a scope id still matches by application name.
  const rescan = scan('zz-scan-r', '2026-12-28T09:00:00Z', [], { scopeId: null });
  assert.ok(sameScope(rescan, after));
  assert.ok(!sameScope(rescan, other));
});

test('asset changes: new, modified, unchanged and not observed; absence is never called removed', () => {
  const c = scanChanges(after, before);
  assert.equal(c.state, 'compared');
  assert.equal(c.previous.id, 'zz-scan-1');
  assert.equal(c.counts.new, 1);
  assert.equal(c.counts.changed, 1);
  assert.equal(c.counts.unchanged, 1);
  assert.equal(c.counts.not_rediscovered, 1);
  assert.equal(c.counts.confirmed_removed, 0);
  assert.equal(c.total, 4);
  const by = Object.fromEntries(c.items.map((i) => [i.host, i.state]));
  assert.deepEqual(by, { '198.51.100.13': 'new', '198.51.100.11': 'changed', '198.51.100.12': 'not_rediscovered' });
  assert.ok(!c.items.some((i) => i.state === 'unchanged'), 'unchanged hosts are counted, not listed');
  assert.equal(ASSET_STATES.find((s) => s.state === 'not_rediscovered').label, 'Not observed this time');
});

test('first scan, and scans that did not complete, say so instead of comparing', () => {
  assert.equal(scanChanges(before, null).state, 'first_scan');
  assert.equal(scanChanges({ ...after, status: 'Failed' }, before).state, 'not_finished');
});

test('route: read-only, needs a session, compares within the same target', () => {
  const src = fs.readFileSync(new URL('../src/routes/api.js', import.meta.url), 'utf8');
  assert.match(src, /router\.get\('\/scans\/:id\/changes', requireAdminAuth, async/);
  const body = src.slice(src.indexOf("router.get('/scans/:id/changes'"), src.indexOf("router.post('/auth/login'"));
  assert.doesNotMatch(body, /INSERT|UPDATE|DELETE|recordAudit/);
  assert.match(body, /WHERE host = \? AND port = \? AND id <> \? AND created_at < \? AND status LIKE 'Completed%'/);
  assert.match(body, /res\.json\(scanChanges\(scan, pickBaseline\(scan, earlier\)\)\)/);
});
