import test from 'node:test';
import assert from 'node:assert/strict';
import { codeFoldersOf, isCodeScanRequest, planCodeScan } from '../src/services/codeScan.js';
import { canDispatchJobToScanner } from '../src/services/securityGuard.js';

const able = { id: 'zz-new', metadata: JSON.stringify({ code_folders: ['billing', 'web app'] }) };
const old = { id: 'zz-old', metadata: { tools: {} } };

test('only a scanner that lists code folders can take a code scan', () => {
  assert.equal(codeFoldersOf(old), null);
  assert.deepEqual(codeFoldersOf(able), ['billing', 'web app']);
  const plan = planCodeScan({ folder: 'billing' }, [old, able]);
  assert.equal(plan.host, 'code:billing');
  assert.deepEqual(plan.request, { scan_mode: 'source_code', code_folder: 'billing', assigned_scanner_id: 'zz-new' });
  assert.equal(planCodeScan({}, [able]).host, 'code:all');
  assert.throws(() => planCodeScan({}, [old]), /No connected scanner/);
  assert.throws(() => planCodeScan({ assigned_scanner_id: 'zz-old' }, [old, able]), /cannot scan source code/);
});

test('folder names cannot be paths', () => {
  for (const folder of ['..', '../x', 'a/b', 'C:\\x', '/etc', 'a..b', '.hidden']) {
    assert.throws(() => planCodeScan({ folder }, [able]), /folder/i, folder);
  }
  assert.throws(() => planCodeScan({ folder: 'missing' }, [able]), /not in the code folder/);
});

test('the dispatch gate keeps a code job away from a scanner without code scanning', () => {
  const job = { id: 'j', host: 'code:billing', org_id: 'org-default', request_json: { scan_mode: 'source_code' } };
  const profile = { registration_state: 'approved', is_active: true, org_id: 'org-default' };
  assert.equal(canDispatchJobToScanner(job, { ...profile, ...old }).allowed, false);
  assert.equal(canDispatchJobToScanner(job, { ...profile, ...able }).allowed, true);
  assert.equal(isCodeScanRequest({ scan_mode: 'host' }), false);
});
