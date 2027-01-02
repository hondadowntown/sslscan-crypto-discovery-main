import test from 'node:test';
import assert from 'node:assert/strict';
import { planCloudScan, cloudAccountsOf } from '../src/services/cloudScan.js';
import { canDispatchJobToScanner } from '../src/services/securityGuard.js';

const workers = [
  { id: 'a', metadata: JSON.stringify({ cloud_accounts: ['prod'] }) },
  { id: 'b', metadata: JSON.stringify({}) },
];

test('a cloud scan goes to the scanner that holds the login', () => {
  const planned = planCloudScan({ cloud_account: 'prod', cloud_regions: 'us-east-1, EU-WEST-1 us-east-1' }, workers);
  assert.equal(planned.host, 'cloud:prod');
  assert.deepEqual(planned.request, { scan_mode: 'cloud', cloud_account: 'prod', cloud_regions: ['us-east-1', 'eu-west-1'], assigned_scanner_id: 'a' });
  assert.equal(cloudAccountsOf(workers[1]), null);
});

test('bad requests are refused', () => {
  assert.throws(() => planCloudScan({ cloud_account: 'other' }, workers), /not set up on any connected scanner/);
  assert.throws(() => planCloudScan({ cloud_account: 'prod', assigned_scanner_id: 'b' }, workers), /not set up on scanner "b"/);
  assert.throws(() => planCloudScan({ cloud_account: 'prod', cloud_regions: 'http://x' }, workers), /region names/);
  assert.throws(() => planCloudScan({}, workers), /Choose the AWS login/);
});

test('a scanner without the login is not given the job', () => {
  const job = { host: 'cloud:prod', port: 0, request_json: JSON.stringify({ scan_mode: 'cloud', cloud_account: 'prod' }) };
  const refused = canDispatchJobToScanner(job, { id: 'b', registration_state: 'approved', is_active: 1, metadata: {} });
  assert.equal(refused.allowed, false);
  assert.match(refused.reason, /does not have the AWS login/);
});
