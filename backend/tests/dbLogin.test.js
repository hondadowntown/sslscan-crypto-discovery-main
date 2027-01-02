import test from 'node:test';
import assert from 'node:assert/strict';
import { cleanTypeParams, pickScannerForJob } from '../src/services/scanQueue.js';

const enc = { v: 1, key_id: 'a'.repeat(16), ek: 'QUJD', iv: 'QUJD', ct: 'QUJD', mac: 'QUJD' };

const conn = (workers) => ({
  query: async () => [workers.map((w) => ({ id: w.id, metadata: JSON.stringify(w.meta), secs: 1 }))],
});

test('database login fields are kept only with a login, and never as plain text', () => {
  const out = cleanTypeParams({
    db_engine: 'PostgreSQL', db_login_enc: enc, db_login_user: 'scanner', db_port: '6432', db_name: 'app_db', db_password: 'nope',
  });
  assert.deepEqual(Object.keys(out).sort(), ['db_engine', 'db_login_enc', 'db_login_user', 'db_name', 'db_port']);
  assert.equal(out.db_port, 6432);
  assert.deepEqual(cleanTypeParams({ db_port: '6432', db_name: 'x' }), {});
  assert.deepEqual(cleanTypeParams({ db_credential: 'bad name;', db_login_enc: { ...enc, ct: '<x>' } }), {});
});

test('a database login goes only to the scanner that can open it', async () => {
  const workers = [
    { id: 'new', meta: { cred_key_id: enc.key_id, db_checks: true, db_credentials: ['pg-ro'] } },
    { id: 'old', meta: { cred_key_id: 'b'.repeat(16) } },
  ];
  assert.equal(await pickScannerForJob(conn(workers), 'auto', { db_login_enc: enc }), 'new');
  assert.equal(await pickScannerForJob(conn(workers), null, { db_credential: 'pg-ro' }), 'new');
  await assert.rejects(pickScannerForJob(conn(workers), 'old', { db_login_enc: enc }), /can only be used by scanner "new"/);
  await assert.rejects(pickScannerForJob(conn(workers), 'old', { db_credential: 'pg-ro' }), /saved on new/);
  await assert.rejects(
    pickScannerForJob(conn([{ id: 'old', meta: {} }]), 'old', { db_credential: 'pg-ro' }),
    /cannot check database logins yet/,
  );
});
