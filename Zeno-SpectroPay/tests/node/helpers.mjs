// Each test gets its own throwaway MySQL database, dropped afterwards.
import {randomUUID} from 'node:crypto';
import mysql from 'mysql2/promise';
import {loadConfig} from '../../server/db.js';
import {openStore} from '../../server/store.js';

export const testConfig = () => loadConfig({database: 'zeno_test_' + randomUUID().replaceAll('-', '').slice(0, 16)});

export async function dropDatabase({database, ...server}) {
  if (!database.startsWith('zeno_test_')) throw new Error('Refusing to drop a non-test database.');
  const c = await mysql.createConnection(server);
  await c.query(`DROP DATABASE IF EXISTS \`${database}\``);
  await c.end();
}

export async function freshStore(t) {
  const config = testConfig();
  const store = await openStore(config);
  t.after(async () => {
    await store.close();
    await dropDatabase(config);
  });
  return store;
}

export const clone = v => structuredClone(v);
export const snapshot = async (store, revision) => JSON.parse(await store.snapshot(revision));
