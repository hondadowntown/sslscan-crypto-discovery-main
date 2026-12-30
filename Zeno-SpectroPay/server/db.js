// MySQL connection pool, schema creation and transactions.
import {existsSync, readFileSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import mysql from 'mysql2/promise';

export function loadConfig(overrides = {}) {
  const envFile = fileURLToPath(new URL('../.env', import.meta.url));
  if (existsSync(envFile)) process.loadEnvFile(envFile); // real environment variables take priority
  const env = process.env;
  const config = {
    host: env.MYSQL_HOST || '127.0.0.1',
    port: Number(env.MYSQL_PORT || 3306),
    user: env.MYSQL_USER || 'root',
    password: env.MYSQL_PASSWORD || '',
    database: env.MYSQL_DATABASE || 'zeno',
    ...overrides,
  };
  // MySQL 8 password logins need the server's public key on a non-TLS connection.
  // Fetching it is safe only when nothing sits between us and the server.
  if (['127.0.0.1', 'localhost', '::1'].includes(config.host)) config.allowPublicKeyRetrieval = true;
  return config;
}

export async function createSchema(config) {
  if (!/^[A-Za-z0-9_]+$/.test(config.database)) throw new Error('MYSQL_DATABASE may contain only letters, numbers and underscores.');
  const {database, ...server} = config;
  const c = await mysql.createConnection({...server, multipleStatements: true});
  try {
    await c.query(`CREATE DATABASE IF NOT EXISTS \`${database}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_bin`);
    await c.query(`USE \`${database}\``);
    await c.query(readFileSync(new URL('./schema.sql', import.meta.url), 'utf8'));
  } finally {
    await c.end();
  }
}

export function createPool(config) {
  return mysql.createPool({...config, charset: 'utf8mb4', connectionLimit: 5});
}

export async function transaction(pool, work) {
  const c = await pool.getConnection();
  try {
    await c.beginTransaction();
    const result = await work(c);
    await c.commit();
    return result;
  } catch (error) {
    await c.rollback();
    throw error;
  } finally {
    c.release();
  }
}
