// Copy an existing SQLite workspace into MySQL once. The SQLite file is opened read-only.
// Usage: npm run migrate [-- path/to/zeno.sqlite3]
import {existsSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {fileURLToPath} from 'node:url';
import {loadConfig, createSchema, createPool, transaction} from '../server/db.js';

export const TABLES = {
  model: ['id', 'revision', 'body'],
  history: ['id', 'revision', 'date', 'summary'],
  files: ['id', 'name', 'mime', 'body'],
  snapshots: ['revision', 'stamp', 'session', 'summary', 'changes', 'body'],
  archnizant_versions: ['revision', 'date', 'rationale', 'body'],
};

export async function migrate(source, config) {
  if (!existsSync(source)) throw new Error(`No database at ${source}. Supply the existing database path as an argument.`);
  const sqlite = new DatabaseSync(source, {readOnly: true});
  let pool;
  try {
    if (sqlite.prepare('PRAGMA integrity_check').get().integrity_check !== 'ok') throw new Error('Source database did not pass validation.');
    const present = new Set(sqlite.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(r => r.name));
    if (!present.has('model') || !sqlite.prepare('SELECT 1 FROM model WHERE id=1').get()) throw new Error('Source database did not pass validation.');
    await createSchema(config);
    pool = createPool(config);
    return await transaction(pool, async c => {
      for (const table of Object.keys(TABLES)) {
        const [rows] = await c.query(`SELECT 1 FROM sp_${table} LIMIT 1 FOR UPDATE`);
        if (rows.length) throw new Error(`MySQL database "${config.database}" already holds ZENO data. Use an empty database to avoid overwriting work.`);
      }
      const counts = {};
      // Older databases may not have every table yet; the server creates the missing records on start.
      for (const [table, columns] of Object.entries(TABLES).filter(([t]) => present.has(t))) {
        const insert = `INSERT INTO sp_${table} (${columns.join(',')}) VALUES (${columns.map(() => '?').join(',')})`;
        counts[table] = 0;
        for (const row of sqlite.prepare(`SELECT ${columns.join(',')} FROM ${table}`).all()) {
          await c.execute(insert, columns.map(k => (row[k] instanceof Uint8Array ? Buffer.from(row[k]) : row[k] ?? '')));
          counts[table] += 1;
        }
      }
      return counts;
    });
  } finally {
    sqlite.close();
    await pool?.end();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const source = process.argv[2] || fileURLToPath(new URL('../data/zeno.sqlite3', import.meta.url));
  try {
    const config = loadConfig();
    const counts = await migrate(source, config);
    console.log(`Copied ${source} into MySQL database "${config.database}":`);
    console.table(counts);
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
