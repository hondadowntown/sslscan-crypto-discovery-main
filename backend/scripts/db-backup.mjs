// Logical backup of the app database with a verifiable manifest.
//
//   cd backend && npm run db:backup                    -> backups/<db>-<UTC time>.sql (+ .manifest.json, .sha256)
//   BACKUP_DIR=D:/zeno-backups npm run db:backup       -> another folder
//
// Uses mysqldump --single-transaction (a consistent InnoDB snapshot; the app keeps running). The password is
// handed to mysqldump in the MYSQL_PWD environment variable, never on the command line. Before and after the
// dump every table's row count and CHECKSUM TABLE value are recorded, so db-restore-verify.mjs can prove that a
// restore holds the same data. Backups contain all scan data: keep them out of git and off shared drives.
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import mysql from 'mysql2/promise';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export function findMysqlTool(name) {
  const exe = process.platform === 'win32' ? `${name}.exe` : name;
  const dirs = [process.env.MYSQL_BIN, ...(process.env.PATH || '').split(path.delimiter),
    'C:/Program Files/MySQL/MySQL Server 8.4/bin', 'C:/Program Files/MySQL/MySQL Server 8.0/bin', '/usr/bin', '/usr/local/bin'];
  for (const d of dirs.filter(Boolean)) {
    const p = path.join(d, exe);
    if (fs.existsSync(p)) return p;
  }
  throw new Error(`${name} not found. Install the MySQL client tools or set MYSQL_BIN to their folder.`);
}

export function dbConfig() {
  const cfg = {
    host: process.env.DB_HOST || '127.0.0.1',
    port: Number(process.env.DB_PORT || 3306),
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME,
  };
  if (!cfg.database) throw new Error('DB_NAME is not set. Run with --env-file=.env (npm run db:backup does).');
  return cfg;
}

// Row count and CHECKSUM TABLE of every base table of `db`.
export async function tableFingerprint(conn, db) {
  const [tables] = await conn.query(
    "SELECT table_name AS t FROM information_schema.tables WHERE table_schema = ? AND table_type = 'BASE TABLE' ORDER BY table_name", [db]);
  const out = {};
  for (const { t } of tables) {
    const q = `\`${db.replace(/`/g, '``')}\`.\`${t.replace(/`/g, '``')}\``;
    const [[c]] = await conn.query(`SELECT COUNT(*) AS n FROM ${q}`);
    const [[k]] = await conn.query(`CHECKSUM TABLE ${q}`);
    out[t] = { rows: Number(c.n), checksum: k.Checksum == null ? null : String(k.Checksum) };
  }
  return out;
}

export function sha256File(file) {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    fs.createReadStream(file).on('data', (d) => h.update(d)).on('error', reject).on('end', () => resolve(h.digest('hex')));
  });
}

function run(cmd, args, env) {
  return new Promise((resolve, reject) => {
    const p = spawn(cmd, args, { env: { ...process.env, ...env }, stdio: ['ignore', 'ignore', 'pipe'] });
    let err = '';
    p.stderr.on('data', (d) => { err += d; });
    p.on('error', reject);
    p.on('close', (code) => (code === 0 ? resolve() : reject(new Error(`${path.basename(cmd)} exited with ${code}: ${err.trim().slice(0, 500)}`))));
  });
}

async function main() {
  const cfg = dbConfig();
  const dir = path.resolve(process.env.BACKUP_DIR || path.join(__dirname, '..', 'backups'));
  fs.mkdirSync(dir, { recursive: true });
  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
  const file = path.join(dir, `${cfg.database}-${stamp}.sql`);
  const dump = findMysqlTool('mysqldump');

  const conn = await mysql.createConnection({ host: cfg.host, port: cfg.port, user: cfg.user, password: cfg.password });
  try {
    const [[v]] = await conn.query('SELECT VERSION() AS v');
    console.log(`Backing up ${cfg.database} (MySQL ${v.v}) to ${file}`);
    const before = await tableFingerprint(conn, cfg.database);
    await run(dump, [
      `--host=${cfg.host}`, `--port=${cfg.port}`, `--user=${cfg.user}`,
      '--single-transaction', '--quick', '--routines', '--triggers', '--events', '--hex-blob',
      '--default-character-set=utf8mb4', '--set-gtid-purged=OFF', '--no-tablespaces',
      `--result-file=${file}`, cfg.database,
    ], { MYSQL_PWD: cfg.password });
    const after = await tableFingerprint(conn, cfg.database);
    const sha = await sha256File(file);
    const tables = Object.fromEntries(Object.keys({ ...before, ...after }).sort().map((t) => [t, { before: before[t] || null, after: after[t] || null }]));
    const changed = Object.entries(tables).filter(([, x]) => JSON.stringify(x.before) !== JSON.stringify(x.after)).map(([t]) => t);
    const manifest = {
      kind: 'zeno-db-backup', version: 1, database: cfg.database, mysql_version: v.v,
      created_at: new Date().toISOString(), file: path.basename(file), bytes: fs.statSync(file).size, sha256: sha,
      tool: 'mysqldump --single-transaction', tables, changed_during_backup: changed,
    };
    fs.writeFileSync(`${file}.manifest.json`, JSON.stringify(manifest, null, 2));
    fs.writeFileSync(`${file}.sha256`, `${sha}  ${path.basename(file)}\n`);
    const rows = Object.values(after).reduce((a, x) => a + x.rows, 0);
    console.log(`Done: ${Object.keys(after).length} tables, ${rows} rows, ${(manifest.bytes / 1048576).toFixed(1)} MB, sha256 ${sha}`);
    if (changed.length) console.log(`Tables written by the app during the backup (normal while it runs): ${changed.join(', ')}`);
    console.log(`Verify with: npm run db:restore-verify -- "${file}"`);
  } finally {
    await conn.end();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((err) => { console.error(`Backup failed: ${err.message}`); process.exit(1); });
}
