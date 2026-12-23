// Prove that a backup can be restored: load it into a NEW scratch database and compare every table with the
// backup manifest. The live database is never touched.
//
//   cd backend && npm run db:restore-verify -- backups/ssl_app-20261223T120000Z.sql
//       restores into <db>_restore_verify_<time>, compares, then drops that scratch database
//   ... -- <file> --keep --into ssl_app_restored
//       restores into ssl_app_restored and keeps it (step 1 of a real recovery, see docs/BASELINE.md)
//
// It refuses to restore into a database that already exists, so it cannot overwrite data.
// Checks: file sha256 = manifest; same set of tables; per table the restored row count and CHECKSUM TABLE equal
// the values taken before and after the dump. A table the app wrote to while the dump ran (worker heartbeats,
// logs) only has to fall between those two snapshots.
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import mysql from 'mysql2/promise';
import { dbConfig, findMysqlTool, sha256File, tableFingerprint } from './db-backup.mjs';

function loadInto(mysqlExe, cfg, db, file) {
  return new Promise((resolve, reject) => {
    const p = spawn(mysqlExe, [`--host=${cfg.host}`, `--port=${cfg.port}`, `--user=${cfg.user}`,
      '--default-character-set=utf8mb4', `--database=${db}`], { env: { ...process.env, MYSQL_PWD: cfg.password }, stdio: ['pipe', 'ignore', 'pipe'] });
    let err = '';
    p.stderr.on('data', (d) => { err += d; });
    p.on('error', reject);
    p.on('close', (code) => (code === 0 ? resolve() : reject(new Error(`mysql exited with ${code}: ${err.trim().slice(0, 500)}`))));
    fs.createReadStream(file).on('error', reject).pipe(p.stdin);
  });
}

export function compareTables(manifestTables, restored) {
  const problems = [];
  const expected = Object.entries(manifestTables).filter(([, x]) => x.after).map(([t]) => t).sort();
  const got = Object.keys(restored).sort();
  for (const t of expected.filter((x) => !got.includes(x))) problems.push(`${t}: missing after restore`);
  for (const t of got.filter((x) => !expected.includes(x))) problems.push(`${t}: not in the backup manifest`);
  let exact = 0; let drift = 0;
  for (const t of expected.filter((x) => got.includes(x))) {
    const { before, after } = manifestTables[t];
    const r = restored[t];
    const stable = before && JSON.stringify(before) === JSON.stringify(after);
    if (stable) {
      if (r.rows !== after.rows || r.checksum !== after.checksum) {
        problems.push(`${t}: restored ${r.rows} rows / checksum ${r.checksum}, backup had ${after.rows} / ${after.checksum}`);
      } else exact += 1;
    } else {
      const lo = Math.min(before ? before.rows : 0, after.rows);
      const hi = Math.max(before ? before.rows : 0, after.rows);
      if (r.rows < lo || r.rows > hi) problems.push(`${t}: restored ${r.rows} rows, expected ${lo}..${hi} (table changed during the dump)`);
      else drift += 1;
    }
  }
  return { problems, exact, drift, tables: got.length };
}

async function main() {
  const args = process.argv.slice(2);
  const file = args.find((a) => !a.startsWith('--') && args[args.indexOf(a) - 1] !== '--into');
  if (!file) throw new Error('Give the backup .sql file.');
  const keep = args.includes('--keep');
  const intoIdx = args.indexOf('--into');
  const cfg = dbConfig();
  const manifestPath = `${file}.manifest.json`;
  if (!fs.existsSync(file) || !fs.existsSync(manifestPath)) throw new Error(`Need ${file} and ${manifestPath}.`);
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));

  const sha = await sha256File(file);
  if (sha !== manifest.sha256) throw new Error(`sha256 mismatch: file ${sha}, manifest ${manifest.sha256}. The backup is damaged or was changed.`);
  console.log(`1/4 sha256 matches the manifest (${sha.slice(0, 16)}...)`);

  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, '').toLowerCase();
  const target = intoIdx >= 0 ? args[intoIdx + 1] : `${cfg.database}_restore_verify_${stamp}`;
  if (!/^[A-Za-z0-9_]{1,64}$/.test(target || '')) throw new Error('Target database name: letters, digits and _ only.');
  if (target === cfg.database) throw new Error(`Refusing to restore into the live database ${cfg.database}.`);

  const conn = await mysql.createConnection({ host: cfg.host, port: cfg.port, user: cfg.user, password: cfg.password });
  let created = false;
  try {
    const [exists] = await conn.query('SELECT schema_name FROM information_schema.schemata WHERE schema_name = ?', [target]);
    if (exists.length) throw new Error(`Database ${target} already exists; choose another name (nothing is overwritten).`);
    await conn.query(`CREATE DATABASE \`${target}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci`);
    created = true;
    const t0 = Date.now();
    await loadInto(findMysqlTool('mysql'), cfg, target, file);
    console.log(`2/4 restored into ${target} in ${((Date.now() - t0) / 1000).toFixed(1)} s`);

    const restored = await tableFingerprint(conn, target);
    const res = compareTables(manifest.tables, restored);
    console.log(`3/4 compared ${res.tables} tables: ${res.exact} identical (rows + checksum), ${res.drift} written by the app during the dump and within range`);
    if (res.problems.length) {
      console.log('Problems:'); for (const p of res.problems) console.log(`  - ${p}`);
      throw new Error(`${res.problems.length} table(s) did not match.`);
    }
    console.log('4/4 RESTORE VERIFIED');
  } finally {
    if (created && !keep) {
      await conn.query(`DROP DATABASE \`${target}\``);
      console.log(`Scratch database ${target} dropped.`);
    } else if (created) console.log(`Kept database ${target}.`);
    await conn.end();
  }
}

main().catch((err) => { console.error(`Restore verification FAILED: ${err.message}`); process.exit(1); });
