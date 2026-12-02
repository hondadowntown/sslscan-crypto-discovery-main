import crypto from 'node:crypto';
import mysql from 'mysql2/promise';

export function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

export function verifyPassword(password, stored) {
  if (!stored || !stored.includes(':')) return false;
  const [salt, hex] = stored.split(':');
  const expected = Buffer.from(hex, 'hex');
  const actual = crypto.scryptSync(String(password), salt, 64);
  if (expected.length !== actual.length) return false;
  return crypto.timingSafeEqual(expected, actual);
}

export function hashToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}

const pool = mysql.createPool({
  host: process.env.DB_HOST || '127.0.0.1',
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'wwwvesto_ssl_app',
  waitForConnections: true,
  connectionLimit: 10,
  namedPlaceholders: false,
});

export function toMysqlDate(isoOrDate) {
  const d = isoOrDate ? new Date(isoOrDate) : new Date();
  if (Number.isNaN(d.getTime())) return new Date().toISOString().slice(0, 23).replace('T', ' ');
  return d.toISOString().slice(0, 23).replace('T', ' ');
}

export async function ensureSchema() {
  const dbName = process.env.DB_NAME || 'wwwvesto_ssl_app';
  const bootstrap = await mysql.createConnection({
    host: process.env.DB_HOST || '127.0.0.1',
    port: Number(process.env.DB_PORT || 3306),
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
  });
  try {
    await bootstrap.query(
      `CREATE DATABASE IF NOT EXISTS \`${dbName.replace(/`/g, '')}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`
    );
  } finally {
    await bootstrap.end();
  }

  const statements = [
    `CREATE TABLE IF NOT EXISTS workers (
      id VARCHAR(128) PRIMARY KEY,
      hostname VARCHAR(255) NOT NULL,
      scanner_version VARCHAR(64) NULL,
      docker_available BOOLEAN NOT NULL DEFAULT FALSE,
      status VARCHAR(32) NOT NULL DEFAULT 'online',
      last_seen DATETIME(3) NOT NULL,
      metadata JSON NULL
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS scans (
      id CHAR(12) PRIMARY KEY,
      host VARCHAR(253) NOT NULL,
      port INT NOT NULL,
      status VARCHAR(32) NOT NULL DEFAULT 'Queued',
      discovery_status VARCHAR(64) NULL,
      assessment_status VARCHAR(32) NOT NULL DEFAULT 'pending',
      worker_id VARCHAR(128) NULL,
      request_json JSON NOT NULL,
      result_json LONGTEXT NULL,
      raw_xml LONGTEXT NULL,
      message TEXT NULL,
      exit_code INT NULL,
      duration_seconds DECIMAL(10,2) NULL,
      created_at DATETIME(3) NOT NULL,
      started_at DATETIME(3) NULL,
      completed_at DATETIME(3) NULL,
      INDEX idx_scans_status (status, created_at),
      INDEX idx_scans_target (host, port)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS assets (
      id VARCHAR(265) PRIMARY KEY,
      host VARCHAR(253) NOT NULL,
      port INT NOT NULL,
      first_observed DATETIME(3) NOT NULL,
      last_observed DATETIME(3) NOT NULL,
      latest_scan_id CHAR(12) NULL,
      latest_json LONGTEXT NULL,
      context_json JSON NULL,
      context_revision INT NOT NULL DEFAULT 0,
      INDEX idx_assets_host (host, port)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS assessments (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      asset_id VARCHAR(265) NOT NULL,
      scan_id CHAR(12) NOT NULL,
      rule_version VARCHAR(32) NOT NULL DEFAULT '1.0',
      context_revision INT NOT NULL DEFAULT 0,
      assessed_at DATETIME(3) NOT NULL,
      payload_json LONGTEXT NOT NULL,
      UNIQUE KEY uq_scan_assessment (scan_id, rule_version, context_revision),
      INDEX idx_assessments_asset (asset_id, assessed_at DESC)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS risks (
      id VARCHAR(128) PRIMARY KEY,
      asset_id VARCHAR(265) PRIMARY KEY_BLOCK_SIZE 0,
      rule_id VARCHAR(128) NOT NULL,
      component VARCHAR(255) NOT NULL,
      state VARCHAR(32) NOT NULL DEFAULT 'Open',
      observed BOOLEAN NOT NULL DEFAULT TRUE,
      automated_severity VARCHAR(32) NOT NULL DEFAULT 'Unscored',
      effective_severity VARCHAR(32) NOT NULL DEFAULT 'Unscored',
      first_seen DATETIME(3) NOT NULL,
      last_seen DATETIME(3) NOT NULL,
      assessment_id BIGINT NOT NULL,
      payload_json LONGTEXT NOT NULL,
      treatment_json JSON NULL,
      severity_override_json JSON NULL,
      UNIQUE KEY uq_asset_rule_component (asset_id, rule_id, component),
      INDEX idx_risks_asset_state (asset_id, state, observed)
    ) ENGINE=InnoDB`.replace(' PRIMARY KEY_BLOCK_SIZE 0', ' NOT NULL'),
    `CREATE TABLE IF NOT EXISTS audit_logs (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      created_at DATETIME(3) NOT NULL,
      actor VARCHAR(128) NOT NULL,
      action VARCHAR(64) NOT NULL,
      subject VARCHAR(255) NOT NULL,
      details TEXT NOT NULL,
      INDEX idx_audit_created (created_at DESC)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS users (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(128) NOT NULL UNIQUE,
      password_hash VARCHAR(255) NOT NULL,
      role VARCHAR(64) NOT NULL DEFAULT 'admin',
      is_active BOOLEAN NOT NULL DEFAULT TRUE,
      created_at DATETIME(3) NOT NULL,
      last_login_at DATETIME(3) NULL
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS user_sessions (
      token_hash CHAR(64) PRIMARY KEY,
      user_id BIGINT NOT NULL,
      username VARCHAR(128) NOT NULL,
      role VARCHAR(64) NOT NULL DEFAULT 'admin',
      created_at DATETIME(3) NOT NULL,
      expires_at DATETIME(3) NOT NULL,
      revoked_at DATETIME(3) NULL,
      INDEX idx_sessions_user (user_id, expires_at)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS scan_scopes (
      id CHAR(12) PRIMARY KEY,
      application_name VARCHAR(255) NOT NULL,
      environment VARCHAR(64) NOT NULL,
      deployment_model VARCHAR(64) NOT NULL,
      items_json JSON NOT NULL,
      target_count INT NOT NULL DEFAULT 0,
      status VARCHAR(32) NOT NULL DEFAULT 'Saved',
      created_by VARCHAR(128) NULL,
      created_at DATETIME(3) NOT NULL,
      last_started_at DATETIME(3) NULL,
      INDEX idx_scopes_created (created_at DESC)
    ) ENGINE=InnoDB`,
    `CREATE TABLE IF NOT EXISTS worker_logs (
      id BIGINT AUTO_INCREMENT PRIMARY KEY,
      worker_id VARCHAR(128) NOT NULL,
      scan_id CHAR(12) NULL,
      direction VARCHAR(16) NOT NULL,
      event_type VARCHAR(64) NOT NULL,
      status VARCHAR(32) NOT NULL DEFAULT 'ok',
      message TEXT NULL,
      payload_json LONGTEXT NULL,
      created_at DATETIME(3) NOT NULL,
      INDEX idx_worker_logs_worker (worker_id, created_at DESC),
      INDEX idx_worker_logs_scan (scan_id)
    ) ENGINE=InnoDB`,
  ];

  for (const sql of statements) {
    await pool.query(sql);
  }

  const adminUser = (process.env.ADMIN_USERNAME || 'admin').trim();
  const adminPass = process.env.ADMIN_PASSWORD || 'admin123';
  const [existingAdmin] = await pool.execute('SELECT id FROM users WHERE username = ?', [adminUser]);
  if (!existingAdmin.length) {
    await pool.execute(
      'INSERT INTO users (username, password_hash, role, is_active, created_at) VALUES (?, ?, ?, TRUE, ?)',
      [adminUser, hashPassword(adminPass), 'admin', toMysqlDate()]
    );
  }
}

export async function recordAudit(actor, action, subject, details, conn = pool) {
  await conn.execute(
    'INSERT INTO audit_logs (created_at, actor, action, subject, details) VALUES (?, ?, ?, ?, ?)',
    [toMysqlDate(), actor, action, subject, typeof details === 'string' ? details : JSON.stringify(details)]
  );
}

export async function recordWorkerLog(
  workerId,
  scanId,
  direction,
  eventType,
  status,
  message,
  payload = null,
  conn = pool
) {
  const nowSql = toMysqlDate();
  const payloadStr = payload === null || payload === undefined
    ? null
    : (typeof payload === 'string' ? payload : JSON.stringify(payload));
  await conn.execute(
    `INSERT INTO worker_logs (worker_id, scan_id, direction, event_type, status, message, payload_json, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
    [workerId || 'remote-worker', scanId || null, direction, eventType, status || 'ok', message || '', payloadStr, nowSql]
  );
  await conn.execute(
    `UPDATE workers
     SET last_seen = ?,
         metadata = JSON_SET(
           COALESCE(metadata, JSON_OBJECT()),
           '$.last_event', ?,
           '$.last_direction', ?,
           '$.last_scan_id', ?,
           '$.last_status', ?,
           '$.last_message', ?,
           '$.updated_at', ?
         )
     WHERE id = ?`,
    [nowSql, eventType, direction, scanId || '', status || 'ok', String(message || '').slice(0, 500), nowSql, workerId || 'remote-worker']
  );
}

export default pool;
