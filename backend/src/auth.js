import crypto from 'node:crypto';
import pool, { hashToken } from './db.js';

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

/**
 * Authenticate independent outbound Scanner Worker:
 *   1. First checks per-scanner hashed `zscn_*` credentials in `scanner_credentials` JOIN `workers`
 *      (enforcing active, non-revoked credential and non-revoked/active scanner).
 *   2. Falls back to backward-compatible bootstrap `WORKER_TOKEN` for existing deployments.
 */
export async function requireWorkerAuth(req, res, next) {
  try {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    if (!token) {
      return res.status(401).json({ error: 'Missing worker Bearer token.' });
    }

    // 1. Per-scanner credential check (Section 25)
    const tokenHash = hashToken(token);
    try {
      const [credRows] = await pool.execute(
        `SELECT c.id AS cred_id, c.worker_id, c.org_id, c.status AS cred_status,
                w.registration_state, w.is_active, w.network_zone, w.api_schema_version,
                w.authorized_scopes_json, w.available_engines_json, w.max_concurrent_jobs
         FROM scanner_credentials c
         LEFT JOIN workers w ON w.id = c.worker_id
         WHERE c.token_hash = ?
         LIMIT 1`,
        [tokenHash]
      );
      if (credRows.length) {
        const rec = credRows[0];
        if (rec.cred_status !== 'active') {
          return res.status(401).json({ error: 'Scanner credential has been revoked or rotated.' });
        }
        if (rec.registration_state === 'revoked' || rec.is_active === 0) {
          return res.status(403).json({ error: `Scanner "${rec.worker_id}" is deactivated or revoked.` });
        }
        req.scanner = {
          id: rec.worker_id,
          org_id: rec.org_id || 'org-default',
          network_zone: rec.network_zone || 'default',
          registration_state: rec.registration_state || 'pending_approval',
          is_active: rec.is_active !== 0,
          api_schema_version: rec.api_schema_version || '2.0',
          authorized_scopes_json: rec.authorized_scopes_json || null,
          available_engines_json: rec.available_engines_json || null,
          max_concurrent_jobs: rec.max_concurrent_jobs || 2,
          credential_mode: 'per_scanner_enrolled',
        };
        return next();
      }
    } catch {
      // Table may still be initializing during bootstrap
    }

    // 2. Backward-compatible shared bootstrap WORKER_TOKEN
    const expected = process.env.WORKER_TOKEN;
    if (expected && safeEqual(token, expected)) {
      const claimedId = String(req.body?.worker_id || req.query?.worker_id || 'remote-worker');
      req.scanner = {
        id: claimedId,
        org_id: 'org-default',
        network_zone: 'default',
        registration_state: 'approved',
        is_active: true,
        api_schema_version: String(req.headers['x-schema-version'] || req.body?.schema_version || '2.0'),
        credential_mode: 'legacy_bootstrap_token',
      };
      return next();
    }

    return res.status(401).json({ error: 'Invalid or missing worker Bearer token.' });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
}

export async function requireAdminAuth(req, res, next) {
  try {
    const auth = req.headers.authorization || '';
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
    if (!token) {
      return res.status(401).json({ error: 'Authentication token required.' });
    }

    const tokenHash = hashToken(token);
    const [rows] = await pool.execute(
      `SELECT s.user_id, s.username, s.role, COALESCE(u.org_id, s.org_id, 'org-default') AS org_id
       FROM user_sessions s
       JOIN users u ON u.id = s.user_id
       WHERE s.token_hash = ?
         AND s.revoked_at IS NULL
         AND s.expires_at > NOW(3)
         AND u.is_active = TRUE
       LIMIT 1`,
      [tokenHash]
    );

    if (rows.length) {
      req.actor = rows[0].username;
      req.orgId = rows[0].org_id || 'org-default';
      req.user = { id: rows[0].user_id, username: rows[0].username, role: rows[0].role, org_id: req.orgId };
      req.tokenHash = tokenHash;
      return next();
    }

    const envToken = process.env.ADMIN_TOKEN;
    if (envToken && safeEqual(token, envToken)) {
      req.actor = process.env.ADMIN_USERNAME || 'admin';
      req.orgId = 'org-default';
      req.user = { id: 0, username: req.actor, role: 'admin', org_id: 'org-default' };
      return next();
    }

    return res.status(401).json({ error: 'Invalid or expired session token.' });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
}
