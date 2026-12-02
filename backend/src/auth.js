import crypto from 'node:crypto';
import pool, { hashToken } from './db.js';

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''), 'utf8');
  const bufB = Buffer.from(String(b || ''), 'utf8');
  if (bufA.length === 0 || bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

export function requireWorkerAuth(req, res, next) {
  const expected = process.env.WORKER_TOKEN;
  if (!expected) {
    return res.status(500).json({ error: 'WORKER_TOKEN is not configured on the server.' });
  }
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!token || !safeEqual(token, expected)) {
    return res.status(401).json({ error: 'Invalid or missing worker Bearer token.' });
  }
  next();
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
      `SELECT s.user_id, s.username, s.role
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
      req.user = { id: rows[0].user_id, username: rows[0].username, role: rows[0].role };
      req.tokenHash = tokenHash;
      return next();
    }

    const envToken = process.env.ADMIN_TOKEN;
    if (envToken && safeEqual(token, envToken)) {
      req.actor = process.env.ADMIN_USERNAME || 'admin';
      req.user = { id: 0, username: req.actor, role: 'admin' };
      return next();
    }

    return res.status(401).json({ error: 'Invalid or expired session token.' });
  } catch (err) {
    return res.status(500).json({ error: err.message });
  }
}
