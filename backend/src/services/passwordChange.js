// A signed-in user changes their own password (POST /api/auth/change-password). The current password
// must be right, the new one must meet the policy and differ from it. The user's other sessions are
// ended; the session making the change stays. The audit entry never holds a password.
import { hashPassword, recordAudit, toMysqlDate, verifyPassword } from '../db.js';
import { PASSWORD_POLICY, passwordError } from './passwordPolicy.js';

/**
 * @param db        { execute(sql, params) } (the pool, or a fake in tests)
 * @param user      req.user (id 0 = the server's ADMIN_TOKEN, which has no account password)
 * @param tokenHash hash of the session token making the change
 * @param body      { current_password, new_password }
 * @returns { code, body }
 */
export async function changeOwnPassword(db, user, tokenHash, body = {}) {
  if (!user?.id || !tokenHash) return { code: 400, body: { error: 'Sign in with your user account to change its password. The server token has no account password.' } };
  const current = typeof body.current_password === 'string' ? body.current_password : '';
  const next = typeof body.new_password === 'string' ? body.new_password : '';
  if (!current || !next) return { code: 400, body: { error: 'Enter your current password and a new password.' } };
  const [rows] = await db.execute('SELECT id, username, password_hash, is_active FROM users WHERE id = ? LIMIT 1', [user.id]);
  const row = rows[0];
  if (!row || !row.is_active) return { code: 401, body: { error: 'This account is not active. Sign in again.' } };
  if (!verifyPassword(current, row.password_hash)) return { code: 403, body: { error: 'The current password is not correct.' } };
  if (current === next) return { code: 400, body: { error: 'Choose a new password that differs from the current one.' } };
  const weak = passwordError(next, row.username);
  if (weak) return { code: 400, body: { error: weak, policy: PASSWORD_POLICY } };
  await db.execute('UPDATE users SET password_hash = ? WHERE id = ?', [hashPassword(next), row.id]);
  const [r] = await db.execute('UPDATE user_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL AND token_hash <> ?', [toMysqlDate(), row.id, tokenHash]);
  const ended = Number(r?.affectedRows || 0);
  await recordAudit(row.username, 'password_changed', row.username, `Password changed by ${row.username}; ${ended} other open session(s) ended`, db);
  return { code: 200, body: { ok: true, sessions_ended: ended } };
}
