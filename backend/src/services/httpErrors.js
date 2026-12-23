// One place that decides what an error tells the browser.
// Database, driver and programming errors stay in the server log; the browser gets a generic
// message and an id that matches the log line. Messages written on purpose for the user
// (validation errors thrown with `new Error('...')`, optionally with err.status) are kept.
import crypto from 'node:crypto';

const INTERNAL_CODE = /^(ER_|ECONN|ETIMEDOUT|EPIPE|ENOTFOUND|PROTOCOL_|POOL_)/;

export function isInternalError(err) {
  if (!err) return true;
  if (err.sqlMessage || err.sql || err.sqlState) return true;
  if (INTERNAL_CODE.test(String(err.code || ''))) return true;
  return err instanceof TypeError || err instanceof ReferenceError || err instanceof RangeError || err instanceof SyntaxError;
}

export function sendServerError(res, err, status = 500) {
  const errorId = crypto.randomBytes(4).toString('hex');
  const req = res.req || {};
  console.error(`[error ${errorId}] ${req.method || ''} ${req.originalUrl || ''}`, err);
  if (res.headersSent) return undefined;
  return res.status(status).json({ error: 'Internal server error. Please try again or contact the administrator.', error_id: errorId });
}

// For catch blocks that mix validation errors with database errors.
export function sendError(res, err, fallbackStatus = 400) {
  if (isInternalError(err)) return sendServerError(res, err);
  const status = Number(err.status) >= 400 && Number(err.status) < 500 ? Number(err.status) : fallbackStatus;
  return res.status(status).json({ error: err.message || 'Request failed.' });
}

// Last stop for anything a route did not handle (including bad JSON bodies).
export function globalErrorHandler(err, req, res, next) {
  if (res.headersSent) return next(err);
  if (err?.type === 'entity.parse.failed') return res.status(400).json({ error: 'Request body is not valid JSON.' });
  if (err?.type === 'entity.too.large') return res.status(413).json({ error: 'Request body is too large.' });
  return sendServerError(res, err, Number(err?.status) >= 400 && Number(err?.status) < 600 ? Number(err.status) : 500);
}
