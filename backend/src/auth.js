export function requireWorkerAuth(req, res, next) {
  const expected = process.env.WORKER_TOKEN || 'change-me-worker-secret-token';
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!token || token !== expected) {
    return res.status(401).json({ error: 'Invalid or missing worker Bearer token.' });
  }
  next();
}

export function requireAdminAuth(req, res, next) {
  const expected = process.env.ADMIN_TOKEN;
  if (!expected) {
    req.actor = 'risk-admin';
    return next();
  }
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!token || token !== expected) {
    return res.status(401).json({ error: 'Admin token required for this action.' });
  }
  req.actor = 'risk-admin';
  next();
}
