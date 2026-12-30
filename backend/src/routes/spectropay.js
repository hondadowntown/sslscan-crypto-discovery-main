// Zeno SpectroPay, the second application, served by this backend under /api/sp.
// Its code stays in the Zeno-SpectroPay folder; its tables are sp_* in this database.
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import express from 'express';
import { requireAdminAuth } from '../auth.js';
import { requirePermission } from '../services/securityGuard.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const SPECTROPAY_DIR = path.resolve(process.env.SPECTROPAY_DIR || path.join(__dirname, '../../../Zeno-SpectroPay'));

let loading;
async function load() {
  const from = (file) => import(pathToFileURL(path.join(SPECTROPAY_DIR, 'server', file)).href);
  const [{ openStore }, { createApp }] = await Promise.all([from('store.js'), from('app.js')]);
  const host = process.env.DB_HOST || '127.0.0.1';
  const store = await openStore({
    host,
    port: Number(process.env.DB_PORT || 3306),
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'ssl_app',
    ...(['127.0.0.1', 'localhost', '::1'].includes(host) ? { allowPublicKeyRetrieval: true } : {}),
  });
  process.env.ZENO_QUIET ||= '1'; // no request log line for every SpectroPay call
  return createApp(store, { embedded: true });
}

// Opened on the first request, so a missing folder or dependency never stops the scanner API.
async function serve(req, res) {
  let app;
  try {
    loading ||= load();
    app = await loading;
  } catch (err) {
    loading = undefined;
    console.error('Zeno SpectroPay is not available:', err.message);
    return res.status(503).json({ error: 'Zeno SpectroPay is not available on this server.' });
  }
  req.url = `/api${req.url}`;
  app(req, res);
}

const router = express.Router();
const canWrite = requirePermission('write:assessments');
router.use(requireAdminAuth, (req, res, next) => (req.method === 'GET' || req.method === 'HEAD' ? next() : canWrite(req, res, next)), serve);
export default router;
