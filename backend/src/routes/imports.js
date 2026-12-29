// Upload of result files from other tools. Mounted behind requireAdminAuth (routes/api.js).
import express from 'express';
import pool, { recordAudit, toMysqlDate } from '../db.js';
import { requirePermission } from '../services/securityGuard.js';
import { syncEnterpriseCatalogAfterScan } from '../services/evidenceProcessor.js';
import { ImportError, parseImport } from '../services/importFormats.js';
import { previewImport, saveImport } from '../services/importStore.js';
import { sendServerError } from '../services/httpErrors.js';

const router = express.Router();

const fail = (res, err) => (err instanceof ImportError ? res.status(400).json({ error: err.message }) : sendServerError(res, err));

// Reads the file and says what it holds. Writes nothing.
router.post('/imports/preview', requirePermission('write:scans'), async (req, res) => {
  try {
    const parsed = parseImport(req.body?.content, req.body?.file_name);
    res.json(await previewImport(pool, parsed));
  } catch (err) {
    fail(res, err);
  }
});

router.post('/imports/commit', requirePermission('write:scans'), async (req, res) => {
  let conn;
  try {
    const parsed = parseImport(req.body?.content, req.body?.file_name);
    conn = await pool.getConnection();
    await conn.beginTransaction();
    const out = await saveImport(conn, parsed, {
      replaceExisting: req.body?.replace_existing === true,
      actor: req.actor || 'user',
      sync: syncEnterpriseCatalogAfterScan,
      toDate: toMysqlDate,
    });
    await recordAudit(req.actor || 'user', 'results_imported', parsed.records[0].result.import.file_name || parsed.format,
      `${parsed.label}: ${out.imported} imported, ${out.skipped_existing + out.skipped_older} left unchanged`, conn);
    await conn.commit();
    res.status(201).json({ ok: true, format: parsed.format, ...out });
  } catch (err) {
    if (conn) await conn.rollback().catch(() => {});
    fail(res, err);
  } finally {
    conn?.release();
  }
});

export default router;
