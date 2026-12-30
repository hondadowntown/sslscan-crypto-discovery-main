// Persistence operations on the canonical model. Every write is one transaction.
import * as model from './model.js';
import * as journal from './journal.js';
import * as archnizant from './archnizant.js';
import {createSchema, createPool, transaction} from './db.js';
import {fail, clip, str, ConflictError} from './util.js';

const STALE = 'The model changed in another tab. Reload before applying your changes.';
const SIGNATURES = {
  'image/png': Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
  'image/jpeg': Buffer.from([0xff, 0xd8, 0xff]),
  'application/pdf': Buffer.from('%PDF-'),
};
const MAX_FILE = 15 * 1024 * 1024;

export async function openStore(config) {
  await createSchema(config);
  const pool = createPool(config);
  await transaction(pool, async c => {
    await c.execute('INSERT IGNORE INTO sp_model (id, revision, body) VALUES (1,1,?)', [JSON.stringify(model.seed())]);
    await journal.setup(c);
    await archnizant.setup(c);
  });

  const readModel = async c => {
    const [[row]] = await c.execute('SELECT revision, body FROM sp_model WHERE id=1');
    return {revision: row.revision, model: JSON.parse(row.body)};
  };

  async function commit(c, m, revision, summary, context) {
    await journal.record(c, m, revision, summary, context);
    await c.execute('INSERT INTO sp_history (revision, date, summary) VALUES (?,?,?)', [revision + 1, model.now(), clip(summary, 180)]);
  }

  return {
    pool,
    close: () => pool.end(),
    read: () => readModel(pool),

    async save(m, revision, summary, context = null) {
      model.validate(m);
      if (!Number.isInteger(revision)) fail('Revision must be a whole number.');
      await transaction(pool, async c => {
        const [result] = await c.execute('UPDATE sp_model SET revision=revision+1, body=? WHERE id=1 AND revision=?', [JSON.stringify(m), revision]);
        if (result.affectedRows !== 1) throw new ConflictError(STALE);
        await commit(c, m, revision, summary, context);
      });
      return readModel(pool);
    },

    async attachEvidence({name, mime, base64, revision}) {
      if (typeof base64 !== 'string' || base64.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(base64)) fail('Invalid file encoding.');
      const raw = Buffer.from(base64, 'base64');
      if (raw.length > MAX_FILE) fail('Maximum file size is 15 MB.');
      const signature = Object.hasOwn(SIGNATURES, str(mime)) ? SIGNATURES[mime] : null;
      if (!signature || !raw.subarray(0, signature.length).equals(signature)) fail('Use a valid PNG, JPEG or PDF.');
      const fileId = model.uid('FILE');
      const fileName = clip(String(name ?? fail('Missing field: name')), 240);
      await transaction(pool, async c => {
        const [[row]] = await c.execute('SELECT revision, body FROM sp_model WHERE id=1 FOR UPDATE');
        if (row.revision !== revision) throw new ConflictError('The model changed. Reload before attaching evidence.');
        await c.execute('INSERT INTO sp_files (id, name, mime, body) VALUES (?,?,?,?)', [fileId, fileName, mime, raw]);
        const m = JSON.parse(row.body);
        const evidence = {id: model.uid('EV'), name: fileName, kind: mime === 'application/pdf' ? 'Document' : 'Diagram', author: '', date: model.now().slice(0, 10), url: '/api/files/' + fileId, notes: ''};
        m.evidence.push(evidence);
        model.validate(m);
        await commit(c, m, row.revision, 'Evidence attached: ' + evidence.name, null);
        await c.execute('UPDATE sp_model SET revision=revision+1, body=? WHERE id=1', [JSON.stringify(m)]);
      });
      return readModel(pool);
    },

    journal: () => journal.history(pool),

    async snapshot(revision) {
      const [[row]] = await pool.execute('SELECT body FROM sp_snapshots WHERE revision=?', [revision]);
      return row?.body ?? null;
    },

    async recentHistory() {
      const [rows] = await pool.execute('SELECT revision, date, summary FROM sp_history ORDER BY id DESC LIMIT 40');
      return rows;
    },

    async file(id) {
      const [[row]] = await pool.execute('SELECT mime, body FROM sp_files WHERE id=?', [id]);
      return row ?? null;
    },

    readReference: () => transaction(pool, c => archnizant.read(c)),
    saveReference: (data, revision, rationale = '') => transaction(pool, c => archnizant.save(c, data, revision, rationale)),
  };
}
