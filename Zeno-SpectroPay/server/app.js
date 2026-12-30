// Express API and static hosting for the built React app.
import {existsSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import express from 'express';
import * as model from './model.js';
import {ValidationError, ConflictError, fail, need} from './util.js';

export const STATIC = fileURLToPath(new URL('../frontend/dist', import.meta.url));
const MAX_BODY = 22 * 1024 * 1024;

function send(res, data, mime, status = 200, filename = null) {
  res.status(status).setHeader('Content-Type', mime);
  res.setHeader('Content-Length', data.length);
  if (filename) res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
  res.end(data);
}

const reply = (res, value, status = 200) => send(res, Buffer.from(JSON.stringify(value)), 'application/json', status);

// Bind loopback and reject cross-origin writes / DNS rebinding.
// ZENO_PUBLIC_URL also admits one address served by a reverse proxy. The proxy must require a login.
function allowed(req) {
  // Embedded in the main ZENO backend: that server checks the sign-in token and CORS itself.
  if (req.app.locals.embedded) return true;
  const port = req.socket.localPort;
  const hosts = [`127.0.0.1:${port}`, `localhost:${port}`];
  const origins = hosts.map(h => 'http://' + h);
  if (process.env.ZENO_PUBLIC_URL) {
    const url = new URL(process.env.ZENO_PUBLIC_URL);
    hosts.push(url.host);
    origins.push(url.origin);
  }
  const origin = req.headers.origin;
  return hosts.includes(req.headers.host) && (!origin || origins.includes(origin));
}

const parseJson = express.json({limit: MAX_BODY, type: () => true});

/** Check the origin and size before reading a request body. */
function localBody(req, res, next) {
  if (!allowed(req)) return reply(res, {error: 'Only same-origin local requests are accepted.'}, 403);
  const size = Number(req.headers['content-length'] || 0);
  if (size < 1 || size > MAX_BODY) return reply(res, {error: 'Request exceeds the local prototype limit.'}, 400);
  return parseJson(req, res, next);
}

export function createApp(store, {embedded = false} = {}) {
  const app = express();
  app.locals.embedded = embedded;
  app.disable('x-powered-by');
  app.set('case sensitive routing', true);

  app.use((req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.on('finish', () => process.env.ZENO_QUIET || console.log(`"${req.method} ${req.originalUrl}" ${res.statusCode}`));
    next();
  });
  app.use('/api', (req, res, next) => (req.method !== 'GET' || allowed(req) ? next() : reply(res, {error: 'Untrusted host.'}, 403)));

  app.get('/api/model', async (req, res) => reply(res, await store.read()));
  app.get('/api/archnizant', async (req, res) => reply(res, await store.readReference()));
  app.get('/api/config', (req, res) => reply(res, {domains: model.DOMAINS, levels: model.LEVELS, types: model.TYPES, rules: model.RULES, typeGroups: model.TYPE_GROUPS, typeGroup: model.TYPE_GROUP, languageVersion: '3.2'}));
  app.get('/api/journal', async (req, res) => reply(res, await store.journal()));
  app.get('/api/history', async (req, res) => reply(res, await store.recentHistory()));

  app.get('/api/snapshot/:revision', async (req, res) => {
    const {revision} = req.params;
    const body = /^\d+$/.test(revision) ? await store.snapshot(Number(revision)) : null;
    if (body === null) return reply(res, {error: 'Unknown revision'}, 404);
    send(res, Buffer.from(body), 'application/json', 200, 'ACE-snapshot.json');
  });

  app.get('/api/files/:id', async (req, res) => {
    const file = await store.file(req.params.id);
    if (!file) return reply(res, {error: 'File not found'}, 404);
    send(res, file.body, file.mime);
  });

  app.get('/api/export/:kind', async (req, res) => {
    const {kind} = req.params;
    const query = new URL(req.originalUrl, 'http://localhost').searchParams;
    const m = (await store.read()).model;
    const scope = query.get('scope');
    const areas = (query.get('areas') || '').split(',');
    if (!(areas.length === 1 && areas[0] === '') && kind !== 'json') {
      for (const group of ['elements', 'relationships']) m[group] = m[group].filter(x => x.scopeIds.some(s => areas.includes(s)));
    }
    if (scope && !m.scopes.some(s => s.id === scope)) fail('Unknown scope');
    if (kind === 'xml') return send(res, model.exportXml(m, scope), 'application/xml', 200, 'zeno-firewalk.xml');
    if (kind === 'json') return send(res, Buffer.from(JSON.stringify(m, null, 2)), 'application/json', 200, 'zeno-firewalk.json');
    if (['elements', 'relationships', 'discovery'].includes(kind)) return send(res, model.exportCsv(m, kind), 'text/csv', 200, `zeno-${kind}.csv`);
    reply(res, {error: 'Unknown export'}, 404);
  });

  app.put('/api/archnizant', localBody, async (req, res) => {
    const b = req.body;
    reply(res, await store.saveReference(need(b, 'data'), need(b, 'revision'), b.rationale));
  });

  app.put('/api/model', localBody, async (req, res) => {
    const b = req.body;
    reply(res, await store.save(need(b, 'model'), need(b, 'revision'), b.summary ?? 'Worksheet updated', b.context ?? null));
  });

  app.post('/api/evidence', localBody, async (req, res) => {
    const b = req.body;
    for (const field of ['name', 'mime', 'base64', 'revision']) need(b, field);
    reply(res, await store.attachEvidence(b), 201);
  });

  app.use('/api', (req, res) => reply(res, {error: 'Not found'}, 404));

  app.get('/', (req, res, next) => (existsSync(STATIC + '/index.html') ? next() : send(res, Buffer.from('Run npm run build first.'), 'text/plain', 503)));
  app.use(express.static(STATIC, {cacheControl: false}));

  app.use((error, req, res, next) => {
    if (res.headersSent) return next(error);
    if (error instanceof ConflictError || ['ER_DUP_ENTRY', 'ER_LOCK_DEADLOCK'].includes(error.code)) {
      return reply(res, {error: error instanceof ConflictError ? error.message : 'The data changed. Reload and retry.'}, 409);
    }
    // TypeError means a request had the wrong shape, as with the original backend.
    if (error instanceof ValidationError || error instanceof TypeError) return reply(res, {error: error.message}, 400);
    if (error.type === 'entity.too.large') return reply(res, {error: 'Request exceeds the local prototype limit.'}, 400);
    if (error.type === 'entity.parse.failed') return reply(res, {error: 'Invalid JSON.'}, 400);
    console.error(error);
    reply(res, {error: 'The server could not complete the request.'}, 500);
  });

  return app;
}
