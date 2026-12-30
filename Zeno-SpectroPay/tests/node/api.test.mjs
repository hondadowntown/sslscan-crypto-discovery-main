import {test} from 'node:test';
import assert from 'node:assert/strict';
import {request} from 'node:http';
import {readFileSync} from 'node:fs';
import {createApp} from '../../server/app.js';
import {freshStore} from './helpers.mjs';

process.env.ZENO_QUIET = '1';
const png = readFileSync(new URL('../../frontend/public/spectropay-architecture.png', import.meta.url));

async function serve(t) {
  const store = await freshStore(t);
  const server = createApp(store).listen(0, '127.0.0.1');
  await new Promise(resolve => server.once('listening', resolve));
  t.after(() => { server.closeAllConnections(); server.close(); });
  const {port} = server.address();
  // node:http rather than fetch, so that the Host header can be forged.
  const call = (method, path, body, headers = {}) => new Promise((resolve, reject) => {
    const data = body === undefined ? null : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body));
    const req = request({host: '127.0.0.1', port, method, path, headers: {...(data && {'Content-Type': 'application/json', 'Content-Length': data.length}), ...headers}}, res => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const raw = Buffer.concat(chunks);
        resolve({status: res.statusCode, raw, headers: res.headers, json: () => JSON.parse(raw.toString())});
      });
    });
    req.on('error', reject);
    req.end(data);
  });
  const read = async () => (await call('GET', '/api/model')).json();
  const upload = (name, data, revision) => call('POST', '/api/evidence', {name, mime: 'image/png', base64: data.toString('base64'), revision});
  return {call, read, upload, port};
}

test('config, model and exports', async t => {
  const {call} = await serve(t);
  for (const path of ['/api/config', '/api/model', '/api/journal', '/api/history', '/api/archnizant', '/api/export/json', '/api/export/xml', '/api/export/elements', '/api/export/relationships', '/api/export/discovery']) {
    const r = await call('GET', path);
    assert.equal(r.status, 200, path);
    assert.ok(r.raw.length, path);
  }
  assert.equal((await call('GET', '/api/nothing')).status, 404);
  assert.equal((await call('GET', '/api/snapshot/99')).status, 404);
  assert.equal((await call('GET', '/api/files/missing')).status, 404);
  assert.equal((await call('GET', '/api/export/xml?scope=missing')).status, 400);
});

test('update, conflict and malformed requests', async t => {
  const {call, read} = await serve(t);
  const env = await read();
  env.model.elements[0].name = 'Revised API';
  env.summary = 'Test change';
  const r = await call('PUT', '/api/model', env);
  assert.equal(r.status, 200);
  assert.equal(r.json().revision, 2);
  assert.equal((await call('PUT', '/api/model', env)).status, 409);
  assert.equal((await call('PUT', '/api/model', '{not json')).status, 400);
  assert.equal((await call('PUT', '/api/model', {revision: 2})).status, 400);
  assert.equal((await call('PUT', '/api/model', {model: env.model, revision: '2'})).status, 400);
});

test('foreign origins and hosts are refused', async t => {
  const {call, read} = await serve(t);
  const env = await read();
  assert.equal((await call('PUT', '/api/model', env, {Origin: 'https://untrusted.example'})).status, 403);
  assert.equal((await call('GET', '/api/model', undefined, {Host: 'untrusted.example'})).status, 403);
  assert.equal((await read()).revision, 1);
});

test('uploads are stored with the model, and fakes rejected', async t => {
  const {call, upload} = await serve(t);
  assert.equal((await upload('fake.png', Buffer.from('not an image'), 1)).status, 400);
  const r = await upload('Additional client diagram.png', png, 1);
  assert.equal(r.status, 201);
  const file = await call('GET', r.json().model.evidence.at(-1).url);
  assert.equal(file.status, 200);
  assert.ok(file.raw.equals(png));
  assert.equal((await upload('stale.png', png, 1)).status, 409);
});

test('evidence deprecation is reversible and preserves history', async t => {
  const {call, read, upload} = await serve(t);
  let env = (await upload('Historical diagram.png', png, 1)).json();
  const {id, url} = env.model.evidence.at(-1);
  env.model.elements[0].evidenceIds.push(id);
  env.model.relationships[0].evidenceIds.push(id);
  env.model.entries = [{id: 'FW-HISTORY', name: 'Earlier capture', kind: 'Journal', status: 'Completed', links: [id]}];
  let r = await call('PUT', '/api/model', env);
  assert.equal(r.status, 200);
  env = r.json();
  const before = env.revision;
  env.model.evidence.at(-1).lifecycle = 'Deprecated';
  env.summary = 'Evidence deprecated: Historical diagram';
  r = await call('PUT', '/api/model', env);
  assert.equal(r.status, 200);
  env = r.json();
  assert.equal(env.model.evidence.at(-1).lifecycle, 'Deprecated');
  assert.ok(env.model.elements[0].evidenceIds.includes(id));
  assert.ok(env.model.relationships[0].evidenceIds.includes(id));
  assert.ok(env.model.entries[0].links.includes(id));
  assert.ok((await call('GET', url)).raw.equals(png));
  const old = await call('GET', '/api/snapshot/' + before);
  assert.equal(old.status, 200);
  assert.ok(!('lifecycle' in old.json().evidence.at(-1)));
  assert.equal((await call('GET', '/api/journal')).json()[0].changes[0].after.lifecycle, 'Deprecated');

  env.model.elements[1].evidenceIds.push(id);
  assert.equal((await call('PUT', '/api/model', env)).status, 400);
  env = await read();
  env.model.evidence.pop();
  for (const record of [...env.model.elements, ...env.model.relationships]) record.evidenceIds = record.evidenceIds.filter(i => i !== id);
  assert.equal((await call('PUT', '/api/model', env)).status, 400);
  env = await read();
  env.model.evidence.at(-1).lifecycle = 'Active';
  env.model.elements[1].evidenceIds.push(id);
  r = await call('PUT', '/api/model', env);
  assert.equal(r.status, 200);
  assert.ok(r.json().model.elements[1].evidenceIds.includes(id));
  env = await read();
  env.model.evidence.at(-1).lifecycle = 'Deleted';
  assert.equal((await call('PUT', '/api/model', env)).status, 400);
});

test('reference model saves create revisions', async t => {
  const {call} = await serve(t);
  const {data} = (await call('GET', '/api/archnizant')).json();
  data.types.push({id: 'REL-NEW', name: 'depends on', description: '', active: true});
  const r = await call('PUT', '/api/archnizant', {data, revision: 1, rationale: 'New type'});
  assert.equal(r.status, 200);
  assert.equal(r.json().revision, 2);
  assert.equal(r.json().history.length, 2);
  assert.equal((await call('PUT', '/api/archnizant', {data, revision: 1, rationale: 'Stale'})).status, 409);
  assert.equal((await call('PUT', '/api/archnizant', {data, revision: 2, rationale: ' '})).status, 400);
});

test('guidance lab static assets', async t => {
  const {call} = await serve(t);
  for (const [path, expected] of [['/guidance-lab/', 'Analyst Guidance Lab'], ['/guidance-lab/library.json', 'ZENO Deterministic Guidance Library'], ['/guidance-lab/engine.mjs', 'export function applicability'], ['/guidance-lab/overview.mjs', 'export function processSwimlane'], ['/guidance-lab/lab.css', '.trace-grid']]) {
    const r = await call('GET', path);
    assert.equal(r.status, 200, path);
    assert.ok(r.raw.toString().includes(expected), path);
  }
});

test('a configured public address is accepted, and only that one', async t => {
  const {call, read} = await serve(t);
  const env = await read();
  process.env.ZENO_PUBLIC_URL = 'https://zeno.example.com';
  t.after(() => { delete process.env.ZENO_PUBLIC_URL; });
  const proxied = {Host: 'zeno.example.com', Origin: 'https://zeno.example.com'};
  assert.equal((await call('GET', '/api/model', undefined, proxied)).status, 200);
  assert.equal((await call('PUT', '/api/model', env, {...proxied, Origin: 'https://untrusted.example'})).status, 403);
  assert.equal((await call('GET', '/api/model', undefined, {Host: 'untrusted.example'})).status, 403);
  assert.equal((await call('PUT', '/api/model', env, proxied)).status, 200);
});
