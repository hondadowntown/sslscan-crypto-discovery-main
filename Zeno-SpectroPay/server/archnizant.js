// Reference methodology is stored separately from engagement models and snapshots.
import {readFileSync} from 'node:fs';
import {fail, get, need, list, str, isString, ConflictError, now} from './util.js';

const SEED = new URL('../shared/archnizant-baselines.json', import.meta.url);
export const seed = () => JSON.parse(readFileSync(SEED, 'utf8'));

export async function setup(c) {
  await c.execute('INSERT IGNORE INTO sp_archnizant_versions (revision, date, rationale, body) VALUES (1,?,?,?)', [now(), 'Initial source PDF extraction', JSON.stringify(seed())]);
}

export async function read(c) {
  const [[row]] = await c.execute('SELECT revision, body FROM sp_archnizant_versions ORDER BY revision DESC LIMIT 1');
  const [history] = await c.execute('SELECT revision, date, rationale FROM sp_archnizant_versions ORDER BY revision DESC');
  return {revision: row.revision, data: JSON.parse(row.body), history};
}

export function validate(data) {
  const indexed = rows => {
    const out = new Map();
    for (const r of list(rows)) {
      const id = get(r, 'id');
      if (!isString(id) || !id.trim() || out.has(id)) fail('Missing or duplicate stable ID.');
      out.set(id, r);
    }
    return out;
  };
  const perspectives = indexed(need(data, 'perspectives'));
  const types = indexed(need(data, 'types'));
  const relationships = indexed(need(data, 'relationships'));
  const required = ['enterprise', 'external', 'service', 'value-stream'];
  if (perspectives.size !== required.length || !required.every(k => perspectives.has(k))) fail('Retain the four baseline perspectives.');

  const maps = new Map();
  for (const p of perspectives.values()) {
    const nodes = indexed(need(p, 'nodes'));
    maps.set(p.id, nodes);
    for (const n of nodes.values()) {
      if (!str(need(n, 'name')).trim()) fail('Name every domain.');
      let parent = get(n, 'parent', '');
      const seen = new Set([n.id]);
      while (parent) {
        if (seen.has(parent) || !nodes.has(parent)) fail('Invalid or circular domain hierarchy.');
        seen.add(parent);
        parent = get(nodes.get(parent), 'parent', '');
      }
    }
  }
  const names = new Set();
  for (const t of types.values()) {
    const n = str(need(t, 'name')).trim().toLowerCase();
    if (!n || names.has(n)) fail('Relationship types must have distinct names.');
    names.add(n);
    if (typeof get(t, 'active') !== 'boolean') fail('Invalid type status.');
  }
  const seen = new Set();
  for (const r of relationships.values()) {
    const selected = get(r, 'perspectives');
    if (!types.has(need(r, 'type')) || typeof get(r, 'active') !== 'boolean' || !Array.isArray(selected) || !selected.length || new Set(selected).size !== selected.length) fail('Choose a valid relationship type and perspective(s).');
    for (const p of selected) {
      if (!maps.has(p) || !maps.get(p).has(need(r, 'source')) || !maps.get(p).has(need(r, 'target'))) fail('Both endpoints must belong to every selected perspective.');
      const key = JSON.stringify([p, r.source, r.type, r.target]);
      if (seen.has(key)) fail('Duplicate domain relationship.');
      seen.add(key);
    }
  }
}

/** Must run inside a transaction: the latest revision row is locked until commit. */
export async function save(c, data, revision, rationale) {
  validate(data);
  if (!isString(rationale) || !rationale.trim()) fail('Record a reason for changing the meta-model.');
  const [[current]] = await c.execute('SELECT revision FROM sp_archnizant_versions ORDER BY revision DESC LIMIT 1 FOR UPDATE');
  if (current.revision !== revision) throw new ConflictError('Reference model changed. Reload and retry.');
  await c.execute('INSERT INTO sp_archnizant_versions (revision, date, rationale, body) VALUES (?,?,?,?)', [revision + 1, now(), rationale.trim(), JSON.stringify(data)]);
  return read(c);
}
