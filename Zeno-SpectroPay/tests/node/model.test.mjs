import {test} from 'node:test';
import assert from 'node:assert/strict';
import * as model from '../../server/model.js';
import * as archnizant from '../../server/archnizant.js';
import {freshStore, clone} from './helpers.mjs';

const xml = (m, scope) => model.exportXml(m, scope).toString();
const csv = (m, kind) => model.exportCsv(m, kind).toString();
const count = (text, pattern) => (text.match(pattern) ?? []).length;

function allTypes() {
  const m = model.seed();
  const template = m.elements[0];
  m.elements = model.TYPES.map(kind => ({...clone(template), id: 'TYPE-' + kind, name: kind, archimateType: kind}));
  m.relationships = [];
  m.questions = [];
  return m;
}

test('seed validates and derives discovery points', () => {
  const m = model.seed();
  model.validate(m);
  assert.equal(model.discovery(m).length, 3);
  m.relationships[0].verification = 'Check backend TLS separately';
  assert.equal(model.discovery(m)[0].question, 'Check backend TLS separately');
});

test('invalid models are rejected', () => {
  const cases = {
    'duplicate IDs': m => m.elements.push(clone(m.elements[0])),
    'orphan relationship': m => m.elements.pop(),
    'type rule': m => { m.relationships[0].type = 'Access'; },
    'unshared scope': m => { m.scopes.push({id: 'SC-2', name: 'Second'}); m.relationships[0].scopeIds.push('SC-2'); },
    'resolved without answer': m => { m.questions[0].status = 'Resolved'; },
    'empty scope list': m => { m.elements[0].scopeIds = []; },
    'unknown domain side': m => { m.elements[0].domainSide = 'Unknown'; },
  };
  for (const [name, change] of Object.entries(cases)) {
    const m = model.seed();
    change(m);
    assert.throws(() => model.validate(m), {name: 'Error'}, name);
  }
});

test('shared identity without copy', () => {
  const m = model.seed();
  m.scopes.push({id: 'SC-IDENTITY', name: 'Customer identity'});
  m.elements[0].scopeIds.push('SC-IDENTITY');
  model.validate(m);
  assert.equal(m.elements.filter(e => e.id === 'EL-API').length, 1);
});

test('XML references, layout and scope filtering', () => {
  const m = model.seed();
  m.layouts = {all: {'EL-API': {x: 432, y: 123}}};
  const out = xml(m);
  assert.equal(count(out, /<view /g), 3);
  assert.match(out, /identifier="VIEW-all-EL-API"[^>]*x="432"/);
  const ids = new Set([...out.matchAll(/<element identifier="([^"]+)"/g)].map(x => x[1]));
  for (const [, source, target] of out.matchAll(/<relationship identifier="[^"]+" source="([^"]+)" target="([^"]+)"/g)) {
    assert.ok(ids.has(source) && ids.has(target));
  }
  m.scopes.push({id: 'SC-SECOND', name: 'Second scope'});
  m.elements[0].scopeIds.push('SC-SECOND');
  const scoped = xml(m, 'SC-SECOND');
  assert.equal(count(scoped, /<element identifier=/g), 1);
  assert.equal(count(scoped, /<relationship identifier=/g), 0);
});

test('CSV formula escape', () => {
  const m = model.seed();
  m.elements[0].name = '=HYPERLINK("x")';
  assert.ok(csv(m, 'elements').includes("'=HYPERLINK"));
});

test('all 60 types validate, export and lay out', () => {
  const m = allTypes();
  model.validate(m);
  assert.equal(new Set(model.TYPES).size, 60);
  const out = xml(m);
  assert.deepEqual(new Set([...out.matchAll(/<element identifier="[^"]+" xsi:type="([^"]+)"/g)].map(x => x[1])), new Set(model.TYPES));
  assert.equal(Object.keys(model.positions(m.elements)).length, 60);
  for (const kind of ['CommunicationNetwork', 'Path', 'Device', 'SystemSoftware', 'Facility', 'Equipment', 'DistributionNetwork', 'Material']) {
    assert.ok(out.includes(`identifier="VIEW-technology-TYPE-${kind}"`), kind);
  }
});

test('relationship catalogue only references known types', () => {
  assert.equal(Object.keys(model.RULES).length, 11);
  for (const pairs of Object.values(model.RULES)) for (const pair of pairs ?? []) for (const type of pair) assert.ok(model.TYPES.includes(type));
});

test('domain representation is fixed by the domain', () => {
  assert.deepEqual(model.LOGICAL_DOMAINS, new Set(['Business value', 'Financial value', 'Social impact', 'Services', 'Information']));
  assert.deepEqual(model.DOMAIN_PARENTS, {'Financial value': 'Business value', 'Social impact': 'Business value'});
  for (const domain of model.DOMAINS) assert.equal(model.domainSide({domain, domainSide: 'Logical'}), model.LOGICAL_DOMAINS.has(domain) ? 'Logical' : 'Physical');
});

test('changes persist and stale or invalid writes leave the model unchanged', async t => {
  const store = await freshStore(t);
  const initial = await store.read();
  const m = clone(initial.model);
  m.elements[0].name = 'Renamed API';
  assert.equal((await store.save(m, 1, 'Rename')).revision, 2);
  assert.equal((await store.read()).model.elements[0].name, 'Renamed API');
  await assert.rejects(store.save(m, 1, 'Stale edit'), /another tab/);
  const invalid = clone(m);
  invalid.relationships[0].target = 'missing';
  await assert.rejects(store.save(invalid, 2, 'Invalid'));
  assert.equal((await store.read()).revision, 2);
});

test('reference model structure and validation', () => {
  const seed = archnizant.seed();
  archnizant.validate(seed);
  const expected = {enterprise: [15, 39], external: [17, 16], service: [15, 33], 'value-stream': [16, 39]};
  for (const p of seed.perspectives) assert.deepEqual([p.nodes.length, seed.relationships.filter(r => r.perspectives.includes(p.id)).length], expected[p.id]);
  assert.equal(seed.relationships.length, 57);
  assert.equal(seed.types.length, 28);
  const missing = clone(seed);
  missing.relationships[0].target = 'MISSING';
  assert.throws(() => archnizant.validate(missing));
  const cycle = clone(seed);
  cycle.perspectives[0].nodes[0].parent = 'AEF-LOC-0015';
  assert.throws(() => archnizant.validate(cycle));
});
