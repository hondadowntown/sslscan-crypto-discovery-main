// Firewalk, observation, synthesis, SID reuse and DEFINE rules.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import * as model from '../../server/model.js';
import {ValidationError} from '../../server/util.js';
import {freshStore, clone, snapshot} from './helpers.mjs';

const rejects = (promise, message) => assert.rejects(promise, ValidationError, message);

/** A workspace with one active Firewalk, saved as revision 2. */
async function firewalk(t, {observation = false} = {}) {
  const store = await freshStore(t);
  const m = (await store.read()).model;
  const area = m.scopes[0].id;
  m.scopes[0].workspace = 'W';
  m.workspaces = [{id: 'W', name: 'SpectroPay'}];
  m.entries = [{id: 'FW1', area, links: [area], owner: 'A', name: 'Capture', kind: 'Journal', status: 'Active'}];
  const ctx = {session: 'FW1', actor: 'A', area, ...(observation && {observation: true})};
  await store.save(m, 1, 'Open');
  return {store, m, area, ctx};
}

test('saves are attributed until the Firewalk closes', async t => {
  const store = await freshStore(t);
  const m = (await store.read()).model;
  m.entries = [{id: 'FW1', name: 'Workshop', kind: 'Journal', status: 'Active'}];
  await store.save(m, 1, 'Open');
  m.elements[0].owner = 'Changed';
  await store.save(m, 2, 'Edit');
  m.entries[0].status = 'Complete';
  await store.save(m, 3, 'Close');
  const rows = await store.journal();
  assert.deepEqual(rows.map(r => r.session), ['FW1', 'FW1', 'FW1', '']);
  assert.notEqual(rows[1].changes[0].before.owner, rows[1].changes[0].after.owner);
});

test('overlapping Firewalks and predecessor cycles are rejected', async t => {
  const store = await freshStore(t);
  const m = (await store.read()).model;
  const overlap = clone(m);
  overlap.entries = [{id: 'FW1', name: 'One', kind: 'Journal', status: 'Active'}, {id: 'FW2', name: 'Two', kind: 'Journal', status: 'Active'}];
  await rejects(store.save(overlap, 1, 'Invalid'));
  const cycle = clone(m);
  cycle.evidence[0].previous = cycle.evidence[0].id;
  await rejects(store.save(cycle, 1, 'Invalid'));
  assert.equal((await store.read()).revision, 1);
});

test('edits need the right Firewalk, consultant and Focus Area', async t => {
  const {store, m, ctx} = await firewalk(t);
  const unattributed = clone(m);
  unattributed.elements[0].name = 'new name';
  await rejects(store.save(unattributed, 2, 'Unattributed'));
  await rejects(store.save(m, 2, 'Wrong area', {...ctx, area: 'elsewhere'}));
  m.entries.push({...m.entries[0], id: 'FW2', owner: 'B'});
  await store.save(m, 2, 'Second actor');
  m.elements[0].owner = 'C';
  await rejects(store.save(m, 3, 'Wrong actor', {...ctx, actor: 'B'}));
  await store.save(m, 3, 'Edit', ctx);
  assert.equal((await store.journal())[0].session, 'FW1');
});

test('completed Firewalks are closed; editing moves to the selected one', async t => {
  const {store, m, ctx} = await firewalk(t);
  m.entries.push({...m.entries[0], id: 'FW2'});
  m.entries[0].status = 'Completed';
  await store.save(m, 2, 'Complete & Start Next');
  m.elements[0].owner = 'B';
  await rejects(store.save(m, 3, 'Closed', ctx));
  await store.save(m, 3, 'Edit', {...ctx, session: 'FW2'});
  assert.equal((await store.journal())[0].session, 'FW2');
});

test('sub-domains, retirement and recovery', async t => {
  const {store, m, area, ctx} = await firewalk(t);
  m.subdomains = [{id: 'SD1', name: 'Mobile access', workspaceId: 'W', domain: 'Applications'}];
  await rejects(store.save(m, 2, 'Create sub-domain', {...ctx, session: ''}));
  await store.save(m, 2, 'Create sub-domain', ctx);
  const e = m.elements[0];
  e.scopeContext = {[area]: {subdomainId: 'SD1', firewalkIds: ['FW1']}};
  await store.save(m, 3, 'Group', ctx);
  const original = clone(e);
  const flows = m.relationships.filter(r => r.source === e.id || r.target === e.id);
  m.elements = m.elements.filter(x => x !== e);
  m.relationships = m.relationships.filter(r => !flows.includes(r));
  m.retired = [original, ...flows].map(r => ({id: 'RET-' + r.id, record: r, state: 'Retired', reason: 'Outside scope', actor: 'A', area, walkId: 'FW1'}));
  await store.save(m, 4, 'Remove SID', ctx);
  m.elements.push(original);
  Object.assign(m.retired[0], {state: 'Recovered', recoveredIn: 'FW1', recoveredBy: 'A'});
  await store.save(m, 5, 'Recover SID', ctx);
  assert.equal((await store.read()).model.retired[0].state, 'Recovered');
});

test('synthesis publishes a frozen, versioned snapshot', async t => {
  const {store, m, ctx} = await firewalk(t);
  const central = {...ctx, session: ''};
  const run = {id: 'SYN1', kind: 'Synthesis', name: 'Synthesis v0.01', workspaceId: 'W', status: 'In review', sequence: 1, owner: 'A', baseRevision: 2, revision: 2, links: ['W', 'FW1'], contributingWalks: ['FW1'], notes: ''};
  m.entries.push(run);
  await rejects(store.save(m, 2, 'Start synthesis', central), 'active Firewalk blocks synthesis');
  m.entries.pop();
  m.entries[0].status = 'Completed';
  await store.save(m, 2, 'Complete');
  Object.assign(run, {baseRevision: 3, revision: 3});
  m.entries.push(run);
  await store.save(m, 3, 'Start synthesis', central);
  Object.assign(run, {status: 'Complete', endRev: 4, notes: 'Reviewed', reviewItems: ['Identity and classification', 'Relationships and scope', 'Evidence and confidence', 'Observations and decisions']});
  const baseline = {id: 'BASE1', kind: 'Baselines', name: 'Baseline v0.01', workspaceId: 'W', sequence: 1, synthesisId: 'SYN1', status: 'Working', revision: 4, links: ['W', 'SYN1', 'FW1'], contributingWalks: ['FW1'], notes: 'Reviewed', openObservationIds: [], limitationIds: []};
  m.entries.push(baseline);
  await store.save(m, 4, 'Publish baseline', {...central, synthesis: 'SYN1'});
  baseline.notes = 'Rewrite';
  await rejects(store.save(m, 5, 'Rewrite', central));
  assert.deepEqual((await snapshot(store, 4)).elements, m.elements);
  assert.equal((await store.journal())[0].session, 'SYN1');
});

const observation = (area, target) => ({id: 'OBS1', kind: 'Observations', name: 'Unknown certificate algorithm', status: 'Open', links: ['W', area, 'FW1', target], originArea: area, originWorkspace: 'W', originFirewalk: 'FW1', recordedBy: 'A', recordedAt: '2026-12-25T08:00:00Z', firewalkIds: ['FW1'], owner: 'A', reasonOpen: 'Requires technical validation', priority: 'High', confidence: 'Unassessed', notes: ''});

test('observations are followed up without changing architecture', async t => {
  const {store, m, area, ctx} = await firewalk(t, {observation: true});
  const elements = clone(m.elements);
  m.entries.push(observation(area, m.elements[0].id));
  await store.save(m, 2, 'Observation: unknown', ctx);
  m.entries[0].status = 'Completed';
  m.entries.push({...m.entries[0], id: 'FW2', status: 'Active', owner: 'B'});
  await store.save(m, 3, 'Complete and start');
  const obs = m.entries[1];
  Object.assign(obs, {status: 'Confirmed', confidence: 'Verified'});
  obs.firewalkIds.push('FW2');
  obs.links.push('FW2');
  await store.save(m, 4, 'Observation: verified', {...ctx, session: 'FW2', actor: 'B'});
  const result = (await store.read()).model;
  assert.deepEqual(result.elements, elements);
  assert.equal(result.entries[1].originFirewalk, 'FW1');
  assert.deepEqual(result.entries[1].firewalkIds, ['FW1', 'FW2']);
  assert.equal((await store.journal())[0].session, 'FW2');
  assert.equal((await snapshot(store, 3)).entries[1].status, 'Open');
});

test('observation provenance cannot be bypassed or rewritten', async t => {
  const {store, m, area, ctx} = await firewalk(t, {observation: true});
  m.entries.push(observation(area, m.elements[0].id));
  await rejects(store.save(m, 2, 'Invalid', {...ctx, session: ''}));
  await store.save(m, 2, 'Observation: unknown', ctx);
  m.entries[1].originFirewalk = '';
  await rejects(store.save(m, 3, 'Rewrite', ctx));
});

test('legacy observations and central decisions', async t => {
  const {store, m, area, ctx} = await firewalk(t, {observation: true});
  const central = {...ctx, session: ''};
  const legacy = {id: 'OLD', kind: 'Observations', name: 'Legacy verified', status: 'Verified', links: [area], owner: 'A'};
  m.entries.push(legacy);
  m.entries[0].status = 'Completed';
  const obs = observation(area, m.elements[0].id);
  Object.assign(obs, {originFirewalk: '', firewalkIds: []});
  obs.links = obs.links.filter(i => i !== 'FW1');
  m.entries.push(obs);
  await store.save(m, 2, 'Central capture', central);
  assert.deepEqual((await store.read()).model.entries[1], legacy);
  obs.status = 'Decision';
  await rejects(store.save(m, 3, 'No rationale', central));
  obs.notes = 'Treat as discovery requirement, do not assume verified.';
  await store.save(m, 3, 'Decision', central);
  assert.equal((await store.read()).model.entries[2].confidence, 'Unassessed');
});

/** Two Focus Areas with one Firewalk each, then local context captured in the first. */
async function reuse(t) {
  const store = await freshStore(t);
  const m = (await store.read()).model;
  const a = m.scopes[0].id, b = 'FA-AUTH';
  m.workspaces = [{id: 'WS-1', name: 'SpectroPay'}];
  m.scopes[0].workspace = 'WS-1';
  m.scopes.push({id: b, workspace: 'WS-1', name: 'Authentication', status: 'In progress'});
  m.entries = [['FW-A', 'Payment', a, 'A'], ['FW-B', 'Authentication', b, 'B']].map(([id, name, area, owner]) => ({id, name, kind: 'Journal', status: 'Active', area, owner, links: [area, 'EV-DIAGRAM']}));
  await store.save(m, 1, 'Prepare');
  const ctxA = {session: 'FW-A', actor: 'A', area: a};
  const ctxB = {session: 'FW-B', actor: 'B', area: b};
  const captured = (await store.read()).model;
  captured.elements[0].scopeContext = {[a]: {ports: '443', protocol: 'HTTPS', notes: 'Customer-facing', evidenceIds: ['EV-DIAGRAM'], firewalkIds: ['FW-A']}};
  Object.assign(captured.relationships[0], {sourcePort: 'dynamic', destinationPort: '443', scopeContext: {[a]: {notes: 'Payment flow', evidenceIds: ['EV-DIAGRAM'], firewalkIds: ['FW-A']}}});
  await store.save(captured, 2, 'Original capture', ctxA);
  const link = async () => {
    const next = (await store.read()).model;
    for (const e of next.elements.slice(0, 2)) {
      e.scopeIds.push(b);
      (e.scopeContext ??= {})[b] = {ports: '8443', notes: 'Authentication context', evidenceIds: ['EV-DIAGRAM'], firewalkIds: ['FW-B']};
    }
    const r = next.relationships[0];
    r.scopeIds.push(b);
    r.scopeContext[b] = {notes: 'Same payment flow context', evidenceIds: ['EV-DIAGRAM'], firewalkIds: ['FW-B']};
    return next;
  };
  return {store, a, b, ctxB, link};
}

test('SID reuse keeps identity, local context and earlier snapshots', async t => {
  const {store, a, b, ctxB, link} = await reuse(t);
  await store.save(await link(), 3, 'Relationship reused: RF-API', ctxB);
  const saved = (await store.read()).model;
  assert.equal(saved.elements.length, 4);
  assert.equal(saved.relationships.length, 3);
  assert.equal(saved.elements[0].id, 'EL-API');
  assert.equal(saved.elements[0].scopeContext[a].ports, '443');
  assert.equal(saved.elements[0].scopeContext[b].ports, '8443');
  assert.equal(saved.relationships[0].destinationPort, '443');
  assert.ok(!(await snapshot(store, 3)).elements[0].scopeIds.includes(b));
  assert.ok((await snapshot(store, 4)).elements[0].scopeIds.includes(b));
  assert.equal((await store.journal())[0].session, 'FW-B');
  const xml = model.exportXml(saved).toString();
  assert.equal(xml.match(/<element identifier="EL-API"/g).length, 1);
  assert.equal(xml.match(/<relationship identifier="RF-API"/g).length, 1);
  assert.ok(xml.includes('8443') && xml.includes('Destination port: 443'));
  assert.ok(model.exportCsv(saved, 'elements').toString().includes('scopeContext'));
});

test('a different port is a new flow', async t => {
  const {store, a, b, ctxB, link} = await reuse(t);
  await store.save(await link(), 3, 'Reuse', ctxB);
  let m = (await store.read()).model;
  m.relationships.push({...clone(m.relationships[0]), id: 'RF-NEW', destinationPort: '8443', scopeIds: [b], scopeContext: {[b]: {firewalkIds: ['FW-B']}}});
  await store.save(m, 4, 'Distinct connection', ctxB);
  m = (await store.read()).model;
  assert.equal(m.relationships[0].destinationPort, '443');
  assert.equal(m.relationships.at(-1).destinationPort, '8443');
});

test('detaching preserves the other area', async t => {
  const {store, a, b, ctxB, link} = await reuse(t);
  await store.save(await link(), 3, 'Reuse', ctxB);
  const m = (await store.read()).model;
  for (const record of [m.relationships[0], m.elements[0]]) {
    record.scopeIds = record.scopeIds.filter(s => s !== b);
    delete record.scopeContext[b];
  }
  await store.save(m, 4, 'Detach', ctxB);
  assert.equal((await store.read()).model.elements[0].scopeContext[a].ports, '443');
});

test('Focus Area context is validated against its own scope', async t => {
  const {store, a, b, ctxB, link} = await reuse(t);
  const cases = {
    'unlinked scope': m => { m.elements[2].scopeContext = {[b]: {ports: '443'}}; },
    'foreign Firewalk': m => { m.elements[0].scopeContext[b].firewalkIds = ['FW-A']; },
    'foreign edit': m => { m.elements[0].scopeContext[a].ports = '99'; },
    'missing endpoint': m => { m.elements[1].scopeIds = m.elements[1].scopeIds.filter(s => s !== b); delete m.elements[1].scopeContext[b]; },
    'unknown evidence': m => { m.elements[0].scopeContext[b].evidenceIds = ['EV-UNKNOWN']; },
  };
  for (const [name, change] of Object.entries(cases)) {
    const m = await link();
    change(m);
    await rejects(store.save(m, 3, 'Bad edit', ctxB), name);
    assert.equal((await store.read()).revision, 3);
  }
  const m = (await store.read()).model;
  m.evidence[0].lifecycle = 'Deprecated';
  await store.save(m, 3, 'Deprecate');
  await rejects(store.save(await link(), 4, 'Deprecated context', ctxB));
});

test('workspace definitions persist, keep legacy records and reject bad metadata', async t => {
  const store = await freshStore(t);
  let m = (await store.read()).model;
  m.workspaces = [{id: 'WS-1', name: 'SpectroPay', kind: 'Application', owner: '', boundary: '', team: [], members: []}];
  m.scopes[0].workspace = 'WS-1';
  m.entries = [{id: 'ST-1', name: 'Client CISO', kind: 'Stakeholders', status: 'Engaged', links: []}];
  await store.save(m, 1, 'Legacy workspace');
  const legacy = (await store.read()).model;
  m = clone(legacy);
  m.workspaces.push({id: 'WS-2', name: 'PlanPay', kind: 'Application', owner: 'Payments', boundary: 'Production', team: [], members: [], evidenceIds: ['EV-DIAGRAM'], definition: {drivers: ['Business criticality', 'Other'], otherDriver: 'Long-term contract', criticality: 'High', priority: 'Critical', authorization: 'Authorised', authorizerId: 'ST-1', authorizerName: 'Client CISO', authorizationDate: '2026-12-25', analystNotes: 'Provisional judgement'}});
  m.scopes.push({id: 'FA-2', workspace: 'WS-2', name: 'General', purpose: 'Initial walkthrough', owner: '', boundaries: '', status: 'In progress'});

  for (const [key, value] of [['drivers', []], ['otherDriver', ''], ['priority', 'Very high'], ['authorizerId', 'UNKNOWN'], ['authorizerName', ''], ['authorizationDate', ''], ['authorizationDate', '2026-13-01'], ['authorizationDate', '2026-02-30']]) {
    const invalid = clone(m);
    invalid.workspaces[1].definition[key] = value;
    await rejects(store.save(invalid, 2, 'Invalid'), `${key}=${value}`);
  }
  const badEvidence = clone(m);
  badEvidence.workspaces[1].evidenceIds = ['EV-MISSING'];
  await rejects(store.save(badEvidence, 2, 'Invalid evidence'));
  const deprecatedLink = clone(m);
  deprecatedLink.evidence[0].lifecycle = 'Deprecated';
  await rejects(store.save(deprecatedLink, 2, 'Deprecated link'));
  assert.equal((await store.read()).revision, 2);

  await store.save(m, 2, 'Workspace defined: PlanPay');
  const saved = (await store.read()).model;
  assert.deepEqual(saved.workspaces[0], legacy.workspaces[0]);
  assert.deepEqual(saved.elements, legacy.elements);
  assert.deepEqual(saved.workspaces[1], m.workspaces[1]);
  saved.workspaces[1].definition.priority = 'Medium';
  await store.save(saved, 3, 'Workspace definition updated');
  const [latest] = await store.journal();
  assert.equal(latest.changes[0].before.definition.priority, 'Critical');
  assert.equal(latest.changes[0].after.definition.priority, 'Medium');
  assert.equal(latest.session, '');
  saved.evidence[0].lifecycle = 'Deprecated';
  await store.save(saved, 4, 'Deprecate');
  assert.deepEqual((await store.read()).model.workspaces[1].evidenceIds, ['EV-DIAGRAM']);
});
