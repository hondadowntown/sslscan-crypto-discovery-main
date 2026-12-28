// Prompts 18 and 19: risk-to-migration traceability and execution monitoring. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { riskRows, scenarioDetails, scenarioRows, sortRisks } from '../src/utils/riskRegisterView.js';
import { backlogRows, buildInitiatives } from '../src/utils/roadmapView.js';
import { executionRows, executionSummary, traceInitiatives } from '../src/utils/traceView.js';
import { handOff, takeFocus } from '../src/utils/focusHandoff.js';

const risk = (id, asset_id, rule_id, sev, extra = {}) => ({ id, asset_id, rule_id, component: `c-${id}`, state: 'Open', observed: 1, automated_severity: sev, effective_severity: sev, last_seen: '2026-12-26T08:00:00Z', payload: { title: rule_id }, ...extra });
const risks = [
  risk('zz-r1', 'zz-a1', 'QTM-SHOR-KEX', 'High', { treatment: { owner: 'zz-team', target_date: '2026-12-20', updated_at: '2026-12-21T10:00:00Z', actor: 'zz-ana' }, state: 'In Progress' }),
  risk('zz-r2', 'zz-a2', 'QTM-SHOR-KEX', 'High', { treatment: { target_date: '2027-02-01' } }),
  risk('zz-r3', 'zz-a1', 'CLS-PROTO-DEPRECATED', 'High'),
  risk('zz-r4', 'zz-a3', 'CERT-EXPIRED', 'Medium', { state: 'Resolved', observed: 1, treatment: { owner: 'zz-pki', updated_at: '2026-12-22T10:00:00Z' } }),
  risk('zz-r5', 'zz-a1', 'ZZ-OTHER-RULE', 'Low'),
];
const assets = [{ id: 'zz-a1', context: { application_name: 'ZZ Payments' } }, { id: 'zz-a2', context: { application_name: 'ZZ Payments' } }, { id: 'zz-a3', context: {} }];
const sc = (id, extra) => ({ id, title: id, rating: 'High', likelihood: 3, impact: 4, state: 'Assessed', created_at: '2026-12-27T09:00:00Z', updated_at: '2026-12-27T09:00:00Z', ...extra });
const scenarios = [
  sc('RS-ZZ1', { finding_ids: ['zz-r1', 'zz-r2'] }),
  sc('RS-ZZ2', { finding_ids: ['zz-r4'], state: 'Accepted', rating: 'Medium', likelihood: 2, impact: 3 }),
  sc('RS-ZZ3', { finding_ids: ['zz-r3'], rating: 'Low' }), // rating differs from the matrix (High): flagged
];
const catalogue = new Map([
  ['QTM-SHOR-KEX', { rule_id: 'QTM-SHOR-KEX', rule_version: '2.0.0', title: 'Shor-vulnerable key exchange', authoritative_sources: [{ authority: 'NIST', document: 'IR 8547' }] }],
  ['CLS-PROTO-DEPRECATED', { rule_id: 'CLS-PROTO-DEPRECATED', rule_version: '2.0.0', title: 'Deprecated protocol' }],
]);
const setup = (cat = catalogue, ok = true) => {
  const rows = backlogRows(sortRisks(riskRows(risks)));
  const ins = buildInitiatives(rows, assets);
  const scD = scenarioDetails(scenarioRows(scenarios, rows), assets);
  const trace = traceInitiatives(ins, scD, cat, ok);
  const by = Object.fromEntries(ins.map((i) => [i.technology, { i, t: trace.get(i.id) }]));
  return { ins, trace, by };
};

test('18: every activity is traced to an assessed risk scenario or a catalogued requirement, or shown as not traced', () => {
  const { by } = setup();
  assert.equal(by['Key exchange'].t.basis, 'both');
  assert.deepEqual(by['Key exchange'].t.requirements.map((q) => `${q.rule_id}@${q.version}:${q.sources.join()}`), ['QTM-SHOR-KEX@2.0.0:NIST IR 8547']);
  assert.equal(by['Protocol version'].t.basis, 'both');
  assert.equal(by['Certificate validity and trust'].t.basis, 'untraced', 'an Accepted scenario is not a treatment basis, and the rule is not catalogued');
  assert.equal(by.Other.t.basis, 'untraced');
  assert.equal(setup(null, false).by['Key exchange'].t.basis, 'scenario', 'scenario still traced when the catalogue is missing');
  assert.equal(setup(null, false).by.Other.t.basis, 'unknown', 'not checked is not the same as untraced');
});

test('18: a changed or accepted assessment flags the activity for review; sources are linked, not copied', () => {
  const { by } = setup();
  assert.match(by['Protocol version'].t.review[0].text, /RS-ZZ3 changed: Assessed rating Low differs from the reference matrix \(High\)/);
  assert.match(by['Certificate validity and trust'].t.review[0].text, /RS-ZZ2 accepts the risk as it is: confirm this activity is still needed/);
  assert.equal(by['Key exchange'].t.review.length, 0);
  assert.equal(by['Key exchange'].t.scenarios[0].id, 'RS-ZZ1');
  // Handoff carries only the id of the source record, once.
  const mem = new Map(); const st = { getItem: (k) => mem.get(k) ?? null, setItem: (k, v) => mem.set(k, v), removeItem: (k) => mem.delete(k) };
  handOff('scenario', 'RS-ZZ1', st, 1000);
  assert.equal(takeFocus('finding', st, 1000), null, 'another page does not take it');
  assert.equal(takeFocus('scenario', st, 1500), 'RS-ZZ1');
  assert.equal(takeFocus('scenario', st, 1500), null, 'read once');
  handOff('host', '192.0.2.1', st, 0);
  assert.equal(takeFocus('host', st, 61_000), null, 'expires after a minute');
});

test('19: execution rows put overdue, blocked and changed activities first, with owner, completion and validation', () => {
  const { ins, trace } = setup();
  const rows = executionRows(ins, trace, new Date('2026-12-28T12:00:00Z'));
  const by = Object.fromEntries(rows.map((x) => [x.technology, x]));
  const kex = by['Key exchange'];
  assert.equal(kex.due, '2026-12-20');
  assert.equal(kex.overdue, 1);
  assert.equal(kex.flags.blocked, true, 'waits for the protocol upgrade');
  assert.match(kex.blockers[0].text, /Waits for Protocol version/);
  assert.equal(kex.owner, 'zz-team');
  assert.deepEqual(kex.history.map((h) => `${h.id}:${h.by}`), ['zz-r1:zz-ana']);
  assert.equal(by['Certificate validity and trust'].flags.validation, true, 'resolved but still seen');
  assert.equal(by['Certificate validity and trust'].completion, 100);
  assert.deepEqual(by['Protocol version'].reasons.map((r) => r.id), ['review', 'unowned']);
  assert.equal(rows[0].technology, 'Key exchange', 'overdue first');
  const sum = executionSummary(rows);
  assert.deepEqual([sum.total, sum.attention, sum.overdue, sum.blocked, sum.review, sum.untraced, sum.unowned, sum.validation, sum.overdueFindings], [4, 4, 1, 1, 2, 2, 2, 1, 1]);
});

test('18/19: wiring: GET-only sources, focus read by the target pages, execution register first, details in the drawer', () => {
  const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const hook = read('../src/components/useTraceSources.js');
  assert.match(hook, /apiFetch\('\/api\/risk\/scenarios'\)/);
  assert.match(hook, /apiFetch\('\/api\/enterprise\/rules'\)/);
  assert.doesNotMatch(hook, /method:/, 'reads only');
  assert.match(read('../src/pages/RiskRegisterPage.jsx'), /takeFocus\('scenario'\), finding: takeFocus\('finding'\)/);
  assert.match(read('../src/pages/CompatibilityPage.jsx'), /takeFocus\('criterion'\)/);
  assert.match(read('../src/pages/AnalyticsPage.jsx'), /takeFocus\('host'\)/);
  const road = read('../src/pages/MigrationRoadmapPage.jsx');
  for (const t of ["openIn('register', 'scenario'", "openIn('compatibility', 'criterion'", "openIn('analytics', 'host'", "openIn('register', 'finding'"]) assert.ok(road.includes(t), t);
  assert.match(road, />Traceability</);
  const act = read('../src/pages/ActionsMilestonesPage.jsx');
  assert.ok(act.indexOf('id="amx-x-title">Execution register') < act.indexOf('<details className="mrx-drill amx-drill"'), 'register before the finding-level actions');
  for (const h of ['Implementation history', 'Technical records', 'Supporting documentation']) assert.ok(act.includes(`>${h}`), h);
  const app = read('../src/App.jsx');
  assert.match(app, /setUi=\{setActionsUi\}\n\s+assets=\{assets\}/);
});
