// Prompt 16: migration planning as prioritised initiatives. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { riskRows, sortRisks } from '../src/utils/riskRegisterView.js';
import { INITIATIVE_FIELDS, backlogRows, buildInitiatives, effortOf, initiativeRecord, initiativeSummary, priorityOf, statusOf } from '../src/utils/roadmapView.js';

const risk = (id, asset_id, rule_id, sev, extra = {}) => ({ id, asset_id, rule_id, component: `c-${id}`, state: 'Open', observed: 1, automated_severity: sev, effective_severity: sev, payload: { title: rule_id, migration_direction: `Fix ${rule_id}` }, ...extra });
const risks = [
  risk('zz-r1', 'zz-a1', 'QTM-SHOR-KEX', 'High'),
  risk('zz-r2', 'zz-a2', 'QTM-SHOR-KEX', 'High', { state: 'In Progress', treatment: { owner: 'zz-team' } }),
  risk('zz-r3', 'zz-a1', 'CLS-PROTO-DEPRECATED', 'High'),
  risk('zz-r4', 'zz-a3', 'CERT-EXPIRED', 'Medium', { state: 'Resolved', observed: 0 }),
  risk('zz-r5', 'zz-a1', 'QTM-SHOR-SIG', 'Medium'),
];
const assets = [
  { id: 'zz-a1', context: { application_name: 'ZZ Payments' } },
  { id: 'zz-a2', context: { application_name: 'ZZ Payments' } },
  { id: 'zz-a3', context: {} },
];
const build = () => buildInitiatives(backlogRows(sortRisks(riskRows(risks))), assets);

test('16: findings grouped by objective, technology and system; highest priority first', () => {
  const list = build();
  assert.deepEqual(list.map((i) => `${i.priority}|${i.wave}|${i.technology}|${i.system}|${i.finding_count}`), [
    'P1|wave1|Protocol version|ZZ Payments|1',
    'P2|wave2|Key exchange|ZZ Payments|2',
    'P2|wave1|Certificate validity and trust|Not recorded|1',
    'P3|wave3|Signature algorithm|ZZ Payments|1',
  ]);
  assert.equal(list.reduce((n, i) => n + i.finding_count, 0), risks.length, 'every finding in exactly one initiative');
});

test('16: owner, dependencies, effort and status come from the findings', () => {
  const by = Object.fromEntries(build().map((i) => [i.technology, i]));
  const kex = by['Key exchange'];
  assert.equal(kex.owner, 'zz-team');
  assert.equal(kex.status, 'in_progress');
  assert.deepEqual(kex.depends_on, [by['Protocol version'].id], 'hybrid key exchange waits for the protocol upgrade');
  assert.match(kex.dependency_text, /Needs 1 other initiative first/);
  assert.equal(kex.effort, 'S');
  assert.deepEqual(kex.activities, [{ step: 'Fix QTM-SHOR-KEX', rules: ['QTM-SHOR-KEX'], assets: 2, findings: 2 }]);
  assert.equal(by['Certificate validity and trust'].status, 'verified');
  assert.equal(by['Protocol version'].owner, '', 'no owner is not invented');
  assert.equal(by['Protocol version'].dependency_text, 'None recorded.');
  const sum = initiativeSummary(build());
  assert.deepEqual([sum.total, sum.p1, sum.p2, sum.p3, sum.in_progress, sum.verified, sum.unowned, sum.systems], [4, 1, 2, 1, 1, 1, 3, 2]);
  assert.deepEqual(Object.keys(initiativeRecord(kex)), INITIATIVE_FIELDS.map((f) => f.key));
});

test('16: priority, effort and status rules', () => {
  assert.equal(priorityOf('wave3', 'Critical').priority, 'P1');
  assert.equal(priorityOf('wave1', 'High').priority, 'P1');
  assert.equal(priorityOf('wave2', 'Low').priority, 'P2');
  assert.equal(priorityOf('wave1', 'Low').priority, 'P3');
  assert.equal(effortOf(2, 1).effort, 'S');
  assert.equal(effortOf(3, 1).effort, 'M');
  assert.equal(effortOf(11, 1).effort, 'L');
  assert.equal(effortOf(2, 4).effort, 'L');
  assert.match(effortOf(1, 1).basis, /not a time estimate/);
  assert.equal(statusOf([{ state_key: 'open' }]), 'not_started');
  assert.equal(statusOf([{ state_key: 'resolved', seen: true }]), 'done');
  assert.equal(statusOf([{ state_key: 'resolved', seen: false }, { state_key: 'open' }]), 'in_progress');
});

test('16: page leads with initiatives; waves and findings are a drill-down; App passes the assets', () => {
  const src = readFileSync(new URL('../src/pages/MigrationRoadmapPage.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.ok(src.indexOf('id="mrx-in-title">Migration initiatives') < src.indexOf('<details className="mrx-drill"'), 'initiatives before the drill-down');
  const d0 = src.indexOf('<details className="mrx-drill"');
  const drill = src.slice(d0, src.indexOf('</details>', d0));
  assert.doesNotMatch(drill, /mrx-tl/, 'waves are shown as the timeline (prompt 17), not in the drill-down');
  assert.match(drill, /Findings backlog/);
  for (const l of ['Priority', 'Initiative', 'Affected systems', 'Owner', 'Dependencies', 'Effort', 'Status']) assert.match(src, new RegExp(`label: '${l}'`));
  for (const h of ['Activities', 'Dependencies', 'Associated findings']) assert.ok(src.includes(`>${h}`), h);
  assert.match(src, /Show these findings in the backlog/);
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(app, /<MigrationRoadmapPage\n[\s\S]*?assets=\{assets\}\n\s+\/>/);
});
