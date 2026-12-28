// Prompt 20: implementation completion is separate from validation. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { riskRows, scenarioDetails, scenarioRows, sortRisks } from '../src/utils/riskRegisterView.js';
import { backlogRows, buildInitiatives } from '../src/utils/roadmapView.js';
import { LIFECYCLE_ORDER, executionRows, executionSummary, findingValidation, lifecycleOf, traceInitiatives } from '../src/utils/traceView.js';

const FIX = '2026-12-20T10:00:00Z';
const risk = (id, asset_id, extra = {}) => ({ id, asset_id, rule_id: 'QTM-SHOR-KEX', component: `c-${id}`, state: 'Open', observed: 1, automated_severity: 'High', effective_severity: 'High', last_seen: '2026-12-19T08:00:00Z', payload: { title: 'Key exchange' }, ...extra });
const done = (extra = {}) => ({ state: 'Resolved', treatment: { owner: 'zz-team', updated_at: FIX }, ...extra });
const asset = (id, app, scanned) => ({ id, latest_scan_id: scanned ? `zz-scan-${id}` : null, last_observed: scanned || null, context: { application_name: app } });
const row = (r) => riskRows([r])[0];

test('20: one finding is validated only by scan evidence, never by the treatment record alone', () => {
  const before = asset('zz-a', 'ZZ', '2026-12-19T09:00:00Z');
  const after = asset('zz-a', 'ZZ', '2026-12-21T09:00:00Z');
  assert.equal(findingValidation(row(risk('zz-1', 'zz-a')), after).key, 'not_ready');
  assert.equal(findingValidation(row(risk('zz-1', 'zz-a', done())), before).key, 'pending', 'scan older than the fix');
  assert.equal(findingValidation(row(risk('zz-1', 'zz-a', done({ observed: null }))), after).key, 'pending', 'no recorded result');
  const failed = findingValidation(row(risk('zz-1', 'zz-a', done())), after);
  assert.equal(failed.key, 'failed');
  assert.match(failed.text, /zz-scan-zz-a ran after the fix was recorded and still finds it/);
  const ok = findingValidation(row(risk('zz-1', 'zz-a', done({ observed: 0 }))), after);
  assert.deepEqual([ok.key, ok.scan_id, ok.scanned_at], ['validated', 'zz-scan-zz-a', '2026-12-21T09:00:00Z']);
});

test('20: six states, from Planned to Closed', () => {
  const f = (k) => ({ state_key: k });
  const v = (k) => ({ key: k });
  assert.deepEqual(LIFECYCLE_ORDER, ['planned', 'in_progress', 'implemented', 'awaiting_validation', 'validated', 'closed']);
  assert.equal(lifecycleOf([f('open')], [v('not_ready')], []), 'planned');
  assert.equal(lifecycleOf([f('progress'), f('open')], [v('not_ready'), v('not_ready')], []), 'in_progress');
  assert.equal(lifecycleOf([f('resolved'), f('open')], [v('validated'), v('not_ready')], []), 'in_progress', 'one validated finding does not skip implementation');
  assert.equal(lifecycleOf([f('resolved'), f('resolved')], [v('pending'), v('pending')], []), 'implemented');
  assert.equal(lifecycleOf([f('resolved'), f('resolved')], [v('validated'), v('pending')], []), 'awaiting_validation');
  assert.equal(lifecycleOf([f('resolved')], [v('failed')], []), 'awaiting_validation');
  assert.equal(lifecycleOf([f('resolved')], [v('validated')], []), 'validated', 'no scenario: it cannot be closed');
  assert.equal(lifecycleOf([f('resolved')], [v('validated')], [{ state: 'Treated' }]), 'validated');
  assert.equal(lifecycleOf([f('resolved')], [v('validated')], [{ state: 'Closed' }]), 'closed');
});

test('20: execution rows link each piece of evidence to its finding, criterion and risk scenario', () => {
  const risks = [
    risk('zz-v1', 'zz-a1', done({ observed: 0 })),
    risk('zz-v2', 'zz-a2', done({ observed: 0 })),
    risk('zz-f1', 'zz-a3', done()),
    risk('zz-p1', 'zz-a4', done()),
  ];
  const assets = [asset('zz-a1', 'ZZ Pay', '2026-12-21T09:00:00Z'), asset('zz-a2', 'ZZ Pay', '2026-12-21T09:00:00Z'), asset('zz-a3', 'ZZ Mail', '2026-12-21T09:00:00Z'), asset('zz-a4', 'ZZ Web', null)];
  const scenarios = [
    { id: 'RS-ZZ1', title: 'ZZ1', rating: 'High', likelihood: 3, impact: 4, state: 'Closed', finding_ids: ['zz-v1', 'zz-v2'], created_at: '2026-12-27T09:00:00Z', updated_at: '2026-12-27T09:00:00Z' },
    { id: 'RS-ZZ2', title: 'ZZ2', rating: 'High', likelihood: 3, impact: 4, state: 'Assessed', finding_ids: ['zz-f1'], created_at: '2026-12-27T09:00:00Z', updated_at: '2026-12-27T09:00:00Z' },
  ];
  const rows = backlogRows(sortRisks(riskRows(risks)));
  const ins = buildInitiatives(rows, assets);
  const trace = traceInitiatives(ins, scenarioDetails(scenarioRows(scenarios, rows), assets), new Map(), true);
  const x = executionRows(ins, trace, new Date('2026-12-28T12:00:00Z'), assets);
  const by = Object.fromEntries(x.map((r) => [r.system, r]));
  assert.equal(by['ZZ Pay'].lifecycle, 'closed');
  assert.equal(by['ZZ Pay'].flags.review, false, 'a Closed scenario does not ask to review a validated activity');
  assert.equal(by['ZZ Pay'].flags.unowned, false);
  assert.equal(by['ZZ Mail'].lifecycle, 'awaiting_validation');
  assert.equal(by['ZZ Mail'].flags.failed, true);
  assert.equal(by['ZZ Web'].lifecycle, 'implemented');
  assert.equal(by['ZZ Web'].completion, 100, 'fully implemented');
  assert.equal(by['ZZ Web'].validation_pct, 0, 'but not validated');
  const ev = by['ZZ Pay'].evidence[0];
  assert.equal(ev.key, 'validated');
  assert.equal(ev.criterion, 'Key exchange');
  assert.equal(ev.rule_id, 'QTM-SHOR-KEX');
  assert.deepEqual(ev.scenarios.map((s) => `${s.id}:${s.state}`), ['RS-ZZ1:Closed']);
  assert.ok(['zz-v1', 'zz-v2'].includes(ev.finding_id));
  assert.equal(x[0].system, 'ZZ Mail', 'a failed validation needs attention first');
  const sum = executionSummary(x);
  assert.deepEqual(sum.lifecycle, { planned: 0, in_progress: 0, implemented: 1, awaiting_validation: 1, validated: 0, closed: 1 });
  assert.deepEqual([sum.validation, sum.failed, sum.verified], [2, 1, 1]);
});

test('20: wiring: the page passes the assets, shows the states and the evidence links, and changes nothing', () => {
  const act = readFileSync(new URL('../src/pages/ActionsMilestonesPage.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(act, /executionRows\(initiatives, trace, new Date\(\), assets\)/);
  assert.ok(act.includes('id="amx-val">Validation</h3>'));
  for (const t of ["go('register', 'finding', v.finding_id)", "go('compatibility', 'criterion', v.rule_id)", "go('register', 'scenario', sc.id)"]) assert.ok(act.includes(t), t);
  assert.ok(act.includes('Marking actions Resolved never makes an activity Validated'));
});
