// Prompt 21: continuous reassessment and change history. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { changesScenarioDecision, reopensFinding, riskRows, scenarioDetails, scenarioRows, sortRisks, treatmentBody } from '../src/utils/riskRegisterView.js';
import { backlogRows, buildInitiatives } from '../src/utils/roadmapView.js';
import { changeHistory, executionRows, reassessmentQueue, traceInitiatives } from '../src/utils/traceView.js';

const risk = (id, asset_id, rule_id, extra = {}) => ({ id, asset_id, rule_id, component: `c-${id}`, state: 'Open', observed: 1, automated_severity: 'High', effective_severity: 'High', first_seen: '2026-12-01T08:00:00Z', last_seen: '2026-12-19T08:00:00Z', payload: { title: rule_id }, ...extra });
const risks = [
  // validation failed: Resolved, scan after the fix still finds it
  risk('zz-f1', 'zz-a1', 'QTM-SHOR-KEX', { state: 'Resolved', treatment: { owner: 'zz-t', updated_at: '2026-12-20T10:00:00Z' } }),
  // found again after it was Accepted
  risk('zz-g1', 'zz-a2', 'CERT-EXPIRED', { state: 'Accepted', last_seen: '2026-12-25T08:00:00Z', treatment: { updated_at: '2026-12-21T10:00:00Z' } }),
  // Accepted and not seen again since: nothing to review
  risk('zz-g2', 'zz-a2', 'CERT-WEAK', { state: 'Accepted', last_seen: '2026-12-20T08:00:00Z', treatment: { updated_at: '2026-12-21T10:00:00Z' } }),
  // linked to an assessed scenario, newer evidence
  risk('zz-n1', 'zz-a3', 'CLS-PROTO-DEPRECATED', { last_seen: '2026-12-26T08:00:00Z' }),
  // a new finding on the scenario's asset after it was assessed
  risk('zz-n2', 'zz-a3', 'CLS-CIPHER-WEAK', { first_seen: '2026-12-24T08:00:00Z' }),
];
const assets = [{ id: 'zz-a1', host: '192.0.2.1', latest_scan_id: 'zz-s1', last_observed: '2026-12-22T09:00:00Z', context: { application_name: 'ZZ Pay' } }, { id: 'zz-a2', host: '192.0.2.2', context: {} }, { id: 'zz-a3', host: '192.0.2.3', context: {} }];
const sc = (id, extra) => ({ id, title: id, rating: 'High', likelihood: 3, impact: 4, state: 'Assessed', created_at: '2026-12-10T09:00:00Z', updated_at: '2026-12-22T09:00:00Z', ...extra });
const scenarios = [sc('RS-ZZ1', { finding_ids: ['zz-f1'] }), sc('RS-ZZ2', { finding_ids: ['zz-n1'] }), sc('RS-ZZ3', { finding_ids: ['zz-g1'], state: 'Draft' })];

const build = () => {
  const rows = backlogRows(sortRisks(riskRows(risks)));
  const ins = buildInitiatives(rows, assets);
  const scD = scenarioDetails(scenarioRows(scenarios, rows), assets);
  const exec = executionRows(ins, traceInitiatives(ins, scD, new Map(), true), new Date('2026-12-28T12:00:00Z'), assets);
  return { q: reassessmentQueue(exec, rows, scD, assets), exec };
};

test('21: a failed validation flags the finding, its scenario and criterion (DIAGNOSE), its asset (DISCOVER) and its activity (DESIGN)', () => {
  const { q } = build();
  const by = Object.fromEntries(q.map((it) => [it.key, it]));
  assert.equal(by['finding:zz-f1'].module, 'DIAGNOSE');
  assert.match(by['finding:zz-f1'].reasons[0].text, /Scan zz-s1 ran after the fix was recorded and still finds it/);
  assert.match(by['scenario:RS-ZZ1'].reasons.map((r) => r.text).join(' '), /zz-f1 on zz-a1 is still found after the fix/);
  assert.deepEqual(by['criterion:QTM-SHOR-KEX'].link, ['compatibility', 'criterion', 'QTM-SHOR-KEX']);
  assert.equal(by['asset:zz-a1'].module, 'DISCOVER');
  assert.deepEqual(by['asset:zz-a1'].link, ['analytics', 'host', '192.0.2.1']);
  const act = q.find((it) => it.kind === 'activity' && it.reasons.some((r) => r.trigger === 'validation_failed'));
  assert.equal(act.module, 'DESIGN');
  assert.equal(act.link[0], 'roadmap');
  assert.equal(q[0].module, 'DISCOVER', 'grouped by module in workflow order');
});

test('21: an exposure found again after it was accepted, and new evidence on an assessed scenario, are flagged; unchanged records are not', () => {
  const { q } = build();
  const by = Object.fromEntries(q.map((it) => [it.key, it]));
  assert.match(by['finding:zz-g1'].reasons[0].text, /Found again by a scan on 2026-12-25, after it was Accepted on 2026-12-21/);
  assert.equal(by['finding:zz-g1'].reasons[0].trigger, 'reappeared');
  assert.equal(by['scenario:RS-ZZ3'].reasons[0].trigger, 'reappeared', 'a draft scenario is still told its finding came back');
  assert.equal(by['finding:zz-g2'], undefined, 'accepted and not seen since');
  const s2 = by['scenario:RS-ZZ2'].reasons.map((r) => r.text);
  assert.ok(s2.some((t) => /New scan evidence on 1 linked finding since it was Assessed on 2026-12-22/.test(t)));
  assert.ok(s2.some((t) => /New finding zz-n2 \(CLS-CIPHER-WEAK\) on zz-a3 since it was assessed/.test(t)));
  assert.equal(by['asset:zz-a3'].reasons[0].trigger, 'new_evidence');
  assert.equal(by['scenario:RS-ZZ3'].reasons.some((r) => r.trigger === 'new_evidence'), false, 'a draft is not an assessed decision');
  assert.equal(new Set(q.map((it) => it.key)).size, q.length, 'each record once');
});

test('21: change history keeps previous values and reasons; older entries are marked', () => {
  const h = changeHistory([
    { id: 1, created_at: '2026-12-20T10:00:00Z', actor: 'zz-a', action: 'risk_treatment', subject: 'zz-f1', details: '{"state":"Resolved","owner":"zz-t","target_date":""}' },
    { id: 2, created_at: '2026-12-27T10:00:00Z', actor: 'zz-b', action: 'risk_treatment', subject: 'zz-f1', details: JSON.stringify({ state: 'Open', from: { state: 'Resolved', notes: 'Patched.' }, to: { state: 'Open', notes: 'Seen again.' }, reason: 'Scan zz-s2 still finds it.' }) },
    { id: 3, created_at: '2026-12-27T11:00:00Z', actor: 'zz-b', action: 'risk_scenario_updated', subject: 'RS-ZZ1', details: JSON.stringify({ fields: ['rating'], from: { rating: 'High' }, to: { rating: 'Critical' }, reason: 'Fix failed.' }) },
  ]);
  assert.deepEqual(h.map((e) => e.id), [3, 2, 1]);
  assert.deepEqual(h[0].changes, [{ field: 'rating', from: 'High', to: 'Critical' }]);
  assert.equal(h[1].reason, 'Scan zz-s2 still finds it.');
  assert.deepEqual(h[1].changes.map((c) => `${c.field}:${c.from}>${c.to}`), ['state:Resolved>Open', 'notes:Patched.>Seen again.']);
  assert.equal(h[2].recorded_before, true);
  assert.match(h[2].summary, /state Resolved/);
});

test('21: decided records need a reason to change, and the reason is sent', () => {
  assert.equal(reopensFinding({ state: 'Resolved' }, 'Open'), true);
  assert.equal(reopensFinding({ state: 'Resolved' }, 'Resolved'), false);
  assert.equal(reopensFinding({ state: 'Open' }, 'Resolved'), false);
  const s = { state: 'Assessed', rating: 'High', likelihood: 3, impact: 4, finding_ids: ['a'] };
  assert.equal(changesScenarioDecision(s, { ...s, likelihood: '3' }), false, 'same value as text');
  assert.equal(changesScenarioDecision(s, { ...s, rating: 'Low' }), true);
  assert.equal(changesScenarioDecision(s, { ...s, finding_ids: ['a', 'b'] }), true);
  assert.equal(changesScenarioDecision(s, { ...s, title: 'x', owner: 'y' }), false);
  assert.equal(changesScenarioDecision({ ...s, state: 'Draft' }, { ...s, state: 'Draft', rating: 'Low' }), false);
  assert.equal(treatmentBody('r1', 'Open', {}, { reason: ' Seen again. ' }).reason, 'Seen again.');
  assert.equal('reason' in treatmentBody('r1', 'Open', {}, {}), false);
  const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(read('../src/components/TreatmentDialog.jsx'), /Reason for reopening \(required\)/);
  assert.match(read('../src/components/ScenarioDialog.jsx'), /\.\.\.\(editing && reason\.trim\(\) \? \{ reason: reason\.trim\(\) \} : \{\}\)/);
  const hook = read('../src/components/useChangeHistory.js');
  assert.match(hook, /\/api\/audit\?limit=200&subject=/);
  assert.doesNotMatch(hook, /method:/);
  assert.match(read('../src/pages/MigrationRoadmapPage.jsx'), /useState\(\(\) => takeFocus\('initiative'\)\)/);
  const act = read('../src/pages/ActionsMilestonesPage.jsx');
  assert.ok(act.indexOf('id="amx-rq-title">Reassessment') > act.indexOf('id="amx-x-title">Execution register'));
  assert.ok(act.includes('go(...it.link)'));
});
