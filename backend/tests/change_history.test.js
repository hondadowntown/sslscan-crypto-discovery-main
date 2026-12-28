// Continuous reassessment (prompt 21): decided records keep what a change replaces. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { auditSubjects, cleanReason, scenarioChange, treatmentChange } from '../src/services/changeHistory.js';

test('reopening a decided finding needs a reason; the audit keeps the previous values', () => {
  const cur = { state: 'Resolved', treatment_json: JSON.stringify({ owner: 'zz-team', target_date: '2026-12-01', notes: 'Patched.' }) };
  const c = treatmentChange(cur, { state: 'Open', owner: 'zz-team', target_date: '2026-12-01', notes: 'Seen again.' });
  assert.equal(c.reasonRequired, true);
  assert.match(c.reasonText, /Resolved: give a reason to move it to Open/);
  assert.deepEqual(c.from, { state: 'Resolved', notes: 'Patched.' });
  assert.deepEqual(c.to, { state: 'Open', notes: 'Seen again.' });
  assert.equal(treatmentChange(cur, { state: 'Resolved', owner: 'zz-new', target_date: '', notes: '' }).reasonRequired, false, 'an owner change keeps the decision');
  assert.equal(treatmentChange({ state: 'Open', treatment_json: null }, { state: 'Resolved' }).reasonRequired, false, 'resolving is a new decision, not a reopening');
  assert.deepEqual(treatmentChange({ state: 'In Progress', treatment_json: '{bad' }, { state: 'In Progress' }).changed, []);
});

test('changing the assessment of an assessed scenario needs a reason; wording and owner do not', () => {
  const cur = { id: 'RS-ZZ1', title: 'T', description: 'D', rating: 'High', likelihood: 3, impact: 4, state: 'Assessed', owner: null };
  const r = scenarioChange(cur, { rating: 'Medium', likelihood: 3 });
  assert.equal(r.reasonRequired, true);
  assert.deepEqual([r.from, r.to], [{ rating: 'High' }, { rating: 'Medium' }], 'only fields that really change');
  assert.equal(scenarioChange(cur, { title: 'New title', owner: '' }).reasonRequired, false);
  assert.equal(scenarioChange(cur, { finding_ids: ['a', 'b'] }, { before: ['a'], after: ['a', 'b'] }).reasonRequired, true, 'linked findings are part of the assessment');
  assert.equal(scenarioChange(cur, { finding_ids: ['a'] }, { before: ['a'], after: ['a'] }).reasonRequired, false);
  assert.equal(scenarioChange({ ...cur, state: 'Draft' }, { rating: 'Low' }).reasonRequired, false, 'a draft is not decided yet');
});

test('reasons and audit subjects are cleaned and bounded', () => {
  assert.equal(cleanReason('  a\n  b '), 'a b');
  assert.equal(cleanReason('x'.repeat(900)).length, 500);
  assert.deepEqual(auditSubjects(' zz-r1, zz-r1 ,RS-ZZ1,,'), ['zz-r1', 'RS-ZZ1']);
  assert.equal(auditSubjects(Array.from({ length: 300 }, (_, i) => `s${i}`).join(',')).length, 200);
  assert.deepEqual(auditSubjects(undefined), []);
});

test('routes: reason checked before writing, previous values audited, audit filter read-only', () => {
  const api = fs.readFileSync(new URL('../src/routes/api.js', import.meta.url), 'utf8');
  const t = api.slice(api.indexOf("router.post('/risk/treatment'"), api.indexOf("router.get('/risk/scenarios'"));
  assert.ok(t.indexOf('change.reasonRequired && !reason') < t.indexOf('UPDATE risks SET state'), 'checked before the update');
  assert.match(t, /from: change\.from, to: change\.to/);
  const p = api.slice(api.indexOf("router.patch('/risk/scenarios/:id'"));
  assert.ok(p.indexOf('change.reasonRequired && !reason') < p.indexOf('beginTransaction'), 'checked before the transaction');
  assert.match(p, /'risk_scenario_updated', req\.params\.id, \{ fields, from: change\.from, to: change\.to/);
  const a = api.slice(api.indexOf("router.get('/audit'"));
  assert.match(a, /WHERE subject IN \(\?\)/);
  assert.doesNotMatch(a.slice(0, a.indexOf('});')), /INSERT|UPDATE|DELETE/);
});
