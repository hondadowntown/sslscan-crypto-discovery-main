// Risk scenarios vs technical findings (prompt 11). Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { MAX_FINDINGS, SCENARIO_RATINGS, cleanIds, linkDiff, shapeScenarios, unknownIds, validateScenario } from '../src/services/riskScenarios.js';

test('a new scenario needs a title, a rating from the list and at least one finding', () => {
  assert.match(validateScenario({ rating: 'High', finding_ids: ['zz-r1'] }).error, /title/);
  assert.match(validateScenario({ title: 'x', finding_ids: ['zz-r1'] }).error, /Rating/);
  assert.match(validateScenario({ title: 'x', rating: 'Severe', finding_ids: ['zz-r1'] }).error, /Rating/);
  assert.match(validateScenario({ title: 'x', rating: 'High', finding_ids: [] }).error, /at least one finding/);
  assert.match(validateScenario({ title: 'x', rating: 'High', finding_ids: ['a'], likelihood: 6 }).error, /Likelihood/);
  assert.match(validateScenario({ title: 'x', rating: 'High', finding_ids: ['a'], impact: 2.5 }).error, /Impact/);
  assert.match(validateScenario({ title: 'x', rating: 'High', finding_ids: ['a'], state: 'Done' }).error, /State/);
  const many = Array.from({ length: MAX_FINDINGS + 1 }, (_, i) => `zz-${i}`);
  assert.match(validateScenario({ title: 'x', rating: 'High', finding_ids: many }).error, /at most/);
  const ok = validateScenario({ title: '  Harvest-now  decrypt-later on  web tier ', rating: 'High', finding_ids: ['zz-r1', ' zz-r2 ', 'zz-r1', '', 7], likelihood: '4', impact: '' });
  assert.deepEqual(ok.value, { title: 'Harvest-now decrypt-later on web tier', description: '', rating: 'High', state: 'Draft', likelihood: 4, impact: null, owner: '', finding_ids: ['zz-r1', 'zz-r2'] });
  assert.deepEqual(SCENARIO_RATINGS, ['Critical', 'High', 'Medium', 'Low']);
});

test('an edit may change only some fields, but never empties the findings', () => {
  assert.deepEqual(validateScenario({ state: 'Assessed' }, { partial: true }).value, { state: 'Assessed' });
  assert.match(validateScenario({ finding_ids: [] }, { partial: true }).error, /at least one finding/);
  assert.match(validateScenario({ title: ' ' }, { partial: true }).error, /title/);
});

test('links: unknown ids are named, the diff says what was added and removed', () => {
  assert.deepEqual(cleanIds(['a', 'a', ' b ', null]), ['a', 'b']);
  assert.deepEqual(unknownIds(['a', 'b', 'c'], ['a', 'c']), ['b']);
  assert.deepEqual(linkDiff(['a', 'b'], ['b', 'c']), { added: ['c'], removed: ['a'] });
  const out = shapeScenarios(
    [{ id: 'RS-1', title: 't', description: null, rating: 'Low', likelihood: null, impact: 3, state: 'Draft', owner: null, created_by: 'zz', created_at: 'x', updated_by: null, updated_at: 'y' }, { id: 'RS-2', title: 'u', rating: 'High', state: 'Draft' }],
    [{ scenario_id: 'RS-1', risk_id: 'r2' }, { scenario_id: 'RS-1', risk_id: 'r1' }],
  );
  assert.deepEqual(out[0].finding_ids, ['r1', 'r2'], 'several findings contribute to one scenario');
  assert.deepEqual(out[1].finding_ids, []);
  assert.equal(out[0].owner, '');
});

test('routes: read needs a login; writes need write:assessments, are audited, and never touch the findings', () => {
  const api = fs.readFileSync(new URL('../src/routes/api.js', import.meta.url), 'utf8');
  assert.match(api, /router\.get\('\/risk\/scenarios', requireAdminAuth, /);
  assert.match(api, /router\.post\('\/risk\/scenarios', requireAdminAuth, requirePermission\('write:assessments'\), /);
  assert.match(api, /router\.patch\('\/risk\/scenarios\/:id', requireAdminAuth, requirePermission\('write:assessments'\), /);
  const block = api.slice(api.indexOf("router.get('/risk/scenarios'"), api.indexOf("router.get('/analytics/overview'"));
  assert.match(block, /recordAudit\(actor, 'risk_scenario_created'/);
  assert.match(block, /recordAudit\(actor, 'risk_scenario_updated'/);
  assert.doesNotMatch(block, /UPDATE risks|DELETE FROM risks|INSERT INTO risks/, 'findings keep their records, ids and treatment');
  // The existing register, treatment and report routes are unchanged in shape.
  assert.match(api, /router\.get\('\/risk\/register', async/);
  assert.match(api, /router\.post\('\/risk\/treatment', requireAdminAuth, requirePermission\('write:assessments'\)/);
  const db = fs.readFileSync(new URL('../src/db.js', import.meta.url), 'utf8');
  assert.match(db, /CREATE TABLE IF NOT EXISTS risk_scenarios \(/);
  assert.match(db, /CREATE TABLE IF NOT EXISTS risk_scenario_findings \([\s\S]*?PRIMARY KEY \(scenario_id, risk_id\)/);
});
