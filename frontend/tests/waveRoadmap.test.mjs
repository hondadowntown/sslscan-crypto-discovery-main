// Prompt 17: migration waves as a compact, expandable roadmap. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { riskRows, sortRisks } from '../src/utils/riskRegisterView.js';
import { backlogRows, buildInitiatives, waveRoadmap } from '../src/utils/roadmapView.js';

const risk = (id, asset_id, rule_id, sev, extra = {}) => ({ id, asset_id, rule_id, component: `c-${id}`, state: 'Open', observed: 1, automated_severity: sev, effective_severity: sev, payload: { title: rule_id, migration_direction: `Fix ${rule_id}` }, ...extra });
const risks = [
  risk('zz-r1', 'zz-a1', 'QTM-SHOR-KEX', 'Critical'),
  risk('zz-r2', 'zz-a2', 'QTM-SHOR-KEX', 'High', { state: 'In Progress', treatment: { owner: 'zz-team' } }),
  risk('zz-r3', 'zz-a1', 'CLS-PROTO-DEPRECATED', 'High'),
  risk('zz-r4', 'zz-a3', 'CERT-EXPIRED', 'Medium', { state: 'Resolved', observed: 0 }),
  risk('zz-r5', 'zz-a1', 'QTM-SHOR-SIG', 'Medium'),
];
const assets = [{ id: 'zz-a1', context: { application_name: 'ZZ Payments' } }, { id: 'zz-a2', context: { application_name: 'ZZ Payments' } }, { id: 'zz-a3', context: {} }];
const build = () => { const rows = backlogRows(sortRisks(riskRows(risks))); return waveRoadmap(rows, buildInitiatives(rows, assets)); };

test('17: each wave states objective, scope, priority, dependencies, milestones and risk reduction', () => {
  const by = Object.fromEntries(build().map((w) => [w.id, w]));
  assert.deepEqual(Object.keys(by), ['wave1', 'wave2', 'wave3']);
  const w1 = by.wave1; const w2 = by.wave2;
  assert.match(w1.objective, /exposed today/);
  assert.deepEqual([w1.initiatives.length, w1.total, w1.systems.length], [2, 2, 2]);
  assert.equal(w1.priority, 'P1');
  assert.deepEqual(w1.reduction, { open: 1, critical: 0, high: 1, share: 25 }, '1 of the 4 open findings');
  assert.deepEqual(w1.milestones.map((m) => `${m.id}:${m.done}/${m.total}`), ['owners:0/2', 'started:1/2', 'resolved:1/2', 'verified:1/2']);
  assert.equal(w1.dependency_line, 'No earlier wave needed.');
  assert.equal(w2.priority, 'P1', 'a critical key-exchange finding');
  assert.deepEqual(w2.reduction, { open: 2, critical: 1, high: 1, share: 50 });
  assert.equal(w2.upstream.length, 1, 'hybrid key exchange waits for the protocol upgrade in wave 1');
  assert.match(w2.dependency_line, /Needs 1 initiative from an earlier wave/);
  assert.deepEqual(by.wave2.milestones.find((m) => m.id === 'owners'), { id: 'owners', label: 'Owner assigned', done: 1, total: 1, unit: 'initiatives' });
});

test('17: compact by default: one wave open at a time, activities expand on their own; no dates invented', () => {
  const src = readFileSync(new URL('../src/pages/MigrationRoadmapPage.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(src, /<details className="mrx-tl-wave" name="mrx-wave">/, 'exclusive accordion, closed by default');
  assert.match(src, /<details className="mrx-act">/);
  assert.doesNotMatch(src, /<details className="mrx-(tl-wave|act)"[^>]*\bopen\b/, 'nothing opens by itself');
  for (const h of ['Key milestones', 'Dependencies and priority', 'Technical requirements', 'Risk treatment', 'Implementation dependencies']) assert.ok(src.includes(`>${h}<`), h);
  for (const b of ['Scope', 'Risk reduction', 'Dependencies', 'Verified']) assert.ok(src.includes(`<b>${b}</b>`), b);
  assert.match(src, /not dates: no date is recorded for a wave/);
  assert.ok(src.indexOf('id="mrx-tl-title"') < src.indexOf('id="mrx-in-title"'), 'waves before the initiatives table');
});
