// Prompt 15: compact risk scenario view, reassessment and a detail drawer. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildSync } from 'esbuild';
import {
  MATRIX_BANDS, SCENARIO_FIELDS, TREATMENT_BY_STATE, matrixRating, reassessmentReasons, riskRows, scenarioDetails, scenarioDrawerRecord, scenarioRows, sortRisks, threatOf, withScenarios,
} from '../src/utils/riskRegisterView.js';

const risk = (id, asset_id, rule_id, extra = {}) => ({ id, asset_id, rule_id, component: `c-${id}`, state: 'Open', observed: 1, automated_severity: 'High', effective_severity: 'High', first_seen: '2026-12-20T08:00:00Z', last_seen: '2026-12-26T08:00:00Z', payload: { title: rule_id }, ...extra });
const risks = [
  risk('zz-r1', 'zz-a1', 'QTM-SHOR-KEX'),
  risk('zz-r2', 'zz-a2', 'QTM-SHOR-KEX', { last_seen: '2026-12-28T08:00:00Z' }),
  risk('zz-r3', 'zz-a1', 'CLS-PROTO-DEPRECATED', { observed: 0 }),
  risk('zz-r4', 'zz-a3', 'CERT-EXPIRED'),
];
const assets = [
  { id: 'zz-a1', context: { application_name: 'ZZ Payments', asset_type: 'Web' } },
  { id: 'zz-a2', context: { application_name: 'ZZ Payments' } },
  { id: 'zz-a3', context: {} },
];
const sc = (id, extra) => ({ id, title: id, rating: 'High', likelihood: 3, impact: 4, state: 'Assessed', created_by: 'zz', created_at: '2026-12-27T09:00:00Z', updated_by: 'zz', updated_at: '2026-12-27T09:00:00Z', ...extra });
const scenarios = [
  sc('RS-ZZ1', { finding_ids: ['zz-r1', 'zz-r2', 'zz-r3'] }), // several findings, new evidence on r2, r3 not seen
  sc('RS-ZZ2', { finding_ids: ['zz-r4'], rating: 'Medium', likelihood: 2, impact: 3, state: 'Accepted' }), // matrix 6 = Medium, nothing changed
  sc('RS-ZZ3', { finding_ids: ['zz-r4', 'zz-gone'], rating: 'Critical', likelihood: null, impact: null, state: 'Draft' }),
];
const build = () => {
  const rows = withScenarios(sortRisks(riskRows(risks)), scenarios);
  return Object.fromEntries(scenarioDetails(scenarioRows(scenarios, rows), assets).map((x) => [x.id, x]));
};

test('15: reference matrix uses the server heat-map bands; missing inputs give no rating', () => {
  assert.deepEqual(MATRIX_BANDS.map((b) => b[0]), [20, 12, 6, 1]);
  assert.deepEqual(matrixRating(4, 5), { score: 20, rating: 'Critical' });
  assert.deepEqual(matrixRating(3, 4), { score: 12, rating: 'High' });
  assert.deepEqual(matrixRating('2', '3'), { score: 6, rating: 'Medium' });
  assert.deepEqual(matrixRating(1, 5), { score: 5, rating: 'Low' });
  for (const [l, i] of [['', 3], [null, null], [6, 1], [0, 2]]) assert.equal(matrixRating(l, i), null);
});

test('15: compact row shows service, asset, threat, findings, likelihood x impact, rating and treatment', () => {
  const s = build();
  const a = s['RS-ZZ1'];
  assert.equal(a.service_text, 'ZZ Payments');
  assert.deepEqual(a.entities, ['zz-a1', 'zz-a2']);
  assert.equal(a.finding_count, 3, 'several findings in one scenario');
  assert.deepEqual(a.threats.map((t) => `${t.label}:${t.count}`), ['Harvest now, decrypt later:2', 'Protocol downgrade attack:1']);
  assert.equal(a.matrix_score, 12);
  assert.equal(a.rating_matches, true);
  assert.equal(a.treatment, 'Not decided');
  assert.equal(s['RS-ZZ2'].treatment, 'Accept');
  assert.equal(s['RS-ZZ2'].service_text, 'Not recorded', 'no application on the asset is not guessed');
  assert.equal(threatOf({ channel: 'Classical', rule_id: 'CERT-EXPIRED' }).label, 'Impersonation (man-in-the-middle)');
  assert.equal(threatOf({ channel: '', rule_id: 'ZZ-OTHER' }).label, 'Not classified');
  for (const k of Object.keys(TREATMENT_BY_STATE)) assert.ok(TREATMENT_BY_STATE[k].decision);
  assert.deepEqual(Object.keys(scenarioDrawerRecord(a)), SCENARIO_FIELDS.map((f) => f.key));
});

test('15: reassessment is due when findings, evidence or inputs change, and not otherwise', () => {
  const s = build();
  const r1 = s['RS-ZZ1'].reassess_reasons.join(' ');
  assert.match(r1, /1 linked finding was resolved or not seen/);
  assert.match(r1, /New scan evidence on 1 linked finding since the last change/);
  assert.equal(s['RS-ZZ2'].reassess, false);
  const r3 = s['RS-ZZ3'].reassess_reasons.join(' ');
  assert.match(r3, /Not yet assessed/);
  assert.match(r3, /Likelihood or impact not set/);
  assert.match(r3, /1 linked finding is no longer in the register/);
  const differs = reassessmentReasons({ ...s['RS-ZZ2'], rating: 'Critical' });
  assert.deepEqual(differs, ['Assessed rating Critical differs from the reference matrix (Medium).']);
});

test('15: page wiring: compact columns, drawer sections, reassess through the existing PATCH, catalogue read only', async () => {
  const page = readFileSync(new URL('../src/pages/RiskRegisterPage.jsx', import.meta.url), 'utf8');
  for (const l of ['Business service / asset', 'Threat', 'Likelihood × impact', 'Treatment']) assert.match(page, new RegExp(`label: '${l}'`));
  for (const h of ['Reassessment', 'Calculation inputs', 'Assessment methodology', 'Threats and references', 'Supporting findings and evidence']) assert.ok(page.includes(`>${h}`), h);
  assert.match(page, /openDialog\(sc, \[\], null, sc\.id, sc\.reassess_reasons\)/);
  assert.match(page, /apiFetch\('\/api\/enterprise\/rules'\)/);
  assert.doesNotMatch(page, /method: '(POST|PATCH|PUT|DELETE)'/, 'the page itself writes nothing');

  const dir = new URL('../src/components/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const out = buildSync({
    stdin: { contents: `import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server'; import D from './ScenarioDialog.jsx';
      export const render = (p) => renderToStaticMarkup(React.createElement(D, p));`, resolveDir: dir, loader: 'jsx' },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    loader: { '.css': 'empty' }, define: { 'import.meta.env': '{}' },
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(`${dir}x.js`)});` },
  });
  const { render } = await import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
  const s = build()['RS-ZZ1'];
  const html = render({ scenario: s, findings: [], reassess: s.reassess_reasons, onCancel() {}, onSaved() {} });
  assert.match(html, /Reassess risk scenario RS-ZZ1/);
  assert.match(html, /Why reassess/);
  assert.match(html, /Reference matrix: likelihood 3 × impact 4 = 12, High\./);
  const edit = render({ scenario: s, findings: [], onCancel() {}, onSaved() {} });
  assert.match(edit, /Edit risk scenario RS-ZZ1/);
  assert.doesNotMatch(edit, /Why reassess/);
});
