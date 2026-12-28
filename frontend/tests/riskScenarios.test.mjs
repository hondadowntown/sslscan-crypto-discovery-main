// Prompt 11: technical findings and risk scenarios kept apart. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildSync } from 'esbuild';
import {
  SCENARIO_RATINGS, findingKind, riskRows, scenarioBody, scenarioDrawerRecord, scenarioFormError, scenarioRows, scenarioSummary,
  SCENARIO_FIELDS, sortRisks, withScenarios,
} from '../src/utils/riskRegisterView.js';

const risk = (id, asset_id, sev, extra = {}) => ({ id, asset_id, rule_id: 'QTM-KEX-001', component: 'kex', state: 'Open', observed: 1, automated_severity: sev, effective_severity: sev, first_seen: '2026-12-20T08:00:00Z', last_seen: '2026-12-27T08:00:00Z', payload: { title: `Finding ${id}` }, ...extra });
const risks = [risk('zz-r1', 'zz-a1', 'High'), risk('zz-r2', 'zz-a2', 'Critical'), risk('zz-r3', 'zz-a1', 'Info'), risk('zz-r4', 'zz-a3', 'Medium', { state: 'In Progress' })];
const scenarios = [
  { id: 'RS-ZZ1', title: 'Recorded traffic decrypted later', description: 'x', rating: 'High', likelihood: 3, impact: 5, state: 'Assessed', owner: 'zz-owner', created_by: 'zz', created_at: '2026-12-27T09:00:00Z', updated_by: 'zz', updated_at: '2026-12-27T09:00:00Z', finding_ids: ['zz-r1', 'zz-r2', 'zz-gone'] },
  { id: 'RS-ZZ2', title: 'Low one', rating: 'Low', state: 'Draft', created_by: 'zz', created_at: '2026-12-26T09:00:00Z', updated_at: '2026-12-26T09:00:00Z', finding_ids: ['zz-r1'] },
];

test('11: findings keep their ids and state; a finding is linked, not turned into a risk', () => {
  const rows = withScenarios(sortRisks(riskRows(risks)), scenarios);
  assert.deepEqual(rows.map((r) => r.id).sort(), ['zz-r1', 'zz-r2', 'zz-r3', 'zz-r4']);
  const by = Object.fromEntries(rows.map((r) => [r.id, r]));
  assert.equal(by['zz-r1'].scenario_ids, 'RS-ZZ1, RS-ZZ2', 'one finding can contribute to several scenarios');
  assert.equal(by['zz-r3'].scenario_count, 0, 'not every finding is in a scenario');
  assert.equal(by['zz-r3'].kind, 'Observation');
  assert.equal(findingKind(by['zz-r1']), 'Rule violation');
  assert.equal(by['zz-r4'].state, 'In Progress', 'treatment unchanged');
});

test('11: scenarios link several findings, name the affected entities, and keep links to findings no longer listed', () => {
  const rows = withScenarios(sortRisks(riskRows(risks)), scenarios);
  const sc = scenarioRows(scenarios, rows);
  assert.deepEqual(sc.map((x) => x.id), ['RS-ZZ1', 'RS-ZZ2'], 'highest rating first');
  assert.equal(sc[0].finding_count, 3);
  assert.deepEqual(sc[0].findings.map((f) => f.id), ['zz-r1', 'zz-r2']);
  assert.deepEqual(sc[0].missing_ids, ['zz-gone']);
  assert.deepEqual(sc[0].entities, ['zz-a1', 'zz-a2']);
  assert.equal(sc[0].worst_finding, 'Critical', 'shown beside the rating, never replacing it');
  assert.equal(sc[0].rating, 'High', 'the rating is the assessor\'s');
  const sum = scenarioSummary(sc, rows);
  assert.deepEqual([sum.total, sum.high, sum.draft, sum.linked, sum.unlinked, sum.findings], [2, 1, 1, 2, 2, 4]);
  assert.deepEqual(Object.keys(scenarioDrawerRecord(sc[0])), SCENARIO_FIELDS.map((f) => f.key));
});

test('11: the form needs a title, a rating and a finding; the body is what the API checks', () => {
  assert.match(scenarioFormError({ title: '', rating: 'High', finding_ids: ['a'] }), /title/);
  assert.match(scenarioFormError({ title: 't', rating: '', finding_ids: ['a'] }), /rating/);
  assert.match(scenarioFormError({ title: 't', rating: 'High', finding_ids: [] }), /finding/);
  assert.equal(scenarioFormError({ title: 't', rating: 'High', finding_ids: ['a'] }), '');
  assert.deepEqual(scenarioBody({ title: ' t ', rating: 'Low', likelihood: '2', impact: '', owner: ' o ', finding_ids: ['a', 'a', 'b'] }),
    { title: 't', description: '', rating: 'Low', state: 'Draft', likelihood: 2, impact: null, owner: 'o', finding_ids: ['a', 'b'] });
  assert.deepEqual(SCENARIO_RATINGS, ['Critical', 'High', 'Medium', 'Low']);
});

test('11: page renders findings and scenarios apart; exports and treatment unchanged', async () => {
  const dir = new URL('../src/pages/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const out = buildSync({
    stdin: {
      contents: `import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server'; import Page from './RiskRegisterPage.jsx';
        export const render = (p) => renderToStaticMarkup(React.createElement(Page, p));`,
      resolveDir: dir, loader: 'jsx',
    },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    loader: { '.css': 'empty' }, define: { 'import.meta.env': '{}' },
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(`${dir}x.js`)});` },
  });
  const { render } = await import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
  const html = render({ risks, updateTreatment() {} });
  assert.match(html, /role="tablist" aria-label="Register"/);
  assert.match(html, /aria-selected="true"[^>]*>Cryptographic findings<span class="rsc-n">4</);
  assert.match(html, />Risk scenarios<span class="rsc-n">…</, 'scenarios load separately');
  assert.match(html, /Findings summary/);
  assert.match(html, /A finding is not by itself a business risk/);
  assert.match(html, /<span>Search findings<\/span>/);
  assert.match(html, /aria-pressed="true"[^>]*>Grouped/, 'grouped by default (prompt 12); each finding is selectable inside its group');
  assert.doesNotMatch(html, /aria-haspopup="dialog"[^>]*>Create risk scenario</, 'the button shows only after a selection');

  const page = readFileSync(new URL('../src/pages/RiskRegisterPage.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(page, /apiFetch\('\/api\/risk\/scenarios'\)/);
  assert.match(page, /exportFilename="zeno-quantum-risk-register\.csv"/);
  assert.match(page, /\{ key: 'override', label: 'Severity Override' \},\n\s+\{ key: 'kind', label: 'Finding Type' \}, \{ key: 'scenario_ids', label: 'Risk Scenarios' \},/, 'new export columns only appended');
  const dlg = readFileSync(new URL('../src/components/ScenarioDialog.jsx', import.meta.url), 'utf8');
  assert.match(dlg, /apiFetch\(`\/api\/risk\/scenarios\/\$\{encodeURIComponent\(scenario\.id\)\}`, \{ method: 'PATCH'/);
  assert.match(dlg, /apiFetch\('\/api\/risk\/scenarios', \{ method: 'POST'/);
  assert.match(dlg, /if \(busyRef\.current\) return;/, 'one request per save');
  assert.doesNotMatch(dlg, /risk\/treatment/, 'saving a scenario never changes a finding');
});
