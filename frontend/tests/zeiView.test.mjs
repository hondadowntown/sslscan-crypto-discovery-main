// Executive Intelligence page: helpers, wiring, and a server render of the page body on a ZEI
// response computed by the backend model from synthetic evidence (documentation addresses, zz names).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import { buildSync } from 'esbuild';
import {
  attentionList, blockerText, formatCoverage, formatFraction, formatScore, formatValue, scorePct, toneOf,
  METRIC_COLUMNS, METRIC_FIELDS, limitsOf, readinessLabel, heatColor, gaugeBands, gaugeValue, instrumentTone, attentionNote,
} from '../src/utils/zeiView.js';
import { rowsToCsv } from '../src/utils/tableExport.js';
import { computeAnalyticsFromDataset } from '../../backend/src/services/evidenceProcessor.js';
import { computeZei } from '../../backend/src/services/zeiModel.js';

const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
const NOW = '2026-12-26T09:00:00Z';

// Synthetic evidence: the repository's regression scan (names already hashed) on documentation addresses.
const raw = JSON.parse(read('../../worker/tests/fixtures/regression/scan-b1b80b4200b6-raw.json'));
const hosts = (raw.result || JSON.parse(raw.result_json)).discovered_hosts;
const asset = (d, i, app) => ({
  id: `zz-asset-${i}`, host: `203.0.113.${10 + i}`, port: (d.tls_ports || [])[0] || (d.open_ports || [])[0] || 0,
  first_observed: '2026-12-20T09:00:00Z', last_observed: '2026-12-20T09:14:40Z', latest_scan_id: 'zz-scan-1',
  context_json: JSON.stringify({ application_name: app, environment: 'Production' }),
  latest_json: JSON.stringify({ scan_id: 'zz-scan-1', discovered_open_ports: d.open_ports || [], tls_ports: d.tls_ports || [], protocols: d.protocols || [], ciphers: d.ciphers || [], groups: d.groups || [], hybrid_groups: d.hybrid_groups || [], certificates: d.certificates || [], findings: [] }),
});
const analytics = computeAnalyticsFromDataset({
  applications: [{ id: 'zz-a', name: 'zz-payments', criticality: 'Critical', confidentiality_lifetime: '12 years' }],
  assets: hosts.map((d, i) => asset(d, i, 'zz-payments')),
}, { reportDateIso: NOW });
const risks = Array.from({ length: 4 }, (_, i) => ({ state: i === 0 ? 'Resolved' : 'Open', observed: i === 0 ? 0 : 1, effective_severity: i === 1 ? 'Critical' : 'High', last_seen: '2026-12-20T09:14:40Z', treatment: i === 2 ? { owner: 'zz-owner' } : null }));
const zei = computeZei({ analytics, risks, evaluations: [], now: NOW });
const empty = computeZei({ analytics: computeAnalyticsFromDataset({}, { reportDateIso: NOW }), risks: [], evaluations: [], now: NOW });

test('formatting: percent for ratios, whole numbers for counts, a dash for no value', () => {
  assert.equal(formatValue({ unit: 'percent', value: 0.5 }), '50.0%');
  assert.equal(formatValue({ unit: 'count', value: 7 }), '7');
  assert.equal(formatValue({ unit: 'percent', value: null }), '—');
  assert.equal(formatFraction({ numerator: 2, denominator: 4 }), '2 of 4');
  assert.equal(formatFraction({ numerator: 3, denominator: null }), '3');
  assert.equal(formatFraction({ numerator: null }), '—');
  assert.equal(formatCoverage({ coverage: 0.75, assessed: 3, eligible: 4 }), '75% (3 of 4)');
  assert.equal(formatScore(null), '—');
  assert.equal(formatScore(94.444), '94.4');
  assert.equal(scorePct(null), null);
  assert.equal(scorePct(140), 100);
});

test('tones: gates are shown as withheld, never as a priority', () => {
  for (const s of ['Missing input', 'Insufficient coverage', 'Stale evidence', 'Not scorable', 'Withheld', undefined]) assert.equal(toneOf(s), 'gap');
  assert.equal(toneOf('High priority'), 'high');
  assert.equal(toneOf('Low priority'), 'low');
  assert.equal(blockerText({ evidenceGate: 'Insufficient coverage', coverage: 0.4, minCoverage: 0.8 }), 'Insufficient coverage: 40% of eligible items assessed, 80% needed.');
  assert.equal(blockerText({ evidenceGate: 'Stale evidence', evidenceAge: 56, maxAge: 30 }), 'Stale evidence: last evidence 56 days old, limit 30 days.');
  assert.equal(blockerText({ availability: 'not_available', reason: 'zz reason' }), 'zz reason');
  assert.equal(blockerText({ evidenceGate: 'Ready' }), '');
});

test('attention list: evidence gaps first, then High before Medium, lowest score first; weight 0 and Low left out', () => {
  const ms = [
    { id: 'A', weight: 0.5, status: 'Medium priority', observedScore: 70 },
    { id: 'B', weight: 0.5, status: 'High priority', observedScore: 50 },
    { id: 'C', weight: 0.5, status: 'High priority', observedScore: 20 },
    { id: 'D', weight: 0.5, status: 'Missing input', observedScore: null, evidenceGate: 'Missing input', reason: 'zz' },
    { id: 'E', weight: 0.5, status: 'Low priority', observedScore: 95 },
    { id: 'F', weight: 0, status: 'High priority', observedScore: 1 },
  ];
  assert.deepEqual(attentionList(ms).map((m) => m.id), ['D', 'C', 'B', 'A']);
  assert.equal(attentionList(ms, 2).length, 2);
  // On the computed response every item is a real metric and has a reason.
  for (const m of attentionList(zei.metrics)) assert.ok(m.why.length > 0 && zei.metrics.some((x) => x.id === m.id));
});

test('instruments: bands from the API thresholds, reversed where lower is better; withheld shows nothing', () => {
  const t = limitsOf({ X: { green: 85, amber: 60 } }, 'X');
  assert.deepEqual(t, { a: 60, g: 85 });
  assert.equal(limitsOf({ X: { green: 50, amber: 60 } }, 'X'), null, 'invalid order');
  assert.equal(limitsOf({}, 'X'), null);
  assert.equal(readinessLabel(59.9, t), 'Low readiness');
  assert.equal(readinessLabel(60, t), 'Medium readiness');
  assert.equal(readinessLabel(85, t), 'High readiness');
  assert.equal(readinessLabel(null, t), 'Score withheld');
  assert.deepEqual(gaugeBands(t, 'higher').map(([a, b]) => [a, b]), [[0, 60], [60, 85], [85, 100]]);
  assert.deepEqual(gaugeBands(t, 'lower').map(([a, b]) => [a, b]), [[0, 15], [15, 40], [40, 100]]);
  assert.match(gaugeBands(t, 'lower')[0][2], /green/);
  assert.match(gaugeBands(t, 'higher')[0][2], /red/);
  assert.equal(heatColor(null, t), 'var(--zei-g-dim)');
  assert.match(heatColor(10, t), /^color-mix\(in srgb, var\(--zei-g-red\)/);
  assert.match(heatColor(70, t), /^color-mix\(in srgb, var\(--zei-g-amber\)/);
  assert.match(heatColor(95, t), /^color-mix\(in srgb, var\(--zei-g-green\)/);
  assert.equal(gaugeValue({ evidenceGate: 'Ready', unit: 'percent', value: 0.473 }), 47.3);
  assert.equal(gaugeValue({ evidenceGate: 'Insufficient coverage', unit: 'percent', value: 0 }), null);
  assert.equal(gaugeValue({ evidenceGate: 'Ready', unit: 'count', value: 3 }), null);
  assert.equal(instrumentTone('High priority'), 'red');
  assert.equal(instrumentTone('Withheld'), 'neutral');
  const p = [{ id: 'P', decisionFocus: 'zz focus' }];
  assert.equal(attentionNote({ evidenceGate: 'Ready', perspectiveId: 'P' }, p), 'zz focus');
  assert.match(attentionNote({ evidenceGate: 'Missing input', reason: 'zz gap', perspectiveId: 'P' }, p), /zz gap/);
});

test('CSV: one row per metric, every column, values formatted as on screen', () => {
  const csv = rowsToCsv(METRIC_COLUMNS, zei.metrics.map((m) => ({ ...m, fraction: formatFraction(m) })));
  const lines = csv.split('\n');
  assert.equal(lines.length, 1 + 24);
  assert.equal(lines[0].split(',').length, METRIC_COLUMNS.length);
  const vis = zei.metrics.find((m) => m.id === 'VIS-001');
  assert.ok(lines.some((l) => l.startsWith('"VIS-001",') && l.includes(formatValue(vis))));
  // Every drawer field exists on the API metric (no field the API never sends).
  for (const f of METRIC_FIELDS) assert.ok(f.key in zei.metrics[0], f.key);
});

test('wiring: Overview tab, sidebar, guide and route alias; GET only; bands come from the API', () => {
  const app = read('../src/App.jsx');
  assert.match(app, /\{ id: 'ov_executive_intelligence', label: 'Executive Intelligence' \}/);
  assert.match(app, /tab === 'ov_executive_intelligence' && <ExecutiveIntelligencePage \/>/);
  assert.match(app, /executive_intelligence: \['ov_executive_intelligence', 'ov-intel'\]/);
  assert.match(read('../src/components/Sidebar.jsx'), /key: 'ov-intel', tab: 'ov_executive_intelligence'/);
  // The old dashboards stay.
  assert.match(app, /tab === 'overview' && \(\s*<ExecutiveDashboardNewView/);
  assert.match(app, /tab === 'ov_quantum_readiness' && \(/);
  const page = read('../src/pages/ExecutiveIntelligencePage.jsx');
  assert.match(page, /apiFetch\(ZEI_PATH\)/);
  assert.match(page, /ZEI_PATH = '\/api\/enterprise\/executive-intelligence'/);
  assert.ok(!/method\s*:/.test(page), 'no write request');
  const code = page.replace(/\/\/.*$/gm, '') + read('../src/utils/zeiView.js').replace(/\/\/.*$/gm, '');
  // The dial's SVG geometry uses 60 (its centre); thresholds would appear as comparisons or band text.
  assert.ok(!/(>=?|<=?)\s*(85|60)\b|\b(85|60)\s*(or more|to under)/.test(code), 'no threshold copied into the page');
  assert.ok(!/Math\.random|fixture|synthetic/i.test(code), 'no invented data');
});

// Server render of the page body, bundled by esbuild (CSS ignored).
async function loadDashboard() {
  const out = buildSync({
    stdin: {
      contents: `import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server';
        import { ZeiDashboard } from '../pages/ExecutiveIntelligencePage.jsx';
        export const render = (state) => renderToStaticMarkup(React.createElement(ZeiDashboard, { state, onRefresh() {} }));`,
      resolveDir: new URL('../src/components/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'),
      loader: 'jsx',
    },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic',
    loader: { '.css': 'empty', '.js': 'jsx' }, define: { 'import.meta.env': '{}' },
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(new URL('../package.json', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1'))});` },
    logLevel: 'silent',
  });
  return import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
}
createRequire(import.meta.url);

test('render: scores, withheld states, all perspectives and metrics as the API sent them', async () => {
  const { render } = await loadDashboard();
  const html = render({ data: zei, loading: false, error: '' });
  for (const p of zei.perspectives) {
    assert.ok(html.includes(`id="zei-p-${p.id}"`), p.id);
    assert.ok(html.includes(`Show ${p.name} metrics`), p.name);
  }
  // The overall score is shown only when the API scored it.
  if (zei.overall.score === null) {
    assert.match(html, /Overall score: not scored/);
    assert.ok(html.includes(zei.overall.note));
  } else assert.ok(html.includes(formatScore(zei.overall.score)));
  const scored = zei.perspectives.find((p) => p.score !== null);
  if (scored) assert.ok(html.includes(formatScore(scored.score)));
  for (const b of zei.perspectives.flatMap((p) => p.blockers)) assert.ok(html.includes(`${b.id} ${b.gate}`), b.id);
  // One scorecard row and one meter per perspective; one gauge per attention item, a needle only
  // where the metric is a Ready percentage.
  assert.equal((html.match(/class="zei-sc-row /g) || []).length, 8);
  assert.equal((html.match(/class="zei-meter /g) || []).length, 8);
  const att = attentionList(zei.metrics, 10);
  assert.equal((html.match(/class="zei-half"/g) || []).length, att.length);
  assert.equal((html.match(/class="zei-needle"/g) || []).length, att.filter((m) => gaugeValue(m) !== null).length);
  assert.equal((html.match(/class="zei-full-tick /g) || []).length, 100);
  assert.ok(html.includes(`>${zei.overall.readyMetrics} / ${zei.overall.scoredMetrics}</strong>`), 'scoring eligibility');
  // Bands read from the response.
  assert.ok(html.includes(`Low priority: ${zei.thresholds.OVERALL.green} or more`));
  assert.ok(html.includes(`High priority: under ${zei.thresholds.OVERALL.amber}`));
  assert.ok(html.includes(`>${zei.availability.notAvailable}</dd>`));
});

test('render: no evidence at all still renders, with every perspective withheld; errors are shown', async () => {
  const { render } = await loadDashboard();
  const html = render({ data: empty, loading: false, error: '' });
  assert.equal(empty.overall.score, null);
  assert.match(html, /Overall score: not scored/);
  assert.equal((html.match(/class="zei-sc-status">Withheld</g) || []).length, 8);
  assert.equal((html.match(/class="zei-needle"/g) || []).length, 0, 'no needle without evidence');
  assert.equal((html.match(/zei-full-tick is-lit/g) || []).length, 0, 'no lit tick without a score');
  assert.match(html, />n\.a\.<\/text>/);
  assert.match(render({ data: null, loading: false, error: 'zz down' }), /could not be loaded: zz down/);
  assert.match(render({ data: null, loading: true, error: '' }), /Loading executive intelligence/);
  assert.match(render({ data: empty, loading: false, error: 'zz down' }), /Refresh failed: zz down\. Showing the last result\./);
});
