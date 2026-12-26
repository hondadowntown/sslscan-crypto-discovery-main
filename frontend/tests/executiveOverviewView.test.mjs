import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { overviewModel, priorityOf, share, ringDash, openAreaScores, AREA_SCORES_ID } from '../src/utils/executiveOverviewView.js';
import { DIMENSION_NAMES } from '../src/utils/readinessView.js';
import { computeAnalyticsFromDataset } from '../../backend/src/services/evidenceProcessor.js';

const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
// The repository's regression scan (names already hashed); applications and risks are synthetic.
const raw = JSON.parse(read('../../worker/tests/fixtures/regression/scan-b1b80b4200b6-raw.json'));
const result = raw.result || JSON.parse(raw.result_json);
const hosts = result.discovered_hosts;
const asset = (d, i, app) => ({
  id: `zz-asset-${i}`, host: `203.0.113.${10 + i}`, port: (d.tls_ports || [])[0] || (d.open_ports || [])[0] || 0,
  first_observed: '2026-12-20T09:00:00Z', last_observed: '2026-12-20T09:14:40Z', latest_scan_id: 'zz-scan-1',
  context_json: JSON.stringify({ application_name: app, environment: 'Production' }),
  latest_json: JSON.stringify({ scan_id: 'zz-scan-1', discovered_open_ports: d.open_ports || [], tls_ports: d.tls_ports || [], protocols: d.protocols || [], ciphers: d.ciphers || [], groups: d.groups || [], hybrid_groups: d.hybrid_groups || [], certificates: d.certificates || [], findings: [] }),
});
const opts = { reportDateIso: '2026-12-26T09:00:00Z' };
const withApps = computeAnalyticsFromDataset({
  applications: [{ id: 'zz-a', name: 'zz-payments', criticality: 'Critical', confidentiality_lifetime: '12 years' }, { id: 'zz-b', name: 'zz-portal', criticality: 'High', confidentiality_lifetime: '3 years' }],
  assets: hosts.map((d, i) => asset(d, i, i % 2 ? 'zz-portal' : 'zz-payments')),
  risks: Array.from({ length: 8 }, (_, i) => ({ id: `zz-r${i}`, title: 'zz', severity: 'High', state: i < 2 ? 'Mitigated' : 'Open', observed: 1, treatment_json: i < 2 ? '{}' : null })),
}, opts);
const noLifetime = computeAnalyticsFromDataset({ assets: hosts.map((d, i) => asset(d, i, 'zz-app')) }, opts);
const empty = computeAnalyticsFromDataset({}, opts);

test('backend: the overall score is the plain average of the scored areas (so the page must not say "weighted")', () => {
  const eng = read('../../backend/src/services/evidenceProcessor.js');
  assert.match(eng, /Math\.round\(scoredDims\.reduce\(\(acc, d\) => acc \+ d\.score, 0\) \/ scoredDims\.length\)/);
  const comp = read('../src/components/ExecutiveOverview.jsx') + read('../src/utils/executiveOverviewView.js');
  assert.ok(!/weighted/i.test(comp.replace(/\/\/.*$/gm, '')), 'no "weighted" claim in the page');
  const m = overviewModel(withApps);
  assert.match(m.gauge.label, /^Average of the \d+ scored areas$/);
});

test('gauge and context agree with the dashboard payload', () => {
  const m = overviewModel(withApps);
  const r = withApps.readiness;
  const scored = r.dimensions.filter((d) => !d.suppressed && d.score != null);
  assert.equal(m.gauge.score, r.overall_suppressed ? null : r.overall_score);
  assert.equal(m.gauge.scored, scored.length);
  assert.equal(m.gauge.total, r.dimensions.length);
  assert.equal(m.gauge.completeness, r.evidence_completeness_pct);
  assert.equal(Math.round(scored.reduce((n, d) => n + d.score, 0) / scored.length), m.gauge.score);
  const ctx = Object.fromEntries(m.context);
  assert.equal(ctx.Applications, withApps.kpis.applications.value);
  assert.equal(ctx['Assets assessed'], `${withApps.kpis.assessed_assets.value} of ${withApps.kpis.discovered_assets.value}`);
});

test('attention: unscored areas first, then the lowest scores; count of high-priority areas', () => {
  const m = overviewModel(withApps);
  const dims = withApps.readiness.dimensions;
  const uns = dims.filter((d) => d.suppressed || d.score == null).map((d) => d.id);
  const low = dims.filter((d) => !d.suppressed && d.score != null).sort((a, b) => a.score - b.score).map((d) => d.id);
  assert.deepEqual(m.attention.items.map((i) => i.id), [...uns, ...low].slice(0, 3));
  assert.equal(m.attention.highCount, dims.filter((d) => !d.suppressed && d.score != null && d.score < 45).length);
  assert.match(m.attention.line, /areas? below 45, of \d+ scored areas?/);
  assert.equal(m.attention.total, dims.length);
});

test('exposure and migration: values are the server KPIs; missing evidence is not a number', () => {
  const m = overviewModel(withApps);
  const by = Object.fromEntries([...m.exposure, ...m.migration].map((x) => [x.id, x]));
  assert.equal(by.vulnerable.value, withApps.kpis.vulnerable_implementations.value);
  assert.equal(by.vulnerable.of, withApps.kpis.implementations.value);
  assert.equal(by.p1.value, withApps.kpis.p1_migration_items.value);
  assert.equal(by.ready.value, withApps.kpis.validated_readiness_assets.value);
  assert.equal(by.hybrid.value, withApps.kpis.hybrid_implementations.value);
  assert.equal(by.hndl.value, withApps.kpis.hndl_exposed_assets.value);
  const mig = withApps.readiness.dimensions.find((d) => d.id === 'migration_execution');
  assert.equal(by.remediation.value, mig.suppressed ? null : mig.score);
  // No data lifetime set: HNDL is "not scored", never 0.
  const n = Object.fromEntries(overviewModel(noLifetime).exposure.map((x) => [x.id, x]));
  assert.equal(n.hndl.value, null);
  assert.match(n.hndl.note, /^Not scored: data lifetime is set on 0 of \d+ assets$/);
  assert.equal(share(3, 0), null);
  assert.deepEqual(share(1, 3), { part: 1, whole: 3, pct: 33.3 });
});

test('empty dashboard: no overall score, every area not scored, no invented zero', () => {
  const m = overviewModel(empty);
  assert.equal(m.gauge.score, null);
  assert.equal(m.gauge.eligible, false);
  assert.equal(m.gauge.priority.label, 'Not scored');
  assert.ok(m.gauge.reasons.length > 0);
  assert.ok(m.attention.items.every((i) => i.score === null && i.priority.label === 'Not scored'));
  assert.equal(overviewModel({}).empty, true);
  assert.equal(overviewModel(null).empty, true);
});

test('priority bands match the Quantum Readiness dashboard; ring geometry', () => {
  for (const [s, label] of [[0, 'High priority'], [44, 'High priority'], [45, 'Medium priority'], [74, 'Medium priority'], [75, 'Lower priority'], [null, 'Not scored']]) assert.equal(priorityOf(s).label, label, String(s));
  const half = ringDash(50, 10);
  assert.equal(Number(half.dash.split(' ')[0]).toFixed(3), (Math.PI * 10).toFixed(3));
  assert.equal(ringDash(null).dash.split(' ')[0], '0');
  assert.equal(Number(ringDash(140, 10).dash.split(' ')[0]).toFixed(6), (2 * Math.PI * 10).toFixed(6), 'clamped to 100');
});

test('wiring: dashboard renders the overview above the scan results; top bar has a labelled theme switch', () => {
  const page = read('../src/pages/ExecutiveDashboardNewView.jsx');
  assert.match(page, /<ExecutiveOverview data=\{enterpriseData\} onNavigate=\{onNavigate\} \/>\s*<h2 className="exo-section-h">Scan results<\/h2>\s*<section className="zd-kpi-grid"/);
  const app = read('../src/App.jsx');
  assert.match(app, /<div className="app-theme-switch" role="group" aria-label="Colour theme">/);
  assert.match(app, /aria-pressed=\{theme === 'light'\} onClick=\{\(\) => setTheme\('light'\)\} aria-label="Light theme"/);
  assert.match(app, /aria-pressed=\{theme === 'dark'\} onClick=\{\(\) => setTheme\('dark'\)\} aria-label="Dark theme"/);
  const css = read('../src/styles.css');
  assert.match(css, /\[data-theme="light"\] \.sidebar \{ background: #fbfcfe;/);
  assert.match(css, /@media \(min-width: 901px\) \{\s*\.shell > \.sidebar \{ position: sticky; top: 0; height: 100vh;/);
});

test('each dashboard shows its own data: area scores live on the Quantum Readiness Dashboard only', () => {
  const m = overviewModel(withApps);
  assert.equal(m.scorecard, undefined, 'no per-area scorecard in the executive summary');
  assert.equal(m.attention.items.length, Math.min(3, withApps.readiness.dimensions.length), 'only the top areas');
  for (const i of m.attention.items) assert.equal(i.name, DIMENSION_NAMES[i.id]);
  const comp = read('../src/components/ExecutiveOverview.jsx');
  assert.ok(!/at a glance|exo-scorecard|Readiness scorecard/.test(comp));
  assert.equal(comp.match(/<h2 id="exo-title">Executive summary<\/h2>/g).length, 2, 'heading in the empty and the filled state');
  assert.match(comp, /onClick=\{\(\) => openAreaScores\(onNavigate\)\}>\s*See all \{a\.total\} areas in the Quantum Readiness Dashboard/);
  const qr = read('../src/pages/EnterpriseOverviewDashboards.jsx');
  assert.match(qr, new RegExp(`<article className="zd-card-lg zd-col-5 zd-card-compact" id="${AREA_SCORES_ID}" tabIndex=\\{-1\\} aria-labelledby="zd-qr-areas-title">\\s*<header className="zd-card-head">\\s*<h2 className="zd-h2" id="zd-qr-areas-title">Score by area</h2>`));
  // App route alias: 'quantum_readiness' opens the Quantum Readiness Dashboard tab.
  assert.match(read('../src/App.jsx'), /quantum_readiness: \['ov_quantum_readiness', 'ov-qreadiness'\]/);
});

test('openAreaScores: opens the Quantum Readiness Dashboard, then focuses "Score by area" once it renders', async () => {
  const calls = [];
  const el = { scrolled: 0, focused: 0, scrollIntoView() { this.scrolled += 1; }, focus(o) { this.focused += 1; calls.push(o); } };
  let rendered = false;
  const doc = { getElementById: (id) => (id === AREA_SCORES_ID && rendered ? el : null) };
  const frames = [];
  globalThis.requestAnimationFrame = (f) => frames.push(f);
  const nav = [];
  openAreaScores((t) => nav.push(t), doc, 5);
  assert.deepEqual(nav, ['quantum_readiness']);
  frames.shift()(); assert.equal(el.focused, 0, 'not rendered yet: waits');
  rendered = true; frames.shift()();
  assert.equal(el.scrolled, 1); assert.equal(el.focused, 1); assert.deepEqual(calls[0], { preventScroll: true });
  assert.equal(frames.length, 0, 'stops once found');
  // Never found: gives up after the given number of frames.
  rendered = false; frames.length = 0; openAreaScores(() => {}, doc, 2);
  let n = 0; while (frames.length) { frames.shift()(); n += 1; }
  assert.equal(n, 3);
  delete globalThis.requestAnimationFrame;
  openAreaScores((t) => nav.push(t), null); assert.equal(nav.at(-1), 'quantum_readiness', 'no document: still navigates');
});
