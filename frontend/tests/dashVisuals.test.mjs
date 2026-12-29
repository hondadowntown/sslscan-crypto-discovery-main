// Overview dashboards (26): new presentation only. Bands, drawings and wiring; synthetic values only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { buildSync } from 'esbuild';

const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8');

async function load() {
  const out = buildSync({ entryPoints: [new URL('../src/pages/dashVisuals.jsx', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1')], bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', loader: { '.css': 'empty' }, external: ['react', 'react/jsx-runtime', 'react-dom/server'] });
  const { createRequire } = await import('node:module');
  const req = createRequire(import.meta.url);
  const fix = (s) => s.replace(/from "react\/jsx-runtime"/g, `from "file:///${req.resolve('react/jsx-runtime').replace(/\\/g, '/')}"`).replace(/from "react"/g, `from "file:///${req.resolve('react').replace(/\\/g, '/')}"`);
  const mod = await import(`data:text/javascript;base64,${Buffer.from(fix(out.outputFiles[0].text)).toString('base64')}`);
  const React = req('react');
  const { renderToStaticMarkup } = req('react-dom/server');
  return { ...mod, html: (C, p) => renderToStaticMarkup(React.createElement(C, p)) };
}

test('26: bands use the app cut points (75 / 45); "down" metrics are mirrored; missing is none', async () => {
  const { bandOf } = await load();
  assert.deepEqual([80, 75, 74, 45, 44, 0].map((v) => bandOf(v)), ['good', 'good', 'mid', 'mid', 'bad', 'bad']);
  assert.deepEqual([0, 25, 26, 55, 56].map((v) => bandOf(v, 'down')), ['good', 'good', 'mid', 'mid', 'bad']);
  assert.equal(bandOf(null), 'none');
  assert.equal(bandOf(undefined), 'none');
});

test('26: the drawings show the numbers they are given and nothing for a missing value', async () => {
  const { html, TickBar, ScoreDial, Gauge, ShareRing } = await load();
  const on = (s) => (s.match(/zv-on/g) || []).length;
  assert.equal(on(html(TickBar, { value: 50, ticks: 40 })), 20);
  assert.equal(on(html(TickBar, { value: null, ticks: 40 })), 0, 'missing is not zero-filled, it is empty');
  assert.equal(on(html(TickBar, { value: 140, ticks: 10 })), 10, 'clamped');
  const dial = html(ScoreDial, { score: 58, caption: '/ 100', label: 'Readiness 58' });
  assert.equal(on(dial), Math.round(0.58 * 72));
  assert.match(dial, />58</);
  assert.match(dial, /aria-label="Readiness 58"/);
  assert.match(html(ScoreDial, { score: null, label: 'x' }), />—</);
  const g = html(Gauge, { pct: 25, value: 25, label: 'g' });
  assert.match(g, /zv-g-needle/);
  assert.match(g, />25</);
  assert.doesNotMatch(html(Gauge, { pct: null, value: '—', label: 'g' }), /zv-g-needle/, 'no needle without a value');
  assert.match(html(ShareRing, { value: 7, of: 9 }), />78%</);
  assert.equal(html(ShareRing, { value: 7, of: 0 }), '', 'no ring without a total');
  assert.equal(html(ShareRing, { value: null, of: 9 }), '');
});

test('26: wiring: Executive Intelligence is removed; the three dashboards use the new presentation', () => {
  const app = read('../src/App.jsx');
  const side = read('../src/components/Sidebar.jsx');
  assert.doesNotMatch(app, /ExecutiveIntelligence|ov_executive_intelligence/);
  assert.doesNotMatch(side, /ov-intel|Executive Intelligence/);
  assert.doesNotMatch(read('../src/utils/userGuideView.js'), /Executive Intelligence/);
  for (const f of ['../src/pages/ExecutiveIntelligencePage.jsx', '../src/executive-intelligence.css', '../src/utils/zeiView.js']) assert.ok(!existsSync(new URL(f, import.meta.url)), f);
  assert.match(side, /key: 'ov-exec'[\s\S]*key: 'ov-qreadiness'[\s\S]*key: 'ov-coverage'/);
  const exec = read('../src/pages/ExecutiveDashboardNewView.jsx');
  const ent = read('../src/pages/EnterpriseOverviewDashboards.jsx');
  assert.equal((exec.match(/<div className="z-dash zl">/g) || []).length, 1);
  assert.equal((ent.match(/<div className="z-dash zl">/g) || []).length, 2);
  for (const s of [exec, ent]) assert.match(s, /import '\.\.\/live-dashboards\.css';/);
  const comp = read('../src/components/ExecutiveOverview.jsx');
  assert.match(comp, /<ScoreDial score=\{g\.eligible \? g\.score : null\}/);
  assert.match(comp, /<Gauge\s+pct=\{it\.scored \? it\.score : null\}/);
});
