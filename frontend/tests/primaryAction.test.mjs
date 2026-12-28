import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { NEXT_STEPS, nextStepFor } from '../src/utils/nextStep.js';
import { usesUxStandard } from '../src/utils/uxStandard.js';

const dir = (rel) => new URL(rel, import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
const src = (rel) => fs.readFileSync(new URL(rel, import.meta.url), 'utf8');
const app = src('../src/App.jsx');
const navIds = (name) => {
  const start = app.indexOf(`const ${name} = [`);
  const block = app.slice(start, app.indexOf('];', start));
  return [...block.matchAll(/\{ id: '([^']+)'/g)].map((m) => m[1]);
};
const STAGE_OF = {};
for (const [list, stage] of [['NAV_DISCOVER', '02 Discover'], ['NAV_CRYPTO_INV', '02 Discover'], ['NAV_DIAGNOSE', '03 Diagnose'], ['NAV_DESIGN', '04 Design'], ['NAV_DRIVE', '05 Drive']]) {
  for (const id of navIds(list)) STAGE_OF[id] = stage;
}
const ORDER = ['02 Discover', '03 Diagnose', '04 Design', '05 Drive'];

test('Next step: every DISCOVER, DIAGNOSE, DESIGN and DRIVE screen has one, pointing forward in the 5D order', () => {
  const screens = Object.keys(STAGE_OF);
  assert.equal(screens.length, 20); // 20 since Compatibility Assessment (prompt 13)
  for (const id of screens) {
    const s = nextStepFor(id);
    assert.ok(s, `${id} has a next step`);
    assert.ok(STAGE_OF[s.to], `${id} -> ${s.to} is a screen of the four modules`);
    assert.equal(s.stage, STAGE_OF[s.to], `${id}: stage label matches the target's module`);
    assert.notEqual(s.to, id, `${id} does not point to itself`);
    assert.ok(s.title && s.why, `${id}: title and reason`);
    // Never backwards, except the last screen, which starts the next cycle.
    if (id !== 'reporting') assert.ok(ORDER.indexOf(STAGE_OF[s.to]) >= ORDER.indexOf(STAGE_OF[id]), `${id} -> ${s.to} goes forward`);
  }
  assert.equal(NEXT_STEPS.analytics.to, 'readiness', 'end of Discover leads into Diagnose');
  assert.equal(NEXT_STEPS.register.to, 'requirements', 'end of Diagnose leads into Design');
  assert.equal(NEXT_STEPS.validation.to, 'treatment', 'end of Design leads into Drive');
  assert.equal(NEXT_STEPS.reporting.to, 'start', 'the cycle starts again with a scan');
  // DEFINE and the dashboards get none.
  for (const id of [...navIds('NAV_DEFINE'), ...navIds('NAV_OVERVIEW')]) assert.equal(nextStepFor(id), null, id);
});

test('Next step: shown by App on the standard pages only, never on the page of one scan', () => {
  assert.match(app, /\{usesUxStandard\(currentTab\) && !\(tab === 'history' && inspectId\) && \(\(\) => \{\s*const step = nextStepFor\(tab\);\s*const target = step && ALL_TABS\.find\(\(t\) => t\.id === step\.to\);\s*return <NextStep step=\{step\} targetLabel=\{target\?\.label\} onNavigate=\{navigate\} \/>;/);
  assert.equal(usesUxStandard({ group: 'Overview', stage: 'discover' }), false);
  const ns = src('../src/components/NextStep.jsx');
  assert.match(ns, /onClick=\{\(\) => onNavigate\(step\.to\)\}/, 'it only navigates');
});

async function render(entryCode) {
  const { buildSync } = await import('esbuild');
  const out = buildSync({
    stdin: { contents: entryCode, resolveDir: dir('../src/components/'), loader: 'jsx' },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(dir('../package.json'))});` },
  });
  return import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
}

test('ActionMenu: a closed menu button; the list is not in the page until it opens', async () => {
  const mod = await render(`import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server'; import ActionMenu from './ActionMenu.jsx';
    export const html = renderToStaticMarkup(React.createElement(ActionMenu, { label: 'More exports', items: [{ id: 'a', label: 'A' }, { id: 'b', label: 'B', disabled: true }] }));
    export const empty = renderToStaticMarkup(React.createElement(ActionMenu, { label: 'None', items: [] }));`);
  assert.match(mod.html, /<button type="button" class="esx-btn-ghost ux-menu-btn" aria-haspopup="menu" aria-expanded="false">More exports<span class="ux-menu-caret" aria-hidden="true"><\/span><\/button>/);
  assert.doesNotMatch(mod.html, /role="menu"/);
  assert.match(mod.empty, /disabled=""/, 'a menu with no actions is disabled');
  const menu = src('../src/components/ActionMenu.jsx');
  for (const k of ["'Escape'", "'ArrowDown'", "'ArrowUp'", "'Home'", "'End'", "'Tab'"]) assert.ok(menu.includes(k), `keyboard: ${k}`);
  assert.match(menu, /aria-disabled=\{it\.disabled \|\| undefined\}/, 'a disabled item stays visible and reachable');
  assert.match(menu, /if \(it\.disabled\) return;/, 'and does nothing');
});

test('One primary action per screen: no primary button inside table rows; secondary actions grouped', () => {
  for (const f of ['RiskRegisterPage.jsx', 'MigrationRoadmapPage.jsx', 'ActionsMilestonesPage.jsx']) {
    const s = src(`../src/pages/${f}`);
    assert.doesNotMatch(s, /a === 'resolve' \? 'esx-btn-primary/, `${f}: Resolve is no longer a primary button in every row`);
    assert.match(s, /<ActionMenu label="Change (state|treatment)"/, `${f}: several state changes share one menu`);
    assert.match(s, /onSelect: \(trigger\) => flow\.open\(r, a, trigger\)/, `${f}: each still opens the confirmation dialog`);
  }
  const refresh = src('../src/pages/InventoryRefreshPage.jsx');
  assert.match(refresh, /className="esx-btn-ghost rrx-act" aria-haspopup="dialog" disabled=\{startingScopes \|\| !handleStartSavedScopes\}/);
  const analytics = src('../src/pages/AnalyticsPage.jsx');
  assert.doesNotMatch(analytics, /cbom-act-btn primary/, 'View evidence is not a primary button in every row');

  const assets = src('../src/pages/AssetsPage.jsx');
  assert.equal((assets.match(/esx-btn-primary/g) || []).length, 2, 'CBOM Library: Download CBOM 1.7, plus the drawer of one asset');
  assert.match(assets, /<ActionMenu label="More exports" items=\{\[/);
  assert.match(assets, /id: 'cbom16', label: 'Download CBOM 1\.6 \(JSON\)'/);
  assert.match(assets, /id: 'csv', label: `Download CSV \(\$\{filtered\.length\}\)`/);

  const actions = src('../src/pages/ActionsMilestonesPage.jsx');
  assert.match(actions, /className="esx-btn-primary" onClick=\{\(\) => navigate\('start'\)\}>Open Run Scan to verify fixes/);
  const reporting = src('../src/pages/ProgressReportingPage.jsx');
  assert.match(reporting, /className=\{e\.id === 'summary' \? 'esx-btn-primary' : 'ent-btn-secondary'\}/, 'the executive summary is the one primary download');
  assert.match(reporting, /\[\.\.\.EXPORTS\]\.sort\(\(a, b\) => \(b\.id === 'summary'\) - \(a\.id === 'summary'\)\)/, 'and comes first');
});
