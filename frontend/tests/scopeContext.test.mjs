// Prompt 22: the shared Engagement, Workspace and Focus Area context. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildSync } from 'esbuild';
import { CONTEXT_LEVELS, URL_PARAM, contextFromSearch, contextQuery, interimWorkspace, isContextPage, normalizeContext, resolveContext } from '../src/utils/scopeContext.js';

test('22: DEFINE may name its fields freely; values are cleaned and bounded; nothing usable gives null', () => {
  assert.deepEqual(CONTEXT_LEVELS.map((l) => l.label), ['Engagement', 'Workspace', 'Focus area']);
  assert.deepEqual(normalizeContext({ engagement: { id: 'zz-e1', name: ' ZZ  Engagement ' }, workspace: 'ZZ Workspace', focus_area: { id: 'zz-f1', title: 'ZZ Payments' }, extra: 1 }), {
    engagement: { id: 'zz-e1', label: 'ZZ Engagement' }, workspace: { id: '', label: 'ZZ Workspace' }, focus: { id: 'zz-f1', label: 'ZZ Payments' },
  });
  assert.equal(normalizeContext({ focusArea: 'ZZ Web' }).focus.label, 'ZZ Web');
  assert.equal(normalizeContext({ engagement: { id: 'x' } }), null, 'an id without a label is not shown');
  assert.equal(normalizeContext([]), null);
  assert.equal(normalizeContext('zz'), null);
  assert.equal(normalizeContext({ workspace: 'x'.repeat(500) }).workspace.label.length, 120);
});

test('22: the context travels in the URL and back unchanged; bad input is ignored', () => {
  const ctx = normalizeContext({ engagement: { id: 'zz-e1', label: 'ZZ Engagement' }, focus: 'ZZ Payments' });
  const q = contextQuery(ctx);
  assert.ok(q.startsWith(`${URL_PARAM}=`));
  assert.deepEqual(contextFromSearch(`?a=1&${q}`), ctx);
  assert.equal(contextFromSearch(`?${URL_PARAM}=%7Bbad`), null);
  assert.equal(contextFromSearch(''), null);
  assert.equal(contextQuery(null), '');
});

test('22: what the pages show: DEFINE first, the organization as interim workspace, otherwise Not set', () => {
  assert.equal(interimWorkspace([{ id: 1, name: 'ZZ Org' }]).label, 'ZZ Org');
  assert.equal(interimWorkspace([{ id: 1, name: 'A' }, { id: 2, name: 'B' }]), null, 'several organizations: no guess');
  const none = resolveContext(null, { workspace: interimWorkspace([{ id: 1, name: 'ZZ Org' }]) });
  assert.equal(none.text, 'Engagement: Not set · Workspace: ZZ Org · Focus area: Not set');
  assert.deepEqual(none.levels.map((l) => l.source), ['none', 'interim', 'none']);
  assert.match(none.levels[2].note, /pages show every asset in the workspace/);
  const def = resolveContext(normalizeContext({ engagement: 'ZZ E', workspace: 'ZZ W', focus: 'ZZ F' }), { workspace: { id: 1, label: 'ZZ Org' } });
  assert.equal(def.text, 'Engagement: ZZ E · Workspace: ZZ W · Focus area: ZZ F');
  assert.ok(def.levels.every((l) => l.source === 'define'));
  assert.equal(def.focusApplied, false);
  assert.match(def.focusNote, /do not narrow their data to this focus area yet/);
  for (const [group, on] of [['02 Discover', true], ['02 Discover / Cryptographic Inventory', true], ['03 Diagnose', true], ['04 Design', true], ['05 Drive', true], ['01 Define', false], ['Overview', false], ['06 Administration', false]]) assert.equal(isContextPage({ group }), on, group);
});

test('22: one reusable component: header bar, drawer line, nothing outside the four modules', async () => {
  const dir = new URL('../src/components/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const out = buildSync({
    stdin: {
      contents: `import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server'; import { ScopeContextProvider, ScopeContextBar } from './ScopeContext.jsx';
        export const render = (active, compact) => renderToStaticMarkup(React.createElement(ScopeContextProvider, { active }, React.createElement(ScopeContextBar, { compact })));
        export const bare = () => renderToStaticMarkup(React.createElement(ScopeContextBar, {}));`,
      resolveDir: dir, loader: 'jsx',
    },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    loader: { '.css': 'empty' }, define: { 'import.meta.env': '{}' },
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(`${dir}x.js`)});` },
  });
  const { render, bare } = await import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
  const bar = render(true, false);
  assert.match(bar, /aria-label="Active context"/);
  for (const l of ['Engagement', 'Workspace', 'Focus area']) assert.ok(bar.includes(`<dt>${l}</dt>`), l);
  assert.match(bar, /does not create or manage engagements, workspaces or focus areas/);
  assert.match(render(true, true), /class="scx-line"[^>]*>.*Engagement: <strong>Not set<\/strong>/);
  assert.equal(render(false, false), '', 'hidden outside the four modules');
  assert.equal(bare(), '', 'no provider: nothing');
  const read = (p) => readFileSync(new URL(p, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const app = read('../src/App.jsx');
  assert.match(app, /<ScopeContextProvider active=\{isContextPage\(currentTab\)\}>\n\s+<main/);
  assert.match(app, /<\/main>\n\s+<\/ScopeContextProvider>/);
  assert.match(app, /<ScopeContextBar \/>/);
  assert.match(read('../src/components/RecordDrawer.jsx'), /<ScopeContextBar compact \/>/);
  const comp = read('../src/components/ScopeContext.jsx');
  assert.doesNotMatch(comp, /method:/, 'reads only');
  assert.match(comp, /apiFetch\('\/api\/enterprise\/organizations'\)/);
});
