import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { usesUxStandard, UX_STANDARD_STAGES } from '../src/utils/uxStandard.js';

const app = fs.readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
const css = fs.readFileSync(new URL('../src/ux-standard.css', import.meta.url), 'utf8');
const entry = fs.readFileSync(new URL('../src/main.jsx', import.meta.url), 'utf8');

// Ids of one NAV_* list in App.jsx.
const navIds = (name) => {
  const start = app.indexOf(`const ${name} = [`);
  assert.ok(start >= 0, `${name} found in App.jsx`);
  const block = app.slice(start, app.indexOf('];', start));
  return [...block.matchAll(/\{ id: '([^']+)'/g)].map((m) => m[1]);
};

test('UI standard: applies to every DISCOVER, DIAGNOSE, DESIGN and DRIVE page, and to no other page', () => {
  // The same group / stage mapping App.jsx gives its tabs.
  for (const line of [
    "...NAV_OVERVIEW.map((t) => ({ ...t, group: 'Overview', stage: 'discover' }))",
    "...NAV_DEFINE.map((t) => ({ ...t, group: '01 Define', stage: 'define' }))",
    "...NAV_DISCOVER.map((t) => ({ ...t, group: '02 Discover', stage: 'discover' }))",
    "...NAV_CRYPTO_INV.map((t) => ({ ...t, group: '02 Discover / Cryptographic Inventory', stage: 'discover' }))",
    "...NAV_DIAGNOSE.map((t) => ({ ...t, group: '03 Diagnose', stage: 'diagnose' }))",
    "...NAV_DESIGN.map((t) => ({ ...t, group: '04 Design', stage: 'design' }))",
    "...NAV_DRIVE.map((t) => ({ ...t, group: '05 Drive', stage: 'drive' }))",
    "...NAV_HELP.map((t) => ({ ...t, group: 'Help & Support', stage: 'admin' }))",
  ]) assert.ok(app.includes(line), `App.jsx still maps: ${line}`);

  const tab = (id, group, stage) => ({ id, group, stage });
  const inScope = [
    ...navIds('NAV_DISCOVER').map((id) => tab(id, '02 Discover', 'discover')),
    ...navIds('NAV_CRYPTO_INV').map((id) => tab(id, '02 Discover / Cryptographic Inventory', 'discover')),
    ...navIds('NAV_DIAGNOSE').map((id) => tab(id, '03 Diagnose', 'diagnose')),
    ...navIds('NAV_DESIGN').map((id) => tab(id, '04 Design', 'design')),
    ...navIds('NAV_DRIVE').map((id) => tab(id, '05 Drive', 'drive')),
  ];
  const outOfScope = [
    ...navIds('NAV_OVERVIEW').map((id) => tab(id, 'Overview', 'discover')),
    ...navIds('NAV_DEFINE').map((id) => tab(id, '01 Define', 'define')),
    ...navIds('NAV_HELP').map((id) => tab(id, 'Help & Support', 'admin')),
    tab('users', '06 Administration', 'admin'),
  ];
  assert.equal(inScope.length, 20); // 20 since Compatibility Assessment (prompt 13)
  for (const t of inScope) assert.equal(usesUxStandard(t), true, `${t.id} follows the standard`);
  for (const t of outOfScope) assert.equal(usesUxStandard(t), false, `${t.id} keeps its own look`);
  assert.deepEqual(UX_STANDARD_STAGES, ['discover', 'diagnose', 'design', 'drive']);
  assert.equal(usesUxStandard(undefined), false);

  // The class goes on <main> from the current tab, and the stylesheet is loaded.
  assert.match(app, /<main className=\{usesUxStandard\(currentTab\) \? 'ux-std' : undefined\}>/);
  // Loaded after App (whose pages import their own stylesheets) and after styles.css, so it comes last.
  const iApp = entry.indexOf("import App from './App.jsx';");
  const iStyles = entry.indexOf("import './styles.css';");
  const iStd = entry.indexOf("import './ux-standard.css';");
  assert.ok(iApp >= 0 && iStyles > iApp && iStd > iStyles, 'ux-standard.css is the last stylesheet imported');
});

test('UI standard: every rule is scoped to main.ux-std, so DEFINE and the dashboards are untouched', () => {
  const body = css.replace(/\/\*[\s\S]*?\*\//g, '');
  const selectors = [...body.matchAll(/([^{}]+)\{[^{}]*\}/g)].map((m) => m[1].trim());
  assert.ok(selectors.length > 20, 'rules found');
  for (const group of selectors) {
    for (const sel of group.split(/,(?![^(]*\))/).map((s) => s.trim())) {
      assert.match(sel, /^(\[data-theme="dark"\] )?main\.ux-std(\s|$)/, `scoped: ${sel}`);
    }
  }
  // Light and dark both define the colours the rules use.
  for (const v of ['--ux-surface', '--ux-line', '--ux-ink', '--ux-text', '--ux-muted', '--ux-ok', '--ux-bad']) {
    assert.equal((body.match(new RegExp(`${v}:`, 'g')) || []).length, 2, `${v} set for light and dark`);
  }
  // No !important: page rules can still refine the standard.
  assert.doesNotMatch(body, /!important/);
});
