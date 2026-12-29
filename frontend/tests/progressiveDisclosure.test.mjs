import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const dir = (rel) => new URL(rel, import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
const page = (name) => fs.readFileSync(new URL(`../src/pages/${name}`, import.meta.url), 'utf8');

// Renders MoreInfo to HTML with the real React, bundled by esbuild.
async function renderMoreInfo(props, childHtml) {
  const { buildSync } = await import('esbuild');
  const out = buildSync({
    stdin: {
      contents: `import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server'; import MoreInfo from './MoreInfo.jsx';
        export const html = (p, c) => renderToStaticMarkup(React.createElement(MoreInfo, p, React.createElement('p', { dangerouslySetInnerHTML: { __html: c } })));`,
      resolveDir: dir('../src/components/'), loader: 'jsx',
    },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    // react-dom/server needs Node's own modules: give the bundle a require that finds them.
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(dir('../package.json'))});` },
  });
  const mod = await import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
  return mod.html(props, childHtml);
}

test('MoreInfo: closed by default, content kept in the page, label shown', async () => {
  const html = await renderMoreInfo({ id: 'x-summary' }, 'Every <strong>detail</strong> stays here.');
  assert.match(html, /^<details class="ux-more" data-more="x-summary"><summary>How these figures are counted<\/summary><div class="ux-more-body"><p>Every <strong>detail<\/strong> stays here\.<\/p><\/div><\/details>$/);
  assert.doesNotMatch(html, / open/);
});

test('MoreInfo: custom label, extra class and open on request', async () => {
  const html = await renderMoreInfo({ summary: 'File details', className: 'prx-export-more', defaultOpen: true }, 'name.json');
  assert.match(html, /^<details class="ux-more prx-export-more" open=""><summary>File details<\/summary>/);
  assert.match(html, /name\.json/);
});

test('Progressive disclosure: every summary explanation of DISCOVER, DIAGNOSE, DESIGN and DRIVE sits in a MoreInfo section', () => {
  const expected = {
    'AssetsPage.jsx': ['cbom-summary'],
    'CryptoInventoryPage.jsx': ['inventory-summary'],
    'CryptographicInventoryViews.jsx': ['register-summary', 'algorithm-summary', 'keys-summary', 'dependency-summary'],
    'AnalyticsPage.jsx': ['coverage-summary'],
    'QuantumReadinessPage.jsx': ['readiness-sources'],
    'RiskRegisterPage.jsx': ['risk-summary'],
    'TargetRequirementsPage.jsx': ['requirements-summary'],
    'MigrationRoadmapPage.jsx': ['roadmap-summary'],
    'ValidationPlanPage.jsx': ['validation-summary'],
    'ActionsMilestonesPage.jsx': ['actions-summary'],
    'InventoryRefreshPage.jsx': ['refresh-summary', 'refresh-scopes'],
    'ProgressReportingPage.jsx': ['progress-summary'],
  };
  for (const [file, ids] of Object.entries(expected)) {
    const src = page(file);
    assert.match(src, /^import MoreInfo from '\.\.\/components\/MoreInfo\.jsx';$/m, `${file} imports MoreInfo`);
    for (const id of ids) assert.ok(src.includes(`<MoreInfo id="${id}"`), `${file}: ${id}`);
    // No explanation paragraph left open outside a MoreInfo section.
    const outside = src.replace(/<MoreInfo[\s\S]*?<\/MoreInfo>/g, '');
    assert.doesNotMatch(outside, /className="cbx-lead"/, `${file}: lead paragraph is inside MoreInfo`);
  }
});

test('Progressive disclosure: technical attributes move behind a toggle, essentials stay visible', () => {
  const roadmap = page('MigrationRoadmapPage.jsx');
  assert.match(roadmap, /<MoreInfo id=\{`roadmap-wave-\$\{w\.id\}`\} summary="Criteria and dependencies"[^>]*>\s*<dl className="mrx-wave-dl">\s*<div><dt>Criteria<\/dt><dd>\{w\.criteria\}<\/dd><\/div>\s*<div><dt>Dependencies<\/dt><dd>\{w\.dependencies\}<\/dd><\/div>/);
  assert.match(roadmap, /Show \{w\.total\} in backlog/, 'wave action stays visible');
  assert.match(roadmap, /Export wave summary CSV/, 'export stays visible');

  const reporting = page('ProgressReportingPage.jsx');
  // Format and contents visible; how the file is made and its name behind "File details".
  assert.match(reporting, /<div><dt>Format<\/dt><dd>\{e\.format\}<\/dd><\/div>\s*<div><dt>Contains<\/dt>[^\n]*\n\s*<\/dl>\s*<MoreInfo id=\{`export-\$\{e\.id\}`\} summary="File details"/);
  assert.match(reporting, /<div><dt>Generated<\/dt><dd>\{e\.made\}<\/dd><\/div>\s*<div><dt>File name<\/dt><dd><code>\{e\.file\}<\/code><\/dd><\/div>/);

  const readiness = page('QuantumReadinessPage.jsx');
  assert.match(readiness, /<MoreInfo id="readiness-sources" summary="Methodology and data sources"[^>]*>\s*<dl className="pqx-source"/);
  // The score and the four summary questions stay in view; how the score is calculated (gates,
  // server reasons, prerequisites) is one click away in a drill-down, not hidden in MoreInfo.
  const outside = readiness.replace(/<MoreInfo[\s\S]*?<\/MoreInfo>/g, '');
  const drill = readiness.match(/<summary>How the score is calculated<\/summary>[\s\S]*?<\/details>/)?.[0] || '';
  const summary = outside.replace(/<details[\s\S]*?<\/details>/g, '');
  for (const s of ['Overall readiness', 'Compatibility posture', 'Assessment coverage', 'Significant deficiencies', 'Evidence confidence', 'Implementation status']) assert.ok(summary.includes(s), `visible: ${s}`);
  for (const s of ['Score eligibility', 'Server reasons:', 'PQC capability checks']) assert.ok(drill.includes(s), `drill-down: ${s}`);

  // Data that does not add up is a warning, not a detail: it stays visible.
  const views = page('CryptographicInventoryViews.jsx');
  const viewsOutside = views.replace(/<MoreInfo[\s\S]*?<\/MoreInfo>/g, '');
  assert.match(viewsOutside, /the API data does not add up/);
  assert.match(page('AnalyticsPage.jsx').replace(/<MoreInfo[\s\S]*?<\/MoreInfo>/g, ''), /The states do not add up to the host total/);
});
