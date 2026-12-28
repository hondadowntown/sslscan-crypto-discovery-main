// Prompt 04: less explanatory text on DISCOVER, DIAGNOSE, DESIGN and DRIVE.
// Redundant hints and "select a row" instructions are gone; long help sits behind a toggle;
// warnings and evidence qualifications stay visible.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

const read = (p) => fs.readFileSync(new URL(`../src/${p}`, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
const PAGES = [
  'AssetsPage', 'CryptoInventoryPage', 'CryptographicInventoryViews', 'AnalyticsPage', 'QuantumReadinessPage', 'RiskRegisterPage',
  'TargetRequirementsPage', 'MigrationRoadmapPage', 'ValidationPlanPage', 'ActionsMilestonesPage', 'InventoryRefreshPage', 'ProgressReportingPage',
].map((n) => [n, read(`pages/${n}.jsx`)]);
const all = PAGES.map(([, s]) => s).join('\n');

test('redundant descriptions are gone', () => {
  // Table subtitles no longer explain that rows can be selected.
  assert.doesNotMatch(all, /subtitle=[^\n]*Select a row/);
  for (const gone of [
    'stay in view while the table scrolls sideways',
    'the Purpose column says which job it does',
    'page stay when you switch basis',
    'Inspect opens the scan that produced',
    'Details opens the action',
    'Select a gate for each host',
    '>Stored in this workspace<',
    'Opening a scan only shows it',
  ]) assert.ok(!all.includes(gone), `still shown: ${gone}`);
  // The register note is said once, in the sub-navigation, not again in each summary head.
  assert.ok(!all.includes('<span className="cbx-hint">From the evidence register of all scans</span>'));
  assert.equal((all.match(/ivx-subnav-note/g) || []).length, 1);
});

test('long instructions sit behind a toggle', () => {
  const dep = read('pages/CryptographicInventoryViews.jsx');
  // Keyboard help: collapsed, but still the graph's accessible description.
  assert.match(dep, /<MoreInfo id="dependency-keys" summary="Keyboard shortcuts"[^>]*>\s*<p id="dgx-keys"/);
  assert.match(dep, /aria-describedby="dgx-keys"/);
  // Stage counting rules: one list under the stages, every rule kept.
  const rep = read('pages/ProgressReportingPage.jsx');
  assert.match(rep, /<MoreInfo id="progress-stage-rules" summary="How each stage is counted">[\s\S]*?\{s\.rule\}/);
  assert.equal((rep.match(/\{s\.rule\}/g) || []).length, 1);
});

test('warnings and evidence qualifications stay visible', () => {
  const keep = {
    AssetsPage: ['All assets, before filters'],
    CryptoInventoryPage: ['All hosts, before filters', 'the Hosts view counts only each asset'],
    CryptographicInventoryViews: ['Public key information only', 'reuse cannot be judged here', 'apply to this catalog only'],
    QuantumReadinessPage: ['only with enough evidence'],
    TargetRequirementsPage: ['not an approved record', 'The approved policy is the active baselines above'],
    ValidationPlanPage: ['Nothing is queued from this page', '{RESCAN_ROLES}', 'No sign-off is recorded'],
    ActionsMilestonesPage: ['Nothing is queued from this page', 'Change treatment asks before it saves'],
    InventoryRefreshPage: ['Opening a scan starts nothing'],
    ProgressReportingPage: ['built from the result when none was stored'],
  };
  const src = Object.fromEntries(PAGES);
  for (const [page, texts] of Object.entries(keep)) {
    for (const t of texts) assert.ok(src[page].includes(t), `${page} lost: ${t}`);
    // None of them is tucked inside a collapsed section.
    for (const t of texts) {
      const i = src[page].indexOf(t);
      const open = src[page].lastIndexOf('<MoreInfo', i);
      const close = src[page].lastIndexOf('</MoreInfo>', i);
      assert.ok(open === -1 || close > open, `${page}: "${t}" is hidden in a MoreInfo`);
    }
  }
  assert.match(read('utils/validationView.js'), /Zeno does not record sign-offs/);
});
