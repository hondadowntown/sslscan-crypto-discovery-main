// PAGE-030 Assessment Methodology. Synthetic data only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  GATES, SERVER_FALLBACK, UNUSED, activeOf, changes, draftOf, gateError, measuredOf, nameError, permissionCue, preview, saveBody, suggestVersion, versionError,
} from '../src/utils/methodologyView.js';

const cfg = (g) => ({ version: 'ZZ-v3.0', minimum_evidence_gates: g, dimensions: ['exposure'], quantum_horizon_years_default: 12, zz_keep: 'keep' });
const list = [
  { version: 'ZZ-v3.0', is_active: 1, name: 'ZZ', config: cfg({ min_assessed_assets: 2, min_discovery_coverage_pct: 60, require_pqc_probe_for_readiness_score: true, require_confidentiality_lifetime_for_hndl_score: true }) },
  { version: 'ZZ-v3.1', is_active: 0, name: 'ZZ', config: cfg({}) },
];
const dash = (o = {}) => ({ kpis: { assessed_assets: { value: 4 }, discovered_assets: { value: 6 }, effective_crypto_coverage_pct: { value: 66.7 } }, pqc_discovery: { funnel: { completed: 3 } }, readiness: { overall_score: 58, overall_suppressed: false, suppression_reasons: [], dimensions: [{ score: 1 }, { score: 2 }, { score: 3 }, { score: null, suppressed: true }] }, methodology: { version: 'ZZ-v3.0' }, ...o });

test('active version: is_active row only; draft keeps values as typed', () => {
  assert.equal(activeOf(list).version, 'ZZ-v3.0');
  assert.equal(activeOf([{ version: 'x', is_active: 0 }]), null, 'no silent fallback to the first row');
  assert.equal(activeOf(null), null);
  assert.deepEqual(draftOf(list[0]), { min_assessed_assets: '2', min_discovery_coverage_pct: '60', require_pqc_probe_for_readiness_score: true });
  assert.deepEqual(draftOf(list[1]), { min_assessed_assets: '', min_discovery_coverage_pct: '', require_pqc_probe_for_readiness_score: false });
});

test('ranges: no silent replacement of 0, empty or fractions', () => {
  const [hosts, cov] = GATES;
  assert.equal(gateError(hosts, '0'), 'Use a number from 1 to 100000.');
  assert.equal(gateError(hosts, ''), 'Enter a whole number.');
  assert.equal(gateError(hosts, '2.5'), 'Use digits only (a whole number).');
  assert.equal(gateError(hosts, '-1'), 'Use digits only (a whole number).');
  assert.equal(gateError(hosts, '3'), '');
  assert.equal(gateError(cov, '0'), '', '0 is allowed and means the check is off');
  assert.equal(gateError(cov, '101'), 'Use a number from 0 to 100.');
  assert.equal(gateError(GATES[2], true), '');
});

test('version label: required, max 32, never an existing label (case-insensitive); suggestion is free', () => {
  assert.match(versionError('', list), /Enter a version label/);
  assert.match(versionError(' ZZ-v4', list), /spaces/);
  assert.match(versionError('x'.repeat(33), list), /at most 32/);
  assert.match(versionError('zz-V3.0', list), /already exists.*overwrite/);
  assert.equal(versionError('ZZ-v3.2', list), '');
  assert.equal(suggestVersion(list[0], list), 'ZZ-v3.2', 'skips the taken 3.1');
  assert.equal(suggestVersion({ version: 'Custom' }, [{ version: 'Custom' }]), 'Custom-2');
  assert.match(nameError('  '), /Enter a name/); assert.match(nameError('x'.repeat(256)), /at most 255/); assert.equal(nameError('ZZ'), '');
});

test('save body: new version, other config keys kept, numbers sent as numbers, unused flag kept as stored', () => {
  const d = { ...draftOf(list[0]), min_assessed_assets: ' 5 ', require_pqc_probe_for_readiness_score: false };
  assert.deepEqual(changes(list[0], d).map((c) => `${c.label}: ${c.from} → ${c.to}`), ['Minimum assessed hosts: 2 hosts → 5 hosts', 'Require at least one completed post-quantum check: On → Off']);
  const b = saveBody(list[0], d, 'ZZ-v3.2', ' ZZ new ');
  assert.equal(b.version, 'ZZ-v3.2'); assert.equal(b.name, 'ZZ new'); assert.equal(b.config.version, 'ZZ-v3.2');
  assert.equal(b.config.zz_keep, 'keep'); assert.deepEqual(b.config.dimensions, ['exposure']); assert.equal(b.config.quantum_horizon_years_default, 12);
  assert.deepEqual(b.config.minimum_evidence_gates, { min_assessed_assets: 5, min_discovery_coverage_pct: 60, require_pqc_probe_for_readiness_score: false, require_confidentiality_lifetime_for_hndl_score: true });
  assert.equal(list[0].config.minimum_evidence_gates.min_assessed_assets, 2, 'the active version object is not mutated');
  assert.equal(UNUSED[0].key, 'require_confidentiality_lifetime_for_hndl_score');
});

test('impact preview mirrors the server comparisons and never invents a value', () => {
  const m = measuredOf(dash());
  const p = preview(draftOf(list[0]), m);
  assert.deepEqual(p.rows.map((r) => r.pass), [true, true, true]); assert.equal(p.overall.state, 'shown'); assert.match(p.overall.text, /now 58/);
  const q = preview({ ...draftOf(list[0]), min_assessed_assets: '5', min_discovery_coverage_pct: '70' }, m);
  assert.deepEqual(q.rows.map((r) => r.pass), [false, false, true]); assert.equal(q.overall.state, 'hidden');
  assert.match(q.rows[0].text, /4 assessed hosts is below 5/); assert.match(q.rows[1].text, /66\.7% is below 70%/);
  // zero / unknown / unscored
  const z = measuredOf(dash({ kpis: { assessed_assets: { value: 0 }, discovered_assets: { value: 0 }, effective_crypto_coverage_pct: { value: null } }, pqc_discovery: { funnel: { completed: 0 } }, readiness: { overall_score: null, overall_suppressed: true, suppression_reasons: ['zz'], dimensions: [{ score: 1 }] } }));
  const zp = preview(draftOf(list[0]), z);
  assert.equal(zp.rows[0].pass, false); assert.equal(zp.rows[1].applied, false); assert.match(zp.rows[1].text, /no asset is discovered/); assert.equal(zp.rows[2].pass, false); assert.equal(zp.areas.pass, false); assert.equal(zp.overall.state, 'hidden');
  const u = preview(draftOf(list[0]), measuredOf({ kpis: {} }));
  assert.equal(u.rows[0].pass, null); assert.equal(u.overall.state, 'unknown');
  const none = preview(draftOf(list[0]), null);
  assert.ok(none.rows.every((r) => r.pass === null)); assert.equal(none.overall.state, 'unknown');
  assert.equal(preview({ min_assessed_assets: '', min_discovery_coverage_pct: '', require_pqc_probe_for_readiness_score: false }, m).rows[1].text, 'Coverage 66.7% meets 50%.', 'a missing gate previews with the server fallback');
  assert.equal(SERVER_FALLBACK.min_discovery_coverage_pct, 50);
  const off = preview({ ...draftOf(list[0]), require_pqc_probe_for_readiness_score: false }, z);
  assert.equal(off.rows[2].applied, false);
  const hidden = preview(draftOf(list[0]), measuredOf(dash({ readiness: { overall_score: null, overall_suppressed: true, suppression_reasons: [], dimensions: [{ score: 1 }, { score: 2 }, { score: 3 }] } })));
  assert.match(hidden.overall.text, /server computes its value after saving/);
});

test('server fallbacks and gate comparisons match the backend source', () => {
  const src = readFileSync(new URL('../../backend/src/services/evidenceProcessor.js', import.meta.url), 'utf8');
  assert.match(src, /assessedAssetsCount < \(gates\.min_assessed_assets \?\? 1\)/);
  assert.match(src, /discoveredAssetsCount > 0 && effectiveCryptoCoveragePct < \(gates\.min_discovery_coverage_pct \?\? 50\)/);
  assert.match(src, /gates\.require_pqc_probe_for_readiness_score && pqcChecksCompleted === 0/);
  assert.match(src, /scoredDims\.length < 3/);
  assert.doesNotMatch(src, /gates\.require_confidentiality_lifetime_for_hndl_score/, 'still unread; update UNUSED if the server starts reading it');
  const db = readFileSync(new URL('../../backend/src/db.js', import.meta.url), 'utf8');
  assert.match(db, /version VARCHAR\(32\) PRIMARY KEY/);
});

test('permission cue does not claim a server check', () => {
  assert.equal(permissionCue('admin').allowed, true); assert.equal(permissionCue('executive').allowed, false); assert.equal(permissionCue('').allowed, null);
  for (const r of ['admin', 'executive', '']) assert.doesNotMatch(permissionCue(r).text, /server checks/);
});

test('wiring: confirm before one PUT with a new version after a re-read; section swapped; App passes dashboard', () => {
  const src = readFileSync(new URL('../src/components/MethodologySettings.jsx', import.meta.url), 'utf8');
  assert.match(src, /const fresh = await apiFetch\('\/api\/enterprise\/methodology'\);[\s\S]*cur\.version !== active\.version[\s\S]*versionError\(label, fresh\)[\s\S]*apiFetch\('\/api\/enterprise\/methodology', \{ method: 'PUT', body: JSON\.stringify\(saveBody\(cur, draft, label, name\)\) \}\)/);
  assert.match(src, /<ConfirmDialog title=\{`Save and activate \$\{label\}\?`\}/);
  assert.equal((src.match(/method: '/g) || []).length, 1);
  const admin = readFileSync(new URL('../src/pages/AdminConsolePage.jsx', import.meta.url), 'utf8');
  assert.match(admin, /function MethodologySection\(\{ ctx \}\) \{\n  return <MethodologySettings ctx=\{ctx\} \/>;/);
  assert.doesNotMatch(admin, /Methodology saved\. Scores are recalculated/);
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(app, /navigate=\{navigate\}\n\s+enterpriseData=\{enterpriseDashboard\}\n\s+dashboardLoad=\{dashboardLoad\}/);
});
