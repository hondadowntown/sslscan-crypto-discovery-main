// PAGE-018 PQC Readiness. Synthetic data only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  areaRows, eligibility, lifetimePrerequisite, sourceLine, exposureDistribution, priorityDistribution, applicationRows, groupOfClassification, appStateInfo, loadTab, saveTab, EVIDENCE_ROUTES, APP_STATES,
} from '../src/utils/pqcReadinessView.js';

const dim = (id, score, extra = {}) => ({ id, title: id, score, suppressed: score == null, suppression_reason: score == null ? `Suppressed: no evidence for ${id}.` : null, summary: `summary ${id}`, coverage_pct: 60, evidence_completeness_pct: 70, ...extra });
const base = (over = {}) => ({
  methodology: { version: 'Zeno-QRM-v2.0', ruleset_version: '2.0.0', date_basis: 'report', report_date_iso: '2026-12-25T00:00:00Z', last_evidence_at: '2026-12-23T11:54:00Z', config: { minimum_evidence_gates: { min_assessed_assets: 1, min_discovery_coverage_pct: 50, require_pqc_probe_for_readiness_score: true }, quantum_horizon_years_default: 10 } },
  kpis: { assessed_assets: { value: 4 }, effective_crypto_coverage_pct: { value: 75 }, hndl_exposed_assets: { value: 0 }, p1_migration_items: { value: 3 } },
  pqc_discovery: { funnel: { requested: 5, attempted: 4, completed: 2, unsupported: 1, unknown: 1 } },
  readiness: {
    overall_score: 40, overall_suppressed: false, suppression_reasons: [], evidence_completeness_pct: 80, pqc_probe_completion_pct: 40,
    dimensions: [dim('discovery_coverage', 75), dim('exposure', 0), dim('crypto_agility', 45), dim('hndl_risk', null)],
    application_comparison: [
      { application: 'ZZ Mail', readiness_state: 'Quantum Vulnerable', assessed_count: 2, asset_count: 2, coverage_pct: 100 },
      { application: 'ZZ Lab', readiness_state: 'Unknown (Unassessed)', assessed_count: 0, asset_count: 1, coverage_pct: null },
      { application: 'ZZ New', readiness_state: 'Something New', assessed_count: 1, asset_count: 1, coverage_pct: 0 },
    ],
  },
  assets: [{ confidentiality_years: null }, { confidentiality_years: null }, { confidentiality_years: 15, hndl_exposed: false }],
  crypto_register: { implementations: [
    { quantum_classification: 'Shor-Vulnerable', migration_priority: 'P1 Immediate' },
    { quantum_classification: 'Shor-Vulnerable', migration_priority: 'P2 Short-Term (HNDL)' },
    { quantum_classification: 'Grover/BHT-Adequate', migration_priority: 'Retain / Monitor' },
    { quantum_classification: 'Grover-Reduced (~64-bit Q-sec)', migration_priority: 'P4 Crypto-Agility' },
    { quantum_classification: 'Hybrid Classical+PQC', migration_priority: 'Retain / Validate' },
    { quantum_classification: 'Unknown', migration_priority: '' },
    { quantum_classification: '', migration_priority: 'P3 Planned' },
  ] },
  ...over,
});

test('a score of 0 and "not scored" are different things', () => {
  const rows = areaRows(base().readiness);
  const exp = rows.find((r) => r.id === 'exposure');
  const hndl = rows.find((r) => r.id === 'hndl_risk');
  assert.equal(exp.scored, true); assert.equal(exp.score, 0);
  assert.equal(hndl.scored, false); assert.equal(hndl.score, null);
  assert.equal(hndl.finding, 'no evidence for hndl_risk.', 'reason kept, "Suppressed:" prefix removed');
  assert.equal(rows[rows.length - 1].id, 'hndl_risk', 'not-scored areas last');
  assert.equal(rows[0].id, 'exposure', 'worst first');
  for (const r of rows) assert.ok(EVIDENCE_ROUTES[r.id] ? r.route : true);
});

test('overall score only when the gates are met; otherwise not scored with failed gates named', () => {
  const ok = eligibility(base());
  assert.equal(ok.score, 40); assert.equal(ok.eligible, true);
  assert.deepEqual(ok.gates.map((g) => g.met), [true, true, true, true]);
  const bad = base();
  bad.readiness = { ...bad.readiness, overall_score: null, overall_suppressed: true, suppression_reasons: ['Zero PQC capability / named-group probes have completed.'] };
  bad.pqc_discovery.funnel.completed = 0;
  bad.kpis.effective_crypto_coverage_pct = { value: 20 };
  const e = eligibility(bad);
  assert.equal(e.score, null); assert.equal(e.eligible, false);
  assert.deepEqual(e.gates.filter((g) => g.met === false).map((g) => g.id), ['coverage', 'pqc_probe']);
  assert.equal(e.reasons.length, 1);
  const unknown = eligibility({ readiness: { dimensions: [] } });
  assert.equal(unknown.score, null);
  assert.equal(unknown.gates.find((g) => g.id === 'assets').met, null, 'missing data is unknown, not failed');
});

test('data-lifetime prerequisite and data sources are stated', () => {
  const l = lifetimePrerequisite(base());
  assert.deepEqual([l.state, l.withLifetime, l.total, l.horizon], ['partial', 1, 3, 10]);
  assert.equal(lifetimePrerequisite({ assets: [{}, {}] }).state, 'unknown');
  const s = sourceLine(base());
  assert.deepEqual([s.version, s.ruleset, s.basis, s.evidenceAt], ['Zeno-QRM-v2.0', '2.0.0', 'report', '2026-12-23 11:54 UTC']);
  assert.equal(sourceLine({}).version, null);
});

test('distribution uses one unit, adds up, keeps raw labels and shows unknown separately', () => {
  const d = exposureDistribution(base().crypto_register.implementations);
  assert.equal(d.total, 7);
  assert.equal(d.groups.reduce((n, g) => n + g.count, 0), 7);
  const by = Object.fromEntries(d.groups.map((g) => [g.id, g]));
  assert.equal(by.shor.count, 2); assert.equal(by.adequate.count, 1); assert.equal(by.grover_weak.count, 1); assert.equal(by.hybrid.count, 1);
  assert.equal(by.unknown.count, 2);
  assert.deepEqual(by.unknown.labels.map((l) => l.label).sort(), ['Not recorded', 'Unknown']);
  assert.equal(groupOfClassification('Classically Broken (Pre-Quantum)'), 'broken');
  assert.equal(groupOfClassification('Post-Quantum Resistant'), 'pqc');
  assert.equal(exposureDistribution([]).total, 0);
});

test('migration priority: P1 first, unset kept', () => {
  const p = priorityDistribution(base().crypto_register.implementations);
  assert.deepEqual(p.rows.map((r) => r.label), ['P1 Immediate', 'P2 Short-Term (HNDL)', 'P3 Planned', 'P4 Crypto-Agility', 'Retain / Monitor', 'Retain / Validate', 'Not set']);
  assert.equal(p.rows.reduce((n, r) => n + r.count, 0), 7);
});

test('every application state maps to its evidence and a next step; unknown states are flagged', () => {
  const rows = applicationRows(base().readiness);
  assert.equal(rows[0].state_tone, 'low');
  assert.equal(rows[1].unknown, true);
  assert.equal(rows[1].coverage_text, 'N/A (no crypto-capable service)');
  assert.match(rows[2].state_meaning, /not described/);
  for (const s of Object.keys(APP_STATES)) assert.ok(appStateInfo(s).meaning && appStateInfo(s).next);
});

test('tab choice is kept between visits', () => {
  const store = new Map(); const st = { getItem: (k) => store.get(k) ?? null, setItem: (k, v) => store.set(k, v) };
  assert.equal(loadTab(st), 'overview');
  saveTab(st, 'exposure'); assert.equal(loadTab(st), 'exposure');
  saveTab(st, 'bogus'); assert.equal(loadTab(st), 'overview');
  assert.equal(loadTab(null), 'overview');
});

test('wiring: canonical data, no fabricated scores, tabpanels, text alternative, App props', () => {
  const page = readFileSync(new URL('../src/pages/QuantumReadinessPage.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.doesNotMatch(page, /buildQuantumAssessment|QuantumReadinessView|PQC-ASMT-001/);
  assert.match(page, /role="tabpanel" id="pqx-panel-overview" aria-labelledby="pqx-tab-overview"/);
  assert.match(page, /<table className="pqx-table">/);
  assert.match(page, /className="pqx-table-wrap" tabIndex=\{0\} role="region" aria-label=/, 'scrollable table region is keyboard reachable');
  assert.match(page, /className="pqx-stack" aria-hidden="true"/);
  assert.match(page, /Not scored/);
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8');
  assert.match(app, /<QuantumReadinessPage enterpriseData=\{enterpriseDashboard\} loading=\{[^}]+\} loadError=\{[^}]+\} onNavigate=\{navigate\} \/>/);
  const dash = readFileSync(new URL('../src/pages/EnterpriseOverviewDashboards.jsx', import.meta.url), 'utf8');
  assert.match(dash, /DIMENSION_NAMES,\r?\n\} from '\.\.\/utils\/readinessView\.js';/);
});
