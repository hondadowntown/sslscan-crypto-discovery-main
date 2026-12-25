// PAGE-020 Target Requirements. Synthetic data only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  requirementRows, baselineRows, requirementSummary, filterRequirements, facetCounts, sortRequirements, drawerRecord,
  approvalOf, checkInfo, resultInfo, CHECKS, REQUIREMENT_FIELDS, DOMAINS, FILTER_DEFAULTS,
} from '../src/utils/requirementsView.js';

const base = (id, active, validated, controls, extra = {}) => ({
  id, authority: 'ZZ Body', framework_code: `${id}-DOC`, version: 'Rev. 1', name: `${id} name`, jurisdiction: 'International', applicability_notes: 'All TLS.',
  is_validated: validated, is_active: active, validated_by: validated ? 'zz-admin' : null, validated_at: validated ? '2026-12-01T09:00:00.000Z' : null,
  applicability_scope: { environments: ['ALL'] }, controls, ...extra,
});
const ctl = (control_id, check_type) => ({ control_id, requirement: `Requirement text of ${control_id}.`, check_type });
const ev = (b, c, status, extra = {}) => ({ baseline_id: b, control: c, status, affected_assets: [], affected_assets_count: 0, observations: 0, evidence: 'e', gaps: 'g', actions: 'a', requirement: 'server copy', ...extra });
const data = () => ({
  baselines: [
    base('A', true, true, [ctl('A-TLS', 'no_deprecated_tls'), ctl('A-CIP', 'no_broken_or_sweet32_cipher'), ctl('A-KEY', 'min_classical_key_strength'), ctl('A-GOV', 'policy_attestation_required'), ctl('A-NEW', 'zz_future'), ctl('A-SIG', 'no_weak_signature_hash')]),
    base('B', false, true, [ctl('B-KEM', 'pqc_kem_or_hybrid_present')]),
    base('C', false, false, [ctl('C-NET', 'no_deprecated_tls_or_cipher')], { controls: undefined, controls_json: JSON.stringify([ctl('C-NET', 'no_deprecated_tls_or_cipher')]) }),
  ],
  evaluations: [
    ev('A', 'A-TLS', 'partially_compliant', { affected_assets: ['h1', 'h2'], affected_assets_count: 2, observations: 9 }),
    ev('A', 'A-CIP', 'non_compliant', { affected_assets: ['h1'], affected_assets_count: 1, observations: 4 }),
    ev('A', 'A-KEY', 'compliant', { observations: 12 }),
    ev('A', 'A-GOV', 'not_verified', { affected_assets: ['h1', 'h2', 'h3'], affected_assets_count: 3 }),
    ev('A', 'A-SIG', 'not_assessed'),
    ev('B', 'B-KEM', 'not_applicable'),
    ev('C', 'C-NET', 'not_applicable'),
  ],
});

test('every stored control is one row with its canonical ID and text (not the server copy)', () => {
  const rows = requirementRows(data());
  assert.equal(rows.length, 8);
  assert.deepEqual(rows.map((r) => r.control_id), ['A-TLS', 'A-CIP', 'A-KEY', 'A-GOV', 'A-NEW', 'A-SIG', 'B-KEM', 'C-NET']);
  for (const r of rows) assert.equal(r.requirement, `Requirement text of ${r.control_id}.`);
  assert.equal(rows.find((r) => r.control_id === 'C-NET').domain, 'Transport', 'controls_json string is read too');
});

test('measured result is the server status; nothing reads as meeting the target without evidence', () => {
  const rows = requirementRows(data());
  const by = (id) => rows.find((r) => r.control_id === id);
  assert.equal(by('A-KEY').result_label, 'Meets target');
  assert.equal(by('A-SIG').result_label, 'Not assessed');
  assert.equal(by('A-GOV').result_label, 'Not verified');
  assert.equal(by('A-NEW').result, 'missing'); assert.equal(by('A-NEW').result_label, 'No result from server');
  assert.equal(by('B-KEM').result_label, 'Not measured (baseline off)');
  for (const id of ['A-SIG', 'A-NEW', 'B-KEM', 'C-NET']) assert.equal(by(id).failing_count, null, `${id}: no failing count without a measurement`);
  assert.equal(by('A-GOV').failing_count, null); assert.deepEqual(by('A-GOV').scope_assets, ['h1', 'h2', 'h3'], 'document check lists scope, not failures');
  assert.equal(by('A-TLS').failing_count, 2); assert.deepEqual(by('A-TLS').failing_assets, ['h1', 'h2']);
  assert.match(resultInfo('zz').label, /^Unknown \(zz\)$/);
});

test('domain comes from the check type; unknown types are kept as Other', () => {
  assert.equal(checkInfo('no_deprecated_tls').domain, 'Transport');
  assert.equal(checkInfo('no_broken_or_sweet32_cipher').domain, 'Ciphers');
  assert.equal(checkInfo('valid_certificate_and_key_strength').domain, 'Keys & certificates');
  assert.equal(checkInfo('pqc_signature_present').domain, 'Post-quantum');
  assert.equal(checkInfo('policy_attestation_required').domain, 'Governance');
  assert.equal(checkInfo('zz_future').domain, 'Other');
  for (const c of Object.values(CHECKS)) assert.ok(DOMAINS.includes(c.domain) && c.evidence.length > 20);
});

test('approval state comes from the stored record', () => {
  assert.match(approvalOf({ is_validated: true, is_active: true, validated_by: 'zz-admin', validated_at: '2026-12-01T09:00:00.000Z' }).detail, /by zz-admin, 2026-12-01 09:00 UTC/);
  assert.equal(approvalOf({ is_validated: true, is_active: false }).label, 'Validated, not active');
  assert.equal(approvalOf({}).label, 'Not active');
  const b = baselineRows(data());
  assert.deepEqual(b.map((x) => [x.id, x.approval_key, x.control_count]), [['A', 'active', 6], ['B', 'validated', 1], ['C', 'inactive', 1]]);
});

test('summary only counts measured controls from active baselines, and adds up', () => {
  const rows = requirementRows(data());
  const s = requirementSummary(rows, baselineRows(data()));
  assert.equal(s.controls, 8); assert.equal(s.measuredControls, 6); assert.equal(s.targetOnly, 2);
  assert.equal(s.meets + s.partly + s.fails + s.notAssessed + s.notVerified + s.missing, s.measuredControls);
  assert.deepEqual([s.meets, s.partly, s.fails, s.notAssessed, s.notVerified, s.missing], [1, 1, 1, 1, 1, 1]);
});

test('domain tab counts equal the rows each tab shows, and add up to All', () => {
  const rows = requirementRows(data());
  for (const f of [FILTER_DEFAULTS, { ...FILTER_DEFAULTS, baseline: 'A' }, { ...FILTER_DEFAULTS, result: 'not_applicable' }, { ...FILTER_DEFAULTS, q: 'A-' }]) {
    const c = facetCounts(rows, f, 'domain');
    let sum = 0;
    for (const d of DOMAINS) { const n = filterRequirements(rows, { ...f, domain: d }).length; assert.equal(c[d] || 0, n); sum += n; }
    assert.equal(sum, c.ALL); assert.equal(c.ALL, filterRequirements(rows, { ...f, domain: 'ALL' }).length);
  }
});

test('gaps first, then baseline and control ID', () => {
  const ids = sortRequirements(requirementRows(data())).map((r) => r.control_id);
  assert.deepEqual(ids.slice(0, 2), ['A-CIP', 'A-TLS']);
  assert.ok(ids.indexOf('A-KEY') < ids.indexOf('B-KEM') && ids.indexOf('B-KEM') < ids.indexOf('A-NEW'));
});

test('drawer fields and empty data', () => {
  const r = requirementRows(data())[0];
  assert.deepEqual(Object.keys(drawerRecord(r)), REQUIREMENT_FIELDS.map((f) => f.key));
  assert.deepEqual(requirementRows({}), []); assert.deepEqual(baselineRows(null), []);
});

test('wiring: page reads the server, never computes compliance, keeps the export', () => {
  const nl = (p) => readFileSync(new URL(p, import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const page = nl('../src/pages/TargetRequirementsPage.jsx');
  const app = nl('../src/App.jsx');
  assert.match(page, /apiFetch\('\/api\/enterprise\/compliance'\)/);
  assert.doesNotMatch(page, /REQ-(TLS|CIP|PKI|PQC)-0|evaluateRequirements|extractFlatHosts|'Compliant'/, 'no page-made requirements or results');
  assert.doesNotMatch(page, /Approved Enterprise Target Standard|eng-hero/);
  assert.match(page, /not an approved record/);
  assert.doesNotMatch(page, /method: 'POST'|validate-activate/, 'read-only page');
  assert.match(page, /role="tabpanel" id="trx-panel"/); assert.match(page, /aria-controls="trx-panel"/);
  assert.match(page, /searchable=\{false\}/);
  assert.match(page, /exportFilename="zeno-target-cryptographic-requirements\.csv"/);
  assert.match(page, /\{ key: 'control_id', label: 'Requirement ID' \}, \{ key: 'domain', label: 'Domain' \}, \{ key: 'standard', label: 'Standard' \}/);
  assert.match(app, /<TargetRequirementsPage onNavigate=\{navigate\} \/>/);
});
