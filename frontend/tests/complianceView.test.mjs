import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  EFFECT, activationBody, changeCue, changeLines, conflictOf, frameworksOf, measuringOf, resultCell, summaryOf, summaryText,
} from '../src/utils/complianceView.js';

// Synthetic, redacted data only.
const ctl = (id, type) => ({ control_id: id, requirement: `ZZ ${id}`, check_type: type });
const data = {
  baselines: [
    { id: 'on', name: 'ZZ On', framework_code: 'ZZ-1', version: 'Rev 3', authority: 'ZZ', is_validated: true, is_active: true, validated_by: 'zz', validated_at: '2026-12-01T10:00:00.000Z',
      controls: [ctl('A', 'no_deprecated_tls'), ctl('B', 'min_classical_key_strength'), ctl('C', 'policy_attestation_required'), ctl('D', 'valid_certificate_window'), ctl('E', 'pqc_kem_or_hybrid_present'), ctl('F', 'zz_unknown')] },
    { id: 'off', name: 'ZZ Off', framework_code: 'ZZ-2', version: '2.0', authority: 'ZZ', is_validated: true, is_active: false, controls: [ctl('P', 'pqc_signature_present')] },
  ],
  evaluations: [
    { baseline_id: 'on', control: 'A', status: 'partially_compliant', affected_assets: ['h1'], affected_assets_count: 1, observations: 4 },
    { baseline_id: 'on', control: 'B', status: 'compliant', affected_assets: [], affected_assets_count: 0, observations: 6 },
    { baseline_id: 'on', control: 'C', status: 'not_verified', affected_assets: ['h1', 'h2', 'h3'], affected_assets_count: 3, observations: 0 },
    { baseline_id: 'on', control: 'D', status: 'not_assessed', affected_assets: [], affected_assets_count: 0, observations: 0 },
    { baseline_id: 'on', control: 'E', status: 'non_compliant', affected_assets: ['h1', 'h2', 'h3'], affected_assets_count: 3, observations: 3 },
    { baseline_id: 'off', control: 'P', status: 'not_applicable', affected_assets: [], affected_assets_count: 0 },
  ],
};
const fws = frameworksOf(data);
const ctrl = (fw, id) => fw.controls.find((r) => r.control_id === id);

test('measuring on/off is separate from the control results', () => {
  assert.equal(fws[0].measuring.label, 'Measuring');
  assert.equal(fws[1].measuring.label, 'Not measuring');
  assert.equal(measuringOf({ is_active: true, is_validated: false }).key, 'on-unvalidated');
  for (const f of fws) assert.ok(!/compliant|meets|pass/i.test(f.measuring.label + f.measuring.detail), 'the measuring label never reads as a result');
  assert.deepEqual(summaryOf(fws[0].controls), { meets: 1, partly: 1, fails: 1, unknown: 3, off: 0, total: 6 });
  assert.equal(summaryText(fws[0].summary), '1 meets · 1 partly meets · 1 does not meet · 3 unknown');
  assert.equal(summaryText(fws[1].summary), '1 control, not measured');
  assert.match(EFFECT, /does not change readiness scores, policy rules or scans/);
  assert.match(EFFECT, /On does not mean compliant/);
});

test('result cell: counts only for measured results; unknown stays explicit (old page said "No failures" / "3 hosts fail")', () => {
  const f = fws[0];
  assert.deepEqual([resultCell(ctrl(f, 'A')).label, resultCell(ctrl(f, 'A')).count], ['Partly meets', '1 failing asset']);
  assert.deepEqual([resultCell(ctrl(f, 'B')).label, resultCell(ctrl(f, 'B')).count], ['Meets target', 'No failing asset']);
  const c = resultCell(ctrl(f, 'C'));
  assert.equal(c.label, 'Not verified'); assert.equal(c.count, '3 assets in scope, not failing'); assert.ok(c.unknown);
  const d = resultCell(ctrl(f, 'D'));
  assert.equal(d.label, 'Not assessed'); assert.equal(d.count, ''); assert.ok(d.unknown);
  const x = resultCell(ctrl(f, 'F'));
  assert.equal(x.label, 'No result from server'); assert.ok(x.unknown);
  assert.equal(resultCell(ctrl(fws[1], 'P')).label, 'Not measured (baseline off)');
  assert.equal(f.controls[0].control_id, 'E', 'worst result first');
});

test('every control keeps traceable evidence fields and the framework version', () => {
  const r = ctrl(fws[0], 'A');
  assert.equal(r.version, 'Rev 3');
  assert.match(r.evidence_expected, /confirmed TLS services/);
  assert.equal(r.observations, 4);
  assert.equal(ctrl(fws[0], 'F').observations, null, 'no server result: observations unknown, not zero');
});

test('activation body is the unchanged API contract', () => {
  assert.deepEqual(activationBody(data.baselines[1], true, true), { is_active: true, applicability_confirmed: true });
  assert.deepEqual(activationBody(data.baselines[1], true, false), { is_active: true, applicability_confirmed: false });
  assert.deepEqual(activationBody(data.baselines[0], false, false), { is_active: false, applicability_confirmed: true });
  assert.deepEqual(activationBody({ is_validated: false }, false, true), { is_active: false, applicability_confirmed: false });
});

test('who may change: same roles as the server guard; unknown role is said, not guessed', () => {
  assert.equal(changeCue('admin').allowed, true);
  assert.equal(changeCue('architect').allowed, true);
  for (const r of ['analyst', 'auditor', 'executive']) assert.equal(changeCue(r).allowed, false, r);
  assert.equal(changeCue('').allowed, null);
  const guard = fs.readFileSync(new URL('../../backend/src/services/securityGuard.js', import.meta.url), 'utf8');
  const roleLine = (r) => (guard.match(new RegExp(`\\b${r}:\\s*\\[([^\\]]*)\\]`)) || [])[1] || '';
  assert.ok(roleLine('architect').includes('write:compliance_validate'));
  for (const r of ['analyst', 'auditor', 'executive']) assert.ok(!roleLine(r).includes('write:compliance_validate'), r);
});

test('confirmation text and conflict check', () => {
  const on = changeLines(fws[1], true).join(' ');
  assert.match(on, /does not make anything compliant/); assert.match(on, /audit log/); assert.match(on, /1 control/);
  assert.match(changeLines(fws[0], false).join(' '), /show as Not measured/);
  assert.equal(conflictOf(data.baselines[1], { ...data.baselines[1] }), '');
  assert.match(conflictOf(data.baselines[1], { ...data.baselines[1], is_active: true, validated_by: 'zz-other' }), /now measuring \(by zz-other\)\. Nothing was sent/);
  assert.match(conflictOf(data.baselines[1], null), /no longer on the server/);
});

test('server rules pinned: guard, confirmation, audit, inactive = not measured, scores ignore baselines', () => {
  const ent = fs.readFileSync(new URL('../../backend/src/routes/enterprise.js', import.meta.url), 'utf8');
  assert.match(ent, /router\.post\('\/enterprise\/baselines\/:id\/validate-activate', requirePermission\('write:compliance_validate'\)/);
  assert.match(ent, /if \(activate && !b\.applicability_confirmed\)/);
  assert.match(ent, /recordAudit\([^)]*'baseline_activation_changed'/);
  const gov = fs.readFileSync(new URL('../../backend/src/services/governanceOperationsEngine.js', import.meta.url), 'utf8');
  assert.match(gov, /if \(!b\.is_validated \|\| !b\.is_active\) \{[\s\S]{0,1000}status: 'not_applicable'/);
  const ev = fs.readFileSync(new URL('../../backend/src/services/evidenceProcessor.js', import.meta.url), 'utf8');
  assert.ok(!ev.includes('compliance_baselines') && !ev.includes('evaluateComplianceBaselines'), 'readiness scoring does not read the baselines');
});

test('route and component: section renders the new component, which only posts the activation', () => {
  const page = fs.readFileSync(new URL('../src/pages/AdminConsolePage.jsx', import.meta.url), 'utf8');
  assert.match(page, /admin_compliance: ComplianceSection/);
  assert.match(page, /<ComplianceFrameworks ctx=\{ctx\} \/>/);
  assert.ok(!page.includes('validate-activate'), 'one copy of the change call');
  const comp = fs.readFileSync(new URL('../src/components/ComplianceFrameworks.jsx', import.meta.url), 'utf8');
  assert.equal((comp.match(/method: '/g) || []).length, 1);
  assert.match(comp, /validate-activate`, \{ method: 'POST'/);
  assert.match(comp, /<ConfirmDialog/);
});
