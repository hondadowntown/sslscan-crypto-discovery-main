// Executive Intelligence (ZEI) on Zeno's own evidence: the Sheet's model and gates, no estimates.
// Synthetic inputs only (documentation addresses, zz names).
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { computeZei, priorityOf } from '../src/services/zeiModel.js';
import { ZEI_DEFINITIONS as D } from '../src/services/zeiDefinitions.js';

const NOW = '2026-12-27T12:00:00Z';
const RECENT = '2026-12-26T10:00:00Z';
const asset = (i, extra = {}) => ({ id: `198.51.100.${i}`, host: `198.51.100.${i}`, is_assessed: true, application_associations: [{ app_name: 'zz-app' }], confidentiality_years: 10, migration_duration_years: 5, hndl_exposed: i % 2 === 0, ...extra });
const service = (i, extra = {}) => ({ id: `svc:${i}`, port: 443, crypto_status: 'confirmed_tls', tls_ssh_versions: ['TLS 1.2', 'TLS 1.3'], pqc_status: 'classical_only_observed', ...extra });
const impl = (q, extra = {}) => ({ quantum_classification: q, classical_security: 'Secure', ...extra });

function fullEvidence() {
  return {
    analytics: {
      methodology: { last_evidence_at: RECENT },
      assets: [asset(1), asset(2), asset(3), asset(4), asset(5, { application_associations: [] })],
      services: [service(1, { pqc_status: 'hybrid_advertised_or_negotiated' }), service(2), service(3, { tls_ssh_versions: ['TLS 1.0', 'TLS 1.2'] }), service(4), service(5, { port: 80, crypto_status: 'confirmed_plaintext', tls_ssh_versions: [] })],
      crypto_register: { implementations: [impl('Shor-Vulnerable'), impl('Shor-Vulnerable'), impl('Grover-Adequate'), impl('Post-Quantum Resistant'), impl('Unknown'), impl('Not Applicable')] },
      pqc_discovery: { funnel: { requested: 4, attempted: 4, completed: 4, unsupported: 0, unknown: 0 } },
      readiness: { application_comparison: [{ application: 'zz-app', criticality: 'Critical', assessed_count: 5, vulnerable_count: 2 }, { application: 'zz-low', criticality: 'Low', assessed_count: 1, vulnerable_count: 1 }] },
    },
    risks: [
      { state: 'Open', effective_severity: 'Critical', treatment: { owner: 'zz-owner' }, observed: 1, last_seen: RECENT },
      { state: 'In Progress', effective_severity: 'High', treatment: { owner: 'zz-owner' }, observed: 1, last_seen: RECENT },
      { state: 'Open', effective_severity: 'Medium', treatment: null, observed: 1, last_seen: RECENT },
      { state: 'Resolved', effective_severity: 'High', observed: 0, last_seen: RECENT },
      { state: 'Accepted', effective_severity: 'Low', observed: 1, last_seen: RECENT },
    ],
    evaluations: [{ status: 'compliant' }, { status: 'compliant' }, { status: 'non_compliant' }, { status: 'not_verified' }, { status: 'not_applicable' }],
  };
}
const byId = (z) => Object.fromEntries(z.metrics.map((m) => [m.id, m]));

test('model: 24 metrics in 8 perspectives, weights add up, every metric has a source', () => {
  assert.equal(D.metrics.length, 24);
  assert.equal(D.perspectives.length, 8);
  assert.ok(Math.abs(D.perspectives.reduce((n, p) => n + p.weight, 0) - 1) < 1e-9);
  for (const p of D.perspectives) {
    const w = D.metrics.filter((m) => m.perspectiveId === p.id).reduce((n, m) => n + m.weight, 0);
    assert.ok(Math.abs(w - 1) < 1e-9, `${p.id} metric weights`);
  }
  const z = computeZei({ ...fullEvidence(), now: NOW });
  assert.ok(z.metrics.every((m) => m.reason !== 'Not mapped.'));
  assert.deepEqual(z.availability, { measured: 16, proxy: 2, notAvailable: 6 });
  // The page reads the bands from the response, so they are never copied into the frontend.
  assert.deepEqual(z.thresholds.OVERALL, D.thresholds.OVERALL);
  assert.equal(z.thresholdStatus, D.thresholdStatus);
});

test('the definitions match the Sheet snapshot they were generated from', { skip: !fs.existsSync(new URL('../../dashboard/data/sheet-snapshot.json', import.meta.url)) && 'dashboard folder not present' }, () => {
  const snap = JSON.parse(fs.readFileSync(new URL('../../dashboard/data/sheet-snapshot.json', import.meta.url), 'utf8'));
  const rows = snap.valueRanges.find((r) => r.range.includes('08_Scorecard')).values;
  const head = rows[0];
  const col = (k) => head.indexOf(k);
  for (const r of rows.slice(1).filter((x) => x[0])) {
    const d = D.metrics.find((m) => m.id === r[col('metric_id')]);
    assert.ok(d, `metric ${r[col('metric_id')]}`);
    assert.equal(d.weight, r[col('weight')]);
    assert.equal(d.polarity, r[col('polarity')]);
    assert.equal(d.rule, r[col('rule')]);
  }
});

test('values: counted from the records, with the Sheet polarity and gates', () => {
  const m = byId(computeZei({ ...fullEvidence(), now: NOW }));
  // Visibility: 5 of 5 scanned; 4 of 5 linked to an application (proxy).
  assert.deepEqual([m['VIS-001'].numerator, m['VIS-001'].denominator, m['VIS-001'].observedScore], [5, 5, 100]);
  assert.equal(m['VIS-002'].availability, 'proxy');
  assert.equal(m['VIS-002'].observedScore, 80);
  // Exposure: Unknown is not determinate; Not Applicable is not eligible. 2 of 4 vulnerable, lower is better.
  assert.deepEqual([m['EXP-001'].numerator, m['EXP-001'].denominator, m['EXP-001'].eligible], [2, 4, 5]);
  assert.equal(m['EXP-001'].observedScore, 50);
  assert.equal(m['EXP-001'].status, 'High priority');
  // Protocols: plaintext HTTP is not applicable; 1 of 4 checked services allows TLS 1.0; 1 of 4 PQC.
  assert.deepEqual([m['PRO-002'].numerator, m['PRO-002'].denominator], [1, 4]);
  assert.equal(m['PRO-002'].observedScore, 75);
  assert.deepEqual([m['PRO-001'].numerator, m['PRO-001'].denominator], [1, 4]);
  // Business impact: only Critical/High applications; HNDL from assets with both inputs.
  assert.deepEqual([m['BIM-001'].numerator, m['BIM-001'].denominator, m['BIM-001'].eligible], [1, 1, 1]);
  assert.deepEqual([m['BIM-002'].numerator, m['BIM-002'].denominator], [2, 5]);
  // Governance: open = not Resolved/Closed/Accepted (3); owners on 2; Critical counts as P1.
  assert.deepEqual([m['GOV-002'].numerator, m['GOV-002'].denominator], [2, 3]);
  assert.equal(m['GOV-003'].numerator, 1);
  assert.equal(m['GOV-003'].status, 'Informational', 'counts carry no weight');
  // Regulatory: inactive baselines are left out; not_verified is not determinate.
  assert.deepEqual([m['REG-001'].numerator, m['REG-001'].denominator], [2, 3]);
  assert.deepEqual([m['REG-002'].numerator, m['REG-002'].denominator], [3, 4]);
  assert.equal(m['REG-001'].evidenceGate, 'Insufficient coverage', '3 of 4 active controls determinate: 75% is under the 80% minimum');
  assert.equal(m['REG-001'].weightedScore, null);
  assert.equal(m['REG-002'].evidenceGate, 'Ready');
  assert.equal(m['REG-003'].numerator, 1);
  // Migration: verified = Resolved and no longer observed.
  assert.deepEqual([m['MIG-002'].numerator, m['MIG-002'].denominator], [1, 5]);
});

test('gates: missing data, low coverage and old evidence are withheld, never scored as zero', () => {
  const e = fullEvidence();
  e.analytics.pqc_discovery.funnel = { requested: 10, completed: 0 };
  e.analytics.services = e.analytics.services.map((s) => ({ ...s, pqc_status: 'classical_only_observed' }));
  let m = byId(computeZei({ ...e, now: NOW }));
  assert.equal(m['PRO-001'].evidenceGate, 'Missing input');
  assert.match(m['PRO-001'].reason, /No PQC group or KEM check has completed \(10 requested\)/);
  assert.equal(m['PRO-001'].weightedScore, null);

  const old = fullEvidence();
  old.analytics.methodology.last_evidence_at = '2026-11-01T00:00:00Z';
  m = byId(computeZei({ ...old, now: NOW }));
  assert.equal(m['VIS-001'].evidenceGate, 'Stale evidence');
  assert.equal(m['VIS-001'].evidenceAge, 56);

  const none = computeZei({ now: NOW });
  assert.ok(none.metrics.every((x) => x.evidenceGate === 'Missing input' && x.weightedScore === null));
  assert.ok(none.perspectives.every((p) => p.score === null));
  assert.equal(none.overall.score, null);
});

test('scores: perspective only when all its weighted metrics are Ready; overall only with all eight', () => {
  const z = computeZei({ ...fullEvidence(), now: NOW });
  const p = Object.fromEntries(z.perspectives.map((x) => [x.id, x]));
  // VIS: 0.5 * 100 + 0.5 * 80.
  assert.equal(p.VIS.score, 90);
  assert.equal(p.VIS.status, 'Low priority');
  // AGI has no data in Zeno: not scored, and the blockers say why.
  assert.equal(p.AGI.score, null);
  assert.deepEqual(p.AGI.blockers.map((b) => b.id), ['AGI-001', 'AGI-002']);
  assert.match(p.AGI.blockers[0].reason, /vendor capability/);
  assert.equal(z.overall.score, null);
  assert.ok(z.overall.unscoredPerspectives.includes('AGI'));
  assert.match(z.overall.note, /All eight must be scorable; no renormalisation/);
});

test('priority bands follow the model thresholds (85 / 60), not a guess', () => {
  assert.equal(priorityOf(85, D.thresholds['VIS-001']), 'Low priority');
  assert.equal(priorityOf(84.9, D.thresholds['VIS-001']), 'Medium priority');
  assert.equal(priorityOf(60, D.thresholds['VIS-001']), 'Medium priority');
  assert.equal(priorityOf(59.9, D.thresholds['VIS-001']), 'High priority');
  assert.equal(priorityOf(null), 'Withheld');
});

test('route: read-only, behind the session, uses the shared analytics and compliance evaluation', () => {
  const src = fs.readFileSync(new URL('../src/routes/enterprise.js', import.meta.url), 'utf8');
  const i = src.indexOf("router.get('/enterprise/executive-intelligence'");
  assert.ok(i > 0);
  const body = src.slice(i, i + src.slice(i).search(/\n\}\);/));
  assert.match(body, /loadEnterpriseAnalytics\(pool\)/);
  assert.match(body, /evaluateComplianceBaselines\(\{ analytics, baselines \}\)/);
  assert.match(body, /computeZei\(\{ analytics, risks, evaluations \}\)/);
  assert.doesNotMatch(body, /INSERT|UPDATE|DELETE|recordAudit/);
});
