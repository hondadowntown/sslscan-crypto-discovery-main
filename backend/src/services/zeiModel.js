/**
 * ZENO Executive Intelligence (ZEI) on this instance's own evidence.
 *
 * The model (perspectives, metrics, weights, provisional thresholds) comes from the ZEI Google Sheet
 * (zeiDefinitions.js). The values come from Zeno's analytics, risk register and compliance evaluation.
 * The scoring rules are the Sheet's, as implemented by the companion dashboard:
 *   - a metric is scored only when its evidence gate is Ready (value present, coverage at least the
 *     minimum, evidence not older than the maximum age);
 *   - a perspective is scored only when all of its weighted metrics are Ready;
 *   - the overall score exists only when all eight perspectives are scored. No renormalisation.
 * Nothing is estimated: a metric Zeno has no data for is "Missing input" with the reason.
 *
 * Pure function: no database access, so it is tested directly.
 */
import { ZEI_DEFINITIONS } from './zeiDefinitions.js';
import { isCoverageNotApplicableService } from './evidenceProcessor.js';

const DAY_MS = 86400000;
const QUANTUM_VULNERABLE = new Set(['Shor-Vulnerable', 'Grover-Insufficient']);
const NOT_DETERMINATE = new Set(['', 'Unknown', 'Not Applicable']);
const PQC_CAPABLE = new Set(['hybrid_advertised_or_negotiated', 'pure_pqc']);
const CHECK_COMPLETED = new Set(['confirmed_tls', 'confirmed_ssh']);
const CLOSED_STATES = new Set(['resolved', 'closed', 'accepted']);
const CRITICAL_APPS = new Set(['critical', 'high']);
const DETERMINATE_CONTROL = new Set(['compliant', 'non_compliant', 'partially_compliant']);
const DEPRECATED_PROTOCOL = /^(ssl|tls\s*1\.0$|tls\s*1\.1$|tlsv1(\.0|\.1)?$|ssh-?1|sshv1)/i;

const lower = (v) => String(v ?? '').trim().toLowerCase();
const latestIso = (values) => {
  let best = null;
  for (const v of values) {
    const t = v ? new Date(v).getTime() : NaN;
    if (!Number.isNaN(t) && (best === null || t > best)) best = t;
  }
  return best === null ? null : new Date(best).toISOString();
};

export function priorityOf(score, threshold) {
  if (score === null || score === undefined) return 'Withheld';
  const green = threshold?.green ?? 85;
  const amber = threshold?.amber ?? 60;
  return score >= green ? 'Low priority' : score >= amber ? 'Medium priority' : 'High priority';
}

const measured = (o) => ({ availability: 'measured', ...o });
const proxy = (o) => ({ availability: 'proxy', ...o });
const notAvailable = (reason) => ({ availability: 'not_available', numerator: null, denominator: null, assessed: null, eligible: null, evidenceAt: null, reason });
const missing = (reason, extra = {}) => ({ availability: 'measured', numerator: null, denominator: null, assessed: null, eligible: null, evidenceAt: null, reason, ...extra });

// The inputs of each metric, from Zeno's own records. Every entry states its basis.
function inputs({ analytics = {}, risks = [], evaluations = [] }) {
  const assets = analytics.assets || [];
  const services = analytics.services || [];
  const impls = analytics.crypto_register?.implementations || [];
  const funnel = analytics.pqc_discovery?.funnel || {};
  const apps = analytics.readiness?.application_comparison || [];
  const scanAt = analytics.methodology?.last_evidence_at || null;

  const assessed = assets.filter((a) => a.is_assessed);
  const applicable = services.filter((s) => !isCoverageNotApplicableService(s));
  const checked = applicable.filter((s) => CHECK_COMPLETED.has(s.crypto_status));
  const classifiable = impls.filter((i) => lower(i.quantum_classification) !== 'not applicable');
  const determinate = classifiable.filter((i) => !NOT_DETERMINATE.has(String(i.quantum_classification || '')));
  const vulnerable = determinate.filter((i) => QUANTUM_VULNERABLE.has(i.quantum_classification));
  const withProtocols = checked.filter((s) => (s.tls_ssh_versions || []).length > 0);
  const deprecated = withProtocols.filter((s) => s.tls_ssh_versions.some((v) => DEPRECATED_PROTOCOL.test(String(v).trim())));
  const pqcCapable = services.filter((s) => PQC_CAPABLE.has(s.pqc_status));
  const pqcDone = Math.max(Number(funnel.completed) || 0, pqcCapable.length);

  const riskAt = latestIso(risks.map((r) => r.last_seen));
  const open = risks.filter((r) => !CLOSED_STATES.has(lower(r.state || 'Open')));
  const owned = open.filter((r) => String(r.treatment?.owner || '').trim());
  const p1 = open.filter((r) => lower(r.effective_severity || r.automated_severity) === 'critical');
  const verified = risks.filter((r) => lower(r.state) === 'resolved' && Number(r.observed) === 0);

  const critical = apps.filter((a) => CRITICAL_APPS.has(lower(a.criticality)));
  const criticalAssessed = critical.filter((a) => Number(a.assessed_count) > 0);
  const criticalExposed = criticalAssessed.filter((a) => Number(a.vulnerable_count) > 0);
  const hndlReady = assessed.filter((a) => a.confidentiality_years != null && a.migration_duration_years != null);
  const hndlExposed = hndlReady.filter((a) => a.hndl_exposed === true);

  const active = evaluations.filter((e) => e.status !== 'not_applicable');
  const determinateControls = active.filter((e) => DETERMINATE_CONTROL.has(e.status));
  const conformant = determinateControls.filter((e) => e.status === 'compliant');
  const nonconform = determinateControls.filter((e) => e.status !== 'compliant');

  const noScans = assets.length === 0 ? 'No asset has been discovered yet.' : '';
  const noRisks = risks.length === 0 ? 'The risk register has no findings yet.' : '';
  const noCritical = 'No application is marked Critical or High in Business Priorities.';
  const noBaseline = 'No compliance baseline is validated and active.';

  return {
    'VIS-001': noScans ? missing(noScans) : measured({ numerator: assessed.length, denominator: assets.length, assessed: assets.length, eligible: assets.length, evidenceAt: scanAt, basis: 'Assets with a scan result, of all discovered assets.' }),
    'VIS-002': noScans ? missing(noScans) : proxy({ numerator: assets.filter((a) => (a.application_associations || []).length > 0).length, denominator: assets.length, assessed: assets.length, eligible: assets.length, evidenceAt: scanAt, basis: 'An asset linked to a registered application counts as mapped. Architecture elements are not modelled separately in Zeno.' }),
    'VIS-003': noScans ? missing(noScans) : measured({ numerator: assets.length - assessed.length, denominator: null, assessed: assets.length, eligible: assets.length, evidenceAt: scanAt, basis: 'Discovered assets without a scan result.' }),
    'EXP-001': impls.length === 0 ? missing('No cryptographic implementation has been recorded yet.') : measured({ numerator: vulnerable.length, denominator: determinate.length, assessed: determinate.length, eligible: classifiable.length, evidenceAt: scanAt, basis: 'Implementations classified Shor-vulnerable or Grover-insufficient, of those with a known quantum classification.' }),
    'EXP-002': applicable.length === 0 ? missing('No crypto-capable service has been found yet.') : proxy({ numerator: checked.length, denominator: applicable.length, assessed: applicable.length, eligible: applicable.length, evidenceAt: scanAt, basis: 'Services whose TLS or SSH handshake was read, of all services where a crypto check applies. Zeno has no list of expected implementations, so services stand in for them.' }),
    'EXP-003': impls.length === 0 ? missing('No cryptographic implementation has been recorded yet.') : measured({ numerator: vulnerable.length, denominator: null, assessed: determinate.length, eligible: classifiable.length, evidenceAt: scanAt, basis: 'Implementations classified Shor-vulnerable or Grover-insufficient.' }),
    'PRO-001': pqcDone === 0
      ? missing(Number(funnel.requested) > 0 ? `No PQC group or KEM check has completed (${Number(funnel.requested)} requested).` : 'No PQC check has been requested yet.', { assessed: 0, eligible: Number(funnel.requested) || 0 })
      : measured({ numerator: pqcCapable.length, denominator: pqcDone, assessed: pqcDone, eligible: Math.max(Number(funnel.requested) || 0, pqcDone), evidenceAt: scanAt, basis: 'Services offering hybrid or pure PQC key establishment, of services with a completed PQC check.' }),
    'PRO-002': withProtocols.length === 0 ? missing('No service has a completed protocol check yet.') : measured({ numerator: deprecated.length, denominator: withProtocols.length, assessed: withProtocols.length, eligible: applicable.length, evidenceAt: scanAt, basis: 'Services allowing SSL, TLS 1.0, TLS 1.1 or SSH-1, of services whose protocol versions were read.' }),
    'PRO-003': applicable.length === 0 ? missing('No crypto-capable service has been found yet.') : measured({ numerator: applicable.length - checked.length, denominator: null, assessed: applicable.length, eligible: applicable.length, evidenceAt: scanAt, basis: 'Services where a crypto check applies but no TLS or SSH handshake was read.' }),
    'BIM-001': critical.length === 0 ? missing(noCritical) : measured({ numerator: criticalExposed.length, denominator: criticalAssessed.length, assessed: criticalAssessed.length, eligible: critical.length, evidenceAt: scanAt, basis: 'Critical or High applications with at least one quantum- or classically-vulnerable implementation, of those with a scanned asset.' }),
    'BIM-002': hndlReady.length === 0
      ? missing(assessed.length ? `Data lifetime and migration time are set on 0 of ${assessed.length} scanned assets.` : 'No asset has been scanned yet.', { assessed: 0, eligible: assessed.length })
      : measured({ numerator: hndlExposed.length, denominator: hndlReady.length, assessed: hndlReady.length, eligible: assessed.length, evidenceAt: scanAt, basis: 'Scanned assets where data lifetime plus migration time exceeds the quantum horizon (X + Y > Z), of those with both values set.' }),
    'BIM-003': critical.length === 0 ? missing(noCritical) : measured({ numerator: criticalExposed.length, denominator: null, assessed: criticalAssessed.length, eligible: critical.length, evidenceAt: scanAt, basis: 'Critical or High applications with at least one vulnerable implementation.' }),
    'GOV-001': notAvailable('Accepted risks have no expiry date in Zeno, so overdue exceptions cannot be counted.'),
    'GOV-002': open.length === 0 ? missing(noRisks || 'No open risk finding.') : measured({ numerator: owned.length, denominator: open.length, assessed: open.length, eligible: open.length, evidenceAt: riskAt, basis: 'Open risk findings (not Resolved, Closed or Accepted) with an owner in their treatment record.' }),
    'GOV-003': risks.length === 0 ? missing(noRisks) : measured({ numerator: p1.length, denominator: null, assessed: open.length, eligible: open.length, evidenceAt: riskAt, basis: 'Open risk findings with Critical effective severity (Zeno has no separate P1 field).' }),
    'REG-001': active.length === 0 ? missing(noBaseline) : measured({ numerator: conformant.length, denominator: determinateControls.length, assessed: determinateControls.length, eligible: active.length, evidenceAt: scanAt, basis: 'Controls of active baselines evaluated as compliant, of those with a determinate result.' }),
    'REG-002': active.length === 0 ? missing(noBaseline) : measured({ numerator: determinateControls.length, denominator: active.length, assessed: active.length, eligible: active.length, evidenceAt: scanAt, basis: 'Controls of active baselines with a determinate result (not "not assessed" or "not verified").' }),
    'REG-003': active.length === 0 ? missing(noBaseline) : measured({ numerator: nonconform.length, denominator: null, assessed: determinateControls.length, eligible: active.length, evidenceAt: scanAt, basis: 'Controls of active baselines evaluated as non-compliant or partially compliant.' }),
    'AGI-001': notAvailable('No vendor capability assessment is stored in Zeno yet.'),
    'AGI-002': notAvailable('No crypto-agility criteria or assessments are stored in Zeno yet.'),
    'AGI-003': notAvailable('No vendor lifecycle or migration-path assessment is stored in Zeno yet.'),
    'MIG-001': notAvailable('Migration milestones in Zeno have no baseline dates, so on-time delivery cannot be measured.'),
    'MIG-002': risks.length === 0 ? missing(noRisks) : measured({ numerator: verified.length, denominator: risks.length, assessed: risks.length, eligible: risks.length, evidenceAt: riskAt, basis: 'Risk findings set to Resolved that the latest scan of the asset no longer observes, of all findings in the register.' }),
    'MIG-003': notAvailable('No approved budget or cost model is stored in Zeno.'),
  };
}

export function computeZei({ analytics = {}, risks = [], evaluations = [], now = new Date() } = {}) {
  const D = ZEI_DEFINITIONS;
  const nowMs = new Date(now).getTime();
  const src = inputs({ analytics, risks, evaluations });

  const metrics = D.metrics.map((def) => {
    const s = src[def.id] || notAvailable('Not mapped.');
    const value = s.numerator === null || s.numerator === undefined ? null
      : def.rule === 'ratio' ? (s.denominator ? s.numerator / s.denominator : null) : s.numerator;
    const coverage = s.eligible ? s.assessed / s.eligible : null;
    const evidenceAge = s.evidenceAt ? Math.max(0, Math.floor((nowMs - new Date(s.evidenceAt).getTime()) / DAY_MS)) : null;
    const observedScore = value === null || def.rule !== 'ratio' || def.polarity === 'neutral' ? null
      : 100 * (def.polarity === 'lower' ? 1 - value : value);
    const gate = value === null ? 'Missing input'
      : coverage !== null && coverage < (def.minCoverage ?? 0.8) ? 'Insufficient coverage'
        : evidenceAge !== null && evidenceAge > (def.maxAge ?? 30) ? 'Stale evidence'
          : Number(def.weight) > 0 && observedScore === null ? 'Not scorable' : 'Ready';
    const status = gate !== 'Ready' ? gate : Number(def.weight) === 0 ? 'Informational' : priorityOf(observedScore, D.thresholds[def.id]);
    const weightedScore = gate === 'Ready' && def.weight > 0 && observedScore !== null ? observedScore * def.weight : null;
    return {
      ...def, value, numerator: s.numerator, denominator: s.denominator, assessed: s.assessed, eligible: s.eligible,
      coverage, evidenceAt: s.evidenceAt, evidenceAge, observedScore, evidenceGate: gate, status, weightedScore,
      availability: s.availability, basis: s.basis || '', reason: s.reason || '',
    };
  });

  const perspectives = D.perspectives.map((p) => {
    const scored = metrics.filter((m) => m.perspectiveId === p.id && m.weight > 0);
    const ready = scored.filter((m) => m.weightedScore !== null);
    const sum = scored.reduce((n, m) => n + m.weight, 0);
    const score = scored.length && ready.length === scored.length && Math.abs(sum - 1) < 1e-8 ? ready.reduce((n, m) => n + m.weightedScore, 0) : null;
    const blockers = scored.filter((m) => m.weightedScore === null).map((m) => ({ id: m.id, name: m.name, gate: m.evidenceGate, reason: m.reason }));
    return { ...p, score, readyMetrics: ready.length, scoredMetrics: scored.length, status: priorityOf(score, D.thresholds[p.id]), blockers };
  });

  const weightSum = perspectives.reduce((n, p) => n + p.weight, 0);
  const overallScore = perspectives.every((p) => p.score !== null) && Math.abs(weightSum - 1) < 1e-8
    ? perspectives.reduce((n, p) => n + p.score * p.weight, 0) : null;
  const unscored = perspectives.filter((p) => p.score === null);
  const overall = {
    score: overallScore,
    readyMetrics: perspectives.reduce((n, p) => n + p.readyMetrics, 0),
    scoredMetrics: perspectives.reduce((n, p) => n + p.scoredMetrics, 0),
    status: priorityOf(overallScore, D.thresholds.OVERALL),
    note: overallScore === null
      ? `Not scored: ${unscored.length} of ${perspectives.length} perspectives lack the evidence their metrics need. All eight must be scorable; no renormalisation.`
      : 'All eight perspectives are scorable.',
    unscoredPerspectives: unscored.map((p) => p.id),
  };

  return {
    schema: 'zeno-zei/1',
    model: D.model,
    thresholdStatus: D.thresholdStatus,
    thresholds: D.thresholds,
    generatedAt: new Date(nowMs).toISOString(),
    lastEvidenceAt: analytics.methodology?.last_evidence_at || null,
    overall,
    perspectives,
    metrics,
    availability: {
      measured: metrics.filter((m) => m.availability === 'measured').length,
      proxy: metrics.filter((m) => m.availability === 'proxy').length,
      notAvailable: metrics.filter((m) => m.availability === 'not_available').length,
    },
  };
}
