import { baselineRows, requirementRows, resultInfo, RESULTS, RESULT_ORDER } from './requirementsView.js';
import { can } from './usersView.js';

// PAGE-033 Compliance Frameworks: pure view logic (no JSX, so node tests can load it).
// Source: GET /api/enterprise/compliance -> { baselines, evaluations } (backend routes/enterprise.js,
// services/governanceOperationsEngine.evaluateComplianceBaselines). Change: POST
// /api/enterprise/baselines/:id/validate-activate (requirePermission write:compliance_validate,
// audit action baseline_activation_changed). Rows, results and approval labels are the PAGE-020
// Target Requirements helpers, so both pages read the same data the same way.

// What turning a framework on or off changes, as the server code does it today.
export const EFFECT = 'Turning a framework on only decides whether the server measures its controls against scan evidence. Results are shown here, on Target Requirements and in compliance reports. It does not change readiness scores, policy rules or scans. On does not mean compliant: each control has its own result.';

// Measurement state of a framework: deliberately worded so it never reads as a compliance result.
export function measuringOf(b) {
  if (b?.is_active && b?.is_validated) return { key: 'on', label: 'Measuring', detail: 'Its controls are measured against scan evidence.' };
  if (b?.is_active) return { key: 'on-unvalidated', label: 'On, not validated', detail: 'Stored as on but applicability is not validated, so the server does not measure it.' };
  return { key: 'off', label: 'Not measuring', detail: 'Target policy only: its controls are listed, not measured.' };
}

// Result groups for the summary. "Unknown" collects every state that is not a measured result.
export const GROUPS = [
  { key: 'meets', label: 'Meets', statuses: ['compliant'] },
  { key: 'partly', label: 'Partly meets', statuses: ['partially_compliant'] },
  { key: 'fails', label: 'Does not meet', statuses: ['non_compliant'] },
  { key: 'unknown', label: 'Unknown', statuses: ['not_assessed', 'not_verified', 'missing'] },
  { key: 'off', label: 'Not measured', statuses: ['not_applicable'] },
];
const groupOf = (status) => (GROUPS.find((g) => g.statuses.includes(status)) || GROUPS[3]).key;

export function summaryOf(rows) {
  const out = Object.fromEntries(GROUPS.map((g) => [g.key, 0]));
  for (const r of rows) out[groupOf(r.result)] += 1;
  out.total = rows.length;
  return out;
}

export function summaryText(s) {
  if (!s.total) return 'No controls stored.';
  if (s.off === s.total) return `${s.total} control${s.total === 1 ? '' : 's'}, not measured`;
  return GROUPS.filter((g) => s[g.key]).map((g) => `${s[g.key]} ${g.label.toLowerCase()}`).join(' · ');
}

// Every framework with its rows, in server order (active first, then oldest).
export function frameworksOf(data) {
  const rows = requirementRows(data);
  return baselineRows(data).map((b) => {
    const controls = rows.filter((r) => r.baseline_id === b.id)
      .sort((a, c) => (a.result_rank - c.result_rank) || String(a.control_id).localeCompare(String(c.control_id)));
    return { ...b, measuring: measuringOf(b.raw), controls, summary: summaryOf(controls) };
  });
}

// The result cell: label, and what the number means for this status. Counts appear only when measured.
export function resultCell(r) {
  const info = resultInfo(r.result);
  let count = '';
  if (r.failing_count !== null && r.failing_count > 0) count = `${r.failing_count} failing asset${r.failing_count === 1 ? '' : 's'}`;
  else if (r.failing_count === 0) count = 'No failing asset';
  else if (r.scope_assets.length) count = `${r.scope_assets.length} asset${r.scope_assets.length === 1 ? '' : 's'} in scope, not failing`;
  return { label: info.label, tone: info.tone, meaning: info.meaning, count, unknown: groupOf(r.result) === 'unknown' };
}

export const RESULT_LEGEND = RESULT_ORDER.map((k) => ({ key: k, ...RESULTS[k] }));

// Who may change measurement. The server enforces it; this only explains it before trying.
export const PERMISSION = 'write:compliance_validate';
export function changeCue(role) {
  if (!role) return { allowed: null, text: 'Turning frameworks on or off needs the admin or architect role. The server checks it when you save; this page does not know your role.' };
  if (can(role, PERMISSION)) return { allowed: true, text: `You are signed in as ${role} and can turn frameworks on or off. Each change is recorded in the audit log.` };
  return { allowed: false, text: `You are signed in as ${role}. Only the admin or architect role can turn frameworks on or off; you can read everything.` };
}

// The exact body the page sent before (unchanged API contract).
export function activationBody(b, on, confirmed) {
  return { is_active: Boolean(on), applicability_confirmed: on ? Boolean(confirmed) : Boolean(b?.is_validated) };
}

// What the confirmation dialog says will happen.
export function changeLines(fw, on) {
  const n = fw.controls.length;
  const c = `${n} control${n === 1 ? '' : 's'}`;
  if (on) {
    return [
      `The server starts measuring its ${c} against scan evidence. Results show here, on Target Requirements and in compliance reports.`,
      'Controls without evidence show as Not assessed or Not verified. Turning it on does not make anything compliant.',
      'Readiness scores, policy rules and scans do not change.',
      'You confirm that these requirements apply to your organization. This and your name are stored with the framework and written to the audit log.',
    ];
  }
  return [
    `The server stops measuring its ${c}; they show as Not measured. Results are worked out on each load and nothing is stored, so none is lost. Turning it on again brings them back.`,
    'It drops out of Target Requirements results and compliance reports.',
    'Readiness scores, policy rules and scans do not change. The change is written to the audit log.',
  ];
}

// Before saving, the page reads the framework again. If someone else changed it, nothing is sent.
export function conflictOf(seen, latest) {
  if (!latest) return 'This framework is no longer on the server. Reload the page.';
  if (Boolean(latest.is_active) !== Boolean(seen.is_active) || Boolean(latest.is_validated) !== Boolean(seen.is_validated)) {
    return `Someone changed this framework while you were looking at it: it is now ${measuringOf(latest).label.toLowerCase()}${latest.validated_by ? ` (by ${latest.validated_by})` : ''}. Nothing was sent; check it and try again.`;
  }
  return '';
}
