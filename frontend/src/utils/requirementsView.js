import { formatEvidenceUtc } from './uiHelpers.js';

// PAGE-020 Target Requirements: pure view logic (no JSX, so node tests can load it).
// Source: GET /api/enterprise/compliance -> { baselines, evaluations }.
//   baselines: the stored, versioned target policy (compliance_baselines table): id, authority,
//     framework_code, version, name, jurisdiction, applicability_notes, applicability_scope,
//     is_validated, is_active, validated_by, validated_at, controls [{ control_id, requirement, check_type }].
//   evaluations: the server's measured result per control (evaluateComplianceBaselines).
// The page never decides compliance itself: every result shown is the server's.

// Domain of a control, from its check_type (the evaluator's switch). Unknown types stay visible.
export const DOMAINS = ['Transport', 'Ciphers', 'Keys & certificates', 'Post-quantum', 'Governance', 'Other'];

// What evidence the server reads for each check type (a plain description of
// backend governanceOperationsEngine.evaluateComplianceBaselines, not new rules).
export const CHECKS = {
  no_deprecated_tls: { domain: 'Transport', evidence: 'Protocol versions offered by confirmed TLS services (SSL 2.0/3.0, TLS 1.0/1.1 count as failures).' },
  no_deprecated_tls_or_cipher: { domain: 'Transport', evidence: 'Protocol versions of confirmed TLS services, plus implementations the register rates classically broken or weak.' },
  no_broken_or_sweet32_cipher: { domain: 'Ciphers', evidence: 'Symmetric cipher implementations in the cryptographic register (broken or weak ones fail).' },
  min_classical_key_strength: { domain: 'Keys & certificates', evidence: 'Key-establishment, public-key and signature implementations (RSA/DH under 2048 bits or deprecated ones fail).' },
  no_weak_signature_hash: { domain: 'Keys & certificates', evidence: 'Signature and hash implementations (MD5, or SHA-1 used for signatures, fail).' },
  valid_certificate_window: { domain: 'Keys & certificates', evidence: 'X.509 certificates: validity window (expired, not yet valid, implausible dates) and RSA key size.' },
  valid_certificate_and_key_strength: { domain: 'Keys & certificates', evidence: 'X.509 certificates: validity window (expired, not yet valid, implausible dates) and RSA key size.' },
  pqc_kem_or_hybrid_present: { domain: 'Post-quantum', evidence: 'Key-exchange groups of confirmed TLS services (an ML-KEM or hybrid group must be offered or negotiated).' },
  pqc_signature_present: { domain: 'Post-quantum', evidence: 'Certificate public-key algorithms (ML-DSA or SLH-DSA expected).' },
  policy_attestation_required: { domain: 'Governance', evidence: 'An approved policy, key-custody or HSM/KMS document. Network scans cannot prove this.' },
};

export function checkInfo(type) {
  return CHECKS[type] || { domain: 'Other', evidence: `Check “${type || 'not recorded'}” is not described on this page.` };
}

// The server's result statuses, as labels that never read as compliance without evidence.
export const RESULTS = {
  compliant: { label: 'Meets target', tone: 'good', meaning: 'Evidence was checked and nothing failed.' },
  partially_compliant: { label: 'Partly meets', tone: 'mid', meaning: 'Some assets fail, or some assets were not assessed.' },
  non_compliant: { label: 'Does not meet', tone: 'low', meaning: 'Every assessed asset fails.' },
  not_assessed: { label: 'Not assessed', tone: 'none', meaning: 'No evidence of this kind yet, so no result.' },
  not_verified: { label: 'Not verified', tone: 'none', meaning: 'Needs a document; scans cannot prove it.' },
  not_applicable: { label: 'Not measured (baseline off)', tone: 'off', meaning: 'The baseline is not active, so it is target policy only.' },
  missing: { label: 'No result from server', tone: 'none', meaning: 'The server returned no evaluation for this control.' },
};
export const RESULT_ORDER = ['non_compliant', 'partially_compliant', 'not_assessed', 'not_verified', 'compliant', 'not_applicable', 'missing'];
export const resultInfo = (s) => RESULTS[s] || { label: `Unknown (${s})`, tone: 'none', meaning: 'A status this page does not know.' };

const list = (v) => {
  if (Array.isArray(v)) return v;
  if (typeof v === 'string') { try { const p = JSON.parse(v); return Array.isArray(p) ? p : []; } catch { return []; } }
  return [];
};
const obj = (v) => {
  if (v && typeof v === 'object' && !Array.isArray(v)) return v;
  if (typeof v === 'string') { try { const p = JSON.parse(v); return p && typeof p === 'object' ? p : {}; } catch { return {}; } }
  return {};
};

export function approvalOf(b) {
  const validated = Boolean(b?.is_validated);
  const active = Boolean(b?.is_active);
  const when = formatEvidenceUtc(b?.validated_at) || (b?.validated_at ? String(b.validated_at) : '');
  const who = b?.validated_by || '';
  if (active && validated) return { key: 'active', label: 'Active', detail: `Validated and turned on${who ? ` by ${who}` : ''}${when ? `, ${when}` : ''}.` };
  if (validated) return { key: 'validated', label: 'Validated, not active', detail: `Applicability validated${who ? ` by ${who}` : ''}${when ? `, ${when}` : ''}; not turned on.` };
  return { key: 'inactive', label: 'Not active', detail: 'Applicability not validated yet; the baseline is listed as target policy only.' };
}

const fmtScope = (s) => Object.entries(obj(s)).map(([k, v]) => `${k.replace(/_/g, ' ')}: ${Array.isArray(v) ? v.join(', ') : v}`).join('; ');

export function baselineRows(data) {
  return list(data?.baselines).map((b) => {
    const a = approvalOf(b);
    return {
      id: b.id, name: b.name || b.id, authority: b.authority || '', framework_code: b.framework_code || '', version: b.version || '',
      jurisdiction: b.jurisdiction || '', applicability_notes: b.applicability_notes || '', scope: fmtScope(b.applicability_scope ?? b.applicability_scope_json),
      approval: a.label, approval_key: a.key, approval_detail: a.detail, validated_by: b.validated_by || '', validated_at: b.validated_at || '',
      control_count: list(b.controls ?? b.controls_json).length, raw: b,
    };
  });
}

// One row per stored control (the canonical requirement), joined to the server's result.
export function requirementRows(data) {
  const evals = list(data?.evaluations);
  const byKey = new Map(evals.map((e) => [`${e.baseline_id}\u0000${e.control}`, e]));
  const rows = [];
  for (const b of list(data?.baselines)) {
    const a = approvalOf(b);
    for (const c of list(b.controls ?? b.controls_json)) {
      const e = byKey.get(`${b.id}\u0000${c.control_id}`) || null;
      const ci = checkInfo(c.check_type);
      const status = e ? String(e.status || 'missing') : 'missing';
      const appliesToAll = c.check_type === 'policy_attestation_required';
      // A failing count means something only when the server measured the control.
      const measured = ['compliant', 'partially_compliant', 'non_compliant'].includes(status);
      rows.push({
        id: `${b.id}:${c.control_id}`,
        control_id: c.control_id || '',
        requirement: c.requirement || '',
        check_type: c.check_type || '',
        domain: ci.domain,
        evidence_expected: ci.evidence,
        baseline_id: b.id,
        baseline: b.name || b.id,
        standard: [b.framework_code, b.version && `(${b.version})`].filter(Boolean).join(' '),
        authority: b.authority || '',
        version: b.version || '',
        jurisdiction: b.jurisdiction || '',
        applicability_notes: b.applicability_notes || '',
        scope: fmtScope(b.applicability_scope ?? b.applicability_scope_json),
        approval: a.label,
        approval_key: a.key,
        approval_detail: a.detail,
        result: status,
        result_label: resultInfo(status).label,
        result_tone: resultInfo(status).tone,
        result_rank: RESULT_ORDER.indexOf(status) === -1 ? RESULT_ORDER.length : RESULT_ORDER.indexOf(status),
        observations: e ? Number(e.observations) || 0 : null,
        server_evidence: e?.evidence || '',
        gaps: e?.gaps || '',
        actions: e?.actions || '',
        // For a document check the server lists every asset as in scope, not as failing.
        failing_assets: e && !appliesToAll ? list(e.affected_assets) : [],
        scope_assets: e && appliesToAll ? list(e.affected_assets) : [],
        failing_count: e && measured && !appliesToAll ? Number(e.affected_assets_count) || 0 : null,
        raw: { control: c, evaluation: e },
      });
    }
  }
  return rows;
}

export const FILTER_DEFAULTS = { domain: 'ALL', baseline: 'ALL', result: 'ALL', q: '' };
const matches = (r, f, skip) => {
  if (skip !== 'domain' && f.domain !== 'ALL' && r.domain !== f.domain) return false;
  if (skip !== 'baseline' && f.baseline !== 'ALL' && r.baseline_id !== f.baseline) return false;
  if (skip !== 'result' && f.result !== 'ALL' && r.result !== f.result) return false;
  const q = String(f.q || '').trim().toLowerCase();
  if (q && ![r.control_id, r.requirement, r.baseline, r.standard, r.authority, r.domain, r.result_label].join(' ').toLowerCase().includes(q)) return false;
  return true;
};
export function filterRequirements(rows, f = FILTER_DEFAULTS) {
  const ff = { ...FILTER_DEFAULTS, ...f };
  return rows.filter((r) => matches(r, ff));
}
export function facetCounts(rows, f, facet) {
  const ff = { ...FILTER_DEFAULTS, ...f };
  const field = { domain: 'domain', baseline: 'baseline_id', result: 'result' }[facet];
  const base = rows.filter((r) => matches(r, ff, facet));
  const out = { ALL: base.length };
  for (const r of base) out[r[field]] = (out[r[field]] || 0) + 1;
  return out;
}

export function requirementSummary(rows, baselines) {
  const measured = rows.filter((r) => r.approval_key === 'active');
  const by = (s) => measured.filter((r) => r.result === s).length;
  return {
    baselines: baselines.length,
    activeBaselines: baselines.filter((b) => b.approval_key === 'active').length,
    controls: rows.length,
    measuredControls: measured.length,
    targetOnly: rows.length - measured.length,
    meets: by('compliant'), partly: by('partially_compliant'), fails: by('non_compliant'),
    notAssessed: by('not_assessed'), notVerified: by('not_verified'), missing: by('missing'),
  };
}

// Measured result first (worst first), then baseline, then control ID: stable and canonical.
export function sortRequirements(rows) {
  return [...rows].sort((a, b) => (a.result_rank - b.result_rank) || String(a.baseline).localeCompare(String(b.baseline)) || String(a.control_id).localeCompare(String(b.control_id)));
}

export const REQUIREMENT_FIELDS = [
  { key: 'control_id', label: 'Control ID', group: 'Requirement' },
  { key: 'requirement', label: 'Requirement (as stored)', group: 'Requirement' },
  { key: 'domain', label: 'Domain', group: 'Requirement' },
  { key: 'check_type', label: 'Check type', group: 'Requirement' },
  { key: 'evidence_expected', label: 'Evidence expected', group: 'Requirement' },
  { key: 'baseline', label: 'Baseline', group: 'Source and version' },
  { key: 'authority', label: 'Authority', group: 'Source and version' },
  { key: 'standard', label: 'Document and version', group: 'Source and version' },
  { key: 'jurisdiction', label: 'Applies to', group: 'Applicability' },
  { key: 'applicability_notes', label: 'Applicability notes', group: 'Applicability' },
  { key: 'scope', label: 'Scope', group: 'Applicability' },
  { key: 'approval', label: 'Approval state', group: 'Applicability' },
  { key: 'approval_detail', label: 'Approval record', group: 'Applicability' },
  { key: 'result_label', label: 'Result', group: 'Measured compliance (server)' },
  { key: 'observations', label: 'Observations checked', group: 'Measured compliance (server)' },
  { key: 'server_evidence', label: 'Evidence used', group: 'Measured compliance (server)' },
  { key: 'gaps', label: 'Gaps', group: 'Measured compliance (server)' },
  { key: 'actions', label: 'Next action', group: 'Measured compliance (server)' },
  { key: 'failing_count', label: 'Failing assets', group: 'Measured compliance (server)' },
];

export function drawerRecord(row) {
  const out = {};
  for (const f of REQUIREMENT_FIELDS) out[f.key] = row[f.key];
  return out;
}
