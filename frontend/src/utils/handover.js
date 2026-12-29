// Prompt 23: contextual handovers between DISCOVER, DIAGNOSE, DESIGN and DRIVE. Each handover carries
// the identifiers of the source records (through focusHandoff, read once by the next page) and the
// shared scope context (prompt 22, kept for the tab), so nobody re-enters data or searches for the same
// records again. Nothing is copied or written: the next page opens the same records. Pure logic only.
import { assetIndex } from './riskRegisterView.js';
import { OUTCOME_ORDER } from './compatibilityView.js';

export const HANDOVERS = [
  { id: 'evidence-compat', from: 'DISCOVER', to: 'DIAGNOSE', label: 'Collected evidence → compatibility assessment', carries: 'host' },
  { id: 'finding-scenario', from: 'DIAGNOSE', to: 'DIAGNOSE', label: 'Findings → risk scenario', carries: 'finding ids' },
  { id: 'treatment-plan', from: 'DIAGNOSE', to: 'DESIGN', label: 'Approved risk treatment → migration planning', carries: 'risk scenario id' },
  { id: 'activity-validation', from: 'DESIGN', to: 'DRIVE', label: 'Migration activity → implementation validation', carries: 'activity id, its hosts' },
];

// Assessed or Treated: rated and taken forward for treatment (the same rule as traceView).
export const PLANNABLE_STATES = ['Assessed', 'Treated'];

/** Whether a risk scenario's treatment can be taken into migration planning, and why not. */
export function planReadiness(s) {
  if (!s) return { ok: false, text: '' };
  if (PLANNABLE_STATES.includes(s.state)) return { ok: true, text: `Opens the migration activities that treat the ${s.finding_count ?? (s.finding_ids || []).length} linked findings.` };
  if (s.state === 'Draft') return { ok: false, text: 'Assess it first: a draft has no approved treatment to plan.' };
  if (s.state === 'Accepted') return { ok: false, text: 'The risk is accepted as it is: no migration is planned for it.' };
  if (s.state === 'Closed') return { ok: false, text: 'The scenario is closed: there is nothing left to plan.' };
  return { ok: false, text: `State “${s.state}” has no treatment to plan.` };
}

/**
 * Findings that belong in one risk scenario with `finding`: the same rule on the same application,
 * not yet resolved. The finding itself comes first. Returns ids and a draft title and description.
 */
export function scenarioFromFinding(finding, rows, assets) {
  const idx = assets instanceof Map ? assets : assetIndex(assets);
  const app = idx.get(finding.asset_id)?.application || 'Not recorded';
  const same = rows.filter((r) => r.id !== finding.id && r.rule_id === finding.rule_id && r.state_key !== 'resolved'
    && (idx.get(r.asset_id)?.application || 'Not recorded') === app);
  const ids = [finding.id, ...same.map((r) => r.id)];
  const where = app === 'Not recorded' ? 'assets without a recorded application' : app;
  return {
    ids,
    application: app,
    draft: {
      title: `${finding.title} on ${where}`.slice(0, 255),
      description: `Developed from finding ${finding.id} (${finding.rule_id}) on ${finding.asset_id}.${same.length ? ` ${same.length} more open ${same.length === 1 ? 'finding' : 'findings'} with the same rule on ${where} ${same.length === 1 ? 'is' : 'are'} preselected; unselect any that do not belong.` : ''}`,
    },
  };
}

/** Initiatives whose findings a risk scenario links (traceInitiatives map). */
export function initiativesForScenario(initiatives, trace, scenarioId) {
  return initiatives.filter((i) => (trace?.get(i.id)?.scenarios || []).some((s) => s.id === scenarioId));
}

/** What a validation scan of one migration activity must cover: its hosts. */
export function validationTargets(activity, assets) {
  const host = new Map((Array.isArray(assets) ? assets : []).map((a) => [a.id, String(a.host || '').trim()]));
  const hosts = [...new Set(activity.asset_ids.map((id) => host.get(id) || '').filter(Boolean))].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  return { activity: activity.id, label: `${activity.title} on ${activity.system}`, hosts };
}
export const encodeTargets = (t) => JSON.stringify({ activity: t.activity, label: t.label, hosts: t.hosts.slice(0, 200) });
export function decodeTargets(v) {
  try {
    const x = JSON.parse(v);
    if (!x || !Array.isArray(x.hosts)) return null;
    return { activity: String(x.activity || ''), label: String(x.label || '').slice(0, 300), hosts: x.hosts.map(String).filter(Boolean).slice(0, 200) };
  } catch { return null; }
}

/**
 * Saved scopes that cover the hosts (from buildArchitectureView views): a host found by a scan of the
 * scope, or a target address equal to it. Each with the hosts it covers and whether it can start.
 */
export function scopesForHosts(views, hosts, canStart = () => false) {
  const want = new Set(hosts);
  const out = [];
  for (const v of views || []) {
    const have = new Set([...(v.hosts || []).map((h) => String(h.host)), ...(v.zones || []).flatMap((z) => z.targets || []).map((t) => String(t.address))]);
    const covered = [...want].filter((h) => have.has(h));
    if (covered.length) out.push({ id: v.scope.id, name: v.scope.application_name, hosts: covered, startable: canStart(v) });
  }
  const seen = new Set(out.flatMap((s) => s.hosts));
  return { scopes: out.sort((a, b) => b.hosts.length - a.hosts.length), uncovered: hosts.filter((h) => !seen.has(h)) };
}

/** One host's outcome for every applicable criterion (compatibilityView.assess rows), failures first. */
export function hostCompatibility(rows, ip) {
  return rows.map((c) => ({ c, h: c.hosts.find((x) => x.ip === ip) }))
    .filter(({ h }) => h && h.outcome !== 'na')
    .map(({ c, h }) => ({ id: c.id, title: c.title, outcome: h.outcome, reason: h.reason, findings: h.findings.map((f) => f.id) }))
    .sort((a, b) => OUTCOME_ORDER.indexOf(a.outcome) - OUTCOME_ORDER.indexOf(b.outcome) || a.id.localeCompare(b.id));
}
