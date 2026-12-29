// Prompt 13: compatibility assessment (DIAGNOSE). Each criterion is a rule of the server's versioned
// catalogue (GET /api/enterprise/rules, backend cryptoRulesEngine.js), with its sources and the
// evidence it needs. Every scanned host gets one outcome per criterion:
//   Fail     the latest scan raised a finding for this rule on the host
//   Pass     the evidence the criterion needs was read and no finding was raised
//   Partial  no finding on the ports that were read, but other ports of the host could not be read
//   Unknown  the evidence is missing: never scanned, the scan could not read it, or no certificate
//   Not applicable  the host has no service the criterion is about (no open port, plaintext only,
//                   or e.g. no TLS service for a TLS criterion)
// The rules store failures only, so a Pass is inferred from read evidence with no finding, and the
// page says so. Nothing here writes: a failed criterion is a candidate for a risk scenario, which a
// person writes in the Quantum Risk Register.

import { classOf, criterionOf } from './riskRegisterView.js';

export const OUTCOMES = {
  fail: { label: 'Fail', meaning: 'The latest scan raised a finding for this criterion.' },
  partial: { label: 'Partial', meaning: 'No finding on the ports that were read; other ports could not be read.' },
  pass: { label: 'Pass', meaning: 'The evidence was read and the rules raised no finding (inferred: the rules record failures only).' },
  unknown: { label: 'Unknown', meaning: 'The evidence this criterion needs is missing.' },
  na: { label: 'Not applicable', meaning: 'The host has no service this criterion is about.' },
};
export const OUTCOME_ORDER = ['fail', 'partial', 'pass', 'unknown', 'na'];

export const CRITERION_CLASSES = {
  classical: 'Classical cryptography',
  pqc: 'PQC compatibility',
};
export const classOfRule = (rule) => (/quantum|pqc/i.test(`${rule.axis} ${rule.category}`) ? 'pqc' : 'classical');

// Which service a criterion's evidence comes from, from the catalogue's evidence_required.
//   tls  - a TLS handshake (protocols, cipher suites)
//   cert - a certificate read over TLS
//   kex  - a key exchange seen over TLS or SSH
export function evidenceDomain(rule) {
  const ev = (rule.evidence_required || []).join(' ');
  if (/certificate|signature|dh_group/i.test(ev)) return 'cert';
  if (/key_exchange/i.test(ev)) return 'kex';
  return 'tls';
}
const DOMAIN_LABEL = { tls: 'TLS service', cert: 'certificate', kex: 'TLS or SSH key exchange' };

const fmtSource = (s) => [s.authority, s.document, s.version && `(${s.version})`, s.section && `§${s.section}`].filter(Boolean).join(' ');

/** Criteria from the catalogue response. */
export function criteriaFrom(catalogue) {
  const rules = Array.isArray(catalogue?.rules) ? catalogue.rules : [];
  return rules.map((r) => ({
    id: r.rule_id,
    version: r.rule_version || catalogue?.ruleset_version || '',
    title: r.title || r.rule_id,
    cls: classOfRule(r),
    axis: r.axis || '',
    severity: r.severity || '',
    domain: evidenceDomain(r),
    evidence_required: r.evidence_required || [],
    sources: (r.authoritative_sources || []).map(fmtSource),
    rationale: r.rationale || '',
    migration_direction: r.migration_direction || '',
  }));
}

/**
 * One host's outcome for one criterion.
 * host: a hostCoverageView.buildHosts() host. findings: the finding rows (riskRegisterView.riskRows)
 * of this rule on this host. hasCert: a certificate was recorded for one of the host's endpoints.
 */
// related: observed findings on this host from a rule outside the catalogue that checks the same
// criterion and class (e.g. an older rule set's CERT-EXPIRED for CERT-LIFECYCLE-INVALID). Such a host
// is never shown as Pass: this criterion's own rule did not judge it, and the other rule found a problem.
export function outcomeFor(criterion, host, findings = [], hasCert = false, related = []) {
  const seen = findings.filter((f) => f.seen === true);
  if (seen.length) return { key: 'fail', reason: `${seen.length} ${seen.length === 1 ? 'finding' : 'findings'} in the latest scan.`, findings: seen };
  if (host.state === 'not_assessed') return { key: 'unknown', reason: 'Never scanned.' };
  if (host.state === 'unknown') return { key: 'unknown', reason: `The scan could not read the host (${host.cause_label}).` };
  if (host.state === 'no_ports') return { key: 'na', reason: 'No open port answered.' };
  if (host.state === 'plaintext') return { key: 'na', reason: 'Plaintext only: no encrypted service.' };
  const tls = host.ports.some((p) => p.code === 'confirmed_tls');
  const ssh = host.ports.some((p) => p.code === 'confirmed_ssh');
  const applies = criterion.domain === 'kex' ? tls || ssh : tls;
  if (!applies) return { key: 'na', reason: `No ${DOMAIN_LABEL[criterion.domain]}: ${ssh ? 'SSH only' : 'none read'}.` };
  if (criterion.domain === 'cert' && !hasCert) return { key: 'unknown', reason: 'TLS was read but no certificate is recorded.' };
  if (related.length) return { key: 'unknown', reason: `A related finding from another rule set is open: ${[...new Set(related.map((f) => f.rule_id))].join(', ')}. This criterion's rule raised none.`, related };
  const earlier = findings.length ? ` ${findings.length} earlier ${findings.length === 1 ? 'finding was' : 'findings were'} not seen again.` : '';
  if (host.unchecked_ports.length) return { key: 'partial', reason: `No finding on the ports read; ${host.unchecked_ports.length} ${host.unchecked_ports.length === 1 ? 'port' : 'ports'} (${host.unchecked_ports.join(', ')}) could not be read.${earlier}` };
  return { key: 'pass', reason: `Read: ${host.protocols.join(', ') || 'TLS/SSH'}; no finding.${earlier}` };
}

/** A criterion's overall outcome from its host outcomes. */
export function overallOutcome(counts) {
  if (counts.fail) return 'fail';
  if (counts.partial || (counts.pass && counts.unknown)) return 'partial';
  if (counts.pass) return 'pass';
  if (counts.unknown) return 'unknown';
  return 'na';
}

/**
 * The assessment: one row per criterion with an outcome per host.
 * findingRows: riskRegisterView rows. assetHost: Map finding asset_id -> host ip (dashboard assets).
 * certHosts: Set of host ips with a recorded certificate.
 */
export function assess(criteria, hosts, findingRows, { assetHost = new Map(), certHosts = new Set() } = {}) {
  const hostOf = (f) => assetHost.get(f.asset_id) || f.asset_id;
  const byRuleHost = new Map();
  for (const f of findingRows) {
    const k = `${f.rule_id}|${hostOf(f)}`;
    if (!byRuleHost.has(k)) byRuleHost.set(k, []);
    byRuleHost.get(k).push(f);
  }
  const ids = new Set(criteria.map((c) => c.id));
  const CLASS = { quantum: 'pqc', conventional: 'classical' };
  const related = new Map(); // criterion|class|host -> observed findings of rules outside the catalogue
  for (const f of findingRows) {
    if (ids.has(f.rule_id) || f.seen !== true) continue;
    const k = `${criterionOf(f.rule_id)}|${CLASS[classOf(f)] || ''}|${hostOf(f)}`;
    if (!related.has(k)) related.set(k, []);
    related.get(k).push(f);
  }
  return criteria.map((c) => {
    const crit = criterionOf(c.id);
    const rows = hosts.map((h) => {
      const fs = byRuleHost.get(`${c.id}|${h.ip}`) || [];
      const rel = related.get(`${crit}|${c.cls}|${h.ip}`) || [];
      const o = outcomeFor(c, h, fs, certHosts.has(h.ip), rel);
      return { ip: h.ip, application: h.application, host_state: h.state_label, scan_id: h.scan_id, last_assessed: h.last_assessed_text, outcome: o.key, reason: o.reason, findings: o.findings || [], related: o.related || [], all_findings: fs };
    }).sort((a, b) => OUTCOME_ORDER.indexOf(a.outcome) - OUTCOME_ORDER.indexOf(b.outcome) || a.ip.localeCompare(b.ip, undefined, { numeric: true }));
    const counts = Object.fromEntries(OUTCOME_ORDER.map((k) => [k, rows.filter((r) => r.outcome === k).length]));
    const failing = rows.flatMap((r) => r.findings);
    return { ...c, hosts: rows, counts, outcome: overallOutcome(counts), failing_ids: failing.map((f) => f.id), failing_assets: rows.filter((r) => r.outcome === 'fail').length };
  }).sort((a, b) => OUTCOME_ORDER.indexOf(a.outcome) - OUTCOME_ORDER.indexOf(b.outcome) || b.failing_assets - a.failing_assets || a.id.localeCompare(b.id));
}

/** Findings whose rule is not a criterion of this catalogue (an older or other rule set), by rule. */
export function outsideCatalogue(criteria, findingRows) {
  const ids = new Set(criteria.map((c) => c.id));
  const m = new Map();
  for (const f of findingRows) {
    if (ids.has(f.rule_id)) continue;
    const g = m.get(f.rule_id) || { rule_id: f.rule_id, versions: new Set(), count: 0, assets: new Set(), title: f.title };
    g.count += 1; g.assets.add(f.asset_id); if (f.rule_version) g.versions.add(f.rule_version);
    m.set(f.rule_id, g);
  }
  return [...m.values()].map((g) => ({ ...g, versions: [...g.versions].sort(), assets: g.assets.size })).sort((a, b) => b.count - a.count);
}

export function assessmentSummary(rows) {
  const by = (k) => rows.filter((r) => r.outcome === k).length;
  return {
    criteria: rows.length,
    ...Object.fromEntries(OUTCOME_ORDER.map((k) => [k, by(k)])),
    classical: rows.filter((r) => r.cls === 'classical').length,
    pqc: rows.filter((r) => r.cls === 'pqc').length,
    candidates: rows.filter((r) => r.outcome === 'fail').length,
  };
}
