import { facetCounts, filterRisks, FILTER_DEFAULTS as RISK_FILTERS } from './riskRegisterView.js';

// PAGE-021 Migration Roadmap: pure view logic (no JSX, so node tests can load it).
// Backlog = the risk register (GET /api/risk/register via riskRegisterView.riskRows). Waves use the
// names of the server's task builder (backend governanceOperationsEngine.buildMigrationTasksFromAnalytics):
// classical issue -> Wave 1; quantum issue in key establishment -> Wave 2; other quantum issue -> Wave 3.
// The server's migration tasks are not sent to the page by any API yet, so the page places each risk
// with the same rule from the risk's channel and rule ID, and shows the basis on every row.

export const WAVES = [
  {
    id: 'wave1',
    name: 'Wave 1 (Immediate Classical Hygiene)',
    short: 'Classical hygiene',
    criteria: 'Risks against classical security: broken, weak or deprecated protocols, ciphers, keys, signatures and certificates. These are exposed today, before any quantum computer.',
    dependencies: 'None recorded by the task builder.',
  },
  {
    id: 'wave2',
    name: 'Wave 2 (Hybrid PQC Key Exchange — HNDL)',
    short: 'Hybrid PQC key exchange',
    criteria: 'Quantum risks in key exchange: classical key establishment that recorded traffic could later be decrypted with (harvest now, decrypt later).',
    dependencies: 'Hybrid ML-KEM needs TLS 1.3 on the service; the task builder adds “Requires TLS 1.3 Protocol Upgrade” where TLS 1.3 is missing.',
  },
  {
    id: 'wave3',
    name: 'Wave 3 (PKI & PQC Signatures)',
    short: 'PKI & PQC signatures',
    criteria: 'Other quantum risks: signatures, certificates and PKI, and symmetric or hash strength.',
    dependencies: 'The CA hierarchy and client trust stores must support FIPS 204 ML-DSA or composite certificates before cut-over.',
  },
];
export const UNASSIGNED = { id: 'unassigned', name: 'Not placed in a wave', short: 'Not placed', criteria: 'The rule records no channel and its rule ID is not in a known family, so the page cannot tell which wave it belongs to.', dependencies: '—' };
export const WAVE_IDS = [...WAVES.map((w) => w.id), UNASSIGNED.id];
export const waveById = (id) => WAVES.find((w) => w.id === id) || UNASSIGNED;

const KEX_RULE = /KEX|KEM|CHANNEL|HYBRID|HNDL/i;

// row: a riskRegisterView.riskRows() row.
export function waveOf(row) {
  if (row.channel === 'Classical') {
    return { wave: 'wave1', basis: `Classical risk (${row.channel_derived ? `rule ID family ${String(row.rule_id).split('-')[0]}-` : 'channel recorded by the rule'})` };
  }
  if (row.channel === 'Quantum') {
    const src = row.channel_derived ? `rule ID family ${String(row.rule_id).split('-')[0]}-` : 'channel recorded by the rule';
    return KEX_RULE.test(row.rule_id)
      ? { wave: 'wave2', basis: `Quantum risk in key exchange (${src}; rule ${row.rule_id})` }
      : { wave: 'wave3', basis: `Quantum risk outside key exchange (${src}; rule ${row.rule_id})` };
  }
  return { wave: 'unassigned', basis: 'No channel recorded and rule ID family unknown' };
}

export function backlogRows(riskRowsList) {
  return riskRowsList.map((r) => {
    const w = waveOf(r);
    return { ...r, wave: w.wave, wave_name: waveById(w.wave).name, wave_basis: w.basis };
  });
}

export const BACKLOG_FILTERS = { ...RISK_FILTERS, wave: 'ALL' };
export function filterBacklog(rows, f = BACKLOG_FILTERS) {
  const ff = { ...BACKLOG_FILTERS, ...f };
  return filterRisks(rows.filter((r) => ff.wave === 'ALL' || r.wave === ff.wave), ff);
}
// Counts for a register filter's options (severity, state, seen) within the chosen wave.
export function backlogFacets(rows, f, facet) {
  const ff = { ...BACKLOG_FILTERS, ...f };
  return facetCounts(rows.filter((r) => ff.wave === 'ALL' || r.wave === ff.wave), ff, facet);
}
export function waveCounts(rows, f = BACKLOG_FILTERS) {
  const base = filterBacklog(rows, { ...f, wave: 'ALL' });
  const out = { ALL: base.length };
  for (const r of base) out[r.wave] = (out[r.wave] || 0) + 1;
  return out;
}

// Progress, with its basis spelled out: "treated" is the register state (a person's record);
// "verified" is a treated risk that the latest scan of its asset no longer finds (scan evidence).
export function progressOf(rows) {
  const n = (fn) => rows.filter(fn).length;
  const total = rows.length;
  const resolved = n((r) => r.state_key === 'resolved');
  const verified = n((r) => r.state_key === 'resolved' && r.seen === false);
  return {
    total,
    open: n((r) => r.state_key === 'open'),
    progress: n((r) => r.state_key === 'progress'),
    resolved,
    other: n((r) => r.state_key === 'other'),
    verified,
    stillSeen: n((r) => r.state_key === 'resolved' && r.seen === true),
    unseenNotTreated: n((r) => r.state_key !== 'resolved' && r.seen === false),
    critical: n((r) => r.severity === 'Critical'),
    assets: new Set(rows.map((r) => r.asset_id).filter(Boolean)).size,
    treatedPct: total ? Math.round((resolved / total) * 100) : null,
    verifiedPct: total ? Math.round((verified / total) * 100) : null,
  };
}

export function waveSummaries(rows) {
  const ids = WAVE_IDS.filter((id) => id !== 'unassigned' || rows.some((r) => r.wave === 'unassigned'));
  return ids.map((id) => {
    const w = waveById(id);
    const own = rows.filter((r) => r.wave === id);
    return { ...w, ...progressOf(own), asset_list: [...new Set(own.map((r) => r.asset_id).filter(Boolean))].sort() };
  });
}

// Wave summary CSV (the roadmap export). The previous columns were Wave, Horizon, Title, Standard,
// Impacted Hosts Count, Impacted Hosts; horizon and standard have no source, the rest is kept.
export const WAVE_EXPORT_COLUMNS = [
  { key: 'name', label: 'Wave' },
  { key: 'criteria', label: 'Criteria' },
  { key: 'dependencies', label: 'Dependencies' },
  { key: 'total', label: 'Backlog Items' },
  { key: 'open', label: 'Open' },
  { key: 'progress', label: 'In Progress' },
  { key: 'resolved', label: 'Resolved (Treated)' },
  { key: 'verified', label: 'Verified by Latest Scan' },
  { key: 'stillSeen', label: 'Resolved but Still Seen' },
  { key: 'assets', label: 'Impacted Hosts Count' },
  { key: 'asset_list', label: 'Impacted Hosts' },
];

// A risk's verification state: treatment (a person's record) against the latest scan (evidence).
export function verificationOf(r) {
  if (r.state_key === 'resolved' && r.seen === false) return { key: 'verified', label: 'Verified: not seen in latest scan' };
  if (r.state_key === 'resolved' && r.seen === true) return { key: 'still', label: 'Resolved, still seen in latest scan' };
  if (r.state_key === 'resolved') return { key: 'unknown', label: 'Resolved, latest scan result not recorded' };
  if (r.seen === false) return { key: 'unseen', label: 'Not seen in latest scan, not yet resolved' };
  return { key: 'pending', label: 'Awaiting fix and a later scan' };
}
