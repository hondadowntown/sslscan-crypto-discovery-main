// PAGE-013 Algorithm Inventory: pure logic, shared by the page and its tests.
// A row of algorithm_inventory.all is one algorithm entry: the same name and parameter set within one
// function group (backend key `function_group|name|parameter_set`). An algorithm used for two jobs, such
// as RSA for key transport and for signatures, has one entry in each group. The groups are an exact
// split of `all`, so the group counts add up to the All count.

// Backend order (evidenceProcessor.js NINE_GROUPS); used only when the API sends no group keys.
export const FALLBACK_GROUPS = ['Key Establishment', 'Public-Key Encryption', 'Signatures', 'Symmetric Encryption', 'Hashes', 'MAC', 'Derivation', 'Wrapping', 'Other'];

// Every field of an algorithm entry, as the API sends it, for the Columns chooser and Details.
export const ALGORITHM_FIELDS = [
  { key: 'name', label: 'Algorithm', group: 'Algorithm' },
  { key: 'parameter_set', label: 'Parameter set', group: 'Algorithm' },
  { key: 'family', label: 'Family', group: 'Algorithm' },
  { key: 'key_length', label: 'Key length', group: 'Algorithm' },
  { key: 'function_group', label: 'Function group', group: 'Algorithm' },
  { key: 'purpose', label: 'Purpose', group: 'Algorithm' },
  { key: 'classical_status', label: 'Classical status', group: 'Assessment' },
  { key: 'quantum_status', label: 'Quantum status', group: 'Assessment' },
  { key: 'pqc_status', label: 'PQC status', group: 'Assessment' },
  { key: 'migration_priority', label: 'Migration priority', group: 'Assessment' },
  { key: 'migration_direction', label: 'Migration direction', group: 'Assessment' },
  { key: 'observation_count', label: 'Observations', group: 'Where it is used' },
  { key: 'affected_assets_count', label: 'Assets', group: 'Where it is used' },
  { key: 'affected_services_count', label: 'Services', group: 'Where it is used' },
  { key: 'affected_applications_count', label: 'Applications', group: 'Where it is used' },
  { key: 'endpoints', label: 'Endpoints', group: 'Where it is used' },
  { key: 'evidence_types', label: 'Evidence type', group: 'Evidence' },
  { key: 'id', label: 'Entry ID', group: 'Identifiers' },
];
export const ALGORITHM_DEFAULT_COLUMNS = ['name', 'purpose', 'classical_status', 'quantum_status', 'observation_count'];

export const EVIDENCE_TYPE_LABELS = {
  negotiated: 'Negotiated in a handshake',
  offered_by_server: 'Offered by the server',
  present_in_certificate: 'Present in a certificate',
};

export function groupsOf(inv) {
  const keys = Object.keys(inv?.groups || {});
  if (keys.length) return keys;
  const seen = [...new Set((inv?.all || []).map((a) => a.function_group).filter(Boolean))];
  return [...FALLBACK_GROUPS, ...seen.filter((g) => !FALLBACK_GROUPS.includes(g))];
}

export function algorithmStats(inv) {
  const all = inv?.all || [];
  const groups = groupsOf(inv);
  const perGroup = Object.fromEntries(groups.map((g) => [g, (inv?.groups?.[g] || all.filter((a) => a.function_group === g)).length]));
  const byName = new Map();
  for (const a of all) {
    if (!byName.has(a.name)) byName.set(a.name, new Set());
    byName.get(a.name).add(a.function_group);
  }
  const multiGroup = [...byName].filter(([, s]) => s.size > 1).map(([name, s]) => ({ name, groups: [...s] }));
  return {
    entries: all.length,
    names: byName.size,
    multiGroup,
    perGroup,
    groupSum: Object.values(perGroup).reduce((n, v) => n + v, 0),
    emptyGroups: groups.filter((g) => perGroup[g] === 0),
    observations: all.reduce((n, a) => n + (Number(a.observation_count) || 0), 0),
  };
}

// Page-level search and status filters. They apply before the group split, so every group tab
// count is the number of rows that tab shows.
export function filterAlgorithms(all, { q = '', classical = '', quantum = '' } = {}) {
  const needle = q.trim().toLowerCase();
  return (all || []).filter((a) => {
    if (classical && a.classical_status !== classical) return false;
    if (quantum && a.quantum_status !== quantum) return false;
    if (!needle) return true;
    return [a.name, a.parameter_set, a.family, a.purpose, a.function_group, a.migration_direction, ...(a.endpoints || [])]
      .some((v) => String(v ?? '').toLowerCase().includes(needle));
  });
}

export function countByGroup(rows, groups) {
  const out = Object.fromEntries(groups.map((g) => [g, 0]));
  for (const a of rows) {
    const g = groups.includes(a.function_group) ? a.function_group : (groups.includes('Other') ? 'Other' : null);
    if (g) out[g] += 1;
  }
  return out;
}

export function rowsInGroup(rows, group, groups) {
  if (group === 'ALL') return rows;
  return rows.filter((a) => (groups.includes(a.function_group) ? a.function_group : 'Other') === group);
}

// Filter options from the data, with how many entries have each value.
export function valueOptions(all, key) {
  const m = new Map();
  for (const a of all || []) {
    const v = a[key];
    if (v === null || v === undefined || v === '') continue;
    m.set(v, (m.get(v) || 0) + 1);
  }
  return [...m].sort((x, y) => String(x[0]).localeCompare(String(y[0]))).map(([value, count]) => ({ value, count }));
}

// The register records behind one entry: implementations whose component has the same name,
// function group and parameter set (the component ID covers family too, so several may apply).
export function evidenceFor(alg, register) {
  if (!alg || !register) return [];
  const comps = new Set((register.unique_components || [])
    .filter((u) => u.algorithm === alg.name && u.purpose === alg.function_group && u.parameter_set === alg.parameter_set)
    .map((u) => u.component_id));
  return (register.implementations || []).filter((i) => comps.has(i.component_id));
}

// Why a group is empty, from the data: entries whose stated purpose mentions this job but that the
// classification rules place in another group (for example hashes used as a TLS PRF).
const GROUP_HINTS = {
  Derivation: /\b(PRF|KDF|deriv)/i,
  Wrapping: /\b(wrap|key transport)/i,
};
export function zeroGroupNote(group, all) {
  const re = GROUP_HINTS[group] || new RegExp(group.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'i');
  const related = (all || []).filter((a) => a.function_group !== group && re.test(String(a.purpose || '')));
  const byGroup = new Map();
  for (const a of related) {
    if (!byGroup.has(a.function_group)) byGroup.set(a.function_group, new Set());
    byGroup.get(a.function_group).add(a.name);
  }
  return [...byGroup].map(([g, names]) => ({ group: g, names: [...names] }));
}
