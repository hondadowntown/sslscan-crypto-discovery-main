// Cryptographic Asset Register (GET /api/enterprise/dashboard → crypto_register).
// One implementation record = one algorithm used on one endpoint (built in backend
// src/services/evidenceProcessor.js recordCryptoItem). These definitions name every field of that
// record, so the table, the column chooser, row details and the CSV all describe the same data.

export const FIELD_GROUPS = ['Where', 'Cryptography', 'Assessment', 'Evidence', 'Identifiers'];

// Every field of an implementation record, in display order.
export const IMPLEMENTATION_FIELDS = [
  { key: 'asset_name', label: 'Asset', group: 'Where' },
  { key: 'endpoint', label: 'Endpoint', group: 'Where' },
  { key: 'application', label: 'Application', group: 'Where' },
  { key: 'environment', label: 'Environment', group: 'Where' },
  { key: 'protocol_version', label: 'Protocol / version', group: 'Cryptography' },
  { key: 'algorithm', label: 'Algorithm', group: 'Cryptography' },
  { key: 'family', label: 'Family', group: 'Cryptography' },
  { key: 'purpose', label: 'Purpose', group: 'Cryptography' },
  { key: 'key_length', label: 'Key length', group: 'Cryptography' },
  { key: 'parameter_set', label: 'Parameters', group: 'Cryptography' },
  { key: 'cipher_suite', label: 'Cipher suite', group: 'Cryptography' },
  { key: 'named_group', label: 'Named group', group: 'Cryptography' },
  { key: 'pk_or_sig_algorithm', label: 'Public-key / signature algorithm', group: 'Cryptography' },
  { key: 'protection_state', label: 'Protection state', group: 'Cryptography' },
  { key: 'classical_security', label: 'Classical security', group: 'Assessment' },
  { key: 'quantum_classification', label: 'Quantum classification', group: 'Assessment' },
  { key: 'pqc_status', label: 'PQC status', group: 'Assessment' },
  { key: 'compliance_status', label: 'Compliance', group: 'Assessment' },
  { key: 'migration_priority', label: 'Migration priority', group: 'Assessment' },
  { key: 'migration_direction', label: 'Migration direction', group: 'Assessment' },
  { key: 'claim_type', label: 'Claim type', group: 'Evidence' },
  { key: 'confidence', label: 'Confidence', group: 'Evidence' },
  { key: 'discovery_method', label: 'Discovery method', group: 'Evidence' },
  { key: 'tool_version', label: 'Tool / version', group: 'Evidence' },
  { key: 'observed_at', label: 'Observed at', group: 'Evidence' },
  { key: 'evidence', label: 'Evidence detail', group: 'Evidence' },
  { key: 'component_id', label: 'Component ID', group: 'Identifiers' },
  { key: 'implementation_id', label: 'Implementation ID', group: 'Identifiers' },
  { key: 'observation_id', label: 'Observation ID', group: 'Identifiers' },
  { key: 'asset_id', label: 'Asset ID', group: 'Identifiers' },
  { key: 'service_id', label: 'Service ID', group: 'Identifiers' },
];

// Columns an analyst needs first; everything else is one click away (Columns, or Details).
export const IMPLEMENTATION_DEFAULT_COLUMNS = [
  'asset_name', 'application', 'protocol_version', 'algorithm', 'purpose', 'key_length',
  'classical_security', 'quantum_classification', 'pqc_status', 'migration_priority',
];

const EMPTY = new Set(['', '—', '-', 'N/A']);
export const isEmptyValue = (v) => v === null || v === undefined || (typeof v === 'string' && EMPTY.has(v.trim()))
  || (typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length === 0) || (Array.isArray(v) && v.length === 0);

export function formatValue(key, v) {
  if (isEmptyValue(v)) return '';
  if (key === 'confidence' && typeof v === 'number') return `${Math.round(v * 100)}%`;
  if (key === 'key_length' && (typeof v === 'number' || /^\d+$/.test(String(v)))) return `${v}-bit`;
  if (key === 'observed_at') {
    const d = new Date(v);
    return Number.isNaN(d.getTime()) ? String(v) : d.toLocaleString();
  }
  if (Array.isArray(v)) return v.join(', ');
  if (typeof v === 'object') return Object.entries(v).map(([k, x]) => `${k}: ${typeof x === 'object' ? JSON.stringify(x) : x}`).join('; ');
  return String(v);
}

const humanize = (k) => k.replace(/_/g, ' ').replace(/^./, (c) => c.toUpperCase());

// Row details: every field of the record, grouped. Fields not in the definition list are kept
// (under "Other"), so nothing the API sends is hidden. A field may carry format(value, row);
// formatEmpty: true also formats an empty value (for a field whose absence means something).
export function detailGroups(row, fields = IMPLEMENTATION_FIELDS) {
  const known = new Set(fields.map((f) => f.key));
  const groups = [];
  const order = [...new Set(fields.map((f) => f.group))];
  for (const g of order) {
    const items = fields.filter((f) => f.group === g && f.key in (row || {}))
      .map((f) => {
        const value = f.format ? (isEmptyValue(row[f.key]) && !f.formatEmpty ? '' : String(f.format(row[f.key], row) ?? '')) : formatValue(f.key, row[f.key]);
        return { key: f.key, label: f.label, value, empty: value === '' };
      });
    if (items.length) groups.push({ group: g, items });
  }
  const other = Object.keys(row || {}).filter((k) => !known.has(k))
    .map((k) => ({ key: k, label: humanize(k), value: formatValue(k, row[k]), empty: isEmptyValue(row[k]) }));
  if (other.length) groups.push({ group: 'Other', items: other });
  return groups;
}

// Generic field list for the other register views (components, algorithms, affected assets).
export function fieldsFromColumns(columns, group = 'Record') {
  return columns.map((c) => ({ key: c.key, label: c.label, group }));
}

// Counts, stated honestly: implementation rows vs distinct implementation IDs, and whether the
// "endpoint observations" list is the same records as the implementation list.
export function registerStats(reg) {
  const impls = Array.isArray(reg?.implementations) ? reg.implementations : [];
  const obs = Array.isArray(reg?.endpoint_observations) ? reg.endpoint_observations : [];
  const ids = new Set(impls.map((r) => r.implementation_id).filter(Boolean));
  const obsIds = new Set(obs.map((r) => r.observation_id).filter(Boolean));
  const implObsIds = new Set(impls.map((r) => r.observation_id).filter(Boolean));
  const sameAsImplementations = obs.length === impls.length
    && obsIds.size === implObsIds.size && [...obsIds].every((x) => implObsIds.has(x));
  const fieldKeys = new Set();
  for (const r of impls) for (const k of Object.keys(r)) fieldKeys.add(k);
  return {
    components: (reg?.unique_components || []).length,
    rows: impls.length,
    distinct: ids.size,
    repeated: Math.max(0, impls.length - ids.size),
    observations: obs.length,
    sameAsImplementations,
    algorithms: (reg?.algorithm_summaries || []).length,
    assets: (reg?.affected_assets || []).length,
    fields: fieldKeys.size,
  };
}
