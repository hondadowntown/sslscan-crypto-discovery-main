// Scope import: CSV / JSON templates, parsing and validation.
// One CSV row = one target; rows with the same application_name become one scope.
import {
  ASSET_TYPES,
  ASSET_TYPE_PROFILES,
  CONFIDENTIALITY_PERIOD_OPTIONS,
  CRITICALITY_OPTIONS,
  DATA_CLASSIFICATION_OPTIONS,
  DB_ENGINE_PORTS,
  DEPLOYMENT_MODELS,
  DEVICE_OS_OPTIONS,
  ENVIRONMENTS,
  HOSTING_PLATFORMS,
  NETWORK_DEVICE_TYPES,
} from './uiHelpers.js';
import { checkPorts, checkTarget } from './scopeValidation.js';

export const CSV_COLUMNS = [
  'application_name', 'environment', 'deployment_model', 'application_criticality', 'data_classification',
  'confidentiality_period', 'target', 'asset_name', 'asset_type', 'ports', 'hosting_platform', 'location',
  'device_os', 'db_engine', 'dns_zone', 'jwks_url',
];

const SAMPLE = [
  {
    application_name: 'Core Banking', environment: 'Production', deployment_model: 'Hybrid', application_criticality: 'Critical',
    data_classification: 'Highly Confidential', confidentiality_period: '10–20 years',
    targets: [
      { target: 'bank.example.com', asset_name: 'Public portal', asset_type: 'Web / App Server', ports: '443', hosting_platform: 'Microsoft Azure', location: 'West Europe' },
      { target: '10.10.5.20', asset_name: 'Core DB', asset_type: 'Database', db_engine: 'Oracle', hosting_platform: 'On-premises', location: 'Riyadh DC' },
      { target: '10.10.1.1', asset_name: 'Edge firewall', asset_type: 'Firewall', device_os: 'FortiGate (FortiOS)', hosting_platform: 'On-premises', location: 'Riyadh DC' },
      { target: '10.10.8.0/24', asset_name: 'App subnet', hosting_platform: 'On-premises', location: 'Riyadh DC' },
    ],
  },
  {
    application_name: 'HR Portal', environment: 'UAT', deployment_model: 'On-premises', application_criticality: 'Medium',
    data_classification: 'Confidential', confidentiality_period: '5–10 years',
    targets: [
      { target: 'hr-uat.example.local', asset_type: 'Web / App Server', ports: '443, 8443', hosting_platform: 'On-premises' },
      { target: 'ns1.example.com', asset_type: 'DNS Server', dns_zone: 'example.com', hosting_platform: 'On-premises' },
    ],
  },
];

const csvCell = (v) => {
  const s = String(v ?? '');
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

export function csvTemplate() {
  const rows = [];
  for (const app of SAMPLE) {
    for (const t of app.targets) {
      rows.push(CSV_COLUMNS.map((c) => csvCell(t[c] ?? app[c] ?? '')).join(','));
    }
  }
  return `${CSV_COLUMNS.join(',')}\n${rows.join('\n')}\n`;
}

export function jsonTemplate() {
  return `${JSON.stringify({ scopes: SAMPLE }, null, 2)}\n`;
}

// Allowed values, shown in the help and used to validate.
export const ALLOWED = {
  environment: ENVIRONMENTS,
  deployment_model: DEPLOYMENT_MODELS,
  application_criticality: CRITICALITY_OPTIONS,
  data_classification: DATA_CLASSIFICATION_OPTIONS,
  confidentiality_period: CONFIDENTIALITY_PERIOD_OPTIONS,
  asset_type: ASSET_TYPES,
  hosting_platform: HOSTING_PLATFORMS,
  device_os: DEVICE_OS_OPTIONS,
  db_engine: Object.keys(DB_ENGINE_PORTS),
};

const norm = (s) => String(s ?? '').toLowerCase().replace(/[–—]/g, '-').replace(/[^a-z0-9]+/g, '');

// Case- and punctuation-insensitive match against the allowed list ("1-5 years" = "1–5 years").
function pick(field, value, fallback) {
  const raw = String(value ?? '').trim();
  if (!raw) return { value: fallback };
  const hit = ALLOWED[field].find((o) => norm(o) === norm(raw));
  return hit ? { value: hit } : { value: fallback, error: `${field.replace(/_/g, ' ')} "${raw}" is not one of: ${ALLOWED[field].join(', ')}` };
}

export function parseCsv(text) {
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  const src = String(text || '').replace(/^\uFEFF/, '');
  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (quoted) {
      if (ch === '"' && src[i + 1] === '"') { cell += '"'; i++; } else if (ch === '"') quoted = false; else cell += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === ',' || ch === ';' || ch === '\t') { row.push(cell); cell = ''; }
    else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && src[i + 1] === '\n') i++;
      row.push(cell); rows.push(row); row = []; cell = '';
    } else cell += ch;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  const clean = rows.filter((r) => r.some((c) => String(c).trim()));
  if (!clean.length) return [];
  const header = clean[0].map((h) => norm(h));
  const key = (h) => CSV_COLUMNS.find((c) => norm(c) === h) || (h === 'ipaddress' || h === 'host' || h === 'hostname' || h === 'subnet' ? 'target' : null);
  const cols = header.map(key);
  if (!cols.includes('target')) throw new Error('The CSV needs a "target" column (IP, host name or subnet).');
  return clean.slice(1).map((r, idx) => {
    const o = { _row: idx + 2 };
    cols.forEach((c, i) => { if (c) o[c] = String(r[i] ?? '').trim(); });
    return o;
  });
}

// CSV rows or JSON → flat rows with the scope fields on each row.
export function rowsFromFile(name, text) {
  if (/\.json$/i.test(name) || /^\s*[[{]/.test(text)) {
    let data;
    try { data = JSON.parse(text); } catch (err) { throw new Error(`The JSON file could not be read: ${err.message}`); }
    const scopes = Array.isArray(data) ? data : Array.isArray(data.scopes) ? data.scopes : [data];
    const rows = [];
    scopes.forEach((s, si) => {
      const targets = Array.isArray(s.targets) ? s.targets : [];
      if (!targets.length) rows.push({ ...s, targets: undefined, _row: `scope ${si + 1}` });
      targets.forEach((t, ti) => rows.push({ ...s, targets: undefined, ...(typeof t === 'string' ? { target: t } : t), _row: `scope ${si + 1}, target ${ti + 1}` }));
    });
    return rows;
  }
  return parseCsv(text);
}

// Validates the rows and groups them into scopes. Targets follow the same rules as the form
// (utils/scopeValidation.js). A target listed twice for one application is kept once and
// reported in duplicates, not in errors. Returns { scopes, errors, duplicates }.
export function buildImport(rows) {
  const errors = [];
  const duplicates = [];
  const byApp = new Map();
  for (const r of rows) {
    const where = `Row ${r._row}`;
    const app = String(r.application_name || '').trim();
    if (!app) { errors.push(`${where}: application_name is empty.`); continue; }
    let s = byApp.get(app.toLowerCase());
    if (!s) {
      const env = pick('environment', r.environment, 'Production');
      const dep = pick('deployment_model', r.deployment_model, 'Hybrid');
      const crit = pick('application_criticality', r.application_criticality, 'Unknown');
      const cls = pick('data_classification', r.data_classification, 'Unknown');
      const per = pick('confidentiality_period', r.confidentiality_period, 'Unknown');
      [env, dep, crit, cls, per].forEach((x) => x.error && errors.push(`${where}: ${x.error}.`));
      s = { application_name: app, environment: env.value, deployment_model: dep.value, application_criticality: crit.value,
        data_classification: cls.value, confidentiality_period: per.value, targets: [], seen: new Map() };
      byApp.set(app.toLowerCase(), s);
    }
    const target = String(r.target || r.ip_address || r.hostname || '').trim().replace(/^https?:\/\//i, '').replace(/\/$/, '');
    if (!target) { errors.push(`${where}: target is empty.`); continue; }
    const check = checkTarget(target);
    if (!check.ok) { errors.push(`${where}: ${check.error}`); continue; }
    const seenKey = target.toLowerCase();
    if (s.seen.has(seenKey)) { duplicates.push({ row: r._row, target, application_name: app, first: s.seen.get(seenKey) }); continue; }
    s.seen.set(seenKey, r._row);
    const isSubnet = check.kind === 'subnet';
    const type = pick('asset_type', r.asset_type, 'Auto-detect');
    const host = pick('hosting_platform', r.hosting_platform, 'On-premises');
    if (type.error) errors.push(`${where}: ${type.error}.`);
    if (host.error) errors.push(`${where}: ${host.error}.`);
    const assetType = isSubnet ? 'Auto-detect' : type.value;
    const typeParams = {};
    if (r.device_os) {
      const d = pick('device_os', r.device_os, '');
      if (d.error) errors.push(`${where}: ${d.error}.`);
      else if (NETWORK_DEVICE_TYPES.has(assetType)) typeParams.device_os = d.value;
    }
    if (r.db_engine && assetType === 'Database') {
      const d = pick('db_engine', r.db_engine, '');
      if (d.error) errors.push(`${where}: ${d.error}.`); else typeParams.db_engine = d.value;
    }
    if (r.dns_zone && assetType === 'DNS Server') typeParams.dns_zone = String(r.dns_zone).trim();
    if (r.jwks_url && assetType === 'API Gateway') typeParams.jwks_url = String(r.jwks_url).trim();
    const portCheck = checkPorts(String(r.ports ?? '').replace(/\|/g, ','));
    if (portCheck.invalid.length && !isSubnet) errors.push(`${where}: ${portCheck.error} Left out.`);
    const typed = portCheck.ports;
    const defaults = typeParams.db_engine ? DB_ENGINE_PORTS[typeParams.db_engine] : ASSET_TYPE_PROFILES[assetType]?.ports || [];
    const ports = isSubnet ? [] : [...new Set(typed.length ? typed : defaults)];
    s.targets.push({
      target, isSubnet, asset_name: String(r.asset_name || '').trim(), asset_type: assetType, ports, type_params: typeParams,
      hosting_platform: host.value, location: String(r.location || '').trim(),
    });
  }
  const scopes = [...byApp.values()].filter((s) => s.targets.length).map(({ seen, ...s }) => s);
  return { scopes, errors, duplicates };
}

const ENGINES = ['tls_handshake', 'x509_certificates', 'pqc_groups', 'service_banners'];
const AUTH_ENGINES = ['infrastructure', 'network_cryptography', 'post_quantum'];

// Same item shape the Engagement & Scope form sends to POST /api/scopes.
export function scopePayload(s) {
  const base = {
    application_name: s.application_name,
    environment: s.environment,
    application_criticality: s.application_criticality,
    data_classification: s.data_classification,
    confidentiality_period: s.confidentiality_period,
    deployment_type: s.deployment_model,
    timeout: 10,
    certificate: true,
    groups: true,
    signatures: true,
    discovery_engines: ENGINES,
    authorized_engines: AUTH_ENGINES,
    engine_configs: { authenticated: null, cloud: null, software: null, key_management: null },
    port: 0,
  };
  const items = s.targets.map((t) => ({
    ...base,
    hosting_type: t.hosting_platform,
    location: t.location,
    discovery_method: t.isSubnet ? 'subnet' : 'individual',
    asset_name: t.asset_name || (t.isSubnet ? `${s.application_name} (${t.target})` : s.application_name),
    ip_address: t.target,
    hostname: t.target,
    asset_type: t.asset_type,
    service_ports: t.ports.length ? t.ports.join(', ') : 'auto',
    ...(t.isSubnet ? {} : { probe_ports: t.ports, type_params: t.type_params }),
  }));
  return { application_name: s.application_name, environment: s.environment, deployment_model: s.deployment_model, items, authorized: true };
}
