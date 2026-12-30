// Unified Firewalk model and deterministic projections. No LLM required.
import {readFileSync} from 'node:fs';
import {randomUUID} from 'node:crypto';
import {TYPES, TYPE_GROUPS, TYPE_GROUP, layerRow, domainSide, LOGICAL_DOMAINS, DOMAIN_PARENTS} from './catalogue.js';
import {fail, get, need, truthy, list, str, subset, length, isObject, isString, pyJson, now} from './util.js';

export {TYPES, TYPE_GROUPS, TYPE_GROUP, domainSide, LOGICAL_DOMAINS, DOMAIN_PARENTS, now};
export const DOMAINS = ['Business value', 'Products', 'Services', 'Information', 'People', 'Processes', 'Facilities', 'Applications', 'Platforms', 'Networks', 'Data', 'Customers', 'Partners', 'Suppliers', 'Public', 'Hostile entities', 'Financial value', 'Social impact', 'External parties', 'Trusted parties', 'Information technology', 'Public Internet'];
export const LEVELS = ['Contextual', 'Conceptual', 'Logical', 'Physical', 'Component', 'Operational'];
export const STATUSES = ['Declared', 'Confirmed', 'Uncertain'];
export const RULES = JSON.parse(readFileSync(new URL('./relationship_rules.json', import.meta.url), 'utf8'));
export const uid = prefix => prefix + '-' + randomUUID().replaceAll('-', '').slice(0, 12);

export function seed() {
  const source = {id: 'EV-DIAGRAM', name: 'SpectroPay production architecture · rev 0.8', kind: 'Diagram', author: 'Platform Engineering (synthetic)', date: '2026-11-12', url: '/spectropay-architecture.png', notes: 'Fictional client-supplied design. Statements are declared, not independently verified.'};
  const elements = [
    ['EL-API', 'Web / API gateway', 'Applications', 'Digital channels', 'NGINX + web backend. Public API and callback routes.'],
    ['EL-PAY', 'Payments service', 'Applications', 'Payments engineering', 'Payment intents, outbox and idempotent processing.'],
    ['EL-INT', 'Integration worker', 'Applications', 'Partner integrations', 'Bank/KYC adapters. Certificate management documented separately.'],
    ['EL-BANK', 'Payment processor / bank', 'Suppliers', 'Partner integrations', 'External dependency. HTTPS API with mutual TLS declared.'],
  ].map(([id, name, domain, owner, description]) => ({id, name, domain, archimateType: 'ApplicationComponent', level: 'Physical', owner, environment: 'Production', status: 'Declared', description, evidenceIds: [source.id], scopeIds: ['SC-PAYOUTS'], attributes: {}}));
  const relationships = [
    ['RF-API', 'EL-API', 'EL-PAY', 'Initiates payment', 'HTTPS'],
    ['RF-WORK', 'EL-PAY', 'EL-INT', 'Requests partner submission', 'HTTPS'],
    ['RF-BANK', 'EL-INT', 'EL-BANK', 'Submits payment instruction', 'mTLS / HTTPS 443 via NAT'],
  ].map(([id, a, b, name, protocol]) => ({id, source: a, target: b, type: 'Flow', name, protocol, data: 'Payment instructions', status: 'Declared', evidenceIds: [source.id], scopeIds: ['SC-PAYOUTS'], verification: 'Confirm negotiated cryptography and peer validation.'}));
  return {
    version: 1,
    engagement: {name: 'SpectroPay', subtitle: 'Wallet & merchant payouts', owner: 'Architecture team'},
    scopes: [{id: 'SC-PAYOUTS', name: 'Merchant payouts', purpose: 'Rapidly scope the payment-submission path from client architecture evidence.', owner: 'Payments engineering', boundaries: 'Production payment path, including external processor. Identity and ledger added as scope is refined.', status: 'In progress'}],
    elements,
    relationships,
    evidence: [source],
    questions: [{id: 'Q-CERT', scopeId: 'SC-PAYOUTS', targetId: 'EL-INT', text: 'Where are the internal and partner TLS certificates and signing keys managed?', owner: 'Platform engineering', status: 'Open', resolution: ''}],
    layouts: {},
  };
}

// DEFINE is preliminary analyst judgement; it does not score PQC risk.
const DEFINE_RATINGS = new Set(['Unassessed', 'Low', 'Medium', 'High', 'Critical']);
const DEFINE_DRIVERS = new Set(['Business criticality', 'Regulatory obligation', 'Sensitive or long-lived data', 'External exposure', 'Cryptographic dependency', 'Shared infrastructure dependency', 'Existing risk findings', 'Strategic importance', 'Client nomination', 'Other', 'To be confirmed']);
const DEFINE_AUTH = new Set(['Not recorded', 'Proposed', 'Authorised', 'Deferred', 'Rejected']);
const ENVIRONMENTS = new Set(['Production', 'Disaster recovery', 'Development / test', 'Other']);
const UNKNOWN_SCALE = ['Unknown', 'Low', 'Medium', 'High'];
const CONTEXT_OPTIONS = {
  hosting: new Set(['Unknown', 'Cloud', 'On-premises', 'Hybrid', 'Third-party', 'Other']),
  sensitivity: DEFINE_RATINGS,
  confidentialityLifetime: new Set(['Unknown', 'Short-lived', 'Long-lived', 'Mixed']),
  exposure: new Set(['Unknown', 'Internal only', 'Partner-facing', 'Internet-facing', 'Mixed']),
  cryptoDependency: new Set(UNKNOWN_SCALE),
  migrationComplexity: new Set(UNKNOWN_SCALE),
};
const DEFINE_NOTES = ['otherDriver', 'otherKind', 'authorizerId', 'authorizerName', 'authorizationDate', 'authorizationReference', 'analystNotes', 'businessService', 'nominatedBy', 'regulatoryReference', 'otherEnvironment', 'otherHosting'];

const uniqueStrings = v => Array.isArray(v) && v.every(isString) && v.length === new Set(v).size;

function isIsoDate(value) {
  if (!isString(value) || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) return false;
  const stamp = new Date(value + 'T00:00:00Z');
  return !Number.isNaN(stamp.getTime()) && stamp.toISOString().slice(0, 10) === value;
}

function validateWorkspaceDefinitions(m, evidenceIds) {
  const workspaces = get(m, 'workspaces', []);
  if (!Array.isArray(workspaces) || !workspaces.every(isObject)) fail('Invalid workspace collection.');
  const stakeholders = new Set(list(get(m, 'entries', [])).filter(e => isObject(e) && truthy(e.id) && e.kind === 'Stakeholders').map(e => e.id));
  for (const w of workspaces) {
    const ids = get(w, 'evidenceIds', []);
    if (!uniqueStrings(ids) || !subset(ids, evidenceIds)) fail('Unknown or duplicate workspace evidence reference.');
    if (!Object.hasOwn(w, 'definition')) continue; // existing workspace records remain valid
    const d = w.definition;
    if (!isObject(d)) fail('Invalid workspace definition.');
    const reasons = get(d, 'drivers');
    if (!uniqueStrings(reasons) || !reasons.length || !subset(reasons, DEFINE_DRIVERS)) fail('Choose at least one valid selection driver.');
    if (reasons.includes('To be confirmed') && reasons.length > 1) fail('Choose specific drivers or To be confirmed, not both.');
    if (DEFINE_NOTES.some(k => !isString(get(d, k, '')) || length(get(d, k, '')) > 10000)) fail('Invalid workspace definition notes.');
    if (!DEFINE_RATINGS.has(get(d, 'criticality')) || !DEFINE_RATINGS.has(get(d, 'priority'))) fail('Invalid preliminary criticality or priority.');
    if (!DEFINE_AUTH.has(get(d, 'authorization'))) fail('Invalid client authorisation status.');
    const blank = k => !get(d, k, '').trim();
    if (reasons.includes('Other') && blank('otherDriver')) fail('Describe the other selection driver.');
    if (get(w, 'kind') === 'Other' && blank('otherKind')) fail('Describe the other system type.');
    const env = get(d, 'environments', []);
    if (!uniqueStrings(env) || !subset(env, ENVIRONMENTS)) fail('Invalid in-scope environment.');
    if (env.includes('Other') && blank('otherEnvironment')) fail('Describe the other environment.');
    for (const [k, values] of Object.entries(CONTEXT_OPTIONS)) {
      if (Object.hasOwn(d, k) && !values.has(d[k])) fail('Invalid workspace context: ' + k);
    }
    if (get(d, 'hosting') === 'Other' && blank('otherHosting')) fail('Describe the other hosting model.');
    if (truthy(get(d, 'authorizerId')) && !stakeholders.has(d.authorizerId)) fail('Choose an existing client stakeholder.');
    if (get(d, 'authorization') === 'Authorised' && (blank('authorizerName') || !truthy(get(d, 'authorizationDate')))) fail('Record the client authoriser and decision date.');
    if (truthy(get(d, 'authorizationDate')) && !isIsoDate(d.authorizationDate)) fail('Invalid client decision date.');
  }
}

export function validate(m) {
  if (!isObject(m)) fail('Model must be an object.');
  for (const key of ['engagement', 'scopes', 'elements', 'relationships', 'evidence', 'questions', 'layouts']) {
    if (!Object.hasOwn(m, key)) fail('Missing model field: ' + key);
  }
  for (const key of ['scopes', 'elements', 'relationships', 'evidence', 'questions']) {
    if (!Array.isArray(m[key]) || m[key].length > 2000) fail('Invalid collection: ' + key);
    const ids = m[key].map(x => get(x, 'id'));
    if (ids.some(x => !isString(x) || !x) || ids.length !== new Set(ids).size) fail('Missing or duplicate IDs in ' + key);
  }
  if (!m.scopes.length) fail('At least one scope is required.');
  if (!isObject(m.engagement) || !String(get(m.engagement, 'name', '') ?? '').trim()) fail('Engagement name required.');
  for (const scope of m.scopes) if (!String(get(scope, 'name', '') ?? '').trim()) fail('Scope name required.');
  if (!isObject(m.layouts)) fail('Layouts must be an object.');

  const scopes = new Set(m.scopes.map(x => x.id));
  const ev = new Set(m.evidence.map(x => x.id));
  const els = new Map(m.elements.map(x => [x.id, x]));
  const relationIds = new Set(m.relationships.map(r => r.id));
  if (m.relationships.some(r => els.has(r.id))) fail('A stable ID cannot identify both an element and a relationship.');
  validateWorkspaceDefinitions(m, ev);

  const subdomains = list(get(m, 'subdomains', []));
  const workspaces = new Set(list(get(m, 'workspaces', [])).map(w => need(w, 'id')));
  const submap = new Map(subdomains.map(g => [need(g, 'id'), g]));
  if (submap.size !== subdomains.length || subdomains.some(g => !workspaces.has(get(g, 'workspaceId')) || !DOMAINS.includes(get(g, 'domain')) || !str(get(g, 'name', '')).trim())) fail('Invalid sub-domain.');
  if (new Set(subdomains.map(g => JSON.stringify([g.workspaceId, g.domain, g.name.trim().toLowerCase()]))).size !== subdomains.length) fail('Duplicate sub-domain name.');

  const archived = list(get(m, 'retired', []));
  const archiveIds = new Set(archived.map(a => need(need(a, 'record'), 'id')));
  if (archiveIds.size !== archived.length || archived.some(a => get(a, 'id') !== 'RET-' + a.record.id || !['Retired', 'Recovered', 'Merged'].includes(get(a, 'state')) || !str(get(a, 'reason', '')).trim())) fail('Invalid retired SID record.');
  const isActive = id => els.has(id) || relationIds.has(id);
  if (archived.some(a => (a.state === 'Recovered') !== isActive(a.record.id))) fail('Archived and active identity states conflict.');

  const areaWorkspace = new Map(m.scopes.map(s => [s.id, get(s, 'workspace')]));
  for (const source of m.evidence) {
    if (!['Active', 'Deprecated'].includes(get(source, 'lifecycle', 'Active'))) fail('Unknown evidence lifecycle status.');
  }
  for (const e of m.elements) {
    if (!isString(get(e, 'name')) || !e.name.trim()) fail('Element name is required.');
    for (const field of ['owner', 'environment', 'description']) if (!isString(get(e, field))) fail('Invalid element ' + field);
    if (!isObject(get(e, 'attributes')) || !Object.values(e.attributes).every(isString)) fail('Invalid element attributes.');
    if (![null, 'Logical', 'Physical'].includes(get(e, 'domainSide'))) fail('Invalid domain representation.');
    if (!DOMAINS.includes(get(e, 'domain')) || !TYPES.includes(get(e, 'archimateType')) || !LEVELS.includes(get(e, 'level')) || !STATUSES.includes(get(e, 'status'))) fail('Unsupported element classification.');
  }

  const firewalks = new Map(list(get(m, 'entries', [])).filter(x => isObject(x) && truthy(x.id) && x.kind === 'Journal').map(x => [x.id, x]));
  for (const rec of [...m.elements, ...m.relationships]) {
    if (!Array.isArray(get(rec, 'scopeIds')) || !Array.isArray(get(rec, 'evidenceIds'))) fail('Invalid scope or evidence links.');
    if (!rec.scopeIds.length || !subset(rec.scopeIds, scopes)) fail('Every record must belong to a known scope.');
    if (!subset(rec.evidenceIds, ev)) fail('Unknown evidence reference.');
    const reference = get(rec, 'scopeContext', {});
    if (!isObject(reference) || !subset(Object.keys(reference), new Set(rec.scopeIds))) fail('Context must belong to a linked Focus Area.');
    for (const [area, ctx] of Object.entries(reference)) {
      const allowed = new Set(['ports', 'protocol', 'endpoint', 'notes', 'evidenceIds', 'firewalkIds', 'subdomainId']);
      if (!isObject(ctx) || !subset(Object.keys(ctx), allowed)) fail('Invalid Focus Area metadata.');
      const group = get(ctx, 'subdomainId', '');
      if (truthy(group) && (!submap.has(group) || submap.get(group).workspaceId !== areaWorkspace.get(area) || submap.get(group).domain !== get(rec, 'domain'))) fail('Sub-domain must match the workspace and canonical domain.');
      for (const field of ['ports', 'protocol', 'endpoint', 'notes']) {
        if (!isString(get(ctx, field, '')) || length(get(ctx, field, '')) > 10000) fail('Invalid Focus Area metadata.');
      }
      for (const field of ['evidenceIds', 'firewalkIds']) {
        if (!uniqueStrings(get(ctx, field, []))) fail('Invalid Focus Area provenance.');
      }
      if (!subset(get(ctx, 'evidenceIds', []), new Set(rec.evidenceIds))) fail('Focus Area evidence must also belong to the canonical SID.');
      if (get(ctx, 'firewalkIds', []).some(i => !firewalks.has(i) || get(firewalks.get(i), 'area') !== area)) fail('Focus Area provenance must reference its own Firewalk.');
    }
  }

  for (const r of m.relationships) {
    for (const field of ['sourcePort', 'destinationPort']) {
      if (!isString(get(r, field, '')) || length(get(r, field, '')) > 1000) fail('Invalid flow port metadata.');
    }
    for (const field of ['name', 'protocol', 'data', 'verification']) if (!isString(get(r, field))) fail('Invalid relationship ' + field);
    if (!els.has(get(r, 'source')) || !els.has(get(r, 'target'))) fail('Relationship endpoint no longer exists.');
    if (r.source === r.target) fail('Self relationships are outside the prototype subset.');
    if (!Object.hasOwn(RULES, get(r, 'type')) || !STATUSES.includes(get(r, 'status'))) fail('Unsupported relationship classification.');
    const from = els.get(r.source), to = els.get(r.target);
    const shared = new Set(from.scopeIds.filter(s => to.scopeIds.includes(s)));
    if (!subset(r.scopeIds, shared)) fail('Relationship scope must also include both endpoints.');
    const pairs = RULES[r.type];
    if (pairs !== null && !pairs.some(([a, b]) => a === from.archimateType && b === to.archimateType)) fail('This relationship is outside the supported type mapping. Choose a valid mapping or an explicitly reviewed Association.');
  }

  for (const q of m.questions) {
    const target = get(q, 'targetId');
    if (!scopes.has(get(q, 'scopeId')) || (truthy(target) && !isActive(target) && !archiveIds.has(target))) fail('Question references an unknown scope or target.');
    if (!['Open', 'Resolved'].includes(get(q, 'status'))) fail('Invalid question status.');
    if (q.status === 'Resolved' && !String(get(q, 'resolution', '') ?? '').trim()) fail('Record the answer before resolving a question.');
  }
  return m;
}

// Derived candidates, not stored separately and never presented as deployed sensors.
export function discovery(m) {
  return m.relationships
    .filter(r => ['protocol', 'verification', 'sourcePort', 'destinationPort'].some(k => truthy(get(r, k))))
    .map(r => ({id: 'DP-' + r.id, target: r.name || r.id, targetId: r.id, scopeIds: r.scopeIds, question: get(r, 'verification') || 'Verify the declared connection and its cryptography.', method: 'To be agreed', status: 'Proposed'}));
}

export function positions(elements, view = 'all', layouts = null) {
  const counts = {}, out = {};
  for (const e of elements) {
    const row = layerRow(e.archimateType), col = counts[row] ?? 0;
    counts[row] = col + 1;
    out[e.id] = {x: 80 + col * 300, y: 90 + row * 220};
    const custom = layouts?.[view]?.[e.id];
    if (isObject(custom) && ['x', 'y'].every(k => typeof custom[k] === 'number')) {
      out[e.id] = Object.fromEntries(['x', 'y'].map(k => [k, Math.max(0, Math.min(10000, custom[k]))]));
    }
  }
  return out;
}

/* ---------- ArchiMate exchange XML (serialised the same way as Python's ElementTree) ---------- */
const NS = 'http://www.opengroup.org/xsd/archimate/3.0/';
const XSI = 'http://www.w3.org/2001/XMLSchema-instance';
const escapeText = v => String(v).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
const escapeAttribute = v => escapeText(v).replaceAll('"', '&quot;').replaceAll('\r', '&#13;').replaceAll('\n', '&#10;').replaceAll('\t', '&#09;');

function node(parent, tag, attributes = {}, text = '') {
  const child = {tag, attributes, text, children: []};
  parent?.children.push(child);
  return child;
}

function serialize(el) {
  const attributes = Object.entries(el.attributes).map(([k, v]) => ` ${k}="${escapeAttribute(v)}"`).join('');
  const inner = (el.text ? escapeText(el.text) : '') + el.children.map(serialize).join('');
  return inner ? `<${el.tag}${attributes}>${inner}</${el.tag}>` : `<${el.tag}${attributes} />`;
}

// Python's round(): halves go to the even neighbour.
const roundHalfEven = v => (Math.abs(v % 1) === 0.5 ? 2 * Math.round(v / 2) : Math.round(v));

export function exportXml(m, scopeId = null) {
  const contextFor = obj => pyJson(Object.fromEntries(Object.entries(get(obj, 'scopeContext', {})).filter(([k]) => !scopeId || k === scopeId)));
  const name = (parent, value) => node(parent, 'name', {'xml:lang': 'en'}, value);
  const root = node(null, 'model', {'xmlns': NS, 'xmlns:xsi': XSI, 'identifier': 'ZEN-FIREWALK', 'xsi:schemaLocation': NS + ' https://www.opengroup.org/xsd/archimate/3.0/archimate3_Diagram.xsd'});
  name(root, m.engagement.name + ' / Firewalk');
  const es = m.elements.filter(e => !scopeId || e.scopeIds.includes(scopeId));
  const ids = new Set(es.map(e => e.id));
  const rs = m.relationships.filter(r => ids.has(r.source) && ids.has(r.target) && (!scopeId || r.scopeIds.includes(scopeId)));

  const elements = node(root, 'elements');
  for (const e of es) {
    const el = node(elements, 'element', {'identifier': e.id, 'xsi:type': e.archimateType});
    name(el, e.name);
    node(el, 'documentation', {}, `Domain: ${e.domain} | Representation: ${domainSide(e)} | Level: ${e.level} | Owner: ${get(e, 'owner', '')} | Status: ${e.status} | Evidence: ${get(e, 'evidenceIds', []).join(', ')}\n${get(e, 'description', '')}\nAttributes: ${pyJson(get(e, 'attributes', {}))}\nEnvironment: ${get(e, 'environment', '')} | Scopes: ${e.scopeIds.join(', ')}\nFocus Area context: ${contextFor(e)}`);
  }
  if (rs.length) {
    const relationships = node(root, 'relationships');
    for (const r of rs) {
      const rel = node(relationships, 'relationship', {'identifier': r.id, 'source': r.source, 'target': r.target, 'xsi:type': r.type});
      name(rel, r.name || r.type);
      node(rel, 'documentation', {}, `Protocol: ${get(r, 'protocol', '')} | Source port: ${get(r, 'sourcePort', '')} | Destination port: ${get(r, 'destinationPort', '')} | Data: ${get(r, 'data', '')} | Status: ${r.status}\nFocus Area context: ${contextFor(r)}`);
    }
  }

  const diagrams = node(node(root, 'views'), 'diagrams');
  const technology = new Set([...TYPE_GROUPS.Technology, ...TYPE_GROUPS.Physical, 'ApplicationComponent']);
  const views = [
    ['all', 'Layered architecture', es],
    ['application', 'Application and data', es.filter(e => e.archimateType.startsWith('Application') || e.archimateType === 'DataObject')],
    ['technology', 'Technology deployment', es.filter(e => technology.has(e.archimateType))],
  ];
  for (const [key, title, group] of views) {
    if (!group.length) continue;
    const viewId = 'VIEW-' + key;
    const view = node(diagrams, 'view', {'identifier': viewId, 'xsi:type': 'Diagram'});
    name(view, title);
    const pos = positions(group, key, get(m, 'layouts'));
    const nodeIds = new Map();
    for (const e of group) {
      const id = viewId + '-' + e.id, p = pos[e.id];
      nodeIds.set(e.id, id);
      node(view, 'node', {'identifier': id, 'elementRef': e.id, 'xsi:type': 'Element', 'x': roundHalfEven(p.x), 'y': roundHalfEven(p.y), 'w': '240', 'h': '100'});
    }
    for (const r of rs) {
      if (nodeIds.has(r.source) && nodeIds.has(r.target)) node(view, 'connection', {'identifier': viewId + '-' + r.id, 'relationshipRef': r.id, 'source': nodeIds.get(r.source), 'target': nodeIds.get(r.target), 'xsi:type': 'Relationship'});
    }
  }
  return Buffer.from("<?xml version='1.0' encoding='utf-8'?>\n" + serialize(root), 'utf8');
}

/* ---------- CSV registers ---------- */
const FIELDS = {
  elements: ['id', 'name', 'domain', 'domainSide', 'archimateType', 'level', 'owner', 'environment', 'status', 'scopeIds', 'evidenceIds', 'description', 'scopeContext'],
  relationships: ['id', 'source', 'target', 'type', 'name', 'protocol', 'sourcePort', 'destinationPort', 'data', 'status', 'scopeIds', 'evidenceIds', 'verification', 'scopeContext'],
  discovery: ['id', 'target', 'targetId', 'question', 'method', 'status'],
};

const csvCell = v => (/[",\r\n]/.test(v) ? '"' + v.replaceAll('"', '""') + '"' : v);

export function exportCsv(m, kind) {
  const rows = kind === 'elements' || kind === 'relationships' ? m[kind] : discovery(m);
  const fields = FIELDS[kind];
  const lines = [fields.join(',')];
  for (const source of rows) {
    const row = kind === 'elements' ? {...source, domainSide: domainSide(source)} : source;
    lines.push(fields.map(field => {
      if (!Object.hasOwn(row, field)) return '';
      const v = row[field];
      let text = Array.isArray(v) ? v.join('; ') : isObject(v) ? pyJson(v) : v === null ? '' : String(v);
      // Protect spreadsheet consumers against formula execution on arbitrary worksheet input.
      // Matches the original backend, which also prefixes empty text values.
      if ((Array.isArray(v) || isObject(v) || isString(v)) && '=+-@'.includes(text.slice(0, 1))) text = "'" + text;
      return csvCell(text);
    }).join(','));
  }
  return Buffer.from('\uFEFF' + lines.map(l => l + '\r\n').join(''), 'utf8');
}
