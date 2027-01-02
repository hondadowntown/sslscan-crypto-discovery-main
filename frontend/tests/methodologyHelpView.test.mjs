import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {
  SECTIONS, RULES, RULE_FAMILIES, HNDL_LIKELIHOOD, IMPACT_ROWS, SEVERITY_BANDS, GLOSSARY,
  sectionFromHash, sectionHref, ruleGroups, appliedConfig, eligibility, serverRules, areas, hndlText,
} from '../src/utils/methodologyHelpView.js';
import { LIFETIME_YEARS } from '../src/utils/prioritiesView.js';
import { AUTHORITATIVE_RULES, RULESET_VERSION } from '../../backend/src/services/cryptoRulesEngine.js';

const read = (p) => fs.readFileSync(new URL(p, import.meta.url), 'utf8');
const worker = read('../../worker/worker.py').replace(/\r\n/g, '\n');
const fnBody = (name) => { const i = worker.indexOf(`def ${name}(`); assert.ok(i >= 0, name); return worker.slice(i, worker.indexOf('\ndef ', i + 5)); };
// Synthetic, redacted methodology values only.
const meth = (gates, extra = {}) => ({ version: 'zz-meth-v7', ruleset_version: '2.0.0', config: { minimum_evidence_gates: gates, ...extra } });

test('rule index lists exactly the rules worker.py raises, with their likelihood', () => {
  const typeTuples = [...worker.matchAll(/rule, channel, likelihood = "([A-Z-]+)", "(\w+)", (\d)/g)];
  assert.equal(typeTuples.length, 5);
  const raised = new Set([...worker.matchAll(/"rule_id":\s*"([A-Z0-9.-]+)"|\("(TLS-[A-Z0-9.-]+)",\s*\w+_ports,\s*(\d)/g)].map((m) => m[1] || m[2]));
  for (const m of typeTuples) raised.add(m[1]);
  raised.add('CERT-NOT-YET-VALID'); // raised in the same expression as CERT-EXPIRED
  // Database-login rules are raised by db_check.py as (rule, likelihood) arguments.
  const dbRules = [...read('../../worker/db_check.py').matchAll(/"(DB-[A-Z-]+)", (\d)\)/g)];
  for (const m of dbRules) { raised.add(m[1]); assert.equal(String(RULES.find(([r]) => r === m[1])?.[3]), m[2], m[1]); }
  const listed = new Set(RULES.flatMap(([id]) => id.split(' / ')));
  const hostIds = [...raised].filter((r) => r.startsWith('HOST-'));
  assert.ok(hostIds.length >= 6);
  for (const r of raised) assert.ok(r.startsWith('HOST-') ? listed.has('HOST-*') : listed.has(r), `missing on page: ${r}`);
  for (const r of listed) if (r !== 'HOST-*') assert.ok(raised.has(r), `page lists a rule worker.py does not raise: ${r}`);
  // Fixed likelihoods stated on the page equal the worker's value.
  const like = (id) => RULES.find(([r]) => r === id)[3];
  for (const id of ['WIN-DOTNET-WEAK-TLS', 'MSSQL-NO-ENCRYPTION', 'IKEV1-ENABLED', 'DEVICE-SNMP-WEAK', 'WIN-RDP-NO-TLS', 'ORACLE-TCPS-OLD-TLS']) {
    const m = worker.match(new RegExp(`"rule_id": "${id}"[^}]*"likelihood": (\\d)`));
    assert.equal(String(like(id)), m[1], id);
  }
  const tuples = [...worker.matchAll(/\("(TLS-[A-Z-]+)",\s*\w+_ports,\s*(\d)/g)];
  assert.equal(tuples.length, 3);
  for (const m of tuples) assert.equal(String(like(m[1])), m[2], m[1]);
  const page = Object.fromEntries(RULES.flatMap(([id, , ch, l]) => { const ids = id.split(' / '); const chs = String(ch).split(' / '); const ls = String(l).split(' / '); return ids.map((x, i) => [x, [chs[i] || chs[0], ls[i] || ls[0]]]); }));
  for (const m of typeTuples) assert.deepEqual(page[m[1]], [m[2], m[3]], m[1]);
  assert.match(fnBody('_evaluate_ssh_risks'), /likelihood = _hndl_likelihood_from_context/);
  assert.equal(like('SSH-NO-PQC-KEX'), 'From data lifetime');
  assert.equal(like('PQC-NO-HYBRID-KEX'), 'From data lifetime');
});

test('impact, likelihood and severity text matches the worker functions and Business Priorities choices', () => {
  const imp = fnBody('_impact_from_context');
  assert.match(imp, /\{"critical": 5, "high": 4, "medium": 3, "low": 2\}\.get\(crit, 3\)/);
  assert.match(imp, /highly confidential[\s\S]*max\(base, 5\)[\s\S]*confidential[\s\S]*max\(base, 4\)[\s\S]*public[\s\S]*unknown[\s\S]*base = 2/);
  assert.match(IMPACT_ROWS[0][1], /Critical 5 · High 4 · Medium 3 · Low 2 · Unknown 3/);
  assert.match(IMPACT_ROWS[1][1], /at least 4.*Highly Confidential to 5.*Public.*unknown criticality gives 2/);

  const hl = fnBody('_hndl_likelihood_from_context');
  const want = { 'More than 20 years': 5, '10–20 years': 5, '5–10 years': 4, '1–5 years': 3, 'Less than 1 year': 2, 'Unknown (not set)': 4 };
  assert.deepEqual(Object.fromEntries(HNDL_LIKELIHOOD), want);
  assert.match(hl, /"more than 20" in period or "10–20" in period[^\n]*\n\s*return 5/);
  assert.match(hl, /"5–10" in period[^\n]*\n\s*return 4/);
  assert.match(hl, /"1–5" in period[^\n]*\n\s*return 3/);
  assert.match(hl, /"less than 1" in period[^\n]*\n\s*return 2\n\s*return 4/);
  // Every lifetime label is a real Business Priorities choice.
  for (const [label] of HNDL_LIKELIHOOD) if (!label.startsWith('Unknown')) assert.ok(label in LIFETIME_YEARS, label);

  const sev = fnBody('_severity_from_score');
  assert.match(sev, /score >= 16:\s*return "Critical"\s*if score >= 10:\s*return "High"\s*if score >= 5:\s*return "Medium"\s*return "Low"/);
  assert.deepEqual(SEVERITY_BANDS.map((b) => `${b.label} ${b.range}`), ['Critical 16 or more', 'High 10–15', 'Medium 5–9', 'Low below 5']);
});

test('applied configuration: loading, error, unknown and the server values, never invented', () => {
  assert.equal(appliedConfig(null, 'loading').state, 'loading');
  assert.equal(appliedConfig(undefined, 'error').state, 'error');
  assert.equal(appliedConfig(null, 'ok').state, 'unknown');
  const a = appliedConfig(meth({ min_assessed_assets: 4, min_discovery_coverage_pct: 0, require_pqc_probe_for_readiness_score: false }, { quantum_horizon_years_default: 15, expiring_windows_days: { urgent: 45 } }), 'ok');
  const v = Object.fromEntries(a.rows.map((r) => [r.key, r.value]));
  assert.deepEqual(v, { version: 'zz-meth-v7', ruleset: '2.0.0', min_assessed_assets: '4 hosts', min_discovery_coverage_pct: '0%', require_pqc_probe_for_readiness_score: 'Off', horizon: '15 years', expiring: '45 days' });
  assert.equal(a.horizon, 15);
  // Missing values name the server fallback instead of a made-up number.
  const b = appliedConfig({ config: {} }, 'ok');
  const bv = Object.fromEntries(b.rows.map((r) => [r.key, r.value]));
  assert.equal(bv.version, 'Not reported');
  assert.equal(bv.min_assessed_assets, 'Not set (server uses 1)');
  assert.equal(bv.horizon, 'Not set (server uses 10 years)');
  assert.equal(bv.expiring, 'Not set (server uses 30 days)');
  // Those fallbacks are the server's.
  const ep = read('../../backend/src/services/evidenceProcessor.js');
  assert.match(ep, /quantum_horizon_years_default \|\| 10\)/);
  assert.match(ep, /expiring_windows_days\?\.urgent \|\| 30\)/);
  assert.match(ep, /RULESET_VERSION,\r?\n\s*date_basis/);
});

test('readiness eligibility follows the applied gates and the server rules', () => {
  const on = eligibility(meth({ min_assessed_assets: 3, min_discovery_coverage_pct: 60, require_pqc_probe_for_readiness_score: true }));
  assert.match(on.gates[0], /At least 3 hosts/);
  assert.match(on.gates[1], /at least 60%/);
  assert.match(on.gates[2], /At least one completed post-quantum check/);
  const off = eligibility(meth({ min_assessed_assets: 1, min_discovery_coverage_pct: 0, require_pqc_probe_for_readiness_score: false }));
  assert.match(off.gates[0], /At least 1 host with/);
  assert.match(off.gates[1], /no minimum/);
  assert.match(off.gates[2], /not required/);
  const unknown = eligibility(null);
  assert.ok(unknown.gates.every((g) => !/\d/.test(g)), 'no numbers before the configuration is known');
  assert.ok(on.fixed.some((t) => /fewer than 3 areas/.test(t)));
  const ep = read('../../backend/src/services/evidenceProcessor.js');
  assert.match(ep, /scoredDims\.length < 3/);
  assert.match(ep, /discoveredAssetsCount > 0 && effectiveCryptoCoveragePct </);
  assert.match(ep, /confYears \+ migrationLeadYears > quantumHorizonYears/);
  assert.match(hndlText(12), /12 years/);
  assert.equal(areas().length, 9);
});

test('server ruleset maps GET /api/enterprise/rules with every state', () => {
  assert.equal(serverRules({ data: null, loading: true, error: '' }).state, 'loading');
  assert.equal(serverRules({ data: null, loading: false, error: 'down' }).state, 'error');
  assert.equal(serverRules({ data: {}, loading: false, error: '' }).state, 'unknown');
  assert.equal(serverRules({ data: { rules: [] }, loading: false, error: '' }).state, 'empty');
  const s = serverRules({ data: { ruleset_version: RULESET_VERSION, rules: AUTHORITATIVE_RULES }, loading: false, error: '' });
  assert.equal(s.version, RULESET_VERSION);
  assert.equal(s.rows.length, AUTHORITATIVE_RULES.length);
  const k = s.rows.find((r) => r.id === 'QTM-SHOR-KEX');
  assert.equal(k.severity, AUTHORITATIVE_RULES.find((r) => r.rule_id === 'QTM-SHOR-KEX').severity);
  assert.ok(k.sources.includes('NIST FIPS 203'));
  assert.ok(s.rows.every((r) => r.sources.length > 0), 'every server rule keeps its sources');
});

test('sections, deep links and the compact rule index', () => {
  const ids = SECTIONS.map((s) => s.id);
  assert.equal(new Set(ids).size, ids.length);
  assert.equal(sectionHref('glossary'), '/methodology/glossary');
  assert.equal(sectionFromHash('#/methodology/glossary'), 'glossary');
  assert.equal(sectionFromHash('#/methodology/rules-windows'), 'rules-windows');
  assert.equal(sectionFromHash('#/methodology/nope'), '');
  assert.equal(sectionFromHash('#/user_guide/glossary'), '');
  assert.equal(sectionFromHash('#/methodology'), '');
  const g = ruleGroups();
  assert.ok(!g.some((x) => x.id === 'other'), 'every rule belongs to a family');
  assert.equal(g.reduce((n, x) => n + x.rules.length, 0), RULES.length);
  assert.deepEqual(g.map((x) => x.id), RULE_FAMILIES.map((f) => f.id));
  assert.ok(GLOSSARY.length >= 12 && GLOSSARY.every(([t, d]) => t && d));
});

test('the page is wired to server values and computes no score itself', () => {
  const app = read('../src/App.jsx');
  assert.match(app, /<MethodologyView onNavigate=\{navigate\} methodology=\{enterpriseDashboard\?\.methodology\} dashboardLoad=\{dashboardLoad\} \/>/);
  const hp = read('../src/pages/HelpPages.jsx');
  const view = hp.slice(hp.indexOf('/* Methodology'), hp.indexOf('/* Documentation'));
  assert.ok(view.length > 1000);
  assert.ok(!/impact\s*\*|likelihood\s*\*|>=\s*1[06]|Math\./i.test(view), 'no score arithmetic in the page');
  assert.match(view, /apiFetch\('\/api\/enterprise\/rules'\)/);
  assert.ok(!/method:\s*'(POST|PUT|DELETE|PATCH)'/.test(view), 'read-only');
  // Tables: caption, column headers with scope, keyboard-scrollable region.
  assert.match(hp, /role="region" aria-labelledby=\{`mhx-cap-\$\{id\}`\} tabIndex=\{0\}/);
  assert.match(hp, /<th key=\{c\} scope="col">/);
  assert.match(hp, /<nav className="zd-card-lg mhx-toc" aria-label="On this page">/);
  // Sidebar routes used by the page's links exist.
  const sb = read('../src/components/Sidebar.jsx');
  for (const [tab, key] of [['priorities', 'define-priorities'], ['ov_quantum_readiness', 'ov-qreadiness'], ['admin_methodology', 'admin-method'], ['admin_policies', 'admin-policies']]) {
    assert.ok(sb.includes(`key: '${key}', tab: '${tab}'`), tab);
    assert.ok(view.includes(`go('${tab}', '${key}')`), tab);
  }
});
