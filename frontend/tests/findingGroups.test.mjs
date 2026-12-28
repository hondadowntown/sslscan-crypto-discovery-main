// Prompt 12: recurring findings grouped by rule, application, asset type and criterion; every
// finding kept and traceable. Synthetic data only.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { buildSync } from 'esbuild';
import { FINDING_CLASSES, assetIndex, classOf, criterionOf, groupFindings, groupSummary, riskRows, sortRisks, withScenarios } from '../src/utils/riskRegisterView.js';

const risk = (id, asset_id, rule_id, sev, extra = {}) => ({ id, asset_id, rule_id, component: `c-${id}`, state: 'Open', observed: 1, automated_severity: sev, effective_severity: sev, first_seen: '2026-12-20T08:00:00Z', last_seen: '2026-12-2' + (id.length % 8) + 'T08:00:00Z', payload: { title: `${rule_id} title` }, ...extra });
const risks = [
  risk('zz-1', '192.0.2.1', 'QTM-SHOR-KEX', 'High'), risk('zz-2', '192.0.2.2', 'QTM-SHOR-KEX', 'Critical'), risk('zz-3', '192.0.2.3', 'QTM-SHOR-KEX', 'High'),
  risk('zz-4', '192.0.2.1', 'CLS-PROTO-DEPRECATED', 'Medium'), risk('zz-5', '192.0.2.1', 'CLS-PROTO-DEPRECATED', 'Medium', { component: 'other' }),
  risk('zz-6', '192.0.2.9', 'CERT-EXPIRED', 'High', { payload: { title: 'Expired', channel: 'classical_weakness' } }),
  risk('zz-7', '192.0.2.1', 'DNSSEC-NOT-PQC', 'Medium', { payload: { title: 'DNSSEC', channel: 'Quantum' } }),
  risk('zz-8', '192.0.2.1', 'ZZ-UNKNOWN', 'Low'),
  risk('zz-9', '192.0.2.4', 'QTM-SHOR-KEX', 'High', { state: 'Resolved' }),
];
const asset = (id, app, type) => ({ id, context: { application_name: app, asset_type: type } });
const assets = [asset('192.0.2.1', 'ZZ Web', 'Server'), asset('192.0.2.2', 'ZZ Web', 'Server'), asset('192.0.2.3', 'ZZ Mail', 'Server'), asset('192.0.2.4', 'ZZ Web', 'Load balancer')];

test('12: criterion and class come from the rule, never from a guess', () => {
  assert.equal(criterionOf('QTM-SHOR-KEX'), 'Key exchange');
  assert.equal(criterionOf('QTM-CHANNEL-HOLISTIC'), 'Key exchange');
  assert.equal(criterionOf('CLS-PROTO-DEPRECATED'), 'Protocol version');
  assert.equal(criterionOf('TLS-1.3-MISSING'), 'Protocol version');
  assert.equal(criterionOf('CLS-CIPHER-3DES-SWEET32'), 'Cipher suite');
  assert.equal(criterionOf('CERT-WEAK-SIGNATURE'), 'Signature algorithm');
  assert.equal(criterionOf('CERT-SHORT-RSA-KEY'), 'Key size');
  assert.equal(criterionOf('CERT-SELF-SIGNED'), 'Certificate validity and trust');
  assert.equal(criterionOf('DNSSEC-NOT-PQC'), 'DNSSEC signing');
  assert.equal(criterionOf('ZZ-UNKNOWN'), 'Other');
  const rows = riskRows(risks);
  const by = Object.fromEntries(rows.map((r) => [r.id, classOf(r)]));
  assert.equal(by['zz-1'], 'quantum');
  assert.equal(by['zz-4'], 'conventional');
  assert.equal(by['zz-6'], 'conventional');
  assert.equal(by['zz-7'], 'quantum', 'recorded channel wins');
  assert.equal(by['zz-8'], 'unclassified');
});

test('12: groups by rule, application and asset type; every finding kept once', () => {
  const rows = withScenarios(sortRisks(riskRows(risks)), [{ id: 'RS-ZZ', finding_ids: ['zz-2'] }]);
  const g = groupFindings(rows, assets);
  const keys = g.map((x) => x.key);
  assert.ok(keys.includes('QTM-SHOR-KEX|ZZ Web|Server'));
  assert.ok(keys.includes('QTM-SHOR-KEX|ZZ Mail|Server'), 'another application is another group');
  assert.ok(keys.includes('QTM-SHOR-KEX|ZZ Web|Load balancer'), 'another asset type is another group');
  assert.ok(keys.includes('CERT-EXPIRED|Not recorded|Not recorded'), 'an asset not in the list is said so');
  const web = g.find((x) => x.key === 'QTM-SHOR-KEX|ZZ Web|Server');
  assert.deepEqual(web.findings.map((f) => f.id), ['zz-2', 'zz-1'], 'most severe first inside a group');
  assert.deepEqual(web.assets, ['192.0.2.2', '192.0.2.1']);
  assert.equal(web.severity, 'Critical');
  assert.equal(web.in_scenario, 1);
  const proto = g.find((x) => x.rule_id === 'CLS-PROTO-DEPRECATED');
  assert.equal(proto.count, 2, 'two occurrences on one asset stay two findings');
  assert.equal(proto.assets.length, 1);
  // Traceability: the groups hold exactly the findings, each once, with its own id and record.
  const ids = g.flatMap((x) => x.findings.map((f) => f.id)).sort();
  assert.deepEqual(ids, rows.map((r) => r.id).sort());
  assert.ok(g.every((x) => x.findings.every((f) => f.raw && f.raw.id === f.id)));
  assert.equal(g[0].severity, 'Critical', 'most severe group first');
  const s = groupSummary(g);
  assert.equal(s.findings, risks.length);
  assert.equal(s.groups, g.length);
  assert.equal(s.assets, 5);
  assert.deepEqual(s.classes.quantum, { groups: 4, findings: 5, assets: 4 });
  assert.deepEqual(s.classes.conventional, { groups: 2, findings: 3, assets: 2 });
  assert.equal(s.classes.unclassified.findings, 1);
  assert.equal(s.classes.quantum.findings + s.classes.conventional.findings + s.classes.unclassified.findings, s.findings);
  assert.equal(assetIndex([{ id: 'x' }]).get('x').application, 'Not recorded');
  assert.ok(FINDING_CLASSES.quantum.label && FINDING_CLASSES.conventional.label);
});

test('12: page shows groups by default, expandable, with each finding and its controls', async () => {
  const dir = new URL('../src/pages/', import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, '$1');
  const out = buildSync({
    stdin: {
      contents: `import React from 'react'; import { renderToStaticMarkup } from 'react-dom/server'; import Page from './RiskRegisterPage.jsx';
        export const render = (p) => renderToStaticMarkup(React.createElement(Page, p));`,
      resolveDir: dir, loader: 'jsx',
    },
    bundle: true, write: false, format: 'esm', platform: 'node', jsx: 'automatic', logLevel: 'silent',
    loader: { '.css': 'empty' }, define: { 'import.meta.env': '{}' },
    banner: { js: `import { createRequire as __cr } from 'node:module'; const require = __cr(${JSON.stringify(`${dir}x.js`)});` },
  });
  const { render } = await import(`data:text/javascript;base64,${Buffer.from(out.outputFiles[0].text).toString('base64')}`);
  const html = render({ risks, assets, updateTreatment() {} });
  assert.match(html, /<dt>Finding groups<\/dt><dd>7<\/dd><small>9 findings on 5 assets/);
  assert.match(html, /<dt>Quantum compatibility<\/dt><dd>5<\/dd>/);
  assert.match(html, /<dt>Conventional weakness<\/dt><dd>3<\/dd>/);
  assert.match(html, /aria-pressed="true" class="is-on">Grouped \(7\)/);
  assert.match(html, />Every finding \(9\)</);
  assert.equal((html.match(/class="fgx-toggle" aria-expanded="false"/g) || []).length, 7, 'groups start collapsed');
  assert.match(html, /<span>Class<\/span>/);
  const comp = readFileSync(new URL('../src/components/FindingGroups.jsx', import.meta.url), 'utf8');
  assert.match(comp, /g\.findings\.map\(\(r\) =>/, 'an expanded group lists every finding');
  assert.match(comp, /<td>\{actionCell\(r\)\}<\/td>/, 'with the same state control as the flat table');
  assert.match(comp, /onClick=\{\(\) => onDetails\(r\)\}>Details/);
  const page = readFileSync(new URL('../src/pages/RiskRegisterPage.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.match(page, /\{ key: 'actions', label: 'Change state', sortable: false, render: \(r\) => actionCell\(r\) \}/);
  assert.match(page, /exportFilename="zeno-quantum-risk-register\.csv"/, 'flat export unchanged');
});
