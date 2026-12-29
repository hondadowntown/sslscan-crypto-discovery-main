// PAGE-026 Organization. Synthetic data only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  REGIONS, RETENTION, profileOf, governanceOf, changedFields, PROFILE_LABELS, GOV_LABELS, validateProfile, validateGovernance,
  retentionImpact, serverAdjusted, governanceBody, saveCue, daysLabel,
} from '../src/utils/orgView.js';

const org = { id: 'zz-org-1', name: 'ZZ Org', industry: 'Testing', country: null, residency_region: 'EU-Frankfurt', retention_days: 365, backup_policy_json: '{"frequency":"weekly"}' };

test('the region list and retention limits match the server', () => {
  const src = readFileSync(new URL('../../backend/src/routes/enterprise.js', import.meta.url), 'utf8');
  const m = src.match(/const allowedRegions = (\[[^\]]+\]);/);
  assert.deepEqual(JSON.parse(m[1].replace(/'/g, '"')), REGIONS);
  assert.match(src, new RegExp(`Math\\.max\\(${RETENTION.min}, Math\\.min\\(${RETENTION.max}, Number\\(b\\.retention_days`));
});

test('saved values are shown as stored; nothing filled in', () => {
  assert.deepEqual(profileOf(org), { name: 'ZZ Org', industry: 'Testing', country: '' });
  assert.deepEqual(governanceOf(org), { residency_region: 'EU-Frankfurt', retention_days: '365' });
  assert.deepEqual(governanceOf({ residency_region: null, retention_days: null }), { residency_region: '', retention_days: '' }, 'no KSA-Riyadh / 365 invented');
});

test('changed fields list from and to', () => {
  const c = changedFields(profileOf(org), { name: 'ZZ Org 2', industry: 'Testing', country: 'Testland' }, PROFILE_LABELS);
  assert.deepEqual(c, [{ key: 'name', label: 'Name', from: 'ZZ Org', to: 'ZZ Org 2' }, { key: 'country', label: 'Country', from: 'empty', to: 'Testland' }]);
  assert.deepEqual(changedFields(governanceOf(org), governanceOf(org), GOV_LABELS), []);
});

test('profile validation: required, column sizes, and fields the server cannot clear', () => {
  const saved = profileOf(org);
  assert.equal(validateProfile({ ...saved, name: '  ' }, saved).errors.name, 'Name is required.');
  assert.match(validateProfile({ ...saved, country: 'x'.repeat(65) }, saved).errors.country, /at most 64 characters \(now 65\)/);
  assert.match(validateProfile({ ...saved, industry: '' }, saved).errors.industry, /server cannot clear industry/);
  assert.equal(validateProfile({ ...saved, country: '' }, saved).valid, true, 'empty stays empty: fine');
  assert.equal(validateProfile(saved, saved).valid, true);
});

test('retention and region validation rejects what the server would silently change', () => {
  const ok = { residency_region: 'US-East', retention_days: '730' };
  assert.equal(validateGovernance(ok).valid, true);
  for (const [days, re] of [['', /Enter the number/], ['12.5', /whole days/i], ['-3', /whole days/i], ['abc', /whole days/i], ['5', /would change 5 to 30/], ['29', /30 to 3650/], ['3651', /would change 3651 to 3650/]]) {
    assert.match(validateGovernance({ ...ok, retention_days: days }).errors.retention_days, re, days);
  }
  assert.equal(validateGovernance({ ...ok, retention_days: '30' }).valid, true);
  assert.equal(validateGovernance({ ...ok, retention_days: '3650' }).valid, true);
  assert.match(validateGovernance({ ...ok, residency_region: '' }).errors.residency_region, /Choose one/);
  assert.match(validateGovernance({ ...ok, residency_region: 'Mars-1' }).errors.residency_region, /Choose one/);
});

test('impact counts scans older than each period; body and server adjustments', () => {
  const now = Date.parse('2026-12-25T00:00:00Z');
  const scans = [1, 40, 400, 800].map((d) => ({ created_at: new Date(now - d * 86400000).toISOString() })).concat({ created_at: 'bad' });
  assert.deepEqual(retentionImpact(scans, '365', '30', now), { total: 5, olderThanSaved: 2, olderThanNext: 3, undated: 1 });
  assert.equal(retentionImpact(scans, '', '30', now).olderThanSaved, null);
  assert.deepEqual(governanceBody({ residency_region: 'US-East', retention_days: '730' }, org), { residency_region: 'US-East', retention_days: 730, backup_policy: { frequency: 'weekly' } });
  assert.equal(governanceBody({ residency_region: 'US-East', retention_days: '730' }, { backup_policy_json: '{bad' }).backup_policy, undefined);
  assert.deepEqual(serverAdjusted({ residency_region: 'US-East', retention_days: 730 }, { residency_region: 'US-East', retention_days: 730 }), []);
  assert.deepEqual(serverAdjusted({ residency_region: 'X', retention_days: 5 }, { residency_region: 'KSA-Riyadh', retention_days: 30 }), ['Data location stored as KSA-Riyadh', 'Retention stored as 30 days']);
  assert.equal(daysLabel('730'), '730 days (about 2 years)'); assert.equal(daysLabel('90'), '90 days');
});

test('permission cue never grants anything; the server decides', () => {
  assert.equal(saveCue(null).allowed, null); assert.equal(saveCue('admin').allowed, true); assert.equal(saveCue('executive').allowed, false);
  assert.match(saveCue('admin').text, /server checks it again/);
});

test('wiring: same endpoints, confirmation before governance save, role from sign-in only', () => {
  const src = readFileSync(new URL('../src/components/OrganizationSettings.jsx', import.meta.url), 'utf8');
  assert.match(src, /apiFetch\(`\/api\/enterprise\/organizations\/\$\{org\.id\}`, \{ method: 'PUT', body: JSON\.stringify\(form\) \}\)/);
  assert.match(src, /apiFetch\('\/api\/enterprise\/residency-retention', \{ method: 'PUT', body: JSON\.stringify\(body\) \}\)/);
  assert.match(src, /<ConfirmDialog title="Save data location and retention\?" confirmLabel="Save changes" onCancel=\{\(\) => setConfirm\(false\)\} onConfirm=\{saveGov\}>/);
  assert.match(src, /onClick=\{askGov\}/);
  assert.doesNotMatch(src, /'KSA-Riyadh'|\|\| 365/);
  const admin = readFileSync(new URL('../src/pages/AdminConsolePage.jsx', import.meta.url), 'utf8');
  assert.match(admin, /function OrganizationSection\(\{ ctx \}\) \{\n  return <OrganizationSettings ctx=\{ctx\} \/>;/);
  const app = readFileSync(new URL('../src/App.jsx', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.equal((app.match(/setSessionRole\(res\.role \|\| null\)/g) || []).length, 3); // password, automatic and landing "Log in"
  assert.equal((app.match(/setIsAuthenticated\(false\);\n\s+setSessionRole\(null\);/g) || []).length, 2);
  assert.match(app, /sessionRole=\{sessionRole\}/);
});
