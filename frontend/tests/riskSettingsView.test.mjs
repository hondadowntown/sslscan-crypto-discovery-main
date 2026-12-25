// PAGE-031 Risk Management Settings. Synthetic data only. Run: npm test
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import {
  SETTINGS, activeText, changes, draftOf, effectiveOf, expiringCount, hndlCount, impact, lifetimeUnknown, saveBody, settingError, severityCounts, storedOf, unusedWarning,
} from '../src/utils/riskSettingsView.js';

const [DAYS, YEARS] = SETTINGS;
const active = { version: 'ZZ-v3.0', name: 'ZZ', config: { version: 'ZZ-v3.0', expiring_windows_days: { urgent: 30, warning: 90 }, quantum_horizon_years_default: 12, minimum_evidence_gates: { min_assessed_assets: 2 }, zz_keep: 'keep' } };
const bare = { version: 'ZZ-bare', config: {} };
const cert = (status, days) => ({ validity_status: status, days_remaining: days });
const asset = (shor, conf, mig, extra = {}) => ({ shor_vulnerable_count: shor, holistic_channel_vulnerable: false, confidentiality_years: conf, migration_duration_years: mig, ...extra });
const dash = {
  certificates: { date_basis: 'report', items: [cert('expiring', 12), cert('expiring', 29), cert('valid', 40), cert('valid', 80), cert('unverified', 50), cert('expired', -5), cert('unverified', null), cert('suspicious_metadata', 20)] },
  assets: [asset(2, 10, 3, { hndl_exposed: true }), asset(1, 9, null), asset(0, 20, 2), asset(1, null, null), asset(1, 8, 2), asset(0, 30, null, { holistic_channel_vulnerable: true, hndl_exposed: true })],
  kpis: { expiring_certificates: { value: 2 } },
};

test('stored vs effective: missing or 0 falls back like the server (|| 30, || 10)', () => {
  assert.equal(storedOf(active, DAYS), 30); assert.equal(effectiveOf(active, YEARS), 12);
  assert.equal(storedOf(bare, DAYS), null); assert.equal(effectiveOf(bare, DAYS), 30); assert.equal(effectiveOf(bare, YEARS), 10);
  assert.equal(effectiveOf({ config: { quantum_horizon_years_default: 0 } }, YEARS), 10);
  assert.equal(activeText(bare, DAYS), 'Not set: the server uses its default, 30 days');
  assert.equal(activeText({ config: { quantum_horizon_years_default: 0 } }, YEARS), '0 (the server treats it as 10 years)');
  assert.equal(activeText(active, YEARS), '12 years');
  assert.deepEqual(draftOf(active), { urgent: '30', horizon: '12' }); assert.deepEqual(draftOf(bare), { urgent: '', horizon: '' });
});

test('out-of-range values are identified, never clamped', () => {
  assert.equal(settingError(DAYS, '0'), 'Use 1 to 365 days.');
  assert.equal(settingError(DAYS, '366'), 'Use 1 to 365 days.');
  assert.equal(settingError(YEARS, '99'), 'Use 1 to 40 years.');
  assert.equal(settingError(YEARS, ''), 'Enter a whole number of years.');
  assert.equal(settingError(YEARS, '7.5'), 'Use digits only (a whole number).');
  assert.equal(settingError(DAYS, ' 45 '), '');
});

test('unmodified settings are sent exactly as stored; other config keys kept', () => {
  const b = saveBody(active, { urgent: '30', horizon: '15' }, 'ZZ-v3.1');
  assert.equal(b.version, 'ZZ-v3.1'); assert.equal(b.name, 'ZZ'); assert.equal(b.config.version, 'ZZ-v3.1');
  assert.deepEqual(b.config.expiring_windows_days, { urgent: 30, warning: 90 }, 'warning window kept');
  assert.equal(b.config.quantum_horizon_years_default, 15);
  assert.deepEqual(b.config.minimum_evidence_gates, { min_assessed_assets: 2 }); assert.equal(b.config.zz_keep, 'keep');
  const s = { config: { expiring_windows_days: { urgent: '30' }, quantum_horizon_years_default: 12 } };
  assert.strictEqual(saveBody(s, { urgent: '30', horizon: '12' }, 'x').config.expiring_windows_days.urgent, '30', 'an unchanged value keeps its stored type');
  assert.deepEqual(changes(active, { urgent: '30', horizon: '15' }).map((c) => `${c.label}: ${c.from} → ${c.to}`), ['Quantum threat horizon: 12 years → 15 years']);
  assert.deepEqual(changes(active, draftOf(active)), []);
  assert.equal(active.config.quantum_horizon_years_default, 12, 'not mutated');
  assert.match(unusedWarning(active), /90 days .*does not read it/); assert.equal(unusedWarning(bare), '');
});

test('impact preview mirrors the server comparisons and matches its own count', () => {
  assert.equal(expiringCount(dash, 30), 2, 'same as the dashboard KPI');
  assert.equal(expiringCount(dash, 60), 4, 'valid 40 and unverified 50 move in; expired, suspicious and undated never do');
  assert.equal(expiringCount(dash, 1), 0);
  assert.equal(hndlCount(dash, 12), 2, 'same as the assets the server marked hndl_exposed');
  assert.equal(hndlCount(dash, 8), 4, '9 > 8 without migration; 8 + 2 > 8; holistic-channel 30 > 8');
  assert.equal(hndlCount(dash, 40), 0);
  assert.equal(lifetimeUnknown(dash), 1);
  const i = impact(dash, active, { urgent: '60', horizon: '8' });
  assert.deepEqual([i.certs.now, i.certs.next, i.serverCerts, i.hndl.now, i.hndl.next, i.serverHndl], [2, 4, 2, 2, 4, 2]);
  assert.equal(impact(dash, active, { urgent: '0', horizon: '8' }).certs.next, null, 'invalid draft: no preview');
});

test('unknown and empty inputs give Unknown, not zero', () => {
  assert.equal(expiringCount(null, 30), null); assert.equal(hndlCount({}, 10), null); assert.equal(lifetimeUnknown(undefined), null);
  const i = impact(null, bare, draftOf(bare));
  assert.equal(i.certs.now, null); assert.equal(i.days.now, 30); assert.equal(i.years.now, 10);
  assert.equal(expiringCount({ certificates: { items: [] } }, 30), 0, 'an empty list is a real zero');
  assert.equal(severityCounts(null), null); assert.deepEqual(severityCounts({ rules: [{ severity: 'High' }, { severity: 'High' }] }), { High: 2 });
});

test('fallbacks, comparisons and the unread warning window match the backend source', () => {
  const src = readFileSync(new URL('../../backend/src/services/evidenceProcessor.js', import.meta.url), 'utf8');
  assert.match(src, /const expiringUrgentDays = Number\(methConfig\.expiring_windows_days\?\.urgent \|\| 30\);/);
  assert.match(src, /const quantumHorizonYears = Number\(methConfig\.quantum_horizon_years_default \|\| 10\);/);
  assert.match(src, /if \(daysRemaining <= expiringDays\) \{/);
  assert.match(src, /\? confYears \+ migrationLeadYears > quantumHorizonYears\s+: confYears > quantumHorizonYears\);/);
  assert.match(src, /const hasKexVuln = assetShorVuln > 0 \|\| assetHasHolisticChannelVuln;/);
  assert.doesNotMatch(src, /expiring_windows_days\?\.warning/);
  const enterprise = readFileSync(new URL('../../backend/src/routes/enterprise.js', import.meta.url), 'utf8');
  assert.match(enterprise, /router\.put\('\/enterprise\/methodology', requirePermission\('admin'\),/);
  assert.match(enterprise, /recordAudit\(req\.actor \|\| 'admin', 'methodology_updated'/);
});

test('wiring: confirm before one PUT with a new version after a re-read; section swapped', () => {
  const src = readFileSync(new URL('../src/components/RiskSettings.jsx', import.meta.url), 'utf8');
  assert.match(src, /const fresh = await apiFetch\('\/api\/enterprise\/methodology'\);[\s\S]*cur\.version !== active\.version[\s\S]*versionError\(label, fresh\)[\s\S]*const body = saveBody\(cur, draft, label\);\n\s+await apiFetch\('\/api\/enterprise\/methodology', \{ method: 'PUT', body: JSON\.stringify\(body\) \}\);/);
  assert.match(src, /<ConfirmDialog title=\{`Save risk settings as \$\{label\}\?`\}/);
  assert.equal((src.match(/method: '/g) || []).length, 1);
  const admin = readFileSync(new URL('../src/pages/AdminConsolePage.jsx', import.meta.url), 'utf8');
  assert.match(admin, /function RiskSettingsSection\(\{ ctx \}\) \{\n  return <RiskSettings ctx=\{ctx\} \/>;/);
  assert.doesNotMatch(admin, /Math\.max\(1, Math\.min\(40, Number\(v\.horizon\) \|\| 10\)\)/, 'the silent clamp is gone');
  assert.doesNotMatch(admin, /function useMethodology/);
});
