// PAGE-026 Organization: saved vs edited values, validation that matches what the server accepts,
// and the stated effect of a retention change. Keep REGIONS and RETENTION in step with
// PUT /api/enterprise/residency-retention (backend/src/routes/enterprise.js), which replaces an
// unknown region with KSA-Riyadh and clamps the days to 30..3650 without saying so.

export const REGIONS = ['KSA-Riyadh', 'UAE-Dubai', 'EU-Frankfurt', 'US-East', 'Customer-On-Premises'];
export const RETENTION = { min: 30, max: 3650 };

// Column sizes in the organizations table (backend/src/db.js).
export const PROFILE_FIELDS = [
  { key: 'name', label: 'Name', max: 255, required: true },
  { key: 'industry', label: 'Industry', max: 128 },
  { key: 'country', label: 'Country', max: 64 },
];

export const profileOf = (org) => Object.fromEntries(PROFILE_FIELDS.map((f) => [f.key, org?.[f.key] == null ? '' : String(org[f.key])]));

// The stored values, as stored: a missing region or retention stays missing (never filled in here).
export function governanceOf(org) {
  const r = org?.residency_region;
  const d = org?.retention_days;
  return {
    residency_region: r == null ? '' : String(r),
    retention_days: d == null || d === '' ? '' : String(d),
  };
}

export function changedFields(saved, form, labels) {
  return Object.keys(labels)
    .filter((k) => String(saved[k] ?? '') !== String(form[k] ?? ''))
    .map((k) => ({ key: k, label: labels[k], from: saved[k] === '' ? 'empty' : saved[k], to: form[k] === '' ? 'empty' : form[k] }));
}
export const PROFILE_LABELS = Object.fromEntries(PROFILE_FIELDS.map((f) => [f.key, f.label]));
export const GOV_LABELS = { residency_region: 'Data location', retention_days: 'Keep scan data (days)' };

// Errors block the save. Notes explain server behaviour the user would otherwise not see.
export function validateProfile(form, saved) {
  const errors = {};
  const notes = {};
  for (const f of PROFILE_FIELDS) {
    const v = String(form[f.key] ?? '');
    if (f.required && !v.trim()) errors[f.key] = `${f.label} is required.`;
    else if (v.length > f.max) errors[f.key] = `${f.label} can be at most ${f.max} characters (now ${v.length}).`;
    else if (!f.required && !v.trim() && String(saved[f.key] ?? '').trim()) {
      errors[f.key] = `The server cannot clear ${f.label.toLowerCase()}: it keeps the saved value when the field is empty. Enter a new value or discard the change.`;
    }
  }
  return { errors, notes, valid: Object.keys(errors).length === 0 };
}

export function validateGovernance(form) {
  const errors = {};
  if (!REGIONS.includes(form.residency_region)) errors.residency_region = 'Choose one of the listed locations.';
  const raw = String(form.retention_days ?? '').trim();
  if (!raw) errors.retention_days = 'Enter the number of days.';
  else if (!/^\d+$/.test(raw)) errors.retention_days = 'Use whole days, digits only.';
  else {
    const n = Number(raw);
    if (n < RETENTION.min || n > RETENTION.max) errors.retention_days = `Use ${RETENTION.min} to ${RETENTION.max} days. The server would change ${n} to ${n < RETENTION.min ? RETENTION.min : RETENTION.max} without telling you.`;
  }
  return { errors, valid: Object.keys(errors).length === 0 };
}

const DAY = 86400000;
export function daysLabel(d) {
  const n = Number(d);
  if (!Number.isFinite(n) || n <= 0) return '—';
  if (n < 365) return `${n} days`;
  const y = Math.round((n / 365) * 10) / 10;
  return `${n} days (about ${y} year${y === 1 ? '' : 's'})`;
}

// What a retention value means today: how many stored scans are older than it. Zeno has no purge
// job, so nothing is deleted; the count only shows what a policy of that length would cover.
export function retentionImpact(scans = [], savedDays, nextDays, now = Date.now()) {
  const older = (d) => {
    const n = Number(d);
    if (!Number.isFinite(n) || n <= 0) return null;
    return (scans || []).filter((s) => { const t = Date.parse(s?.created_at || ''); return Number.isFinite(t) && now - t > n * DAY; }).length;
  };
  const undated = (scans || []).filter((s) => !Number.isFinite(Date.parse(s?.created_at || ''))).length;
  return { total: (scans || []).length, olderThanSaved: older(savedDays), olderThanNext: older(nextDays), undated };
}

// Server answer after a governance save: say when it stored something other than what was sent.
export function serverAdjusted(sent, res) {
  const out = [];
  if (res && res.residency_region && res.residency_region !== sent.residency_region) out.push(`Data location stored as ${res.residency_region}`);
  if (res && res.retention_days != null && String(res.retention_days) !== String(sent.retention_days)) out.push(`Retention stored as ${res.retention_days} days`);
  return out;
}

// Body of the governance save: unchanged contract (residency_region, retention_days, backup_policy).
export function governanceBody(form, org) {
  let backup;
  try { backup = org?.backup_policy_json ? JSON.parse(org.backup_policy_json) : undefined; } catch { backup = undefined; }
  return { residency_region: form.residency_region, retention_days: Number(form.retention_days), backup_policy: backup };
}

// Saving is limited to the admin role on the server (requirePermission('admin')).
export function saveCue(role) {
  if (!role) return { allowed: null, text: 'Saving needs the admin role. This page does not know your role; the server checks it when you save.' };
  if (role === 'admin') return { allowed: true, text: 'You are signed in as admin. Saving is allowed; the server checks it again on every save.' };
  return { allowed: false, text: `You are signed in as ${role}. Only the admin role can save these settings; you can read them.` };
}
