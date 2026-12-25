// PAGE-031 Risk Management Settings: pure view logic (no JSX, so node tests can load it).
// Both settings live in the ACTIVE methodology version's config (GET/PUT /api/enterprise/methodology),
// so they are versioned with it and apply to the whole workspace, not to one organization. The backend
// (services/evidenceProcessor.js) reads them on every dashboard calculation:
//   expiring_windows_days.urgent  -> a certificate with days_remaining <= this is "expiring"
//   quantum_horizon_years_default -> an asset is HNDL exposed when lifetime (+ migration) > this
// A missing or 0 value falls back to the server default (`|| 30`, `|| 10`).

export const SETTINGS = [
  {
    key: 'urgent', path: ['expiring_windows_days', 'urgent'], fallback: 30, min: 1, max: 365, unit: 'days',
    label: 'Certificate "expiring soon" window',
    help: 'A certificate whose remaining validity is this many days or fewer is labelled Expiring soon.',
    uses: 'Used for the Expiring soon status in the Certificate Inventory and the Expiring Soon count on dashboards.',
  },
  {
    key: 'horizon', path: ['quantum_horizon_years_default'], fallback: 10, min: 1, max: 40, unit: 'years',
    label: 'Quantum threat horizon',
    help: 'Years until a quantum computer is assumed able to break RSA and elliptic-curve cryptography.',
    uses: 'An asset with quantum-vulnerable key exchange is HNDL exposed when its data lifetime, plus its migration time when recorded, is longer than this.',
  },
];

const get = (obj, path) => path.reduce((o, k) => (o && typeof o === 'object' ? o[k] : undefined), obj);

// The stored value, or null when the version does not set one.
export function storedOf(version, s) {
  const v = get(version?.config, s.path);
  return v === undefined || v === null || v === '' ? null : v;
}

// What the server uses: the stored value unless it is missing or 0 (then the fallback).
export function effectiveOf(version, s) {
  const n = Number(storedOf(version, s));
  return Number.isFinite(n) && n ? n : s.fallback;
}

export function valueText(s, n) {
  return `${n} ${n === 1 ? s.unit.replace(/s$/, '') : s.unit}`;
}

export function activeText(version, s) {
  const st = storedOf(version, s);
  if (st === null) return `Not set: the server uses its default, ${valueText(s, s.fallback)}`;
  const eff = effectiveOf(version, s);
  if (Number(st) !== eff) return `${st} (the server treats it as ${valueText(s, eff)})`;
  return valueText(s, eff);
}

export function draftOf(version) {
  const d = {};
  for (const s of SETTINGS) { const st = storedOf(version, s); d[s.key] = st === null ? '' : String(st); }
  return d;
}

export function settingError(s, value) {
  const t = String(value ?? '').trim();
  if (t === '') return `Enter a whole number of ${s.unit}.`;
  if (!/^\d+$/.test(t)) return 'Use digits only (a whole number).';
  const n = Number(t);
  if (n < s.min || n > s.max) return `Use ${s.min} to ${s.max} ${s.unit}.`;
  return '';
}

export function changes(version, draft) {
  return SETTINGS.filter((s) => String(storedOf(version, s) ?? '') !== String(draft[s.key] ?? '').trim())
    .map((s) => ({ key: s.key, label: s.label, from: activeText(version, s), to: valueText(s, Number(String(draft[s.key]).trim())) }));
}

// The PUT body: the whole active config (other keys and the stored warning window kept), the two
// settings replaced, under a new version label. Unchanged settings are sent exactly as stored.
export function saveBody(active, draft, version) {
  const cfg = { ...(active?.config || {}) };
  const out = { ...cfg, expiring_windows_days: { ...(cfg.expiring_windows_days || {}) }, version };
  for (const s of SETTINGS) {
    const stored = storedOf(active, s);
    const typed = String(draft[s.key] ?? '').trim();
    const value = stored !== null && String(stored) === typed ? stored : Number(typed);
    if (s.key === 'urgent') out.expiring_windows_days.urgent = value; else out.quantum_horizon_years_default = value;
  }
  return { version, name: active?.name || '', config: out };
}

// Stored but not read by the server today.
export function unusedWarning(version) {
  const w = version?.config?.expiring_windows_days?.warning;
  return w === undefined || w === null ? '' : `A second window of ${w} days is also stored with the methodology. The server does not read it, so nothing on the dashboards depends on it.`;
}

// ---- Impact preview: mirrors the server's comparisons on values the dashboard already computed ----
// Certificates: the server labels a certificate "expiring" after the unverified / suspicious /
// not-yet-valid / expired checks, so only rows now labelled expiring, valid or unverified-with-dates
// can move in or out of the window.
export function expiringCount(dash, days) {
  const items = Array.isArray(dash?.certificates?.items) ? dash.certificates.items : null;
  if (!items) return null;
  return items.filter((c) => ['expiring', 'valid', 'unverified'].includes(c.validity_status) && typeof c.days_remaining === 'number' && c.days_remaining <= days).length;
}

export function hndlCount(dash, years) {
  const assets = Array.isArray(dash?.assets) ? dash.assets : null;
  if (!assets) return null;
  return assets.filter((a) => {
    const kex = Number(a.shor_vulnerable_count) > 0 || a.holistic_channel_vulnerable === true;
    const conf = typeof a.confidentiality_years === 'number' ? a.confidentiality_years : null;
    if (!kex || conf === null) return false;
    const mig = typeof a.migration_duration_years === 'number' ? a.migration_duration_years : null;
    return mig !== null ? conf + mig > years : conf > years;
  }).length;
}

export function lifetimeUnknown(dash) {
  const assets = Array.isArray(dash?.assets) ? dash.assets : null;
  if (!assets) return null;
  return assets.filter((a) => (Number(a.shor_vulnerable_count) > 0 || a.holistic_channel_vulnerable === true) && typeof a.confidentiality_years !== 'number').length;
}

export function impact(dash, activeVersion, draft) {
  const valid = draft && SETTINGS.every((s) => !settingError(s, draft[s.key]));
  const days = { now: effectiveOf(activeVersion, SETTINGS[0]), next: valid ? Number(String(draft.urgent).trim()) : null };
  const years = { now: effectiveOf(activeVersion, SETTINGS[1]), next: valid ? Number(String(draft.horizon).trim()) : null };
  const certs = { now: expiringCount(dash, days.now), next: valid ? expiringCount(dash, days.next) : null };
  const hndl = { now: hndlCount(dash, years.now), next: valid ? hndlCount(dash, years.next) : null };
  // The server's own count, to show the preview agrees with it.
  const serverCerts = typeof dash?.kpis?.expiring_certificates?.value === 'number' ? dash.kpis.expiring_certificates.value : null;
  const serverHndl = Array.isArray(dash?.assets) ? dash.assets.filter((a) => a.hndl_exposed === true).length : null;
  return { days, years, certs, hndl, serverCerts, serverHndl, unknownLifetime: lifetimeUnknown(dash), basis: dash?.certificates?.date_basis || '' };
}

export const SEVERITY_SCALE = [
  ['Critical', 'Broken today: fix now (e.g. DES, MD5 signature, expired certificate).'],
  ['High', 'Weak or deprecated: plan the fix soon (e.g. TLS 1.0/1.1, 3DES, classical key exchange).'],
  ['Medium', 'Needs attention in the migration plan (e.g. classical signatures).'],
  ['Low', 'Small margin issue (e.g. 128-bit symmetric keys against Grover).'],
];

export function severityCounts(rulesData) {
  const rules = Array.isArray(rulesData?.rules) ? rulesData.rules : null;
  if (!rules) return null;
  const m = {};
  for (const r of rules) m[r.severity] = (m[r.severity] || 0) + 1;
  return m;
}
