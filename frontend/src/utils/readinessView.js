// Pure helpers for the Quantum Readiness dashboard (PAGE-002). They only read fields the
// /api/enterprise/dashboard response already has; nothing is estimated or filled in.

// Plain names for the backend's readiness dimensions (shared by the Quantum Readiness dashboard
// and the PQC Readiness page).
export const DIMENSION_NAMES = {
  discovery_coverage: 'Scan coverage',
  exposure: 'Quantum-vulnerable algorithms',
  pqc_capability_negotiation: 'PQC support',
  hybrid_implementation: 'Hybrid key exchange in use',
  crypto_agility: 'TLS 1.3 adoption',
  vendor_readiness: 'Vendor / software readiness',
  hndl_risk: 'Long-term data protection',
  migration_execution: 'Remediation progress',
  governance_compliance: 'Policy compliance',
};

const PQC_STATUSES = new Set(['hybrid_advertised_or_negotiated', 'pure_pqc']);
const PQC_CERT_RE = /ML-DSA|SLH-DSA|FN-DSA|Falcon|Dilithium|SPHINCS/i;

/**
 * Key-exchange status of one encrypted service:
 * pqc = the scanner saw a hybrid or pure ML-KEM group offered or negotiated;
 * classical = it saw only classical groups; unknown = the scanner did not report it.
 */
export function kexStatus(svc) {
  if (PQC_STATUSES.has(svc?.pqc_status)) return 'pqc';
  if (!svc?.pqc_status || svc.pqc_status === 'unknown') return 'unknown';
  return 'classical';
}

/** A merged endpoint names every application it belongs to ("ERP App, Car-Server"). */
export function belongsToApp(svc, appName) {
  return String(svc?.application_name || '')
    .split(',')
    .map((s) => s.trim())
    .includes(appName);
}

/**
 * Long-term data (HNDL) coverage. A host can only be scored when its data confidentiality
 * lifetime is set; hosts without it are "not scored", never "not at risk".
 */
export function hndlCoverage(assets, kpiValue) {
  const list = Array.isArray(assets) ? assets : [];
  const withLifetime = list.filter((a) => a.confidentiality_years !== null && a.confidentiality_years !== undefined);
  const exposed = list.filter((a) => a.hndl_exposed).length;
  const state = list.length === 0 ? 'none' : withLifetime.length === 0 ? 'unknown' : withLifetime.length < list.length ? 'partial' : 'scored';
  return {
    state,
    total: list.length,
    withLifetime: withLifetime.length,
    exposed: Number.isFinite(kpiValue) ? kpiValue : exposed,
  };
}

/** Areas worst first; areas without enough evidence last. */
export function sortDimensions(dims) {
  return [...(Array.isArray(dims) ? dims : [])].sort((a, b) => {
    const sa = a.suppressed || a.score == null ? null : a.score;
    const sb = b.suppressed || b.score == null ? null : b.score;
    if (sa == null && sb == null) return 0;
    if (sa == null) return 1;
    if (sb == null) return -1;
    return sa - sb;
  });
}

export function scoredDimensionCount(dims) {
  return (Array.isArray(dims) ? dims : []).filter((d) => !d.suppressed && d.score != null).length;
}

export const isPqcCertificate = (c) => PQC_CERT_RE.test(`${c?.pk_algorithm || ''} ${c?.signature_algorithm || ''}`);

/**
 * Per-application counts from the same service rows the table shows, so the numerator and the
 * denominator come from one population.
 */
export function appCounts(rows, appName) {
  const mine = rows.filter((r) => belongsToApp(r.svc, appName));
  return {
    encrypted: mine.length,
    pqc: mine.filter((r) => r.status === 'pqc').length,
    unknown: mine.filter((r) => r.status === 'unknown').length,
  };
}

/** Application state from those counts; "all services offer PQC key exchange" is not "fully migrated". */
export function appState({ encrypted, pqc, unknown }) {
  if (encrypted === 0) return ['neutral', 'No encrypted services'];
  if (pqc === encrypted) return ['good', 'PQC key exchange on all'];
  if (pqc > 0) return ['warn', `PQC key exchange on ${pqc} of ${encrypted}`];
  if (unknown === encrypted) return ['neutral', 'Not reported'];
  return ['bad', 'Classical only'];
}

// Filter and application choice survive leaving the page and coming back in the same tab.
const VIEW_KEY = 'zeno_qr_view';
export function loadView(storage) {
  try {
    const v = JSON.parse(storage?.getItem(VIEW_KEY) || '{}');
    return {
      filter: ['all', 'pqc', 'classical', 'unknown'].includes(v.filter) ? v.filter : 'all',
      app: typeof v.app === 'string' && v.app ? v.app : null,
    };
  } catch {
    return { filter: 'all', app: null };
  }
}
export function saveView(storage, view) {
  try {
    storage?.setItem(VIEW_KEY, JSON.stringify({ filter: view.filter, app: view.app || null }));
  } catch {
    /* storage unavailable: the view just is not kept */
  }
}
