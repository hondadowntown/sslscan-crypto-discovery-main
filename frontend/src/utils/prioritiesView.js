// Business Priorities: what a scope's risk context and authorization mean, from the scope,
// the audit log and the methodology. Nothing here is guessed; "Unknown" stays "Unknown".

// Years the server counts for each lifetime choice (backend/src/services/evidenceProcessor.js,
// parseConfidentialityYears). null = not counted, so HNDL is not scored.
export const LIFETIME_YEARS = {
  Unknown: null,
  'Less than 1 year': 1,
  '1–5 years': 5,
  '5–10 years': 10,
  '10–20 years': 15,
  'More than 20 years': 25,
};

// Quantum horizon from GET /api/enterprise/dashboard → methodology.config. null when not loaded.
export function horizonYears(methodology) {
  const v = Number(methodology?.config?.quantum_horizon_years_default);
  return Number.isFinite(v) && v > 0 ? v : null;
}

// What the chosen lifetime does to the HNDL (harvest now, decrypt later) result.
export function hndlEffect(lifetime, horizon) {
  const years = Object.prototype.hasOwnProperty.call(LIFETIME_YEARS, lifetime) ? LIFETIME_YEARS[lifetime] : null;
  const h = horizon ? `${horizon}-year` : 'configured';
  if (years === null) {
    return {
      tone: 'unknown',
      years: null,
      text: 'Not scored. With an unknown lifetime, HNDL exposure is not scored for this application\'s hosts and none is flagged. Choose a lifetime to score it.',
    };
  }
  if (horizon && years > horizon) {
    return {
      tone: 'exposed',
      years,
      text: `Counted as ${years} years, longer than the ${h} quantum horizon. Hosts with quantum-vulnerable key exchange are flagged as HNDL-exposed.`,
    };
  }
  return {
    tone: 'within',
    years,
    text: horizon
      ? `Counted as ${years} year${years === 1 ? '' : 's'}, within the ${h} quantum horizon. A host is flagged only if its migration time pushes the total past ${horizon} years.`
      : `Counted as ${years} year${years === 1 ? '' : 's'}. It is compared with the quantum horizon set in Methodology.`,
  };
}

// Authorization state of a saved scope. "Ready" is set only by a confirmed save on this page
// (PUT /api/scopes/:id/priorities); "Started" once a scan has been queued from it.
export function scopeAuthState(scope) {
  const status = String(scope?.status || '').toLowerCase();
  if (status === 'started' || scope?.last_started_at) return { key: 'scanned', label: 'Scanned' };
  if (status === 'ready') return { key: 'confirmed', label: 'Authorized' };
  return { key: 'pending', label: 'Not authorized yet' };
}

// The latest confirmation recorded for this scope (audit action written by the priorities save).
export function lastAuthRecord(auditRows, scopeId) {
  if (!Array.isArray(auditRows) || !scopeId) return null;
  return auditRows
    .filter((r) => r && r.action === 'scope_priorities_saved' && r.subject === scopeId)
    .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))[0] || null;
}

// Zones, subnets and hosts of a saved scope, counted the way the scope page saves them.
export function scopeCounts(items) {
  const list = Array.isArray(items) ? items : [];
  const isSubnet = (it) => String(it.ip_address || it.hostname || '').includes('/');
  const subnets = list.filter(isSubnet).length;
  return {
    targets: list.length,
    zones: list.length ? new Set(list.map((it) => `${it.hosting_type || ''}|${it.location || ''}`)).size : 0,
    subnets,
    hosts: list.length - subnets,
  };
}

// Values the page starts with: what the scope already has, else Unknown.
export function initialContext(scope) {
  const first = scope?.items?.[0] || {};
  return {
    criticality: first.application_criticality || 'Unknown',
    dataClassification: first.data_classification || 'Unknown',
    confidentialityPeriod: first.confidentiality_period || 'Unknown',
  };
}

// Body of PUT /api/scopes/:id/priorities (unchanged contract).
export function prioritiesPayload(ctx, authorized) {
  return {
    application_criticality: ctx.criticality,
    data_classification: ctx.dataClassification,
    confidentiality_period: ctx.confidentialityPeriod,
    authorized: Boolean(authorized),
  };
}
