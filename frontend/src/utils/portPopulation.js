// One definition of "open ports" and their check state, shared by the Executive and the
// Assessment Coverage dashboards so the same data always gives the same numbers on both.

export const isTls = (s) => s.crypto_status === 'confirmed_tls';
export const isSsh = (s) => s.crypto_status === 'confirmed_ssh';

/**
 * One service per endpoint. A host scanned twice under different records (e.g. by a subnet scan for
 * one application and a direct scan for another) appears twice in the data; count it once.
 */
export function uniqueEndpoints(services) {
  // `application_name` is a display string ("A, B"); `applications` keeps each real name, in the
  // order seen, for anything that must send one application back to the API.
  const byEp = new Map();
  for (const s of services || []) {
    const prev = byEp.get(s.endpoint);
    if (!prev) {
      byEp.set(s.endpoint, { ...s, applications: s.application_name ? [s.application_name] : [] });
      continue;
    }
    const applications = [...new Set([...prev.applications, s.application_name].filter(Boolean))];
    const named = applications.filter((a) => a !== 'Unassigned');
    const keep = !isTls(prev) && !isSsh(prev) && (isTls(s) || isSsh(s)) ? s : prev;
    byEp.set(s.endpoint, { ...keep, applications, application_name: named.join(', ') || keep.application_name });
  }
  return Array.from(byEp.values());
}

/** checked = TLS / SSH read; plain = answered without encryption; unchecked = anything else. */
export function portBucket(s) {
  if (isTls(s) || isSsh(s)) return 'checked';
  if (s.crypto_status === 'identified_service' || s.crypto_status === 'confirmed_plaintext') return 'plain';
  return 'unchecked';
}

/**
 * The canonical port population: unique endpoints with a real port. Records with port 0
 * ("host:*") stand for a host that has not been scanned yet; they are hosts, not open ports,
 * and are returned separately as `placeholders`.
 */
export function portPopulation(services) {
  const endpoints = uniqueEndpoints(services);
  const ports = endpoints.filter((s) => Number(s.port) !== 0);
  const placeholders = endpoints.filter((s) => Number(s.port) === 0);
  return {
    ports,
    placeholders,
    checked: ports.filter((s) => portBucket(s) === 'checked'),
    plain: ports.filter((s) => portBucket(s) === 'plain'),
    unchecked: ports.filter((s) => portBucket(s) === 'unchecked'),
    tls: ports.filter(isTls),
    ssh: ports.filter(isSsh),
  };
}

// A dashboard can open the Coverage page on one list ("plain" or "unchecked"). The value is read
// once by the Coverage page when it mounts, then cleared.
let pendingCoverageList = null;
export function requestCoverageList(list) {
  pendingCoverageList = list === 'plain' || list === 'unchecked' ? list : null;
}
export function takeCoverageList() {
  const v = pendingCoverageList;
  pendingCoverageList = null;
  return v;
}
