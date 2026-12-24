// Pure helpers for the Assessment Coverage dashboard (PAGE-003).

/**
 * Two different questions, two different denominators:
 * - coverage: of the ports that use or should use encryption (verified + could not check),
 *   how many had their TLS / SSH verified. Ports that answered in plain text are excluded:
 *   their state is known, they just are not encrypted.
 * - distribution: every open port, split into verified / plain / could not check.
 */
export function coverageMath(pop) {
  const verified = pop.checked.length;
  const plain = pop.plain.length;
  const unchecked = pop.unchecked.length;
  const eligible = verified + unchecked;
  return {
    verified,
    plain,
    unchecked,
    eligible,
    all: pop.ports.length,
    pct: eligible > 0 ? Math.round((verified / eligible) * 100) : null,
  };
}

/** Width of one segment as a share of its own graphic's total. */
export const share = (n, total) => (total > 0 ? `${(n / total) * 100}%` : '0%');

/** Ports grouped by the same plain reason the table shows, largest group first. */
export function reasonGroups(list, reasonOf) {
  const m = new Map();
  for (const s of list) {
    const r = reasonOf(s);
    m.set(r, (m.get(r) || 0) + 1);
  }
  return [...m.entries()]
    .map(([reason, count]) => ({ reason, count }))
    .sort((a, b) => b.count - a.count || a.reason.localeCompare(b.reason));
}

/**
 * Body for POST /api/enterprise/reassess. A port shared by two applications shows both names;
 * the request must carry one real application (the first that recorded it), never the joined text.
 */
export function rescanPayload(svc) {
  const named = (svc.applications || []).filter((a) => a && a !== 'Unassigned');
  return {
    host: svc.address,
    port: svc.port,
    application: named[0] || svc.applications?.[0] || '',
    ...(svc.environment ? { environment: svc.environment } : {}),
  };
}

/** Message for a failed re-scan request. The server decides who may scan (write:scans). */
export function rescanError(err) {
  const msg = String(err?.message || '');
  if (/^Forbidden:/i.test(msg) || /\(403\)/.test(msg)) {
    return 'Your role cannot start scans. An admin, architect or analyst can.';
  }
  return msg || 'The request failed.';
}
