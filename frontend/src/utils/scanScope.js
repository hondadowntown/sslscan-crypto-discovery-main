// Helpers for showing which scan found an asset or host.

const ipToInt = (ip) => {
  const p = String(ip || '').split('.');
  if (p.length !== 4 || p.some((x) => !/^\d+$/.test(x) || Number(x) > 255)) return null;
  return p.reduce((n, x) => n * 256 + Number(x), 0);
};

/** True when the scan target (host, host:port or IPv4 CIDR) covers this host. */
export function scanCovers(scan, host) {
  const target = String(scan.host || '');
  if (target === host) return true;
  const [net, bits] = target.split('/');
  if (bits === undefined) return false;
  const a = ipToInt(host);
  const b = ipToInt(net);
  if (a === null || b === null) return false;
  const size = 2 ** (32 - Number(bits));
  return Math.floor(a / size) === Math.floor(b / size);
}

export const isFinished = (s) => /^completed/i.test(s?.status || '');
export const scanTarget = (s) => (s?.port > 0 ? `${s.host}:${s.port}` : s?.host || '');
export const shortWhen = (iso) => (iso ? String(iso).slice(0, 16).replace('T', ' ') : '');

/** Finished scans, newest first. */
export const finishedNewestFirst = (scans) =>
  (scans || []).filter(isFinished).sort((a, b) => String(b.completed_at || '').localeCompare(String(a.completed_at || '')));

/**
 * The newest finished scan that covered this host after it was last seen and did not report it,
 * or null. `host` may be "ip", "ip:port" or a CIDR range. `reportedBy`: ids of every scan that did report it.
 */
export function newerScanMissing({ host, port, scanId, lastObserved, reportedBy }, finished) {
  const h = String(host || '').split(':')[0];
  const p = Number(port) || Number(String(host || '').split(':')[1]) || 0;
  return (
    finished.find(
      (s) =>
        s.id !== scanId &&
        !(reportedBy && reportedBy.has(s.id)) &&
        String(s.completed_at || '') > String(lastObserved || '') &&
        scanCovers(s, h) &&
        (!(s.port > 0) || Number(s.port) === p)
    ) || null
  );
}

/** Scan groups for a list of items with a scanId: newest first, deleted scans last. */
export function groupByScanId(items, scansById, getId = (x) => x.scanId) {
  const m = new Map();
  for (const it of items) {
    const id = getId(it) || 'NONE';
    if (!m.has(id)) m.set(id, { id, scan: scansById.get(id) || null, count: 0 });
    m.get(id).count += 1;
  }
  return Array.from(m.values()).sort(
    (a, b) =>
      Number(!a.scan) - Number(!b.scan) ||
      String(b.scan?.completed_at || b.scan?.created_at || '').localeCompare(String(a.scan?.completed_at || a.scan?.created_at || ''))
  );
}

export const scanOptionLabel = (g) =>
  g.id === 'NONE' ? 'No scan' : `${g.id} · ${g.scan ? scanTarget(g.scan) : 'deleted'}`;
