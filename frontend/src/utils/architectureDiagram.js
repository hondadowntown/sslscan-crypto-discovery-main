// Architecture & DIWs: the discovered architecture of one scope, drawn like a network diagram.
//
// Everything comes from the scope (zones and targets the user entered) and the asset rows of the
// scan evidence that buildArchitectureView already picked for each host. A network scan sees which
// services each host offers; it does not see traffic between hosts, so no host-to-host lines are
// invented: the only links are from the scanner to what it reached.
import { targetCovers } from './architectureView.js';

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const num = (v) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Number(v) : null);

function isCidr(address) {
  return /\/\d{1,2}$/.test(String(address || '').trim());
}

// "TLS 1.2, 1.3" / "SSL 3.0, TLS 1.0": enabled protocol versions grouped by family.
export function versionText(protocols) {
  const byType = new Map();
  for (const p of protocols || []) {
    if (!p || !p.enabled) continue;
    const t = String(p.type || '').toUpperCase();
    const v = String(p.version || '').trim();
    if (!t || !v) continue;
    if (!byType.has(t)) byType.set(t, new Set());
    byType.get(t).add(v);
  }
  return ['SSL', 'TLS', 'DTLS', ...[...byType.keys()].filter((t) => !['SSL', 'TLS', 'DTLS'].includes(t))]
    .filter((t) => byType.has(t))
    .map((t) => `${t} ${[...byType.get(t)].sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).join(', ')}`)
    .join(', ');
}

function certText(cert) {
  if (!cert) return '';
  const alg = String(cert.public_key_algorithm || cert.pk_algorithm || '').trim();
  const bits = num(cert.public_key_bits ?? cert.pk_bits);
  return [alg, bits].filter(Boolean).join(' ');
}

/** One row per open port of a host, only from what the scan recorded for that port. */
export function hostServices(latest, rowPort) {
  const l = latest || {};
  const tlsPorts = new Set((l.tls_ports || []).map(Number));
  const ports = new Set([...(l.discovered_open_ports || []), ...tlsPorts, ...(num(rowPort) ? [Number(rowPort)] : [])].map(Number).filter((p) => p > 0));
  const out = [];
  for (const port of [...ports].sort((a, b) => a - b)) {
    const per = l.per_port?.[port] || l.per_port?.[String(port)] || null;
    const http = l.http_banners?.[port] || l.http_banners?.[String(port)] || null;
    const ssh = l.ssh_banners?.[port] || l.ssh_banners?.[String(port)] || null;
    const probe = l.port_probes?.[port] || l.port_probes?.[String(port)] || null;
    const versions = versionText(per?.protocols || (tlsPorts.size === 1 && tlsPorts.has(port) ? l.protocols : []));
    const pqc = (per?.hybrid_groups || []).length > 0;
    const cert = certText((per?.certificates || [])[0] || (tlsPorts.size === 1 && tlsPorts.has(port) ? (l.certificates || [])[0] : null));
    let kind;
    let label;
    if (versions || tlsPorts.has(port)) {
      kind = 'tls';
      label = versions || 'TLS';
    } else if (ssh) {
      kind = 'ssh';
      label = 'SSH';
    } else if (http) {
      kind = 'http';
      const code = http.status_code ? ` ${http.status_code}` : '';
      label = `HTTP${code}${http.redirects_to_https ? ' → HTTPS' : ''}`;
    } else if (probe && /fail/i.test(String(probe.status || ''))) {
      kind = 'failed';
      label = 'TLS handshake failed';
    } else {
      kind = 'open';
      label = 'Open, not identified';
    }
    out.push({ port, kind, label, pqc, cert, redirects: Boolean(http?.redirects_to_https) });
  }
  return out;
}

function cardOf(h, row) {
  const services = hostServices(row?.latest, row?.port);
  const cert = services.find((s) => s.cert)?.cert || '';
  return {
    host: h.host,
    name: h.name && h.name !== h.host ? h.name : '',
    type: h.type || 'Unknown',
    manualType: Boolean(h.manualType),
    posture: h.posture,
    groups: h.groups || [],
    services,
    cert,
    scanId: h.evidence?.scanId || h.scanId,
    evidence: h.evidence?.kind || 'latest',
  };
}

function groupByType(cards) {
  const m = new Map();
  for (const c of cards) {
    if (!m.has(c.type)) m.set(c.type, []);
    m.get(c.type).push(c);
  }
  return [...m.entries()]
    .map(([type, hosts]) => ({ type, hosts }))
    .sort((a, b) => b.hosts.length - a.hosts.length || a.type.localeCompare(b.type));
}

/**
 * The diagram of one architecture view (buildArchitectureView) and the loaded asset rows.
 * Returns the scanner box, zones → subnets → host-type groups → host cards, an open-port summary
 * and notes. Hosts are placed once, under the first target that covers them.
 */
export function buildArchitectureDiagram(view, assets) {
  const rowFor = new Map();
  for (const a of assets || []) {
    if (!a || String(a.host).includes('/')) continue;
    const prev = rowFor.get(a.host);
    const want = (view.hosts || []).find((h) => h.host === a.host)?.evidence?.scanId;
    if (!prev || (a.latest_scan_id === want && prev.latest_scan_id !== want)) rowFor.set(a.host, a);
  }
  const cards = (view.hosts || []).map((h) => cardOf(h, rowFor.get(h.host)));
  const placed = new Set();

  const zones = (view.zones || []).map((z) => {
    const blocks = (z.targets || []).map((t) => {
      if (isCidr(t.address)) {
        const inside = cards.filter((c) => !placed.has(c.host) && targetCovers(t.address, c.host));
        inside.forEach((c) => placed.add(c.host));
        return { kind: 'subnet', address: t.address, name: t.name, scan: t.scan, hosts: inside.length, groups: groupByType(inside) };
      }
      const card = cards.find((c) => !placed.has(c.host) && targetCovers(t.address, c.host)) || null;
      if (card) placed.add(card.host);
      return { kind: 'host', address: t.address, name: t.name, type: t.type, scan: t.scan, card };
    });
    return { hosting: z.hosting, location: z.location, blocks };
  });

  const rest = cards.filter((c) => !placed.has(c.host));
  if (rest.length) {
    zones.push({
      hosting: 'Outside the listed targets',
      location: '',
      note: 'Found by a scan of this scope, but not inside any target listed in the scope.',
      blocks: [{ kind: 'subnet', address: '', name: '', scan: null, hosts: rest.length, groups: groupByType(rest) }],
    });
  }

  // Open ports across the scope, most common first.
  const portMap = new Map();
  for (const c of cards) {
    for (const s of c.services) {
      if (!portMap.has(s.port)) portMap.set(s.port, { port: s.port, hosts: 0, tls: 0, http: 0, redirect: 0, ssh: 0, failed: 0, open: 0 });
      const p = portMap.get(s.port);
      p.hosts += 1;
      p[s.kind] += 1;
      if (s.kind === 'http' && s.redirects) p.redirect += 1;
    }
  }
  const ports = [...portMap.values()]
    .sort((a, b) => b.hosts - a.hosts || a.port - b.port)
    .map((p) => {
      const parts = [];
      if (p.tls) parts.push(`TLS on ${p.tls}`);
      if (p.ssh) parts.push(`SSH on ${p.ssh}`);
      if (p.http) parts.push(`HTTP on ${p.http}${p.redirect ? ` (${p.redirect} redirect${p.redirect === 1 ? 's' : ''} to HTTPS)` : ''}`);
      if (p.failed) parts.push(`handshake failed on ${p.failed}`);
      if (p.open) parts.push(`not identified on ${p.open}`);
      return { ...p, detail: parts.join(' · ') };
    });

  // Notes: counts the diagram is drawn from, and what it cannot show.
  const counts = { pqc: 0, classical: 0, notls: 0 };
  for (const c of cards) counts[c.posture] = (counts[c.posture] || 0) + 1;
  const httpOnly = cards.filter((c) => c.services.some((s) => s.kind === 'http' && !s.redirects)).length;
  const failed = cards.reduce((n, c) => n + c.services.filter((s) => s.kind === 'failed').length, 0);
  const allTargets = zones.flatMap((z) => z.blocks).filter((b) => b.address);
  // A target counts as scanned when a scan of it is listed or a scan found a host there.
  const unscanned = allTargets.filter((b) => !b.scan && !b.card && !b.hosts).length;
  const notes = [];
  if (cards.length) {
    notes.push(`${plural(cards.length, 'host')} with open services: ${counts.pqc} offer PQC hybrid key exchange, ${counts.classical} classical only, ${counts.notls} no TLS found.`);
  }
  if (httpOnly) notes.push(`${plural(httpOnly, 'host')} answer${httpOnly === 1 ? 's' : ''} plain HTTP without redirecting to HTTPS.`);
  if (failed) notes.push(`${plural(failed, 'TLS handshake')} failed; those ports could not be read.`);
  if (unscanned) notes.push(`${plural(unscanned, 'target')} in this scope ${unscanned === 1 ? 'has' : 'have'} no scan yet.`);
  notes.push('Lines show what the scanner reached. Traffic between hosts is not visible to a network scan, so it is not drawn.');
  notes.push('Service names come only from what the scan read on each port (TLS, SSH or HTTP); other open ports are shown as not identified.');

  const scan = view.latestDone || view.latestScan || null;
  return {
    empty: cards.length === 0,
    scanner: {
      worker: scan?.worker_id || '',
      scanId: scan?.id || '',
      at: scan?.completed_at || scan?.created_at || '',
    },
    zones,
    ports,
    notes,
    counts,
    total: cards.length,
  };
}
