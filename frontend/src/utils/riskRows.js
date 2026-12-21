import { scanCovers } from './scanScope.js';

/*
 * Two rule sets write to the register (the worker's and the evidence processor's), so one problem
 * can arrive under two or three rule ids. Each rule maps to one plain issue, and an asset's rules for
 * the same issue become one row. Certificate issues stay one row per certificate.
 */
export const ISSUES = {
  'QTM-SHOR-KEX': 'kex',
  'QTM-CHANNEL-HOLISTIC': 'kex',
  'PQC-NO-HYBRID-KEX': 'kex',
  'CLS-PROTO-DEPRECATED': 'proto',
  'TLS-DEPRECATED-PROTOCOL': 'proto',
  'TLS-WEAK-CIPHERS': 'cipher',
  'CLS-CIPHER-3DES-SWEET32': 'cipher',
  'TLS-1.3-MISSING': 'tls13',
  'CERT-EXPIRED': 'cert-expired',
  'CERT-SELF-SIGNED': 'cert-self',
  'CERT-SHORT-RSA-KEY': 'cert-rsa',
};

export const ISSUE_INFO = {
  kex: { label: 'No quantum-safe key exchange', type: 'Quantum', fix: 'Enable hybrid X25519MLKEM768 on TLS 1.3.' },
  proto: { label: 'Old TLS / SSL versions enabled', type: 'Protocol', fix: 'Disable SSL 3.0, TLS 1.0 and TLS 1.1; keep TLS 1.2 and 1.3.' },
  cipher: { label: 'Weak cipher accepted', type: 'Cipher', fix: 'Remove 3DES and other 64-bit block cipher suites.' },
  tls13: { label: 'TLS 1.3 not enabled', type: 'Protocol', fix: 'Enable TLS 1.3 (needed before post-quantum key exchange).' },
  'cert-expired': { label: 'Certificate expired', type: 'Certificate', fix: 'Issue a new certificate.' },
  'cert-self': { label: 'Self-signed certificate', type: 'Certificate', fix: 'Use a certificate from a trusted CA.' },
  'cert-rsa': { label: 'RSA key under 2048 bits', type: 'Certificate', fix: 'Reissue with RSA-2048+ or ECDSA P-256.' },
};

const SEV_RANK = { critical: 0, high: 1, medium: 2, low: 3 };
export const sevRank = (s) => SEV_RANK[String(s || '').toLowerCase()] ?? 4;

export function stateTone(state) {
  const s = String(state || 'Open').toLowerCase();
  if (s.includes('resolv') || s.includes('mitigat') || s.includes('closed')) return 'resolved';
  if (s.includes('progress') || s.includes('remediat')) return 'progress';
  return 'open';
}
export const STATE_LABEL = { open: 'Open', progress: 'In Progress', resolved: 'Resolved' };

const cn = (subject) => {
  const m = String(subject || '').match(/CN=([^/,]+)/);
  return m ? m[1] : subject || '';
};

/** TLS / SSL versions named in the components, e.g. "tls 1.1, tls 1.1" -> ["TLS 1.1"]. */
function versionsOf(components) {
  const out = new Set();
  for (const c of components) {
    for (const m of String(c).matchAll(/\b(tls|ssl)\s*v?([\d.]+)/gi)) out.add(`${m[1].toUpperCase()} ${m[2]}`);
  }
  return [...out].sort();
}

/**
 * Register rows: one per asset and issue, merged across rule ids, certificate findings moved to the
 * hosts that present them. Risks no longer seen are left out unless showStale.
 */
export function buildRiskRows({ risks = [], enterpriseData, assets = [], showStale = false }) {
  // Which scans found each asset, and the TLS endpoints and application of each asset.
  const assetInfo = (() => {
    const m = new Map();
    const get = (id) => {
      if (!m.has(id)) m.set(id, { scans: new Set(), tls: new Set(), app: '' });
      return m.get(id);
    };
    for (const s of enterpriseData?.services || []) {
      const a = get(s.asset_id);
      if (s.scan_id) a.scans.add(s.scan_id);
      if (s.crypto_status === 'confirmed_tls' && s.endpoint) a.tls.add(s.endpoint);
    }
    for (const a of [...assets, ...(enterpriseData?.assets || [])]) {
      const i = get(a.id);
      if (a.latest_scan_id) i.scans.add(a.latest_scan_id);
      if (!i.app && a.application && a.application !== 'Unassigned') i.app = a.application;
    }
    return m;
  })();

  const certEndpoints = (() => {
    const m = new Map();
    for (const c of enterpriseData?.certificates?.items || []) {
      for (const k of [c.subject, cn(c.subject)].filter(Boolean)) {
        if (!m.has(k)) m.set(k, new Set());
        for (const ep of c.associated_endpoints || []) m.get(k).add(ep);
      }
    }
    return m;
  })();

    const groups = new Map();
    let stale = 0;
    const add = (key, base, r) => {
      if (!groups.has(key)) groups.set(key, { ...base, items: [] });
      groups.get(key).items.push(r);
    };
    for (const r of risks || []) {
      const observed = r.observed === undefined || Boolean(Number(r.observed)) || r.observed === true;
      if (!observed) stale += 1;
      if (!observed && !showStale) continue;
      const issue = ISSUES[r.rule_id] || `rule:${r.rule_id}`;
      const isCert = issue.startsWith('cert');
      // The worker files certificate findings under the subnet record; put each on the host that presents it.
      const eps = isCert ? [...(certEndpoints.get(r.component) || certEndpoints.get(cn(r.component)) || [])] : [];
      const targets = eps.length ? eps.map((ep) => [ep.replace(/:\d+$/, ''), ep]) : [[r.asset_id, null]];
      for (const [assetId, ep] of targets) {
        const key = `${assetId}|${issue}|${isCert ? cn(r.component) : ''}|${observed ? 1 : 0}`;
        add(key, { key, asset_id: assetId, issue, observed, endpoint: ep }, r);
      }
    }
    // A subnet record's protocol / key-exchange findings repeat the findings of its own hosts.
    for (const [key, g] of [...groups]) {
      if (!String(g.asset_id).includes('/') || g.issue.startsWith('cert')) continue;
      const covered = [...groups.values()].some(
        (h) => h !== g && h.issue === g.issue && !String(h.asset_id).includes('/') && scanCovers({ host: g.asset_id }, h.asset_id)
      );
      if (covered) groups.delete(key);
    }
    const out = [];
    for (const g of groups.values()) {
      const info = ISSUE_INFO[g.issue];
      const first = g.items[0];
      const payload = first.payload || {};
      const sev = g.items.map((r) => r.effective_severity || r.automated_severity || 'Unknown').sort((a, b) => sevRank(a) - sevRank(b))[0];
      const tones = g.items.map((r) => stateTone(r.state));
      const stateClass = tones.every((t) => t === 'resolved') ? 'resolved' : tones.includes('progress') ? 'progress' : 'open';
      const ai = assetInfo.get(g.asset_id) || { scans: new Set(), tls: new Set(), app: '' };
      const isRange = String(g.asset_id).includes('/');
      let detail = '';
      const year = Number((String(payload.title || '').match(/\b(19|20)\d{2}\b/) || [])[0]);
      const badDates = g.issue === 'cert-expired' && year && year < 2000;
      if (g.issue === 'proto') detail = versionsOf(g.items.map((r) => r.component)).join(', ');
      else if (g.issue === 'cipher') detail = [...new Set(g.items.map((r) => r.component))].join(', ');
      else if (g.issue.startsWith('cert')) {
        detail = cn(first.component);
        if (g.issue === 'cert-expired') detail += badDates ? ' · validity dates are not real (year ' + year + ')' : ` · ${String(payload.title || '').replace(/^Server certificate /, '').replace(/\.$/, '')}`;
      }
      const where = g.endpoint ? [g.endpoint] : g.issue.startsWith('cert') || isRange ? [] : [...ai.tls].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
      const sources = g.items.flatMap((r) => r.payload?.sources || []);
      const firstSeen = g.items.map((r) => r.first_seen).filter(Boolean).sort()[0];
      const lastSeen = g.items.map((r) => r.last_seen).filter(Boolean).sort().pop();
      const override = g.items.find((r) => r.severity_override)?.severity_override || null;
      const treatment = g.items.map((r) => r.treatment).filter(Boolean).sort((a, b) => String(b.updated_at || '').localeCompare(String(a.updated_at || '')))[0] || null;
      out.push({
        id: g.key,
        ids: g.items.map((r) => r.id),
        asset_id: g.asset_id,
        isRange,
        app: ai.app,
        scanIds: [...ai.scans],
        issue: g.issue,
        label: badDates ? 'Certificate dates invalid' : info?.label || payload.title || first.rule_id,
        type: info?.type || (String(payload.channel || '').toLowerCase().includes('quantum') ? 'Quantum' : 'Other'),
        fix: payload.migration_direction || info?.fix || payload.remediation || '',
        why: g.items.map((r) => r.payload?.rationale).find(Boolean) || '',
        detail,
        where,
        sev,
        override,
        stateClass,
        observed: g.observed,
        rules: [...new Set(g.items.map((r) => r.rule_id))],
        sources: [...new Map(sources.map((s) => [`${s.authority} ${s.document}`, s])).values()].slice(0, 3),
        firstSeen,
        lastSeen,
        treatment,
      });
    }
    out.sort(
      (a, b) =>
        Number(!a.observed) - Number(!b.observed) ||
        sevRank(a.sev) - sevRank(b.sev) ||
        String(a.asset_id).localeCompare(String(b.asset_id), undefined, { numeric: true })
    );
  return { rows: out, staleCount: stale };
}
