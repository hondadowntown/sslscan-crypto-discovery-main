import { normSeverity, SEVERITY_ORDER } from './riskRegisterView.js';
import { axisLabel, countsOf, evidenceLabel, findingRows, sourceText } from './policiesView.js';
import { rowsToCsv } from './tableExport.js';

// PAGE-032 Remediation Catalogue: pure view logic (no JSX, so node tests can load it).
// Entries come from three places, and each entry says which:
//   policy   - GET /api/enterprise/rules (backend services/cryptoRulesEngine.js, server release);
//   scanner  - fix text written in this app for the scanner worker's own rule IDs (SCANNER_FIXES);
//   recorded - a rule ID found only in risk register rows, with no catalogue entry.
// Counts come from GET /api/risk/register rows matched on rule_id, using the same states as the
// Cryptographic Policies page (unresolved = Open + In Progress). Nothing here changes a host or a risk.

// Fix text for the scanner worker's own rule IDs (worker/worker.py). It ships with this app, not
// with the server's rule catalogue. Moved unchanged from AdminConsolePage.jsx.
export const SCANNER_FIXES = {
  'TLS-DEPRECATED-PROTOCOL': ['Deprecated TLS/SSL version enabled', 'Turn off SSL 2.0/3.0 and TLS 1.0/1.1. Allow TLS 1.2 and TLS 1.3 only.'],
  'TLS-1.3-MISSING': ['TLS 1.3 not enabled', 'Enable TLS 1.3. It is required for hybrid post-quantum key exchange (ML-KEM).'],
  'TLS-WEAK-CIPHERS': ['Weak cipher suites accepted', 'Remove RC4, DES, 3DES, NULL, EXPORT and anonymous suites. Keep AES-GCM or ChaCha20-Poly1305 with ECDHE.'],
  'TLS-HEARTBLEED': ['Heartbleed (CVE-2014-0160)', 'Patch OpenSSL on the server now, restart the service, then replace the certificate and private key and revoke the old certificate.'],
  'TLS-INSECURE-RENEGOTIATION': ['Insecure TLS renegotiation', 'Update the TLS library or turn off client-initiated renegotiation so only secure renegotiation (RFC 5746) is allowed.'],
  'TLS-COMPRESSION': ['TLS compression enabled (CRIME)', 'Turn off TLS-level compression in the server or TLS library settings.'],
  'CERT-EXPIRED': ['Certificate expired', 'Issue and install a new certificate. Check the clock on the device if the dates look wrong.'],
  'CERT-NOT-YET-VALID': ['Certificate not yet valid', 'Check the device clock, or reissue the certificate with a correct start date.'],
  'CERT-SELF-SIGNED': ['Self-signed certificate', 'Replace with a certificate from your internal or public CA so clients can verify it.'],
  'CERT-WEAK-SIGNATURE': ['Certificate signed with MD5/SHA-1', 'Reissue the certificate signed with SHA-256 or stronger.'],
  'CERT-SHORT-RSA-KEY': ['RSA key under 2048 bits', 'Reissue with RSA 3072-bit or ECDSA P-256 or stronger.'],
  'PQC-NO-HYBRID-KEX': ['No post-quantum key exchange', 'Upgrade to a TLS stack with ML-KEM (e.g. OpenSSL 3.5+) and enable X25519MLKEM768.'],
  'SSH-WEAK-ALGORITHMS': ['Weak SSH algorithms', 'Remove SHA-1 key exchange, ssh-rsa/DSA host keys, CBC/3DES ciphers and MD5 / SHA-1 MACs.'],
  'SSH-NO-PQC-KEX': ['No post-quantum SSH key exchange', 'Upgrade OpenSSH to 9.9+ and enable mlkem768x25519-sha256.'],
  'STARTTLS-NOT-OFFERED': ['STARTTLS not offered', 'Enable STARTTLS on the service, or move clients to the TLS port.'],
  'DNSSEC-UNSIGNED': ['DNS zone not signed', 'Sign the zone with DNSSEC (ECDSA P-256 or Ed25519).'],
  'DNSSEC-NOT-PQC': ['DNSSEC keys are classical', 'Track post-quantum DNSSEC algorithms; plan key rollover when your DNS provider supports them.'],
  'IKE-WEAK-ACCEPTED': ['VPN accepts weak IKE settings', 'Remove DES, 3DES, MD5, SHA-1 and DH groups 1/2/5 from IKE proposals.'],
  'IKEV1-ENABLED': ['VPN answers IKEv1', 'Move peers to IKEv2 and turn IKEv1 off.'],
  'IKE-NO-PQC': ['VPN has no ML-KEM', 'Enable an ML-KEM additional key exchange (RFC 9370) or a post-quantum PPK where the firmware supports it.'],
  'DISK-NOT-ENCRYPTED': ['Disk not encrypted', 'Turn on LUKS or BitLocker, or confirm that the hypervisor / cloud provider encrypts this disk.'],
  'DB-NO-TLS': ['Database without TLS', 'Install a certificate and turn TLS on in the database server.'],
  'DB-TLS-NOT-REQUIRED': ['Database TLS not required', 'MySQL: set require_secure_transport = ON. PostgreSQL: use only hostssl rules for remote clients in pg_hba.conf.'],
  'DB-OLD-TLS': ['Database allows old TLS', 'Allow TLS 1.2 and 1.3 only (tls_version / ssl_min_protocol_version).'],
  'DB-DATA-NOT-ENCRYPTED': ['Database tables not encrypted', 'Set up a key store, then turn on table encryption (ALTER TABLE ... ENCRYPTION=\'Y\').'],
  'DB-WEAK-PASSWORD-HASH': ['Weak database password login', 'Use caching_sha2_password (MySQL) or scram-sha-256 (PostgreSQL) and reset the passwords.'],
  'DB-TRUST-AUTH': ['Database login without password', 'Replace trust with scram-sha-256 in pg_hba.conf.'],
  'MSSQL-NO-ENCRYPTION': ['SQL Server without encryption', 'Install a certificate and turn on Force Encryption.'],
  'MSSQL-ENCRYPTION-NOT-FORCED': ['SQL Server encryption not forced', 'Turn on Force Encryption so clients cannot connect in clear text.'],
};

export const KINDS = {
  policy: {
    label: 'Policy rule',
    about: 'A rule in the server\'s policy catalogue.',
    fixSource: (version) => `The server's policy rule catalogue (ruleset ${version || 'not recorded'}), sent with the server release.`,
    applies: 'Checked against every scan result that carries the evidence listed here.',
  },
  scanner: {
    label: 'Scanner check',
    about: 'A check the scanner runs itself, under its own rule ID.',
    fixSource: () => 'Written in this app (the web page release). It is not sent by the server, so it can lag behind a newer scanner.',
    applies: 'The scanner records this ID when its own check sees the condition. The Methodology page lists when each scanner rule is raised.',
  },
  recorded: {
    label: 'Recorded only',
    about: 'A rule ID found in the risk register with no catalogue entry.',
    fixSource: () => 'Not available: this rule ID has no catalogue entry and its findings carry no fix text.',
    applies: 'Not described by the server catalogue or by this page. If the scanner raised it, the Methodology page may list when it is raised.',
  },
};

export const COUNT_RULE = 'Unresolved = risk register rows in Open or In Progress. Resolved, Accepted and other states are listed in the details, never counted as unresolved.';

export const LIMITS = {
  general: 'General guidance, not written for a specific product or version: check the vendor\'s documentation and test before changing a production system.',
  coverage: 'Counts include only assets that have been scanned; a host that was never scanned has no findings here.',
  scanner: 'The fix text ships with this web page, not with the scanner, so a newer scanner may raise this ID for a slightly different condition.',
  recorded: 'There is no fix text for this rule ID. Read the findings below and the asset\'s evidence before deciding what to change.',
  nofix: 'The catalogue entry for this rule has no fix text.',
};

const SEV_RANK = (s) => { const i = SEVERITY_ORDER.indexOf(normSeverity(s)); return i < 0 ? 99 : i; };

const byRule = (risks) => {
  const m = new Map();
  for (const r of Array.isArray(risks) ? risks : []) {
    const id = String(r?.rule_id || '');
    if (!m.has(id)) m.set(id, []);
    m.get(id).push(r);
  }
  return m;
};

function withCounts(entry, rows, risksOk) {
  if (!risksOk) return { ...entry, counts: null, unresolvedAssets: null, findings: [] };
  const counts = countsOf(rows);
  const live = rows.filter((r) => ['open', 'in progress', ''].includes(String(r.state ?? '').trim().toLowerCase()));
  const unresolvedAssets = new Set(live.map((r) => r.asset_id || '')).size;
  let { severity, severityBasis } = entry;
  // Entries with no catalogue severity take the highest severity among their unresolved findings.
  if (!severity && live.length) {
    severity = live.map((r) => normSeverity(r.effective_severity || r.automated_severity)).sort((a, b) => SEV_RANK(a) - SEV_RANK(b))[0];
    severityBasis = 'findings';
  }
  return { ...entry, severity, severityBasis, counts, unresolvedAssets, findings: findingRows({ findings: rows }) };
}

// Builds every catalogue entry. rules = the server's rule list (or null when it could not be read);
// risks = register rows (or null when they could not be read). A missing count is null, not zero.
export function catalogue(rules, risks, { version = '' } = {}) {
  const risksOk = Array.isArray(risks);
  const m = byRule(risksOk ? risks : []);
  const out = [];
  const seen = new Set();
  for (const r of Array.isArray(rules) ? rules : []) {
    if (!r?.rule_id || seen.has(r.rule_id)) continue;
    seen.add(r.rule_id);
    out.push(withCounts({
      id: r.rule_id, kind: 'policy', title: r.title || r.rule_id, ruleVersion: r.rule_version || '',
      severity: r.severity ? normSeverity(r.severity) : '', severityBasis: r.severity ? 'rule' : 'none',
      fix: String(r.migration_direction || ''), fixSource: KINDS.policy.fixSource(version),
      area: r.axis ? axisLabel(r.axis) : '', evidence: (Array.isArray(r.evidence_required) ? r.evidence_required : []).map(evidenceLabel),
      rationale: r.rationale || '', sources: (Array.isArray(r.authoritative_sources) ? r.authoritative_sources : []).map(sourceText),
    }, m.get(r.rule_id) || [], risksOk));
  }
  for (const [id, [title, fix]] of Object.entries(SCANNER_FIXES)) {
    if (seen.has(id)) continue;
    seen.add(id);
    out.push(withCounts({
      id, kind: 'scanner', title, ruleVersion: '', severity: '', severityBasis: 'none',
      fix, fixSource: KINDS.scanner.fixSource(), area: '', evidence: [], rationale: '', sources: [],
    }, m.get(id) || [], risksOk));
  }
  if (risksOk) {
    for (const [id, rows] of m) {
      if (seen.has(id)) continue;
      const titles = [...new Set(rows.map((r) => String(r?.payload?.title || '').trim()).filter(Boolean))];
      out.push(withCounts({
        id: id || '(no rule ID)', kind: 'recorded', title: titles[0] || id || '(no rule ID)', ruleVersion: '', severity: '', severityBasis: 'none',
        fix: '', fixSource: KINDS.recorded.fixSource(), area: '', evidence: [], rationale: '', sources: [],
      }, rows, risksOk));
    }
  }
  return out.sort((a, b) => (b.counts?.unresolved || 0) - (a.counts?.unresolved || 0) || SEV_RANK(a.severity) - SEV_RANK(b.severity) || a.id.localeCompare(b.id));
}

export const severityBasisText = (e) => (e.severityBasis === 'rule' ? 'Set by the rule' : e.severityBasis === 'findings' ? 'Highest among its unresolved findings' : 'Not set');

export function limitsOf(e) {
  const out = [LIMITS.general, LIMITS.coverage];
  if (e.kind === 'scanner') out.push(LIMITS.scanner);
  if (e.kind === 'recorded') out.push(LIMITS.recorded);
  else if (!e.fix) out.push(LIMITS.nofix);
  return out;
}

export const VIEWS = { found: 'With unresolved findings', all: 'All entries' };
export const TYPE_ALL = 'ALL';
export const FILTER_DEFAULTS = { view: 'found', type: TYPE_ALL, q: '' };

export function filterEntries(entries, f = FILTER_DEFAULTS) {
  const q = String(f.q || '').trim().toLowerCase();
  return entries.filter((e) => {
    if (f.view === 'found' && !(e.counts && e.counts.unresolved > 0)) return false;
    if (f.type && f.type !== TYPE_ALL && e.kind !== f.type) return false;
    if (q) {
      const hay = [e.id, e.title, e.fix, KINDS[e.kind].label, e.area, e.rationale, ...e.evidence, ...e.sources].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

// Plain words for the current filters, for the result line and the CSV note.
export function scopeText(f, shownCount, total) {
  const parts = [VIEWS[f.view] || VIEWS.all];
  if (f.type && f.type !== TYPE_ALL) parts.push(`type ${KINDS[f.type]?.label || f.type}`);
  if (String(f.q || '').trim()) parts.push(`search “${String(f.q).trim()}”`);
  return `${shownCount} of ${total} entr${total === 1 ? 'y' : 'ies'} shown: ${parts.join(', ')}.`;
}

export const CSV_COLUMNS = [
  { key: 'id', label: 'Rule ID' },
  { key: 'title', label: 'Finding' },
  { key: 'type', label: 'Type', exportValue: (e) => KINDS[e.kind].label },
  { key: 'severity', label: 'Severity', exportValue: (e) => e.severity || '' },
  { key: 'basis', label: 'Severity basis', exportValue: severityBasisText },
  { key: 'unresolved', label: 'Unresolved findings', exportValue: (e) => (e.counts ? e.counts.unresolved : 'Unknown') },
  { key: 'assets', label: 'Assets with unresolved findings', exportValue: (e) => (e.counts ? e.unresolvedAssets : 'Unknown') },
  { key: 'resolved', label: 'Resolved findings', exportValue: (e) => (e.counts ? e.counts.resolved : 'Unknown') },
  { key: 'other', label: 'Findings in other states', exportValue: (e) => (e.counts ? e.counts.other : 'Unknown') },
  { key: 'fix', label: 'What to change' },
  { key: 'fixSource', label: 'Fix text source' },
  { key: 'ruleVersion', label: 'Rule version' },
];

export const csvOf = (entries) => rowsToCsv(CSV_COLUMNS, entries);

export const CSV_NOTE = 'The CSV holds the entries shown, with the current filter and search, the full fix text and where it comes from. It does not list the individual findings. A cell that starts with = + - or @ gets a leading \' so a spreadsheet shows it as text instead of running it.';
