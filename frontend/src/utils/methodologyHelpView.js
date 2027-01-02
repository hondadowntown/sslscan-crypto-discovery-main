// PAGE-040 Methodology (Help & Support): pure view logic and content (no JSX, so node tests can load it).
// Nothing here calculates a score. Where a value is configurable, it is read from what the server
// applied: GET /api/enterprise/dashboard → methodology (version, ruleset_version, config), and
// GET /api/enterprise/rules (backend services/cryptoRulesEngine.js). Fixed scanner rules and the
// finding score (Impact × Likelihood) are described as worker/worker.py applies them; the tests pin
// this text to that source.
import { GATES, SERVER_FALLBACK, FIXED_RULES, DIMENSION_TEXT, dimensionName, gateText } from './methodologyView.js';

// Sections in page order. Each id is a deep link: /methodology/<id>.
export const SECTIONS = [
  { id: 'stages', label: 'Assessment stages' },
  { id: 'collection', label: 'What the scanner collects' },
  { id: 'finding-score', label: 'How a finding is scored' },
  { id: 'readiness-score', label: 'When a readiness score is shown' },
  { id: 'rules', label: 'Rule index' },
  { id: 'glossary', label: 'Glossary' },
  { id: 'references', label: 'References' },
];
export const sectionIds = () => SECTIONS.map((s) => s.id);

// Rule-group anchors (/methodology/rules-<family>) also open the Rules section.
export function sectionFromHash(hash) {
  const parts = String(hash || '').replace(/^#?\/?/, '').split('/');
  if (parts[0] !== 'methodology' || !parts[1]) return '';
  const id = decodeURIComponent(parts[1]);
  if (sectionIds().includes(id)) return id;
  if (RULE_FAMILIES.some((f) => `rules-${f.id}` === id)) return id;
  return '';
}
export const sectionHref = (id) => `/methodology/${id}`;

export const STAGES = [
  ['01 Define', 'Name the application, add hosts or subnets with their type and ports, and set business priorities (criticality, data classification, how long data must stay secret).'],
  ['02 Discover', 'The scanner finds open ports, checks every encrypted service and builds the cryptographic inventory (CBOM).'],
  ['03 Diagnose', 'Each finding is scored against the business priorities and listed in the Quantum Risk Register.'],
  ['04 Design', 'Target requirements, migration roadmap and validation plan are drawn from the findings.'],
  ['05 Drive', 'Actions are tracked, hosts are re-scanned, and progress is reported.'],
];

export const COLLECT = [
  ['Port discovery', 'TCP connect to the ports set for each host (or the common list for Auto-detect / subnets).', 'All targets'],
  ['TLS handshake', 'sslscan records every protocol version (SSL 2.0 – TLS 1.3) and cipher suite the service accepts.', 'All TLS ports'],
  ['Certificates', 'Key type and size, signature algorithm, issuer, validity and self-signed status of the presented certificate.', 'All TLS ports'],
  ['Post-quantum groups', 'OpenSSL 3.5 offers ML-KEM groups (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, MLKEM512/768/1024) and records which the server accepts.', 'All TLS ports'],
  ['STARTTLS', 'SMTP (25, 587), POP3 (110), IMAP (143), LDAP (389, 3268), FTP (21), MySQL (3306), PostgreSQL (5432) and XMPP (5222) are upgraded to TLS first, then checked.', 'Mail, Database, Directory, File Transfer'],
  ['SSH algorithms', 'Key exchange, host key, cipher and MAC algorithms offered by the SSH server.', 'SSH ports'],
  ['JWT signing keys', 'Downloads the JWKS URL you entered and lists key types and sizes.', 'API Gateway'],
  ['DNSSEC', 'Queries the DNSKEY records of the zone you entered and lists their algorithms.', 'DNS Server'],
  ['Windows inventory (optional)', 'With a read-only login over OpenSSH: SChannel protocols, cipher suites and key-exchange groups, certificates in the machine store, IIS bindings, .NET TLS and the Remote Desktop security layer.', 'Windows hosts with a login'],
  ['SQL Server', 'Finds instances through SQL Browser (UDP 1434), sends a TDS PRELOGIN to each port to read whether encryption is off, on, required or not supported, then runs a TLS handshake inside TDS to record the accepted TLS versions, cipher and certificate. SQL Server 2022 strict mode (TDS 8) is checked as plain TLS. No database login is made.', 'Database, port 1433'],
  ['MySQL / PostgreSQL encryption (optional)', 'With a read-only database login: whether TLS is offered and required, allowed TLS versions, password hashing, PostgreSQL pg_hba.conf rules (if the login may read them) and which MySQL / MariaDB tables are encrypted. Only SHOW / SELECT statements; no table data is read. If the server offers no TLS, the password is not sent.', 'Database hosts with a database login'],
  ['Database server settings (optional)', 'With a login to the database server: Oracle sqlnet.ora (Native Network Encryption, algorithms, checksums, TCPS), SQL Server Force Encryption and its certificate (Windows registry) or mssql.conf (Linux).', 'Database servers with a login'],
  ['IPsec VPN (IKE)', 'Sends IKEv2 / IKEv1 offers to UDP 500: which suite the gateway chooses, whether it still accepts DES, 3DES, MD5, SHA-1 or DH groups 1/2/5, and whether it accepts ML-KEM (RFC 9370). Gateways that only answer configured peers give no answer.', 'VPN Gateway, Firewall, Router / Switch'],
  ['Device configuration (optional)', 'With a read-only login and the Device OS chosen: the vendor\'s show commands for IKE / IPsec proposals, IKE version, SNMP and firmware. Pre-shared keys and passwords are hidden before anything is saved.', 'Cisco IOS / ASA, FortiGate, Palo Alto, Juniper, MikroTik'],
  ['Host inventory (optional)', 'With a read-only SSH login: OpenSSL / OpenSSH versions, host keys, certificate files, web server TLS settings and crypto policy.', 'Linux hosts with a login'],
];

// Finding score as worker/worker.py applies it (_impact_from_context, _hndl_likelihood_from_context,
// _severity_from_score). Labels are the Business Priorities choices.
export const IMPACT_ROWS = [
  ['Application criticality', 'Critical 5 · High 4 · Medium 3 · Low 2 · Unknown 3'],
  ['Data classification', 'Confidential raises impact to at least 4; Highly Confidential to 5. Public data with an unknown criticality gives 2.'],
];
export const HNDL_LIKELIHOOD = [
  ['More than 20 years', 5],
  ['10–20 years', 5],
  ['5–10 years', 4],
  ['1–5 years', 3],
  ['Less than 1 year', 2],
  ['Unknown (not set)', 4],
];
export const SEVERITY_BANDS = [
  { label: 'Critical', range: '16 or more', tone: 'error' },
  { label: 'High', range: '10–15', tone: 'warning' },
  { label: 'Medium', range: '5–9', tone: 'neutral' },
  { label: 'Low', range: 'below 5', tone: 'success' },
];
export const SCORE_TIMING = 'The scanner sets these scores when the scan runs, from the business priorities saved for the host at that time. The score is stored with the finding: after you change business priorities, re-scan the host to update its findings. A severity override recorded in the Quantum Risk Register is shown as the effective severity; the scanner\'s value is kept.';
export const SERVER_RULE_NOTE = 'The server also checks every completed scan against its own versioned ruleset (listed under Rule index). Those findings carry the fixed severity of their rule, not Impact × Likelihood, and cite their published sources.';

// Scanner rules (worker/worker.py), in page order. The likelihood is the rule's own; "From data
// lifetime" uses HNDL_LIKELIHOOD.
export const RULES = [
  ['TLS-DEPRECATED-PROTOCOL', 'SSL 2.0, SSL 3.0, TLS 1.0 or TLS 1.1 is enabled.', 'Classical', 4],
  ['TLS-1.3-MISSING', 'TLS 1.3 is not enabled.', 'Classical', 3],
  ['TLS-WEAK-CIPHERS', 'Weak, medium, NULL or anonymous cipher suites are accepted.', 'Classical', '3–4'],
  ['TLS-HEARTBLEED', 'The TLS server is vulnerable to Heartbleed (CVE-2014-0160).', 'Classical', 5],
  ['TLS-INSECURE-RENEGOTIATION', 'Insecure TLS renegotiation is supported (CVE-2009-3555).', 'Classical', 3],
  ['TLS-COMPRESSION', 'TLS compression is enabled (CRIME, CVE-2012-4929).', 'Classical', 3],
  ['CERT-EXPIRED / CERT-NOT-YET-VALID', 'Certificate is outside its validity period.', 'Classical', '5 / 4'],
  ['CERT-SELF-SIGNED', 'Certificate is self-signed.', 'Classical', 3],
  ['CERT-WEAK-SIGNATURE', 'Certificate signed with MD5 or SHA-1.', 'Classical', 5],
  ['CERT-SHORT-RSA-KEY', 'RSA key shorter than 2048 bits.', 'Classical', 4],
  ['PQC-NO-HYBRID-KEX', 'No ML-KEM (post-quantum) key exchange is offered.', 'Quantum', 'From data lifetime'],
  ['SSH-WEAK-ALGORITHMS', 'SSH offers SHA-1 key exchange, DSA / ssh-rsa host keys, CBC / 3DES / arcfour ciphers or MD5 / SHA-1 / 96-bit MACs.', 'Classical', 4],
  ['SSH-NO-PQC-KEX', 'SSH offers no mlkem768x25519 / sntrup761x25519 key exchange.', 'Quantum', 'From data lifetime'],
  ['STARTTLS-NOT-OFFERED', 'A mail / directory / database port does not offer STARTTLS.', 'Classical', 5],
  ['JWKS-SECRET-EXPOSED', 'The JWKS URL publishes private or symmetric key material.', 'Classical', 5],
  ['JWT-SIGNING-NOT-PQC', 'JWT signing keys are RSA / EC only.', 'Quantum', 3],
  ['DNSSEC-UNSIGNED / DNSSEC-NOT-PQC', 'Zone is unsigned, or signed only with classical algorithms.', 'Classical / Quantum', '3 / 2'],
  ['IKE-WEAK-ACCEPTED', 'The VPN gateway accepts DES, 3DES, MD5, SHA-1 or DH group 1/2/5 when offered.', 'Classical', 4],
  ['IKEV1-ENABLED', 'The VPN gateway answers IKEv1.', 'Classical', 3],
  ['IKE-NO-PQC', 'The VPN gateway does not accept an ML-KEM additional key exchange.', 'Quantum', 3],
  ['VPN-CONFIG-WEAK-ALGORITHMS', 'Device or host VPN configuration names DES, 3DES, MD5, SHA-1 or DH group 1/2/5.', 'Classical', 4],
  ['VPN-CONFIG-IKEV1', 'VPN configuration uses IKEv1 (4 with Aggressive Mode).', 'Classical', '3–4'],
  ['VPN-CONFIG-NO-PQC', 'VPN configuration has no ML-KEM / PPK.', 'Quantum', 3],
  ['DEVICE-SNMP-WEAK', 'SNMP v1/v2c is enabled, or SNMPv3 uses MD5, SHA-1 or DES.', 'Classical', 3],
  ['WIN-SCHANNEL-OLD-PROTOCOL', 'SSL 2.0/3.0 or TLS 1.0/1.1 is switched on for the server in the registry.', 'Classical', 4],
  ['WIN-WEAK-CIPHER-SUITES', 'Windows cipher suite list contains RC4, DES, 3DES, EXPORT or MD5 suites.', 'Classical', 4],
  ['WIN-TLS-NO-PQC', 'Windows TLS key-exchange groups have no ML-KEM.', 'Quantum', 3],
  ['WIN-DOTNET-WEAK-TLS', '.NET Framework strong crypto is not set.', 'Classical', 2],
  ['WIN-RDP-NO-TLS', 'Remote Desktop uses the old RDP security layer instead of TLS.', 'Classical', 4],
  ['MSSQL-NO-ENCRYPTION', 'SQL Server does not support encryption: logins and data in clear text.', 'Classical', 5],
  ['MSSQL-ENCRYPTION-NOT-FORCED', 'SQL Server offers encryption but does not force it.', 'Classical', 3],
  ['MSSQL-OLD-TLS', 'SQL Server accepts TLS 1.0 or 1.1.', 'Classical', 4],
  ['MSSQL-WEAK-CERT', 'SQL Server uses its self-signed fallback certificate, a short RSA key, SHA-1 / MD5 or an expired certificate.', 'Classical', 3],
  ['DISK-NOT-ENCRYPTED', 'A mounted disk is not encrypted by the operating system (LUKS / BitLocker). Hypervisor or cloud encryption is not visible.', 'Classical', 2],
  ['DB-NO-TLS', 'MySQL / PostgreSQL offers no TLS: logins and data in clear text.', 'Classical', 5],
  ['DB-TLS-NOT-REQUIRED', 'MySQL / PostgreSQL does not require TLS from every client.', 'Classical', 3],
  ['DB-OLD-TLS', 'MySQL / PostgreSQL allows TLS 1.0 or 1.1.', 'Classical', 4],
  ['DB-DATA-NOT-ENCRYPTED', 'MySQL / MariaDB application tables are not encrypted on disk.', 'Classical', 3],
  ['DB-WEAK-PASSWORD-HASH', 'MySQL / PostgreSQL uses MD5, SHA-1 or clear-text password login.', 'Classical', 3],
  ['DB-TRUST-AUTH', 'PostgreSQL lets remote clients in without a password (trust).', 'Classical', 5],
  ['ORACLE-NNE-NOT-REQUIRED', 'Oracle SQLNET.ENCRYPTION_SERVER is not REQUIRED (4 if REJECTED).', 'Classical', '3–4'],
  ['ORACLE-NNE-WEAK-ALGORITHMS', 'Oracle allows DES, 3DES, RC4, MD5 or SHA-1, or ALLOW_WEAK_CRYPTO is TRUE.', 'Classical', 4],
  ['ORACLE-TCPS-OLD-TLS', 'Oracle SSL_VERSION allows TLS 1.0 / 1.1.', 'Classical', 4],
  ['HOST-*', 'Findings from the SSH host inventory: OpenSSL without ML-KEM, weak SSH host keys, SSH without PQC, weak or expired certificate files, old TLS in web server config, legacy crypto policy.', 'Both', '3–4'],
];
export const TLS_ONLY_NOTE = 'TLS rules run only when a TLS service was seen, so hosts without TLS do not get TLS findings.';

// Rule families for the compact index, matched on the rule id prefix.
export const RULE_FAMILIES = [
  { id: 'tls', label: 'TLS', re: /^TLS-/ },
  { id: 'cert', label: 'Certificates', re: /^CERT-/ },
  { id: 'pqc', label: 'Post-quantum key exchange', re: /^PQC-/ },
  { id: 'ssh', label: 'SSH', re: /^SSH-/ },
  { id: 'starttls', label: 'STARTTLS', re: /^STARTTLS-/ },
  { id: 'jwt', label: 'JWT signing keys', re: /^(JWKS|JWT)-/ },
  { id: 'dnssec', label: 'DNSSEC', re: /^DNSSEC-/ },
  { id: 'vpn', label: 'IPsec VPN', re: /^(IKE|IKEV1|VPN)-/ },
  { id: 'device', label: 'Network devices', re: /^DEVICE-/ },
  { id: 'windows', label: 'Windows', re: /^WIN-/ },
  { id: 'mssql', label: 'SQL Server', re: /^MSSQL-/ },
  { id: 'oracle', label: 'Oracle', re: /^ORACLE-/ },
  { id: 'mysql-pgsql', label: 'MySQL / PostgreSQL', re: /^DB-/ },
  { id: 'disk', label: 'Disk encryption', re: /^DISK-/ },
  { id: 'host', label: 'Host inventory', re: /^HOST-/ },
];

// Rules grouped by family, page order kept. A rule matching no family is listed under "Other".
export function ruleGroups(rules = RULES) {
  const groups = RULE_FAMILIES.map((f) => ({ id: f.id, label: f.label, rules: [] }));
  const other = { id: 'other', label: 'Other', rules: [] };
  for (const r of rules) {
    const g = groups.find((x) => RULE_FAMILIES.find((f) => f.id === x.id).re.test(r[0]));
    (g || other).rules.push(r);
  }
  return [...groups, other].filter((g) => g.rules.length);
}

const num = (v) => (typeof v === 'number' && Number.isFinite(v) ? v : (v !== null && v !== '' && Number.isFinite(Number(v)) ? Number(v) : null));

// What the server applied in its last dashboard calculation. load: 'loading' | 'ok' | 'error'.
// Never invents a value: a missing one is "Not set (server uses …)" or "Not reported".
export function appliedConfig(methodology, load) {
  if (!methodology || typeof methodology !== 'object') {
    if (load === 'error') return { state: 'error', text: 'Could not load the scoring configuration the server applies. The values below are not shown; reload the page to try again.' };
    if (load === 'ok') return { state: 'unknown', text: 'The server did not report its scoring configuration. The current values cannot be shown.' };
    return { state: 'loading', text: 'Loading the scoring configuration the server applies…' };
  }
  const cfg = methodology.config && typeof methodology.config === 'object' ? methodology.config : {};
  const g = cfg.minimum_evidence_gates || {};
  const horizon = num(cfg.quantum_horizon_years_default);
  const urgent = num(cfg.expiring_windows_days?.urgent);
  const rows = [
    { key: 'version', label: 'Methodology version', value: String(methodology.version || cfg.version || 'Not reported') },
    { key: 'ruleset', label: 'Server ruleset version', value: String(methodology.ruleset_version || 'Not reported') },
    ...GATES.map((x) => ({ key: x.key, label: x.label, value: gateText(x, g[x.key]) })),
    { key: 'horizon', label: 'Quantum horizon', value: horizon ? `${horizon} years` : 'Not set (server uses 10 years)' },
    { key: 'expiring', label: 'Certificate “expiring” window', value: urgent ? `${urgent} days` : 'Not set (server uses 30 days)' },
  ];
  return { state: 'ok', rows, horizon: horizon || 10 };
}

export const APPLIED_NOTE = 'Values the server applied in its last dashboard calculation. Scores are not stored: a new methodology version applies to every result shown from then on. If no version is marked active, the server uses its built-in values; Assessment Methodology shows which version is active and its history.';

// Eligibility text for the overall readiness score, built from the gates (methodologyView.js) and
// the applied values. Fallbacks are the server's (SERVER_FALLBACK).
export function eligibility(methodology) {
  const g = methodology?.config?.minimum_evidence_gates || {};
  const v = (k) => (g[k] === undefined || g[k] === null || g[k] === '' ? SERVER_FALLBACK[k] : g[k]);
  const pqc = g.require_pqc_probe_for_readiness_score;
  const known = methodology && typeof methodology === 'object';
  const gates = [
    `At least ${known ? v('min_assessed_assets') : 'the configured number of'} host${v('min_assessed_assets') === 1 && known ? '' : 's'} with a completed cryptographic assessment.`,
    known && Number(v('min_discovery_coverage_pct')) === 0
      ? 'Effective crypto coverage: no minimum (the check is off).'
      : `Effective crypto coverage of at least ${known ? `${v('min_discovery_coverage_pct')}%` : 'the configured share'}: crypto-capable services with a confirmed TLS or SSH result. Checked only when at least one asset was discovered.`,
    known
      ? (pqc ? 'At least one completed post-quantum check (a named-group or KEM probe) on any service.' : 'A completed post-quantum check is not required.')
      : 'At least one completed post-quantum check, when the methodology requires it.',
  ];
  return { gates, fixed: FIXED_RULES };
}
export const AREA_RULE = 'Each area is scored only from its own evidence. An area without enough evidence shows “Not scored” with its reason and is left out of the average, never counted as zero.';
export const hndlText = (horizon) => `HNDL risk: an asset is exposed when its data lifetime (plus the migration time, when recorded) is longer than the quantum horizon of ${horizon} years. With no data lifetime on any application, this area is not scored.`;
export const areas = () => Object.keys(DIMENSION_TEXT).map((k) => ({ key: k, name: dimensionName(k), text: DIMENSION_TEXT[k] }));

// Server ruleset view from GET /api/enterprise/rules. s = { data, loading, error }.
export function serverRules(s) {
  if (s.loading && !s.data) return { state: 'loading', text: 'Loading the server ruleset…', rows: [] };
  if (s.error) return { state: 'error', text: `Could not load the server ruleset: ${s.error}`, rows: [] };
  const list = Array.isArray(s.data?.rules) ? s.data.rules : null;
  if (!list) return { state: 'unknown', text: 'The server did not return a ruleset.', rows: [] };
  if (!list.length) return { state: 'empty', text: 'The server ruleset has no rules.', rows: [] };
  return {
    state: 'ok',
    version: String(s.data.ruleset_version || 'Not reported'),
    rows: list.map((r) => ({
      id: String(r.rule_id || ''),
      title: String(r.title || ''),
      axis: r.axis,
      severity: String(r.severity || 'Not recorded'),
      sources: (Array.isArray(r.authoritative_sources) ? r.authoritative_sources : []).map((x) => [x.authority, x.document, x.section ? `§${x.section}` : ''].filter(Boolean).join(' ')),
    })),
  };
}

export const GLOSSARY = [
  ['Finding', 'One risk register row: one asset, one rule and one affected component.'],
  ['Rule', 'A check that raises a finding when its condition is seen in the scan evidence.'],
  ['Channel', 'Classical: weak today. Quantum: safe today, but breakable by a future quantum computer.'],
  ['Impact', 'How much a weakness on this application matters (1–5), from its business priorities.'],
  ['Likelihood', 'How likely the weakness is to be exploited (1–5), set by the rule or, for quantum findings, by the data lifetime.'],
  ['Severity', 'Impact × Likelihood mapped to Critical, High, Medium or Low. Server ruleset findings use the rule\'s fixed severity.'],
  ['HNDL', '“Harvest now, decrypt later”: encrypted traffic recorded today and decrypted once a quantum computer exists.'],
  ['Data lifetime', 'How long the application\'s data must stay secret, set in Business Priorities.'],
  ['Quantum horizon', 'The number of years the methodology assumes before a quantum computer can break today\'s key exchange.'],
  ['ML-KEM', 'The NIST post-quantum key exchange (FIPS 203). Hybrid groups such as X25519MLKEM768 combine it with a classical one.'],
  ['Assessed host', 'A host with a completed cryptographic assessment from a scan.'],
  ['Effective crypto coverage', 'The share of crypto-capable services with a confirmed TLS or SSH result.'],
  ['Post-quantum check', 'A completed named-group or KEM probe on a service.'],
  ['Evidence gate', 'A minimum the evidence must meet before the overall readiness score is shown.'],
  ['Methodology version', 'A stored set of evidence gates and windows. One version is active at a time; older versions stay as history.'],
  ['Ruleset version', 'The version of the server\'s built-in rules, shipped with the server release.'],
  ['CBOM', 'Cryptographic bill of materials: the algorithms, protocols, certificates and keys found, in CycloneDX format.'],
];

export const REFERENCES = [
  ['NIST FIPS 203', 'ML-KEM, the post-quantum key exchange checked in TLS and SSH.'],
  ['NIST FIPS 204 / 205', 'ML-DSA and SLH-DSA, post-quantum signatures (target for certificates and JWT keys).'],
  ['CycloneDX 1.6 / 1.7 CBOM', 'Format of the cryptographic bill of materials export.'],
];
