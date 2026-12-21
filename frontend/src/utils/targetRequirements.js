import { checkTls, hasPqc, isSsh, isTls, uniqueEndpoints, weakCiphers } from '../pages/dashboardShared.jsx';

/*
 * Each requirement is checked against the same analysed services and certificates the dashboards
 * use, so a gap here is the same finding shown on the other pages. Results are per endpoint.
 */
export const REQUIREMENTS = [
  {
    id: 'proto',
    domain: 'Transport',
    title: 'No old SSL / TLS versions',
    target: 'TLS 1.2 minimum; SSL 3.0, TLS 1.0 and TLS 1.1 off',
    standard: 'NIST SP 800-52r2',
    priority: 'Critical',
    action: 'Disable SSL 3.0, TLS 1.0 and TLS 1.1 on these endpoints.',
  },
  {
    id: 'tls13',
    domain: 'Transport',
    title: 'TLS 1.3 enabled',
    target: 'TLS 1.3 offered (needed for post-quantum key exchange)',
    standard: 'NIST SP 800-52r2',
    priority: 'High',
    action: 'Enable TLS 1.3 on these endpoints.',
  },
  {
    id: 'plain',
    domain: 'Transport',
    title: 'No unencrypted web ports',
    target: 'HTTP served only as a redirect to HTTPS, or closed',
    standard: 'Zero Trust / NCA ECC',
    priority: 'High',
    action: 'Serve HTTPS on these ports, or close them if unused.',
  },
  {
    id: 'cipher',
    domain: 'Ciphers',
    title: 'No weak cipher suites',
    target: 'AEAD only: AES-GCM / ChaCha20-Poly1305 (no RC4, DES, 3DES, NULL)',
    standard: 'NIST SP 800-52r2',
    priority: 'Critical',
    action: 'Remove RC4, DES, 3DES and NULL / EXPORT suites.',
  },
  {
    id: 'key',
    domain: 'Certificates',
    title: 'Certificate keys of 2048 bits or more',
    target: 'RSA-2048+ or ECDSA P-256+',
    standard: 'NIST SP 800-57',
    priority: 'Critical',
    action: 'Reissue these certificates with RSA-2048+ or ECDSA P-256.',
  },
  {
    id: 'sig',
    domain: 'Certificates',
    title: 'SHA-256 or stronger signatures',
    target: 'No MD5 or SHA-1 signed certificates',
    standard: 'CA/B Forum',
    priority: 'Critical',
    action: 'Reissue these certificates with a SHA-256 signature.',
  },
  {
    id: 'valid',
    domain: 'Certificates',
    title: 'Certificates in date',
    target: 'Not expired, with real validity dates (device clock set)',
    standard: 'PKI lifecycle',
    priority: 'High',
    action: 'Renew expired certificates; set the device clock (NTP) where dates are 1970-era defaults.',
  },
  {
    id: 'unique',
    domain: 'Certificates',
    title: 'One key per endpoint',
    target: 'No certificate key shared between endpoints',
    standard: 'Zero Trust PKI',
    priority: 'Medium',
    action: 'Give each endpoint its own key pair and certificate.',
  },
  {
    id: 'pqc',
    domain: 'Post-Quantum',
    title: 'Hybrid post-quantum key exchange',
    target: 'TLS 1.3 with X25519MLKEM768 (SSH: mlkem768x25519-sha256)',
    standard: 'NIST FIPS 203',
    priority: 'High',
    action: 'Upgrade the TLS / SSH stack (e.g. OpenSSL 3.5+) and enable hybrid ML-KEM groups.',
  },
];

export const DOMAINS = ['Transport', 'Ciphers', 'Certificates', 'Post-Quantum'];
const isWeakKey = (c) => /rsa|dsa|dh/i.test(c.pk_algorithm || '') && Number(c.pk_bits) > 0 && Number(c.pk_bits) < 2048;
const isWeakSig = (c) => /md5|sha1(?!\d)|sha-1/i.test(c.signature_algorithm || '');
// Plain HTTP: confirmed plaintext, or an HTTP service the scanner identified without TLS.
const isPlainHttp = (s) =>
  s.crypto_status === 'confirmed_plaintext' || (s.crypto_status === 'identified_service' && /http/i.test(s.detected_protocol || ''));
const isInvalid = (c) => ['expired', 'suspicious_metadata', 'not_yet_valid'].includes(c.validity_status);

/** Endpoints failing each requirement, for one set of services. */
export function evaluate(services, certs, keyReuse = []) {
  const eps = uniqueEndpoints(services).filter((s) => s.port > 0);
  const inScope = new Set(eps.map((s) => s.endpoint));
  const tls = eps.filter(isTls);
  const enc = eps.filter((s) => isTls(s) || isSsh(s));
  const certOn = (pred) => {
    const out = new Set();
    for (const c of certs) {
      if ((c.chain_role && c.chain_role !== 'leaf') || !pred(c)) continue;
      for (const ep of c.associated_endpoints || []) if (inScope.has(ep)) out.add(ep);
    }
    return out;
  };
  const shared = new Set();
  // A key counts as shared when any endpoint carrying it is in scope; list its in-scope endpoints.
  for (const k of keyReuse) {
    if (!k.reused) continue;
    for (const ep of k.endpoints || []) if (inScope.has(ep)) shared.add(ep);
  }
  const certEps = certOn(() => true);
  const sorted = (set) => [...set].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  const fails = {
    proto: sorted(new Set(tls.filter((s) => checkTls(s).weak.length).map((s) => s.endpoint))),
    tls13: sorted(new Set(tls.filter((s) => !(s.tls_ssh_versions || []).includes('TLS 1.3')).map((s) => s.endpoint))),
    plain: sorted(new Set(eps.filter(isPlainHttp).map((s) => s.endpoint))),
    cipher: sorted(new Set(tls.filter((s) => weakCiphers(s).length).map((s) => s.endpoint))),
    key: sorted(certOn(isWeakKey)),
    sig: sorted(certOn(isWeakSig)),
    valid: sorted(certOn(isInvalid)),
    unique: sorted(shared),
    pqc: sorted(new Set(enc.filter((s) => !hasPqc(s)).map((s) => s.endpoint))),
  };
  // What each requirement was checked on; a requirement with nothing to check is "n/a".
  const checked = {
    proto: tls.length,
    tls13: tls.length,
    plain: eps.length,
    cipher: tls.length,
    key: certEps.size,
    sig: certEps.size,
    valid: certEps.size,
    unique: certEps.size,
    pqc: enc.length,
  };
  const gapEndpoints = new Set(Object.values(fails).flat());
  const classicCerts = sorted(certOn((c) => !/ml-?dsa|slh-?dsa|dilithium|sphincs|falcon/i.test(`${c.pk_algorithm} ${c.signature_algorithm}`)));
  return { fails, checked, classicCerts, endpoints: eps.length, encrypted: enc.length, gapEndpoints: gapEndpoints.size };
}

export function statusOf(res, id) {
  if (!res.checked[id]) return ['na', 'Not applicable'];
  if (!res.fails[id].length) return ['ok', 'Met'];
  return id === 'pqc' ? ['warn', 'Transition needed'] : ['bad', 'Gap'];
}
