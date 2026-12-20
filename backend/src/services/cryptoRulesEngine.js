/**
 * Authoritative Versioned Cryptographic Rules & Classification Engine (Sections 9, 10, 13)
 *
 * Strictly separates 7 axes:
 *   1. classical_security
 *   2. quantum_vulnerability
 *   3. pqc_capability_implementation
 *   4. compliance
 *   5. migration_readiness
 *   6. confidence
 *   7. coverage
 *
 * Core Invariants:
 *   - Classical weaknesses (DES, 3DES, RC4, MD5, SHA-1, RSA < 2048, SSLv3, TLS 1.0/1.1)
 *     are separated from Quantum Vulnerability (Shor / Grover).
 *   - Holistic channel rule: AES-256 bulk encryption alone NEVER establishes a quantum-ready
 *     channel when paired with classical key exchange (RSA / DHE / ECDHE / X25519).
 *   - Every rule cites verified published standards (NIST FIPS 203/204/205, SP 800-52r2,
 *     SP 800-57r5, SP 800-131Ar2, RFC 8446 / 8996 / 7568 / 7465 / 6151).
 *   - Zero invented regulatory deadlines.
 */

export const RULESET_VERSION = '2.0.0';

export const AUTHORITATIVE_RULES = [
  {
    rule_id: 'CLS-PROTO-DEPRECATED',
    rule_version: '2.0.0',
    axis: 'classical_security',
    category: 'classical_weakness',
    severity: 'High',
    title: 'Deprecated SSL / TLS Protocol Enabled (SSLv2, SSLv3, TLS 1.0, TLS 1.1)',
    rationale: 'SSL 2.0/3.0 and TLS 1.0/1.1 lack modern AEAD cipher support and are vulnerable to POODLE, BEAST, and protocol downgrade attacks.',
    parameters: { prohibited_versions: ['SSLv2', 'SSLv3', '1.0', '1.1'], minimum_version: '1.2', preferred_version: '1.3' },
    authoritative_sources: [
      { authority: 'IETF', document: 'RFC 7568', version: 'June 2015', title: 'Deprecating Secure Sockets Layer Version 3.0' },
      { authority: 'IETF', document: 'RFC 8996', version: 'March 2021', title: 'Deprecating TLS 1.0 and TLS 1.1' },
      { authority: 'NIST', document: 'SP 800-52 Rev. 2', version: 'August 2019', section: '3.1' },
    ],
    evidence_required: ['protocol_handshake_or_enumeration'],
    migration_direction: 'Disable SSLv2/SSLv3/TLS 1.0/TLS 1.1; enforce TLS 1.2 minimum and TLS 1.3 (RFC 8446) preferred.',
  },
  {
    rule_id: 'CLS-CIPHER-BROKEN',
    rule_version: '2.0.0',
    axis: 'classical_security',
    category: 'classical_weakness',
    severity: 'Critical',
    title: 'Classically Broken or Prohibited Symmetric Cipher (RC4, DES, NULL, EXPORT, ANON)',
    rationale: 'RC4 has exploitable keystream biases; DES uses a 56-bit brute-forceable key; NULL/EXPORT/anonymous suites provide zero or trivially breakable confidentiality/authentication.',
    parameters: { prohibited_ciphers: ['RC4', 'DES-CBC', 'NULL', 'EXPORT', 'ANON'], min_symmetric_bits: 128 },
    authoritative_sources: [
      { authority: 'IETF', document: 'RFC 7465', version: 'February 2015', title: 'Prohibiting RC4 Cipher Suites' },
      { authority: 'NIST', document: 'SP 800-131A Rev. 2', version: 'March 2019', section: '2' },
      { authority: 'NIST', document: 'SP 800-52 Rev. 2', version: 'August 2019', section: '3.3.1' },
    ],
    evidence_required: ['offered_or_negotiated_cipher_suite'],
    migration_direction: 'Remove RC4, DES, EXPORT, NULL, and anonymous suites; require AES-128/256-GCM or ChaCha20-Poly1305.',
  },
  {
    rule_id: 'CLS-CIPHER-3DES-SWEET32',
    rule_version: '2.0.0',
    axis: 'classical_security',
    category: 'classical_weakness',
    severity: 'High',
    title: 'Legacy 64-bit Block Cipher Enabled (3DES / IDEA — Sweet32)',
    rationale: '64-bit block ciphers in CBC mode (3DES 112-bit effective strength, IDEA 128-bit) are vulnerable to Sweet32 birthday collision attacks.',
    parameters: { legacy_block_ciphers: ['3DES-CBC', 'IDEA-CBC'], block_size_bits: 64, effective_bits_3des: 112 },
    authoritative_sources: [
      { authority: 'NIST', document: 'SP 800-57 Part 1 Rev. 5', version: 'May 2020', section: '5.6.1.1' },
      { authority: 'NIST', document: 'SP 800-131A Rev. 2', version: 'March 2019', title: 'Transitioning the Use of Cryptographic Algorithms and Key Lengths' },
    ],
    evidence_required: ['offered_or_negotiated_cipher_suite'],
    migration_direction: 'Replace 3DES and IDEA with 128-bit block AEAD ciphers (AES-256-GCM or ChaCha20-Poly1305).',
  },
  {
    rule_id: 'CLS-PK-WEAK-RSA-DH',
    rule_version: '2.0.0',
    axis: 'classical_security',
    category: 'classical_weakness',
    severity: 'Critical',
    title: 'Weak Classical Asymmetric Key Length (RSA / DH / DSA < 2048-bit)',
    rationale: 'RSA, finite-field DH, or DSA moduli shorter than 2048 bits (such as 1024-bit RSA) provide < 80 bits of classical security and are disallowed.',
    parameters: { min_rsa_bits: 2048, min_dh_bits: 2048, disallowed_algorithms: ['DSA'] },
    authoritative_sources: [
      { authority: 'NIST', document: 'SP 800-57 Part 1 Rev. 5', version: 'May 2020', section: 'Table 2' },
      { authority: 'NIST', document: 'FIPS 186-5', version: 'February 2023', title: 'Digital Signature Standard (DSA deprecated for generation)' },
    ],
    evidence_required: ['certificate_public_key_or_dh_group'],
    migration_direction: 'Immediately re-key < 2048-bit RSA/DH to >= 3072-bit RSA / ECDSA P-384 classically, and plan transition to ML-DSA / ML-KEM.',
  },
  {
    rule_id: 'CLS-HASH-WEAK-SIG',
    rule_version: '2.0.0',
    axis: 'classical_security',
    category: 'classical_weakness',
    severity: 'Critical',
    title: 'Weak Hash in Digital Signature or Certificate (MD5 / SHA-1)',
    rationale: 'MD5 and SHA-1 are vulnerable to practical chosen-prefix collision attacks, allowing certificate forgery.',
    parameters: { disallowed_signature_hashes: ['MD5', 'SHA-1'] },
    authoritative_sources: [
      { authority: 'IETF', document: 'RFC 6151', version: 'March 2011', title: 'Updated Security Considerations for the MD5 Message-Digest Algorithm' },
      { authority: 'NIST', document: 'SP 800-131A Rev. 2', version: 'March 2019', section: '9' },
      { authority: 'IETF', document: 'RFC 9155', version: 'April 2022', title: 'Deprecating MD5 and SHA-1 Signature Hashes in TLS 1.2 and DTLS 1.2' },
    ],
    evidence_required: ['certificate_signature_algorithm'],
    migration_direction: 'Re-issue certificates using SHA-256/SHA-384/SHA-512 with ECDSA/RSA-PSS, transitioning to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).',
  },
  {
    rule_id: 'CERT-LIFECYCLE-INVALID',
    rule_version: '2.0.0',
    axis: 'compliance',
    category: 'certificate_hygiene',
    severity: 'High',
    title: 'Expired, Not-Yet-Valid, or Suspicious Epoch-Default Certificate Validity',
    rationale: 'Certificates outside their validity window or stamped with 1969–1972 epoch-default dates fail RFC 5280 path validation and indicate unsynchronized clocks or unmanaged PKI.',
    parameters: { min_plausible_year: 1990, max_validity_years_warning: 20 },
    authoritative_sources: [
      { authority: 'IETF', document: 'RFC 5280', version: 'May 2008', section: '4.1.2.5 (Validity)' },
    ],
    evidence_required: ['certificate_validity_dates'],
    migration_direction: 'Synchronize system clocks (NTP) and deploy automated short-lived certificate rotation (ACME).',
  },
  {
    rule_id: 'QTM-SHOR-KEX',
    rule_version: '2.0.0',
    axis: 'quantum_vulnerability',
    category: 'quantum_vulnerability',
    severity: 'High',
    title: 'Shor-Vulnerable Key Establishment (RSA, DH/DHE, ECDH/ECDHE, X25519, X448)',
    rationale: 'Integer factorization and discrete-logarithm key agreement over finite fields or elliptic curves are broken in polynomial time by Shor’s algorithm on a Cryptographically Relevant Quantum Computer (CRQC), exposing recorded traffic to Harvest-Now-Decrypt-Later (HNDL).',
    parameters: { vulnerable_kex: ['RSA', 'DH', 'DHE', 'ECDH', 'ECDHE', 'X25519', 'X448'] },
    authoritative_sources: [
      { authority: 'NIST', document: 'FIPS 203', version: 'August 2024', title: 'Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)' },
      { authority: 'NIST', document: 'IR 8547 (ipd)', version: 'November 2024', title: 'Transition to Post-Quantum Cryptography Standards' },
    ],
    evidence_required: ['key_exchange_observation'],
    migration_direction: 'Adopt TLS 1.3 with hybrid ML-KEM key establishment (e.g. X25519MLKEM768 / SecP256r1MLKEM768 per FIPS 203).',
  },
  {
    rule_id: 'QTM-SHOR-SIG',
    rule_version: '2.0.0',
    axis: 'quantum_vulnerability',
    category: 'quantum_vulnerability',
    severity: 'Medium',
    title: 'Shor-Vulnerable Digital Signature / Public Key (RSA, DSA, ECDSA, Ed25519, Ed448)',
    rationale: 'Classical public-key authentication and X.509 signature schemes based on RSA, DSA, ECDSA, or EdDSA will be forgeable by a CRQC via Shor’s algorithm.',
    parameters: { vulnerable_signatures: ['RSA', 'RSA-PSS', 'DSA', 'ECDSA', 'Ed25519', 'Ed448'] },
    authoritative_sources: [
      { authority: 'NIST', document: 'FIPS 204', version: 'August 2024', title: 'Module-Lattice-Based Digital Signature Standard (ML-DSA)' },
      { authority: 'NIST', document: 'FIPS 205', version: 'August 2024', title: 'Stateless Hash-Based Digital Signature Standard (SLH-DSA)' },
    ],
    evidence_required: ['certificate_or_handshake_signature'],
    migration_direction: 'Inventory PKI trust anchors and plan transition to ML-DSA (FIPS 204), SLH-DSA (FIPS 205), or composite/hybrid certificates.',
  },
  {
    rule_id: 'QTM-GROVER-SYM-128',
    rule_version: '2.0.0',
    axis: 'quantum_vulnerability',
    category: 'quantum_vulnerability',
    severity: 'Low',
    title: 'Reduced Quantum Security Margin on 128-bit Symmetric Key (Grover’s Algorithm)',
    rationale: 'Grover’s search algorithm quadratic speedup reduces brute-force complexity of 128-bit symmetric keys toward ~2^64 quantum operations (subject to circuit-depth overhead); 256-bit keys retain >= 128-bit quantum security.',
    parameters: { reduced_margin_bits: 128, recommended_quantum_bits: 256 },
    authoritative_sources: [
      { authority: 'NIST', document: 'FIPS 203 / PQC Security Categories', version: 'August 2024', section: 'Security Categories 1 vs 5' },
    ],
    evidence_required: ['symmetric_cipher_observation'],
    migration_direction: 'Prefer AES-256-GCM or ChaCha20-Poly1305 for long-lifetime confidential data.',
  },
  {
    rule_id: 'QTM-CHANNEL-HOLISTIC',
    rule_version: '2.0.0',
    axis: 'pqc_capability_implementation',
    category: 'quantum_vulnerability',
    severity: 'High',
    title: 'AES-256 Bulk Cipher Over Classical Key Exchange Is Not Quantum-Ready',
    rationale: 'Even when a session uses Grover-adequate AES-256-GCM or SHA-384, negotiating the session key via classical RSA/DHE/ECDHE renders the entire channel vulnerable to HNDL decryption.',
    parameters: { requires_pqc_or_hybrid_kex: true },
    authoritative_sources: [
      { authority: 'NIST', document: 'SP 800-227 (ipd) / FIPS 203', version: '2024', title: 'Recommendations for Key-Encapsulation Mechanisms' },
    ],
    evidence_required: ['protocol_cipher_suite_and_kex'],
    migration_direction: 'Pair AES-256-GCM / ChaCha20-Poly1305 with ML-KEM or approved hybrid key establishment.',
  },
];

// Canonical OpenSSL + IANA Cipher Suite Mapping Table (mirrors worker/cryptoinv_agent/cipher_suites.py)
const SUITE_TABLE = [
  ['TLS_AES_256_GCM_SHA384', 'TLS_AES_256_GCM_SHA384', ['0x13', '0x02'], 'TLS13-KEX', 'TLS13-AUTH', 'AES-256-GCM', 'ae', 'gcm', 256, 128, 'SHA-384', false],
  ['TLS_AES_128_GCM_SHA256', 'TLS_AES_128_GCM_SHA256', ['0x13', '0x01'], 'TLS13-KEX', 'TLS13-AUTH', 'AES-128-GCM', 'ae', 'gcm', 128, 128, 'SHA-256', false],
  ['TLS_CHACHA20_POLY1305_SHA256', 'TLS_CHACHA20_POLY1305_SHA256', ['0x13', '0x03'], 'TLS13-KEX', 'TLS13-AUTH', 'ChaCha20-Poly1305', 'ae', null, 256, 128, 'SHA-256', false],
  ['TLS_AES_128_CCM_SHA256', 'TLS_AES_128_CCM_SHA256', ['0x13', '0x04'], 'TLS13-KEX', 'TLS13-AUTH', 'AES-128-CCM', 'ae', 'ccm', 128, 128, 'SHA-256', false],
  ['TLS_AES_128_CCM_8_SHA256', 'TLS_AES_128_CCM_8_SHA256', ['0x13', '0x05'], 'TLS13-KEX', 'TLS13-AUTH', 'AES-128-CCM', 'ae', 'ccm', 128, 64, 'SHA-256', false],
  ['TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', 'ECDHE-RSA-AES256-GCM-SHA384', ['0xC0', '0x30'], 'ECDHE', 'RSA', 'AES-256-GCM', 'ae', 'gcm', 256, 128, 'SHA-384', false],
  ['TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', 'ECDHE-RSA-AES128-GCM-SHA256', ['0xC0', '0x2F'], 'ECDHE', 'RSA', 'AES-128-GCM', 'ae', 'gcm', 128, 128, 'SHA-256', false],
  ['TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256', 'ECDHE-RSA-CHACHA20-POLY1305', ['0xCC', '0xA8'], 'ECDHE', 'RSA', 'ChaCha20-Poly1305', 'ae', null, 256, 128, 'SHA-256', false],
  ['TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384', 'ECDHE-RSA-AES256-SHA384', ['0xC0', '0x28'], 'ECDHE', 'RSA', 'AES-256-CBC', 'block-cipher', 'cbc', 256, null, 'SHA-384', false],
  ['TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256', 'ECDHE-RSA-AES128-SHA256', ['0xC0', '0x27'], 'ECDHE', 'RSA', 'AES-128-CBC', 'block-cipher', 'cbc', 128, null, 'SHA-256', false],
  ['TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA', 'ECDHE-RSA-AES256-SHA', ['0xC0', '0x14'], 'ECDHE', 'RSA', 'AES-256-CBC', 'block-cipher', 'cbc', 256, null, 'SHA-1', false],
  ['TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA', 'ECDHE-RSA-AES128-SHA', ['0xC0', '0x13'], 'ECDHE', 'RSA', 'AES-128-CBC', 'block-cipher', 'cbc', 128, null, 'SHA-1', false],
  ['TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA', 'ECDHE-RSA-DES-CBC3-SHA', ['0xC0', '0x12'], 'ECDHE', 'RSA', '3DES-CBC', 'block-cipher', 'cbc', 112, null, 'SHA-1', true],
  ['TLS_ECDHE_RSA_WITH_RC4_128_SHA', 'ECDHE-RSA-RC4-SHA', ['0xC0', '0x11'], 'ECDHE', 'RSA', 'RC4', 'stream-cipher', null, 128, null, 'SHA-1', true],
  ['TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384', 'ECDHE-ECDSA-AES256-GCM-SHA384', ['0xC0', '0x2C'], 'ECDHE', 'ECDSA', 'AES-256-GCM', 'ae', 'gcm', 256, 128, 'SHA-384', false],
  ['TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256', 'ECDHE-ECDSA-AES128-GCM-SHA256', ['0xC0', '0x2B'], 'ECDHE', 'ECDSA', 'AES-128-GCM', 'ae', 'gcm', 128, 128, 'SHA-256', false],
  ['TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256', 'ECDHE-ECDSA-CHACHA20-POLY1305', ['0xCC', '0xA9'], 'ECDHE', 'ECDSA', 'ChaCha20-Poly1305', 'ae', null, 256, 128, 'SHA-256', false],
  ['TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8', 'ECDHE-ECDSA-AES256-CCM8', ['0xC0', '0xAF'], 'ECDHE', 'ECDSA', 'AES-256-CCM', 'ae', 'ccm', 256, 64, 'SHA-256', false],
  ['TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8', 'ECDHE-ECDSA-AES128-CCM8', ['0xC0', '0xAE'], 'ECDHE', 'ECDSA', 'AES-128-CCM', 'ae', 'ccm', 128, 64, 'SHA-256', false],
  ['TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384', 'ECDHE-ECDSA-AES256-SHA384', ['0xC0', '0x24'], 'ECDHE', 'ECDSA', 'AES-256-CBC', 'block-cipher', 'cbc', 256, null, 'SHA-384', false],
  ['TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256', 'ECDHE-ECDSA-AES128-SHA256', ['0xC0', '0x23'], 'ECDHE', 'ECDSA', 'AES-128-CBC', 'block-cipher', 'cbc', 128, null, 'SHA-256', false],
  ['TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA', 'ECDHE-ECDSA-AES256-SHA', ['0xC0', '0x0A'], 'ECDHE', 'ECDSA', 'AES-256-CBC', 'block-cipher', 'cbc', 256, null, 'SHA-1', false],
  ['TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA', 'ECDHE-ECDSA-AES128-SHA', ['0xC0', '0x09'], 'ECDHE', 'ECDSA', 'AES-128-CBC', 'block-cipher', 'cbc', 128, null, 'SHA-1', false],
  ['TLS_DHE_RSA_WITH_AES_256_GCM_SHA384', 'DHE-RSA-AES256-GCM-SHA384', ['0x00', '0x9F'], 'DHE', 'RSA', 'AES-256-GCM', 'ae', 'gcm', 256, 128, 'SHA-384', false],
  ['TLS_DHE_RSA_WITH_AES_128_GCM_SHA256', 'DHE-RSA-AES128-GCM-SHA256', ['0x00', '0x9E'], 'DHE', 'RSA', 'AES-128-GCM', 'ae', 'gcm', 128, 128, 'SHA-256', false],
  ['TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256', 'DHE-RSA-CHACHA20-POLY1305', ['0xCC', '0xAA'], 'DHE', 'RSA', 'ChaCha20-Poly1305', 'ae', null, 256, 128, 'SHA-256', false],
  ['TLS_DHE_RSA_WITH_AES_256_CCM_8', 'DHE-RSA-AES256-CCM8', ['0xC0', '0xA3'], 'DHE', 'RSA', 'AES-256-CCM', 'ae', 'ccm', 256, 64, 'SHA-256', false],
  ['TLS_DHE_RSA_WITH_AES_128_CCM_8', 'DHE-RSA-AES128-CCM8', ['0xC0', '0xA2'], 'DHE', 'RSA', 'AES-128-CCM', 'ae', 'ccm', 128, 64, 'SHA-256', false],
  ['TLS_DHE_RSA_WITH_AES_256_CBC_SHA256', 'DHE-RSA-AES256-SHA256', ['0x00', '0x6B'], 'DHE', 'RSA', 'AES-256-CBC', 'block-cipher', 'cbc', 256, null, 'SHA-256', false],
  ['TLS_DHE_RSA_WITH_AES_128_CBC_SHA256', 'DHE-RSA-AES128-SHA256', ['0x00', '0x67'], 'DHE', 'RSA', 'AES-128-CBC', 'block-cipher', 'cbc', 128, null, 'SHA-256', false],
  ['TLS_DHE_RSA_WITH_AES_256_CBC_SHA', 'DHE-RSA-AES256-SHA', ['0x00', '0x39'], 'DHE', 'RSA', 'AES-256-CBC', 'block-cipher', 'cbc', 256, null, 'SHA-1', false],
  ['TLS_DHE_RSA_WITH_AES_128_CBC_SHA', 'DHE-RSA-AES128-SHA', ['0x00', '0x33'], 'DHE', 'RSA', 'AES-128-CBC', 'block-cipher', 'cbc', 128, null, 'SHA-1', false],
  ['TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA', 'EDH-RSA-DES-CBC3-SHA', ['0x00', '0x16'], 'DHE', 'RSA', '3DES-CBC', 'block-cipher', 'cbc', 112, null, 'SHA-1', true],
  ['TLS_DHE_RSA_WITH_DES_CBC_SHA', 'EDH-RSA-DES-CBC-SHA', ['0x00', '0x15'], 'DHE', 'RSA', 'DES-CBC', 'block-cipher', 'cbc', 56, null, 'SHA-1', true],
  ['TLS_RSA_WITH_AES_256_GCM_SHA384', 'AES256-GCM-SHA384', ['0x00', '0x9D'], 'RSA', 'RSA', 'AES-256-GCM', 'ae', 'gcm', 256, 128, 'SHA-384', false],
  ['TLS_RSA_WITH_AES_128_GCM_SHA256', 'AES128-GCM-SHA256', ['0x00', '0x9C'], 'RSA', 'RSA', 'AES-128-GCM', 'ae', 'gcm', 128, 128, 'SHA-256', false],
  ['TLS_RSA_WITH_AES_256_CCM_8', 'AES256-CCM8', ['0xC0', '0xA1'], 'RSA', 'RSA', 'AES-256-CCM', 'ae', 'ccm', 256, 64, 'SHA-256', false],
  ['TLS_RSA_WITH_AES_128_CCM_8', 'AES128-CCM8', ['0xC0', '0xA0'], 'RSA', 'RSA', 'AES-128-CCM', 'ae', 'ccm', 128, 64, 'SHA-256', false],
  ['TLS_RSA_WITH_AES_256_CBC_SHA256', 'AES256-SHA256', ['0x00', '0x3D'], 'RSA', 'RSA', 'AES-256-CBC', 'block-cipher', 'cbc', 256, null, 'SHA-256', false],
  ['TLS_RSA_WITH_AES_128_CBC_SHA256', 'AES128-SHA256', ['0x00', '0x3C'], 'RSA', 'RSA', 'AES-128-CBC', 'block-cipher', 'cbc', 128, null, 'SHA-256', false],
  ['TLS_RSA_WITH_AES_256_CBC_SHA', 'AES256-SHA', ['0x00', '0x35'], 'RSA', 'RSA', 'AES-256-CBC', 'block-cipher', 'cbc', 256, null, 'SHA-1', false],
  ['TLS_RSA_WITH_AES_128_CBC_SHA', 'AES128-SHA', ['0x00', '0x2F'], 'RSA', 'RSA', 'AES-128-CBC', 'block-cipher', 'cbc', 128, null, 'SHA-1', false],
  ['TLS_RSA_WITH_3DES_EDE_CBC_SHA', 'DES-CBC3-SHA', ['0x00', '0x0A'], 'RSA', 'RSA', '3DES-CBC', 'block-cipher', 'cbc', 112, null, 'SHA-1', true],
  ['TLS_RSA_WITH_DES_CBC_SHA', 'DES-CBC-SHA', ['0x00', '0x09'], 'RSA', 'RSA', 'DES-CBC', 'block-cipher', 'cbc', 56, null, 'SHA-1', true],
  ['TLS_RSA_WITH_RC4_128_SHA', 'RC4-SHA', ['0x00', '0x05'], 'RSA', 'RSA', 'RC4', 'stream-cipher', null, 128, null, 'SHA-1', true],
  ['TLS_RSA_WITH_RC4_128_MD5', 'RC4-MD5', ['0x00', '0x04'], 'RSA', 'RSA', 'RC4', 'stream-cipher', null, 128, null, 'MD5', true],
  ['TLS_RSA_WITH_IDEA_CBC_SHA', 'IDEA-CBC-SHA', ['0x00', '0x07'], 'RSA', 'RSA', 'IDEA-CBC', 'block-cipher', 'cbc', 128, null, 'SHA-1', true],
  ['TLS_RSA_WITH_NULL_SHA256', 'NULL-SHA256', ['0x00', '0x3B'], 'RSA', 'RSA', 'NULL', 'other', null, 0, null, 'SHA-256', true],
  ['TLS_RSA_WITH_NULL_SHA', 'NULL-SHA', ['0x00', '0x02'], 'RSA', 'RSA', 'NULL', 'other', null, 0, null, 'SHA-1', true],
  ['TLS_RSA_WITH_NULL_MD5', 'NULL-MD5', ['0x00', '0x01'], 'RSA', 'RSA', 'NULL', 'other', null, 0, null, 'MD5', true],
];

const CIPHER_INDEX = new Map();
for (const row of SUITE_TABLE) {
  const obj = {
    iana_name: row[0],
    openssl_name: row[1],
    identifiers: row[2],
    key_exchange: row[3],
    authentication: row[4],
    cipher: row[5],
    primitive: row[6],
    mode: row[7],
    key_size: row[8],
    tag_length: row[9],
    hash_alg: row[10],
    weak: row[11],
  };
  CIPHER_INDEX.set(obj.iana_name.toUpperCase(), obj);
  CIPHER_INDEX.set(obj.openssl_name.toUpperCase(), obj);
}
CIPHER_INDEX.set('DHE-RSA-DES-CBC3-SHA', CIPHER_INDEX.get('TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA'));
CIPHER_INDEX.set('DHE-RSA-DES-CBC-SHA', CIPHER_INDEX.get('TLS_DHE_RSA_WITH_DES_CBC_SHA'));

export function lookupCipherSuite(rawName) {
  if (!rawName) return null;
  const cleaned = String(rawName).replace(/\s*\((?:TLS|SSL)[^)]*\)\s*$/i, '').trim().toUpperCase();
  return CIPHER_INDEX.get(cleaned) || null;
}

export function parseCertDateIso(raw) {
  if (!raw) return null;
  const text = String(raw).trim();
  if (!text || /^(n\/a|none|unknown)$/i.test(text)) return null;
  const d = new Date(text);
  if (!Number.isNaN(d.getTime())) {
    return d.toISOString().replace(/\.\d{3}Z$/, 'Z');
  }
  return null;
}

export function normalizeProtocolVersion(raw) {
  const s = String(raw || '').trim().toUpperCase();
  if (s.includes('1.3')) return { type: 'tls', version: '1.3', label: 'TLS 1.3', deprecated: false };
  if (s.includes('1.2')) return { type: 'tls', version: '1.2', label: 'TLS 1.2', deprecated: false };
  if (s.includes('1.1')) return { type: 'tls', version: '1.1', label: 'TLS 1.1', deprecated: true };
  if (s.includes('1.0') || s === 'TLSV1' || s === 'TLS 1') return { type: 'tls', version: '1.0', label: 'TLS 1.0', deprecated: true };
  if (s.includes('SSL') && s.includes('3')) return { type: 'tls', version: 'SSLv3', label: 'SSL 3.0', deprecated: true };
  if (s.includes('SSL') && s.includes('2')) return { type: 'tls', version: 'SSLv2', label: 'SSL 2.0', deprecated: true };
  if (s.includes('SSH')) return { type: 'ssh', version: s.replace(/^SSH[- ]*/i, '') || '2.0', label: s, deprecated: s.includes('1.') };
  return { type: 'tls', version: s || 'unknown', label: s || 'Unknown', deprecated: false };
}

/**
 * Evaluate any cryptographic primitive by (name, purpose, keyBits, parameters)
 * across the 7 separated axes + Section 10's 9 function groups.
 */
export function evaluatePrimitive({ name, purpose = '', keyBits = null, parameterSet = '', claimType = 'offered_by_server' }) {
  const n = String(name || '').trim();
  const up = n.toUpperCase();
  const pLow = String(purpose || '').toLowerCase();
  const bits = keyBits != null && Number.isFinite(Number(keyBits)) ? Number(keyBits) : null;

  // Determine Section 10 Function Group (9 groups)
  let functionGroup = 'Other';
  if (/ML-?KEM|KYBER|ECDHE|ECDH|DHE|\bDH\b|X25519|X448|FFDHE|SECP|BRAINPOOL|SECT|CURVE25519/i.test(up) && !/ECDSA|DSA/i.test(up)) {
    functionGroup = 'Key Establishment';
  } else if (up === 'RSA' && (pLow.includes('key') || pLow.includes('transport') || pLow.includes('encrypt'))) {
    functionGroup = 'Public-Key Encryption';
  } else if (/ML-?DSA|DILITHIUM|SLH-?DSA|SPHINCS|ECDSA|^EC$|ED25519|ED448|\bDSA\b|RSA-PSS|SHA\d+-RSA|MD5-RSA|WITHRSA/i.test(up) || (up === 'RSA' && !pLow.includes('encrypt'))) {
    functionGroup = 'Signatures';
  } else if (/AES|CHACHA20|3DES|DES|RC4|CAMELLIA|ARIA|SEED|IDEA/i.test(up) && !/KW|WRAP/i.test(up)) {
    functionGroup = 'Symmetric Encryption';
  } else if (/HMAC|POLY1305|CMAC|GMAC/i.test(up) && !/CHACHA20/i.test(up)) {
    functionGroup = 'MAC';
  } else if (/HKDF|PBKDF|SCRYPT|ARGON2|KDF|PRF/i.test(up)) {
    functionGroup = 'Derivation';
  } else if (/AES-KW|WRAP|RSA-OAEP-WRAP/i.test(up)) {
    functionGroup = 'Wrapping';
  } else if (/SHA-?\d|SHA3|SHAKE|MD5|BLAKE/i.test(up)) {
    functionGroup = 'Hashes';
  }

  // Family
  let family = 'Other';
  if (/X25519.*MLKEM|SECP.*MLKEM|HYBRID/i.test(up)) family = 'Hybrid PQC KEM';
  else if (/ML-?KEM|KYBER/i.test(up)) family = 'ML-KEM';
  else if (/ML-?DSA|DILITHIUM/i.test(up)) family = 'ML-DSA';
  else if (/SLH-?DSA|SPHINCS/i.test(up)) family = 'SLH-DSA';
  else if (/AES/i.test(up)) family = 'AES';
  else if (/CHACHA20/i.test(up)) family = 'ChaCha20-Poly1305';
  else if (/3DES/i.test(up)) family = '3DES';
  else if (/\bDES\b/i.test(up)) family = 'DES';
  else if (/RC4/i.test(up)) family = 'RC4';
  else if (/IDEA/i.test(up)) family = 'IDEA';
  else if (/ED25519|ED448/i.test(up)) family = 'EdDSA';
  else if (/X25519|X448/i.test(up)) family = 'Montgomery ECDH';
  else if (/ECDSA|^EC$/i.test(up)) family = 'ECDSA'; // scanners report EC certificate keys as plain "EC"
  else if (/ECDHE|ECDH|SECP|BRAINPOOL|SECT/i.test(up)) family = 'ECDH';
  else if (/DHE|\bDH\b|FFDHE/i.test(up)) family = 'DH';
  else if (/RSA/i.test(up)) family = 'RSA';
  else if (/\bDSA\b/i.test(up)) family = 'DSA';
  else if (/SHA-?3|SHAKE/i.test(up)) family = 'SHA-3';
  else if (/SHA-?256|SHA-?384|SHA-?512/i.test(up)) family = 'SHA-2';
  else if (/SHA-?1\b|^SHA$/i.test(up)) family = 'SHA-1';
  else if (/MD5/i.test(up)) family = 'MD5';

  // Evaluate 7 Separated Axes
  let classicalSecurity = 'Strong';
  let quantumVulnerability = 'Unknown';
  let pqcStatus = 'Not Applicable';
  let complianceStatus = 'Compliant';
  let migrationPriority = 'Retain / Monitor';
  let migrationDirection = 'Retain and monitor dependencies.';

  // 1) Hybrid PQC
  if (family === 'Hybrid PQC KEM') {
    classicalSecurity = 'Strong';
    quantumVulnerability = 'Hybrid Classical+PQC';
    pqcStatus = 'Hybrid Implemented';
    complianceStatus = 'Compliant (FIPS 203 Hybrid)';
    migrationPriority = 'Retain / Validate';
    migrationDirection = 'Validate FIPS 203 ML-KEM implementation and monitor pure-PQC transition.';
  } else if (family === 'ML-KEM') {
    classicalSecurity = 'Strong';
    quantumVulnerability = 'Post-Quantum Resistant';
    pqcStatus = 'Pure PQC (FIPS 203)';
    complianceStatus = 'Compliant (FIPS 203)';
    migrationPriority = 'Retain / Validate';
    migrationDirection = 'Validate FIPS 203 parameter set (ML-KEM-768/1024).';
  } else if (family === 'ML-DSA') {
    classicalSecurity = 'Strong';
    quantumVulnerability = 'Post-Quantum Resistant';
    pqcStatus = 'Pure PQC (FIPS 204)';
    complianceStatus = 'Compliant (FIPS 204)';
    migrationPriority = 'Retain / Validate';
    migrationDirection = 'Validate FIPS 204 parameter set (ML-DSA-65/87).';
  } else if (family === 'SLH-DSA') {
    classicalSecurity = 'Strong';
    quantumVulnerability = 'Post-Quantum Resistant';
    pqcStatus = 'Pure PQC (FIPS 205)';
    complianceStatus = 'Compliant (FIPS 205)';
    migrationPriority = 'Retain / Validate';
    migrationDirection = 'Validate FIPS 205 stateless hash signature parameters.';
  } else if (['RC4', 'DES'].includes(family) || /NULL|EXPORT|ANON/i.test(up)) {
    classicalSecurity = 'Broken';
    quantumVulnerability = 'Classically Broken (Pre-Quantum)';
    pqcStatus = 'Not Applicable';
    complianceStatus = 'Non-Compliant (RFC 7465 / SP 800-131Ar2)';
    migrationPriority = 'P1 Immediate';
    migrationDirection = 'Immediately disable broken cipher; replace with AES-256-GCM or ChaCha20-Poly1305.';
  } else if (['3DES', 'IDEA'].includes(family)) {
    classicalSecurity = 'Weak / Legacy (64-bit block)';
    quantumVulnerability = 'Grover-Insufficient';
    pqcStatus = 'Not Applicable';
    complianceStatus = 'Non-Compliant (Sweet32 / SP 800-131Ar2)';
    migrationPriority = 'P1 Immediate';
    migrationDirection = 'Disable 3DES/IDEA; migrate to AES-256-GCM or ChaCha20-Poly1305.';
  } else if (family === 'MD5' || (family === 'SHA-1' && !pLow.includes('hmac'))) {
    classicalSecurity = 'Broken (Collision)';
    quantumVulnerability = 'Classically Broken (Pre-Quantum)';
    pqcStatus = 'Not Applicable';
    complianceStatus = 'Non-Compliant (RFC 6151 / RFC 9155)';
    migrationPriority = 'P1 Immediate';
    migrationDirection = 'Replace MD5/SHA-1 with SHA-256, SHA-384, or SHA-3.';
  } else if (family === 'DSA') {
    classicalSecurity = 'Deprecated';
    quantumVulnerability = 'Shor-Vulnerable';
    pqcStatus = 'Classical Only';
    complianceStatus = 'Non-Compliant (FIPS 186-5)';
    migrationPriority = 'P1 Immediate';
    migrationDirection = 'Replace DSA with ECDSA P-384 short-term and ML-DSA (FIPS 204) target.';
  } else if (family === 'RSA') {
    if (bits !== null && bits < 2048) {
      classicalSecurity = 'Broken (< 2048-bit)';
      complianceStatus = 'Non-Compliant (SP 800-57r5)';
      migrationPriority = 'P1 Immediate';
    } else if (bits === 2048) {
      classicalSecurity = 'Legacy-Acceptable (112-bit)';
      complianceStatus = 'Classical Baseline (Transition Needed)';
      migrationPriority = functionGroup === 'Key Establishment' || functionGroup === 'Public-Key Encryption' ? 'P2 Short-Term' : 'P3 Hybrid / PQC';
    } else {
      classicalSecurity = 'Strong';
      complianceStatus = 'Classical Baseline (PQC Transition Needed)';
      migrationPriority = 'P3 Hybrid / PQC';
    }
    quantumVulnerability = 'Shor-Vulnerable';
    pqcStatus = 'Classical Only';
    migrationDirection =
      functionGroup === 'Signatures'
        ? 'Transition X.509 signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205); ensure >= 2048/3072-bit interim.'
        : 'Eliminate static RSA key transport; adopt TLS 1.3 with hybrid ML-KEM (FIPS 203).';
  } else if (['DH', 'ECDH', 'Montgomery ECDH'].includes(family)) {
    classicalSecurity = bits !== null && family === 'DH' && bits < 2048 ? 'Weak (< 2048-bit)' : 'Strong';
    quantumVulnerability = 'Shor-Vulnerable';
    pqcStatus = 'Classical Only';
    complianceStatus = classicalSecurity.startsWith('Weak') ? 'Non-Compliant' : 'Classical Baseline (PQC Transition Needed)';
    migrationPriority = classicalSecurity.startsWith('Weak') ? 'P1 Immediate' : 'P2 Short-Term (HNDL)';
    migrationDirection = 'Migrate key agreement to hybrid X25519MLKEM768 or SecP256r1MLKEM768 (FIPS 203).';
  } else if (['ECDSA', 'EdDSA'].includes(family)) {
    classicalSecurity = 'Strong';
    quantumVulnerability = 'Shor-Vulnerable';
    pqcStatus = 'Classical Only';
    complianceStatus = 'Classical Baseline (PQC Transition Needed)';
    migrationPriority = 'P3 Hybrid / PQC';
    migrationDirection = 'Plan PKI & host-key migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205).';
  } else if (family === 'AES' || family === 'ChaCha20-Poly1305') {
    const effBits = bits || (up.includes('256') || family === 'ChaCha20-Poly1305' ? 256 : up.includes('128') ? 128 : 256);
    classicalSecurity = effBits >= 256 ? 'Very Strong' : 'Strong';
    quantumVulnerability = effBits >= 256 ? 'Grover-Adequate (>=128-bit Q-sec)' : 'Grover-Reduced (~64-bit Q-sec)';
    pqcStatus = 'Symmetric (Requires PQC KEX for Channel)';
    complianceStatus = 'Compliant (SP 800-52r2)';
    migrationPriority = effBits >= 256 ? 'Retain / Monitor' : 'P4 Crypto-Agility';
    migrationDirection =
      effBits >= 256
        ? 'Retain symmetric cipher; ensure session keys are established via FIPS 203 ML-KEM (AES-256 alone does not make channel quantum-ready).'
        : 'Prefer AES-256-GCM for long-lifetime confidential data and pair with ML-KEM key exchange.';
  } else if (family === 'SHA-2' || family === 'SHA-3') {
    classicalSecurity = 'Strong';
    quantumVulnerability = 'Grover/BHT-Adequate';
    pqcStatus = 'Hash Primitive';
    complianceStatus = 'Compliant (FIPS 180-4 / FIPS 202)';
    migrationPriority = 'Retain / Monitor';
    migrationDirection = 'Retain SHA-256/SHA-384/SHA-512/SHA-3.';
  }

  const confidence =
    claimType === 'negotiated' || claimType === 'present_in_certificate'
      ? 0.95
      : claimType === 'offered_by_server'
        ? 0.85
        : 0.65;

  return {
    name: n,
    family,
    function_group: functionGroup,
    parameter_set: parameterSet || (bits ? `${bits}-bit` : 'Standard'),
    key_bits: bits,
    classical_security: classicalSecurity,
    quantum_vulnerability: quantumVulnerability,
    pqc_status: pqcStatus,
    compliance_status: complianceStatus,
    migration_priority: migrationPriority,
    migration_direction: migrationDirection,
    confidence,
  };
}
