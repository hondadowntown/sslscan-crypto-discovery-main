const ALGORITHM_CATALOG = [
  { match: (a) => /x25519.*mlkem|secp.*mlkem/i.test(a), label: 'Hybrid ML-KEM (FIPS 203)', category: 'hybrid', assessment: 'Hybrid Classical+PQC', tone: 'info', target: 'FIPS 203 (Validate implementation)' },
  { match: (a) => /ml-?kem|kyber/i.test(a), label: 'ML-KEM', category: 'hybrid', assessment: 'Post-Quantum KEM', tone: 'low', target: 'FIPS 203' },
  { match: (a) => /ml-?dsa|dilithium/i.test(a), label: 'ML-DSA', category: 'hybrid', assessment: 'Post-Quantum Signature', tone: 'low', target: 'FIPS 204' },
  { match: (a) => /slh-?dsa|sphincs/i.test(a), label: 'SLH-DSA', category: 'hybrid', assessment: 'Post-Quantum Signature', tone: 'low', target: 'FIPS 205' },
  { match: (a) => /\brc4\b|\bnull\b|export/i.test(a), label: 'RC4 / NULL / EXPORT', category: 'vulnerable', assessment: 'Classically Broken', tone: 'critical', target: 'AES-256-GCM / ChaCha20-Poly1305' },
  { match: (a) => /3des|des-cbc3/i.test(a), label: '3DES (Sweet32)', category: 'vulnerable', assessment: 'Weak 64-bit Block Cipher', tone: 'critical', target: 'AES-256-GCM' },
  { match: (a) => /\bdes-cbc\b|\bdes\b/i.test(a) && !/3des|cbc3/i.test(a), label: 'DES (56-bit)', category: 'vulnerable', assessment: 'Classically Broken', tone: 'critical', target: 'AES-256-GCM' },
  { match: (a) => /rsa.*1024/i.test(a), label: 'RSA-1024', category: 'vulnerable', assessment: 'Classically Weak + Shor-Vulnerable', tone: 'critical', target: 'ML-DSA / >=3072-bit interim' },
  { match: (a) => /rsa.*2048|rsa_2048/i.test(a), label: 'RSA-2048', category: 'vulnerable', assessment: 'Shor-Vulnerable', tone: 'critical', target: 'ML-KEM or ML-DSA (FIPS 203/204)' },
  { match: (a) => /rsa.*3072/i.test(a), label: 'RSA-3072', category: 'vulnerable', assessment: 'Shor-Vulnerable', tone: 'critical', target: 'ML-KEM or ML-DSA' },
  { match: (a) => /rsa.*4096/i.test(a), label: 'RSA-4096', category: 'vulnerable', assessment: 'Shor-Vulnerable', tone: 'critical', target: 'ML-KEM or ML-DSA' },
  { match: (a) => /\brsa\b/i.test(a), label: 'RSA', category: 'vulnerable', assessment: 'Shor-Vulnerable', tone: 'critical', target: 'ML-KEM or ML-DSA' },
  { match: (a) => /ecdsa/i.test(a), label: 'ECDSA', category: 'vulnerable', assessment: 'Shor-Vulnerable', tone: 'critical', target: 'ML-DSA / SLH-DSA' },
  { match: (a) => /ecdhe|ecdh/i.test(a), label: 'ECDH / ECDHE', category: 'vulnerable', assessment: 'Shor-Vulnerable', tone: 'critical', target: 'Hybrid ML-KEM (FIPS 203)' },
  { match: (a) => /x25519|25519|x448/i.test(a) && !/mlkem/i.test(a), label: 'X25519 / X448', category: 'vulnerable', assessment: 'Shor-Vulnerable', tone: 'critical', target: 'X25519MLKEM768 (FIPS 203)' },
  { match: (a) => /\bdhe\b|\bdh\b/i.test(a), label: 'DH / DHE', category: 'vulnerable', assessment: 'Shor-Vulnerable', tone: 'critical', target: 'ML-KEM' },
  { match: (a) => /aes[-_ ]?256|chacha20/i.test(a), label: 'AES-256 / ChaCha20', category: 'resistant', assessment: 'Grover-Adequate Symmetric (Requires PQC KEX)', tone: 'info', target: 'Pair with FIPS 203 ML-KEM' },
  { match: (a) => /aes[-_ ]?128/i.test(a), label: 'AES-128', category: 'resistant', assessment: 'Grover-Reduced Symmetric Margin', tone: 'medium', target: 'Prefer AES-256-GCM + ML-KEM' },
  { match: (a) => /sha[-_ ]?1\b|md5/i.test(a), label: 'SHA-1 / MD5', category: 'vulnerable', assessment: 'Classically Broken Hash', tone: 'critical', target: 'SHA-256 / SHA-384 / SHA-3' },
  { match: (a) => /sha[-_ ]?256/i.test(a), label: 'SHA-256', category: 'resistant', assessment: 'Grover/BHT-Adequate Hash', tone: 'info', target: 'Retain' },
  { match: (a) => /sha[-_ ]?384|sha[-_ ]?512/i.test(a), label: 'SHA-384 / SHA-512', category: 'resistant', assessment: 'Grover/BHT-Adequate Hash', tone: 'info', target: 'Retain' },
];

export function buildQuantumAssessment(scanRecords = []) {
  const completed = scanRecords.filter((s) => s && s.result);
  const exposuresMap = new Map();
  const cbomRows = [];

  let vulnerableImplCount = 0;
  let resistantImplCount = 0;
  let hybridImplCount = 0;
  let unknownEndpointCount = 0;
  let tls13Count = 0;

  for (const scan of completed) {
    const res = scan.result;
    const meta = scan.request?.asset_metadata || scan.asset_metadata || {};
    const target = `${scan.host}:${scan.port}`;
    const appName = meta.application_name || meta.asset_name || scan.host;
    const env = meta.environment || 'Production';
    const infraName = meta.asset_name || scan.host;

    const protos = (res.protocols || []).filter((p) => p.enabled);
    const protoText = protos.map((p) => `${String(p.type || '').toUpperCase()} ${p.version}`).join(', ') || 'Unknown';
    if (protos.some((p) => p.version === '1.3')) tls13Count++;

    // Never synthesize fake `AES-${c.bits}` from RC4/DES bit lengths!
    const tokens = new Set();
    for (const c of res.ciphers || []) {
      if (!['accepted', 'preferred'].includes(String(c.status || '').toLowerCase())) continue;
      if (c.cipher) tokens.add(c.cipher);
    }
    for (const g of res.groups || []) {
      if (g.name) tokens.add(g.name);
    }
    for (const s of res.signature_algorithms || []) {
      if (s.name) tokens.add(s.name);
    }
    for (const cert of res.certificates || []) {
      if (String(cert?.type || '').toLowerCase() === 'short') continue;
      if (cert.public_key_algorithm && cert.public_key_bits) {
        tokens.add(`${cert.public_key_algorithm}-${cert.public_key_bits}`);
      }
      if (cert.signature_algorithm) tokens.add(cert.signature_algorithm);
    }

    const matchedOnScan = new Set();
    for (const token of tokens) {
      for (const rule of ALGORITHM_CATALOG) {
        if (rule.match(token) && !matchedOnScan.has(rule.label)) {
          matchedOnScan.add(rule.label);
          if (!exposuresMap.has(rule.label)) {
            exposuresMap.set(rule.label, { ...rule, assets: new Set([target]) });
          } else {
            exposuresMap.get(rule.label).assets.add(target);
          }

          if (rule.category === 'vulnerable') vulnerableImplCount++;
          else if (rule.category === 'resistant') resistantImplCount++;
          else if (rule.category === 'hybrid') hybridImplCount++;
        }
      }
    }

    if (matchedOnScan.size === 0) unknownEndpointCount++;

    const cs = res.crypto_summary || {};
    cbomRows.push({
      application: appName,
      environment: env,
      asset: infraName,
      ip_fqdn: meta.ip_address || scan.host,
      port: scan.port,
      cbom_id: `CBOM-${String(scan.id || '').slice(0, 6).toUpperCase()}`,
      crypto_type: cs.encryption_type || 'TLS / Certificate / KEX',
      algorithms: Array.from(matchedOnScan).slice(0, 5).join(', ') || cs.cryptographic_algorithm || 'N/A',
      key_length: cs.key_length || 'N/A',
      purpose: 'Data in Transit',
      protocol: protoText,
    });
  }

  // Keep asset units strictly separate from implementation units!
  const unverifiedAssets = scanRecords.filter((s) => !s.result).length;
  const totalImplementations = vulnerableImplCount + resistantImplCount + hybridImplCount;
  const vulnPercent = totalImplementations === 0 ? 0 : Math.round((vulnerableImplCount / totalImplementations) * 100);

  const discoveryScore = scanRecords.length ? Math.round((completed.length / scanRecords.length) * 100) : null;
  const pqcScore = completed.length ? Math.round((hybridImplCount / completed.length) * 100) : null;
  const agilityScore = completed.length ? Math.round((tls13Count / completed.length) * 100) : null;

  return {
    infrastructureAssets: scanRecords.length,
    cryptoImplementations: totalImplementations,
    quantumVulnerable: vulnerableImplCount,
    resistantPrimitives: resistantImplCount,
    hybridPqcDetected: hybridImplCount,
    notVerified: unverifiedAssets,
    unknownCount: unverifiedAssets + unknownEndpointCount,
    vulnPercent,
    domains: [
      { name: 'Cryptographic discovery', score: discoveryScore, suppressed: discoveryScore === null, tone: discoveryScore >= 70 ? 'info' : 'high' },
      { name: 'PQC implementation', score: pqcScore !== null ? Math.min(100, pqcScore) : null, suppressed: pqcScore === null, tone: pqcScore >= 50 ? 'low' : 'critical' },
      { name: 'Crypto-agility (TLS 1.3)', score: agilityScore, suppressed: agilityScore === null, tone: agilityScore >= 70 ? 'info' : 'high' },
    ],
    exposures: Array.from(exposuresMap.values()).map((e) => ({
      ...e,
      assetCount: e.assets.size,
      assetsList: Array.from(e.assets).join(', '),
    })),
    cbomRows,
  };
}
