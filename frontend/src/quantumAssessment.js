const ALGORITHM_CATALOG = [
  { match: (a) => /mlkem|kyber/i.test(a), label: 'ML-KEM / Hybrid PQC', category: 'hybrid', assessment: 'Hybrid protection', tone: 'info', target: 'FIPS 203 (Validate implementation)' },
  { match: (a) => /ml-dsa|dilithium/i.test(a), label: 'ML-DSA', category: 'hybrid', assessment: 'Post-quantum', tone: 'low', target: 'FIPS 204' },
  { match: (a) => /slh-dsa|sphincs/i.test(a), label: 'SLH-DSA', category: 'hybrid', assessment: 'Post-quantum', tone: 'low', target: 'FIPS 205' },
  { match: (a) => /rsa.*2048|rsa_2048/i.test(a), label: 'RSA-2048', category: 'vulnerable', assessment: 'Vulnerable', tone: 'critical', target: 'ML-KEM or ML-DSA, depending on usage' },
  { match: (a) => /rsa.*3072/i.test(a), label: 'RSA-3072', category: 'vulnerable', assessment: 'Vulnerable', tone: 'critical', target: 'ML-KEM or ML-DSA' },
  { match: (a) => /rsa.*4096/i.test(a), label: 'RSA-4096', category: 'vulnerable', assessment: 'Vulnerable', tone: 'critical', target: 'ML-KEM or ML-DSA' },
  { match: (a) => /\brsa\b/i.test(a), label: 'RSA', category: 'vulnerable', assessment: 'Vulnerable', tone: 'critical', target: 'ML-KEM or ML-DSA' },
  { match: (a) => /ecdsa/i.test(a), label: 'ECDSA', category: 'vulnerable', assessment: 'Vulnerable', tone: 'critical', target: 'ML-DSA / SLH-DSA' },
  { match: (a) => /ecdhe|ecdh/i.test(a), label: 'ECDH / ECDHE', category: 'vulnerable', assessment: 'Vulnerable', tone: 'critical', target: 'ML-KEM' },
  { match: (a) => /x25519|25519|x448/i.test(a), label: 'X25519 / X448', category: 'vulnerable', assessment: 'Vulnerable', tone: 'critical', target: 'ML-KEM or approved hybrid scheme' },
  { match: (a) => /\bdhe\b|\bdh\b/i.test(a), label: 'DH / DHE', category: 'vulnerable', assessment: 'Vulnerable', tone: 'critical', target: 'ML-KEM' },
  { match: (a) => /aes[-_ ]?256|chacha20/i.test(a), label: 'AES-256 / ChaCha20', category: 'resistant', assessment: 'Generally resistant', tone: 'low', target: 'Retain and validate dependencies' },
  { match: (a) => /aes[-_ ]?128/i.test(a), label: 'AES-128', category: 'resistant', assessment: 'Reduced quantum security margin', tone: 'medium', target: 'Evaluate AES-256' },
  { match: (a) => /sha[-_ ]?1|md5/i.test(a), label: 'SHA-1 / MD5', category: 'vulnerable', assessment: 'Classically insecure', tone: 'critical', target: 'Approved SHA-2 / SHA-3' },
  { match: (a) => /sha[-_ ]?256/i.test(a), label: 'SHA-256', category: 'resistant', assessment: 'Generally resistant*', tone: 'low', target: 'Review intended usage' },
  { match: (a) => /sha[-_ ]?384|sha[-_ ]?512/i.test(a), label: 'SHA-384 / SHA-512', category: 'resistant', assessment: 'Generally resistant*', tone: 'low', target: 'Retain as applicable' },
];

export function buildQuantumAssessment(scanRecords = []) {
  const completed = scanRecords.filter((s) => s && s.result);
  const exposuresMap = new Map();
  const cbomRows = [];

  let vulnerableCount = 0;
  let resistantCount = 0;
  let hybridCount = 0;
  let unknownCount = 0;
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

    const tokens = new Set();
    for (const c of res.ciphers || []) {
      if (!['accepted', 'preferred'].includes(String(c.status || '').toLowerCase())) continue;
      if (c.cipher) tokens.add(c.cipher);
      if (c.bits) tokens.add(`AES-${c.bits}`);
    }
    for (const g of res.groups || []) {
      if (g.name) tokens.add(g.name);
    }
    for (const s of res.signature_algorithms || []) {
      if (s.name) tokens.add(s.name);
    }
    for (const cert of res.certificates || []) {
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

          if (rule.category === 'vulnerable') vulnerableCount++;
          else if (rule.category === 'resistant') resistantCount++;
          else if (rule.category === 'hybrid') hybridCount++;
        }
      }
    }

    if (matchedOnScan.size === 0) unknownCount++;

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

  const unverified = scanRecords.filter((s) => !s.result).length;
  unknownCount += unverified;

  const totalPrimitives = Math.max(1, vulnerableCount + resistantCount + hybridCount + unknownCount);
  const vulnPercent = completed.length === 0 ? 0 : Math.round((vulnerableCount / totalPrimitives) * 100);

  const discoveryScore = scanRecords.length ? Math.round((completed.length / scanRecords.length) * 100) : 0;
  const pqcScore = completed.length ? Math.round((hybridCount / completed.length) * 100) : 0;
  const agilityScore = completed.length ? Math.round((tls13Count / completed.length) * 100) : 0;

  return {
    infrastructureAssets: scanRecords.length,
    cryptoImplementations: vulnerableCount + resistantCount + hybridCount,
    quantumVulnerable: vulnerableCount,
    resistantPrimitives: resistantCount,
    hybridPqcDetected: hybridCount,
    notVerified: unverified,
    unknownCount,
    vulnPercent,
    domains: [
      { name: 'Cryptographic discovery', score: discoveryScore, tone: discoveryScore >= 70 ? 'low' : 'high' },
      { name: 'PQC implementation', score: Math.min(100, pqcScore), tone: pqcScore >= 50 ? 'low' : 'critical' },
      { name: 'Crypto-agility (TLS 1.3)', score: agilityScore, tone: agilityScore >= 70 ? 'low' : 'high' },
      { name: 'Vendor readiness', score: completed.length ? 40 : 0, tone: 'high' },
      { name: 'Migration planning', score: completed.length ? 25 : 0, tone: 'critical' },
    ],
    exposures: Array.from(exposuresMap.values()).map((e) => ({
      ...e,
      assetCount: e.assets.size,
      assetsList: Array.from(e.assets).join(', '),
    })),
    cbomRows,
  };
}
