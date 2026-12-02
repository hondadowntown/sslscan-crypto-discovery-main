import crypto from 'node:crypto';

function shaRef(prefix, value) {
  return `${prefix}:${crypto.createHash('sha256').update(String(value)).digest('hex').slice(0, 16)}`;
}

function mapCurve17(rawCurve = '') {
  const c = String(rawCurve || '').trim().toLowerCase();
  if (!c) return undefined;
  if (c === 'prime256v1' || c === 'secp256r1' || c === 'p-256') return 'secg/secp256r1';
  if (c === 'secp384r1' || c === 'p-384') return 'secg/secp384r1';
  if (c === 'secp521r1' || c === 'p-521') return 'secg/secp521r1';
  if (c === 'x25519' || c === 'curve25519') return 'rfc/curve25519';
  if (c === 'x448' || c === 'curve448') return 'rfc/curve448';
  if (c === 'ed25519') return 'rfc/ed25519';
  if (c === 'ed448') return 'rfc/ed448';
  return undefined;
}

function inferAlgorithmFamily(name = '') {
  const n = String(name || '').toUpperCase();
  if (n.includes('ML-KEM') || n.includes('KYBER')) return 'ML-KEM';
  if (n.includes('ML-DSA') || n.includes('DILITHIUM')) return 'ML-DSA';
  if (n.includes('SLH-DSA') || n.includes('SPHINCS')) return 'SLH-DSA';
  if (n.includes('AES')) return 'AES';
  if (n.includes('CHACHA20')) return 'ChaCha20';
  if (n.includes('RSA')) return 'RSA';
  if (n.includes('ECDSA')) return 'ECDSA';
  if (n.includes('ECDHE') || n.includes('ECDH')) return 'ECDH';
  if (n.includes('DHE') || n.includes('DH')) return 'DH';
  if (n.includes('SHA384') || n.includes('SHA-384')) return 'SHA384';
  if (n.includes('SHA256') || n.includes('SHA-256')) return 'SHA256';
  if (n.includes('SHA512') || n.includes('SHA-512')) return 'SHA512';
  if (n.includes('SHA1') || n.includes('SHA-1')) return 'SHA1';
  if (n.includes('3DES') || n.includes('DES')) return '3DES';
  return undefined;
}

function inferPrimitive(name = '') {
  const n = String(name || '').toUpperCase();
  if (n.includes('ML-KEM') || n.includes('KYBER')) return 'kem';
  if (n.includes('ECDSA') || n.includes('RSA') || n.includes('DSA') || n.includes('ED25519')) return 'signature';
  if (n.includes('ECDHE') || n.includes('DHE') || n.includes('X25519')) return 'key-agree';
  if (n.includes('GCM') || n.includes('CCM') || n.includes('POLY1305')) return 'ae';
  if (n.includes('AES') || n.includes('CBC') || n.includes('3DES')) return 'block-cipher';
  if (n.includes('SHA')) return 'hash';
  return 'other';
}

function addScanToBom(scanRecord, specVersion, componentsMap, depsMap) {
  const result = typeof scanRecord.result_json === 'string'
    ? JSON.parse(scanRecord.result_json)
    : (scanRecord.result_json || {});
  const reqObj = typeof scanRecord.request_json === 'string'
    ? JSON.parse(scanRecord.request_json)
    : (scanRecord.request_json || {});
  const meta = scanRecord.context || reqObj.asset_metadata || {};

  const host = result?.target?.host || scanRecord.host;
  const port = Number(result?.target?.port || scanRecord.port || 0);
  const endpoint = port > 0 ? `${host}:${port}` : host;
  const is17 = specVersion === '1.7';

  const ensureDep = (fromRef, toRef) => {
    if (!fromRef || !toRef || fromRef === toRef) return;
    if (!depsMap.has(fromRef)) depsMap.set(fromRef, new Set());
    depsMap.get(fromRef).add(toRef);
  };

  // Endpoint service/protocol component
  const protoRef = shaRef('proto', endpoint);
  const enabledProtos = (result.protocols || []).filter((p) => p.enabled).map((p) => `${p.type} ${p.version}`);
  if (!componentsMap.has(protoRef)) {
    componentsMap.set(protoRef, {
      'bom-ref': protoRef,
      type: 'cryptographic-asset',
      name: `TLS Service ${endpoint}`,
      description: [meta.application_name, meta.environment, meta.location].filter(Boolean).join(' · ') || undefined,
      cryptoProperties: {
        assetType: 'protocol',
        protocolProperties: {
          type: 'tls',
          version: enabledProtos[0] || 'TLS',
        },
        oid: undefined,
      },
      evidence: {
        occurrences: [{ location: endpoint }],
      },
    });
  }

  // Certificates
  for (const cert of result.certificates || []) {
    const certKey = cert.sha256_fingerprint || `${endpoint}:${cert.subject}:${cert.serial}`;
    const certRef = shaRef('cert', certKey);
    if (!componentsMap.has(certRef)) {
      componentsMap.set(certRef, {
        'bom-ref': certRef,
        type: 'cryptographic-asset',
        name: cert.subject || `Certificate (${endpoint})`,
        cryptoProperties: {
          assetType: 'certificate',
          certificateProperties: {
            subjectName: cert.subject || undefined,
            issuerName: cert.issuer || undefined,
            notValidBefore: cert.not_valid_before || undefined,
            notValidAfter: cert.not_valid_after || undefined,
            certificateFormat: 'X.509',
          },
        },
        evidence: {
          occurrences: [{ location: endpoint }],
        },
      });
    }
    ensureDep(protoRef, certRef);

    if (cert.signature_algorithm) {
      const sigRef = shaRef('alg', `sig:${cert.signature_algorithm}`);
      if (!componentsMap.has(sigRef)) {
        const algProps = {
          primitive: 'signature',
          parameterSetIdentifier: cert.pk_bits ? String(cert.pk_bits) : undefined,
        };
        if (is17) {
          const fam = inferAlgorithmFamily(cert.signature_algorithm);
          if (fam) algProps.algorithmFamily = fam;
        }
        componentsMap.set(sigRef, {
          'bom-ref': sigRef,
          type: 'cryptographic-asset',
          name: cert.signature_algorithm,
          cryptoProperties: {
            assetType: 'algorithm',
            algorithmProperties: algProps,
          },
        });
      }
      ensureDep(certRef, sigRef);
    }
  }

  // Cipher Suites & Key Exchange Groups (including PQC hybrid groups)
  for (const c of result.ciphers || []) {
    if (!c.cipher) continue;
    const cRef = shaRef('alg', `cipher:${c.sslversion}:${c.cipher}`);
    if (!componentsMap.has(cRef)) {
      const algProps = {
        primitive: inferPrimitive(c.cipher),
        parameterSetIdentifier: c.bits ? String(c.bits) : undefined,
      };
      if (is17) {
        const fam = inferAlgorithmFamily(c.cipher);
        if (fam) algProps.algorithmFamily = fam;
        const curve = mapCurve17(c.kex_curve);
        if (curve) algProps.ellipticCurve = curve;
      }
      componentsMap.set(cRef, {
        'bom-ref': cRef,
        type: 'cryptographic-asset',
        name: `${c.cipher} (${c.sslversion || 'TLS'})`,
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: algProps,
        },
        evidence: {
          occurrences: [{ location: endpoint }],
        },
      });
    }
    ensureDep(protoRef, cRef);
  }

  for (const g of result.groups || []) {
    if (!g.name) continue;
    const gRef = shaRef('alg', `group:${g.name}`);
    if (!componentsMap.has(gRef)) {
      const algProps = {
        primitive: inferPrimitive(g.name),
        parameterSetIdentifier: g.bits ? String(g.bits) : undefined,
      };
      if (is17) {
        const fam = inferAlgorithmFamily(g.name);
        if (fam) algProps.algorithmFamily = fam;
        const curve = mapCurve17(g.name);
        if (curve) algProps.ellipticCurve = curve;
      }
      componentsMap.set(gRef, {
        'bom-ref': gRef,
        type: 'cryptographic-asset',
        name: g.name,
        cryptoProperties: {
          assetType: 'algorithm',
          algorithmProperties: algProps,
        },
        evidence: {
          occurrences: [{ location: endpoint }],
        },
      });
    }
    ensureDep(protoRef, gRef);
  }
}

export function buildCycloneDxCbom(records, version = '1.7') {
  const specVersion = version === '1.6' ? '1.6' : '1.7';
  const componentsMap = new Map();
  const depsMap = new Map();

  for (const rec of records) {
    addScanToBom(rec, specVersion, componentsMap, depsMap);
  }

  return {
    $schema: `http://cyclonedx.org/schema/bom-${specVersion}.schema.json`,
    bomFormat: 'CycloneDX',
    specVersion,
    serialNumber: `urn:uuid:${crypto.randomUUID()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: {
        components: [
          {
            type: 'application',
            name: 'Zeno Quantum Clarity + CBOM-Lens',
            version: '2.0.0',
          },
        ],
      },
    },
    components: Array.from(componentsMap.values()),
    dependencies: Array.from(depsMap.entries()).map(([ref, set]) => ({
      ref,
      dependsOn: Array.from(set).sort(),
    })),
  };
}
