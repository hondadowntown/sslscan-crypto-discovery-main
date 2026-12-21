/**
 * Enterprise CycloneDX 1.7 / 1.6 CBOM Builder, Official Schema + Semantic Validator,
 * Document-Local bom-ref Reconciler, Multi-Level Consolidator & Snapshot Comparator (Section 15).
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { lookupCipherSuite, normalizeProtocolVersion, parseCertDateIso } from './services/cryptoRulesEngine.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCHEMA_17_PATH = path.resolve(__dirname, '../../worker/cryptoinv_agent/schemas/bom-1.7.schema.json');

let cachedSchema17 = null;
function loadOfficialSchema17() {
  if (cachedSchema17) return cachedSchema17;
  if (fs.existsSync(SCHEMA_17_PATH)) {
    cachedSchema17 = JSON.parse(fs.readFileSync(SCHEMA_17_PATH, 'utf8'));
  }
  return cachedSchema17;
}

function shaHex(val) {
  return crypto.createHash('sha256').update(String(val)).digest('hex');
}

function slug(val) {
  return String(val || '')
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '') || 'unknown';
}

function deterministicUuid(seed) {
  const hex = shaHex(`zeno-cbom-ns|${seed}`);
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-5${hex.slice(13, 16)}-a${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function filterFullCertificates(certs = []) {
  const fulls = certs.filter((c) => String(c?.type || '').toLowerCase() !== 'short');
  const shorts = certs.filter((c) => String(c?.type || '').toLowerCase() === 'short');
  if (!fulls.length) return shorts;
  return fulls.map((fc) => {
    if (fc.self_signed) return fc;
    const match = shorts.find((sc) => sc.not_valid_after && sc.not_valid_after === fc.not_valid_after && sc.self_signed);
    return match ? { ...fc, self_signed: true } : fc;
  });
}

export function extractCertIdentity(cert = {}) {
  let derSha256 = null;
  if (typeof cert.der_sha256 === 'string' && /^[0-9a-f]{64}$/i.test(cert.der_sha256.trim())) {
    derSha256 = cert.der_sha256.trim().toLowerCase();
  } else if (typeof cert.sha256_fingerprint === 'string' && /^[0-9a-f]{64}$/i.test(cert.sha256_fingerprint.trim())) {
    derSha256 = cert.sha256_fingerprint.trim().toLowerCase();
  } else if (typeof cert.der_b64 === 'string' && cert.der_b64.trim()) {
    try {
      derSha256 = crypto.createHash('sha256').update(Buffer.from(cert.der_b64.trim(), 'base64')).digest('hex');
    } catch {
      derSha256 = null;
    }
  } else if (typeof cert.pem === 'string' && cert.pem.includes('BEGIN CERTIFICATE')) {
    try {
      const body = cert.pem
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith('-----'))
        .join('');
      derSha256 = crypto.createHash('sha256').update(Buffer.from(body, 'base64')).digest('hex');
    } catch {
      derSha256 = null;
    }
  }

  let spkiSha256 = null;
  if (typeof cert.spki_sha256 === 'string' && /^[0-9a-f]{64}$/i.test(cert.spki_sha256.trim())) {
    spkiSha256 = cert.spki_sha256.trim().toLowerCase();
  } else if (derSha256 && typeof cert.pem === 'string' && cert.pem.includes('BEGIN CERTIFICATE')) {
    try {
      const x = new crypto.X509Certificate(cert.pem);
      const spkiDer = x.publicKey.export({ type: 'spki', format: 'der' });
      spkiSha256 = crypto.createHash('sha256').update(spkiDer).digest('hex');
    } catch {
      spkiSha256 = null;
    }
  }

  const subj = String(cert.subject || cert.subjectName || '').trim();
  const issuer = String(cert.issuer || cert.issuerName || '').trim();
  const serial = String(cert.serial || cert.serial_number || cert.serialNumber || '').trim();
  const nvb = parseCertDateIso(cert.not_valid_before || cert.notValidBefore) || String(cert.not_valid_before || '');
  const nva = parseCertDateIso(cert.not_valid_after || cert.notValidAfter) || String(cert.not_valid_after || '');
  const pkAlg = String(cert.public_key_algorithm || cert.pk_algorithm || '').trim().toUpperCase();
  const pkBits = Number(cert.public_key_bits || cert.pk_bits || 0) || null;
  const sigRaw = String(cert.signature_algorithm || '').replace(/^Signature Algorithm:\s*/i, '').trim();

  const provisionalHash = shaHex(`prov|${subj}|${issuer}|${serial}|${nvb}|${nva}|${pkAlg}|${pkBits || ''}|${sigRaw}`);
  const provisionalMetadataId = `PROV-CERT-${provisionalHash.slice(0, 16)}`;

  return {
    derSha256,
    spkiSha256,
    fingerprintVerified: Boolean(derSha256),
    provisionalMetadataId: derSha256 ? null : provisionalMetadataId,
    canonicalId: derSha256 ? `cert:sha256:${derSha256.slice(0, 16)}` : `cert:prov:${provisionalHash.slice(0, 16)}`,
    subject: subj,
    issuer,
    serial: serial || null,
    nvbIso: parseCertDateIso(cert.not_valid_before || cert.notValidBefore),
    nvaIso: parseCertDateIso(cert.not_valid_after || cert.notValidAfter),
    rawNvb: cert.not_valid_before || cert.notValidBefore || null,
    rawNva: cert.not_valid_after || cert.notValidAfter || null,
    pkAlg: pkAlg || null,
    pkBits,
    sigAlg: sigRaw || null,
    sans: Array.isArray(cert.sans) ? cert.sans : [],
    selfSigned: Boolean(cert.self_signed || (subj && issuer && subj === issuer)),
  };
}

function normalizeSigName(raw) {
  const s = String(raw || '').replace(/^Signature Algorithm:\s*/i, '').trim();
  const low = s.toLowerCase();
  if (!s) return { name: null, hash: null };
  if (low.includes('md5')) return { name: low.includes('rsa') ? 'MD5-RSA' : s, hash: 'MD5' };
  if (low.includes('sha1') || low.includes('sha-1')) return { name: low.includes('rsa') ? 'SHA1-RSA' : s, hash: 'SHA-1' };
  if (low.includes('sha256')) return { name: low.includes('ecdsa') ? 'ECDSA-SHA256' : low.includes('rsa') ? 'SHA256-RSA' : s, hash: 'SHA-256' };
  if (low.includes('sha384')) return { name: low.includes('ecdsa') ? 'ECDSA-SHA384' : low.includes('rsa') ? 'SHA384-RSA' : s, hash: 'SHA-384' };
  if (low.includes('sha512')) return { name: low.includes('ecdsa') ? 'ECDSA-SHA512' : low.includes('rsa') ? 'SHA512-RSA' : s, hash: 'SHA-512' };
  if (low.includes('ed25519')) return { name: 'Ed25519', hash: 'SHA-512' };
  return { name: s, hash: null };
}

/**
 * Build a clean, schema-valid CycloneDX 1.7 (or 1.6) CBOM from scan/asset records.
 */
export function buildCycloneDxCbom(records = [], specVersion = '1.7', options = {}) {
  const is17 = specVersion !== '1.6';
  const ver = is17 ? '1.7' : '1.6';
  const scopeLabel = options.scopeLabel || 'Zeno Consolidated Cryptographic Inventory';
  const networkId = options.networkId || 'default';
  const timestamp = options.timestamp || new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');

  const componentsMap = new Map();
  const occurrencesMap = new Map();
  const servicesMap = new Map();
  const depsMap = new Map();

  const addOcc = (ref, loc) => {
    if (!loc || loc.includes('/')) return;
    if (!occurrencesMap.has(ref)) occurrencesMap.set(ref, new Set());
    occurrencesMap.get(ref).add(loc);
  };

  const ensureDep = (fromRef, toRef) => {
    if (!fromRef || !toRef || fromRef === toRef) return;
    if (!depsMap.has(fromRef)) depsMap.set(fromRef, new Set());
    depsMap.get(fromRef).add(toRef);
  };

  const ensureComp = (ref, name, cryptoProperties, loc, { evidenceKind = 'offered_by_server', hashes = null, extraProps = [] } = {}) => {
    if (!componentsMap.has(ref)) {
      const comp = {
        'bom-ref': ref,
        type: 'cryptographic-asset',
        name: String(name).replace(/\s*\((?:TLS|SSL)[^)]*\)\s*$/i, ''),
        cryptoProperties,
        properties: [
          { name: 'scope.network_id', value: networkId },
          { name: 'evidence.kind', value: evidenceKind },
          ...extraProps,
        ],
        evidence: { occurrences: [] },
      };
      if (hashes && hashes.length) comp.hashes = hashes;
      componentsMap.set(ref, comp);
    }
    if (loc) addOcc(ref, loc);
    return ref;
  };

  const ensurePrimitive = (name, primitive, loc, { mode = null, keySize = null, tagLength = null, evidenceKind = 'offered_by_server' } = {}) => {
    const clean = String(name || '').replace(/\s*\((?:TLS|SSL)[^)]*\)\s*$/i, '').trim();
    const ref = `alg:${slug(clean)}:${shaHex(`${primitive}|${clean}|${mode || ''}|${keySize || ''}|${tagLength || ''}`).slice(0, 8)}`;
    const algProps = { primitive };
    if (mode) algProps.mode = mode;
    if (keySize && Number(keySize) > 0) algProps.parameterSetIdentifier = String(keySize);
    const extraProps = tagLength ? [{ name: 'crypto.tag_length_bits', value: String(tagLength) }] : [];
    return ensureComp(ref, clean, { assetType: 'algorithm', algorithmProperties: algProps }, loc, { evidenceKind, extraProps });
  };

  const processEndpoint = (address, port, data, hostName = null) => {
    if (!address || String(address).includes('/')) return;
    const pNum = Number(port) > 0 ? Number(port) : 443;
    const loc = `${address}:${pNum}`;
    const ciphers = data.ciphers || [];
    const certs = filterFullCertificates(data.certificates || []);
    const groups = data.groups || [];
    const hasTls = ciphers.length > 0 || certs.length > 0;
    const scheme = hasTls ? 'tls' : pNum === 22 ? 'ssh' : pNum === 80 || pNum === 8080 ? 'http' : 'tcp';

    const svcRef = `svc:${shaHex(`${networkId}|${scheme}|${loc}`).slice(0, 16)}`;
    if (!servicesMap.has(svcRef)) {
      servicesMap.set(svcRef, {
        'bom-ref': svcRef,
        name: hostName && !hostName.includes('/') ? hostName : address,
        endpoints: [`${scheme}://${loc}`],
        properties: [
          { name: 'scope.network_id', value: networkId },
          { name: 'endpoint.address', value: String(address) },
          { name: 'endpoint.port', value: String(pNum) },
          { name: 'endpoint.protocol', value: scheme },
        ],
      });
    }

    // Certificates (deduplicated by DER SHA-256 or provisional ID, with sig + public-key refs)
    for (const rawCert of certs) {
      const cid = extractCertIdentity(rawCert);
      let sigRef = null;
      if (cid.sigAlg) {
        const sigNorm = normalizeSigName(cid.sigAlg);
        if (sigNorm.name) {
          sigRef = ensurePrimitive(sigNorm.name, 'signature', loc, { evidenceKind: 'present_in_certificate' });
          ensureDep(cid.canonicalId, sigRef);
          if (sigNorm.hash) {
            const hBits = { MD5: 128, 'SHA-1': 160, 'SHA-256': 256, 'SHA-384': 384, 'SHA-512': 512 }[sigNorm.hash] || null;
            const hRef = ensurePrimitive(sigNorm.hash, 'hash', loc, { keySize: hBits, evidenceKind: 'present_in_certificate' });
            ensureDep(sigRef, hRef);
          }
        }
      }

      let pkRef = null;
      if (cid.pkAlg) {
        const pkPrim = cid.pkAlg === 'RSA' ? 'pke' : 'signature';
        const pkAlgRef = ensurePrimitive(cid.pkAlg, pkPrim, loc, { keySize: cid.pkBits, evidenceKind: 'present_in_certificate' });
        pkRef = `key:pub:${(cid.spkiSha256 || cid.derSha256 || shaHex(cid.canonicalId)).slice(0, 16)}`;
        const rcmProps = { type: 'public-key', algorithmRef: pkAlgRef };
        if (cid.pkBits) rcmProps.size = cid.pkBits;
        ensureComp(
          pkRef,
          cid.pkBits ? `${cid.pkAlg}-${cid.pkBits} Public Key` : `${cid.pkAlg} Public Key`,
          { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: rcmProps },
          loc,
          {
            evidenceKind: 'present_in_certificate',
            hashes: cid.spkiSha256 ? [{ alg: 'SHA-256', content: cid.spkiSha256 }] : null,
          }
        );
        ensureDep(pkRef, pkAlgRef);
        ensureDep(cid.canonicalId, pkRef);
      }

      const certProps = {
        subjectName: cid.subject || `Unknown Subject (${loc})`,
        certificateFormat: 'X.509',
      };
      if (cid.serial) certProps.serialNumber = cid.serial;
      if (cid.issuer) certProps.issuerName = cid.issuer;
      if (cid.nvbIso) certProps.notValidBefore = cid.nvbIso;
      if (cid.nvaIso) certProps.notValidAfter = cid.nvaIso;
      if (sigRef) certProps.signatureAlgorithmRef = sigRef;
      if (pkRef) certProps.subjectPublicKeyRef = pkRef;

      const extraCertProps = [
        { name: 'certificate.fingerprint_verified', value: cid.fingerprintVerified ? 'true' : 'false' },
      ];
      if (cid.provisionalMetadataId) {
        extraCertProps.push({ name: 'certificate.provisional_metadata_id', value: cid.provisionalMetadataId });
      }

      ensureComp(
        cid.canonicalId,
        cid.subject || `Certificate (${loc})`,
        { assetType: 'certificate', certificateProperties: certProps },
        loc,
        {
          evidenceKind: 'present_in_certificate',
          hashes: cid.derSha256 ? [{ alg: 'SHA-256', content: cid.derSha256 }] : null,
          extraProps: extraCertProps,
        }
      );
      ensureDep(svcRef, cid.canonicalId);
    }

    // Protocols & Cipher Suites
    const suitesByVer = new Map();
    for (const c of ciphers) {
      if (!c?.cipher) continue;
      if (['rejected', 'not_supported', 'failed'].includes(String(c.status || '').toLowerCase())) continue;
      const pv = normalizeProtocolVersion(c.sslversion || c.protocol);
      if (!suitesByVer.has(pv.version)) suitesByVer.set(pv.version, { pv, list: [] });
      suitesByVer.get(pv.version).list.push(c);
    }

    for (const [verStr, { pv, list }] of suitesByVer.entries()) {
      const protoRef = `proto:${pv.type}:${slug(verStr)}:${shaHex(`${networkId}|${loc}|${verStr}`).slice(0, 10)}`;
      const suiteObjs = [];
      const seenSuites = new Set();

      for (const c of list) {
        const spec = lookupCipherSuite(c.cipher);
        const evKind = String(c.status || '').toLowerCase() === 'preferred' ? 'negotiated' : 'offered_by_server';
        if (!spec) {
          const rawName = String(c.cipher).trim();
          if (!seenSuites.has(rawName)) {
            seenSuites.add(rawName);
            suiteObjs.push({ name: rawName });
          }
          continue;
        }
        if (seenSuites.has(spec.iana_name)) continue;
        seenSuites.add(spec.iana_name);

        const algRefs = [];
        const cRef = ensurePrimitive(spec.cipher, spec.primitive, loc, {
          mode: spec.mode,
          keySize: spec.key_size,
          tagLength: spec.tag_length,
          evidenceKind: evKind,
        });
        algRefs.push(cRef);
        ensureDep(protoRef, cRef);

        if (spec.key_exchange && spec.key_exchange !== 'TLS13-KEX') {
          const kPrim = spec.key_exchange === 'RSA' ? 'pke' : 'key-agree';
          const kRef = ensurePrimitive(spec.key_exchange, kPrim, loc, { evidenceKind: evKind });
          algRefs.push(kRef);
          ensureDep(protoRef, kRef);
        }
        if (spec.authentication && !['TLS13-AUTH', 'ANON'].includes(spec.authentication)) {
          const aRef = ensurePrimitive(spec.authentication, 'signature', loc, { evidenceKind: evKind });
          if (!algRefs.includes(aRef)) algRefs.push(aRef);
          ensureDep(protoRef, aRef);
        }
        if (spec.hash_alg) {
          const hBits = { MD5: 128, 'SHA-1': 160, 'SHA-256': 256, 'SHA-384': 384, 'SHA-512': 512 }[spec.hash_alg] || null;
          const hRef = ensurePrimitive(spec.hash_alg, 'hash', loc, { keySize: hBits, evidenceKind: evKind });
          algRefs.push(hRef);
          ensureDep(protoRef, hRef);
        }

        suiteObjs.push({
          name: spec.iana_name,
          ...(spec.identifiers ? { identifiers: spec.identifiers } : {}),
          algorithms: algRefs,
        });
      }

      ensureComp(
        protoRef,
        `${pv.label} (${loc})`,
        {
          assetType: 'protocol',
          protocolProperties: {
            type: pv.type,
            version: verStr,
            cipherSuites: suiteObjs,
          },
        },
        loc,
        { evidenceKind: 'offered_by_server' }
      );
      ensureDep(svcRef, protoRef);
    }

    // Accepted Key-Agreement / KEM Groups Only
    for (const g of groups) {
      if (!g?.name) continue;
      const st = String(g.status || '').toLowerCase();
      if (g.accepted === false || ['not_supported', 'rejected', 'tested_not_supported'].includes(st)) continue;
      const isKem = /mlkem|ml-kem|kyber/i.test(g.name);
      const gRef = ensurePrimitive(g.name, isKem ? 'kem' : 'key-agree', loc, {
        keySize: Number(g.bits) || null,
        evidenceKind: st === 'negotiated' ? 'negotiated' : 'offered_by_server',
      });
      ensureDep(svcRef, gRef);
    }
  };

  for (const rec of records) {
    const res = typeof rec.result_json === 'string' ? JSON.parse(rec.result_json) : (rec.result_json || rec.latest || {});
    if (!res) continue;
    if (Array.isArray(res.discovered_hosts) && res.discovered_hosts.length > 0) {
      for (const dh of res.discovered_hosts) {
        const ip = dh.host || dh.ip;
        const tlsPorts = (dh.tls_ports || []).filter((p) => (dh.ciphers || []).length > 0 || (dh.certificates || []).length > 0);
        const ports = tlsPorts.length ? tlsPorts : (dh.open_ports || []).slice(0, 1);
        for (let i = 0; i < ports.length; i += 1) {
          const p = typeof ports[i] === 'object' ? ports[i].port : ports[i];
          processEndpoint(ip, p, i === 0 ? dh : { ciphers: [], certificates: [], groups: [] }, dh.hostname || ip);
        }
      }
    } else {
      const host = res?.target?.host || rec.host || rec.id;
      const port = Number(res?.target?.port || rec.port || 443);
      processEndpoint(host, port, res, rec.hostname || host);
    }
  }

  const components = Array.from(componentsMap.keys())
    .sort()
    .map((ref) => {
      const comp = componentsMap.get(ref);
      const locs = Array.from(occurrencesMap.get(ref) || []).sort();
      comp.evidence = { occurrences: locs.map((location) => ({ location })) };
      return comp;
    });

  const services = Array.from(servicesMap.values());
  const validRefs = new Set([...componentsMap.keys(), ...servicesMap.keys()]);
  const dependencies = Array.from(depsMap.keys())
    .sort()
    .filter((r) => validRefs.has(r))
    .map((ref) => ({
      ref,
      dependsOn: Array.from(depsMap.get(ref)).filter((d) => validRefs.has(d) && d !== ref).sort(),
    }))
    .filter((d) => d.dependsOn.length > 0);

  const serialSeed = `${ver}|${scopeLabel}|${Array.from(validRefs).sort().join(',')}`;

  return {
    $schema: `http://cyclonedx.org/schema/bom-${ver}.schema.json`,
    bomFormat: 'CycloneDX',
    specVersion: ver,
    serialNumber: deterministicUuid(serialSeed),
    version: 1,
    metadata: {
      timestamp,
      component: {
        'bom-ref': `scope:${shaHex(scopeLabel).slice(0, 12)}`,
        type: 'application',
        name: scopeLabel,
      },
      tools: {
        components: [
          { type: 'application', name: 'zeno-quantum-clarity-saas', version: '2.1.0' },
          { type: 'application', name: 'cryptoinv-agent', version: '2.1.0' },
        ],
      },
      properties: [
        { name: 'scope.network_id', value: networkId },
        { name: 'cbom.schema_version', value: ver },
      ],
    },
    components,
    services,
    dependencies,
  };
}

/**
 * Validate a CBOM against official CycloneDX 1.7 enums/structure AND full semantic integrity.
 * Strictly separates Schema Validity from Evidence Completeness (Section 15).
 */
export function validateCbomDocument(cbom) {
  const schemaErrors = [];
  const semanticErrors = [];
  const completenessNotes = [];

  if (!cbom || typeof cbom !== 'object') {
    return {
      schema_valid: false,
      schema_errors: ['Document is not a JSON object.'],
      semantic_valid: false,
      semantic_errors: [],
      completeness_pct: 0,
      completeness_notes: ['Empty or non-object CBOM.'],
    };
  }

  const official = loadOfficialSchema17();
  const cpDefs = official?.definitions?.cryptoProperties?.properties || {};
  const validAssetTypes = new Set(cpDefs.assetType?.enum || ['algorithm', 'certificate', 'protocol', 'related-crypto-material']);
  const validPrimitives = new Set(cpDefs.algorithmProperties?.properties?.primitive?.enum || []);
  const validModes = new Set(cpDefs.algorithmProperties?.properties?.mode?.enum || []);
  const validProtoTypes = new Set(cpDefs.protocolProperties?.properties?.type?.enum || []);
  const validRcmTypes = new Set(cpDefs.relatedCryptoMaterialProperties?.properties?.type?.enum || []);

  if (cbom.bomFormat !== 'CycloneDX') schemaErrors.push('bomFormat must equal "CycloneDX".');
  if (!['1.6', '1.7'].includes(String(cbom.specVersion || ''))) {
    schemaErrors.push(`Unsupported specVersion "${cbom.specVersion}" (expected "1.7" or "1.6").`);
  }
  if (cbom.serialNumber && !/^urn:uuid:[0-9a-f-]{36}$/i.test(cbom.serialNumber)) {
    schemaErrors.push(`Invalid serialNumber format "${cbom.serialNumber}".`);
  }

  const comps = Array.isArray(cbom.components) ? cbom.components : [];
  const svcs = Array.isArray(cbom.services) ? cbom.services : [];
  const deps = Array.isArray(cbom.dependencies) ? cbom.dependencies : [];

  const refTypes = new Map();
  const checkUniqueRef = (ref, kind) => {
    if (!ref) return;
    if (refTypes.has(ref)) {
      semanticErrors.push(`Duplicate bom-ref "${ref}".`);
    } else {
      refTypes.set(ref, kind);
    }
  };

  if (cbom.metadata?.component?.['bom-ref']) {
    checkUniqueRef(cbom.metadata.component['bom-ref'], 'meta-component');
  }
  for (const s of svcs) {
    checkUniqueRef(s['bom-ref'], 'service');
  }

  let certCount = 0;
  let certsWithVerifiedHash = 0;
  let certsWithPkAndSig = 0;
  let compsWithOccurrences = 0;

  comps.forEach((c, idx) => {
    const locLabel = `components[${idx}]`;
    if (!c.name) schemaErrors.push(`${locLabel}: missing required "name".`);
    if (!c.type) schemaErrors.push(`${locLabel}: missing required "type".`);
    const ref = c['bom-ref'];
    const cp = c.cryptoProperties;

    if (cp) {
      if (!validAssetTypes.has(cp.assetType)) {
        schemaErrors.push(`${locLabel}.cryptoProperties.assetType: invalid value "${cp.assetType}".`);
      }
      checkUniqueRef(ref, cp.assetType);

      if (cp.assetType === 'algorithm' && cp.algorithmProperties) {
        const prim = cp.algorithmProperties.primitive;
        if (prim && validPrimitives.size && !validPrimitives.has(prim)) {
          schemaErrors.push(`${locLabel}: invalid algorithm primitive "${prim}".`);
        }
        const mode = cp.algorithmProperties.mode;
        if (mode && validModes.size && !validModes.has(mode)) {
          schemaErrors.push(`${locLabel}: invalid algorithm mode "${mode}".`);
        }
        if (/\((?:TLS|SSL)[^)]*\)/i.test(c.name || '')) {
          semanticErrors.push(`${locLabel}: algorithm name "${c.name}" must not embed protocol version.`);
        }
      }

      if (cp.assetType === 'protocol' && cp.protocolProperties) {
        const pt = cp.protocolProperties.type;
        if (pt && validProtoTypes.size && !validProtoTypes.has(pt)) {
          schemaErrors.push(`${locLabel}: invalid protocol type "${pt}".`);
        }
      }

      if (cp.assetType === 'related-crypto-material' && cp.relatedCryptoMaterialProperties) {
        const rt = cp.relatedCryptoMaterialProperties.type;
        if (rt && validRcmTypes.size && !validRcmTypes.has(rt)) {
          schemaErrors.push(`${locLabel}: invalid relatedCryptoMaterial type "${rt}".`);
        }
      }

      if (cp.assetType === 'certificate') {
        certCount += 1;
        const certP = cp.certificateProperties || {};
        for (const df of ['notValidBefore', 'notValidAfter']) {
          if (certP[df] && Number.isNaN(Date.parse(certP[df]))) {
            schemaErrors.push(`${locLabel}.${df}: invalid ISO 8601 date "${certP[df]}".`);
          }
        }
        if (Array.isArray(c.hashes) && c.hashes.length > 0) certsWithVerifiedHash += 1;
        if (certP.signatureAlgorithmRef && certP.subjectPublicKeyRef) certsWithPkAndSig += 1;
      }
    } else {
      checkUniqueRef(ref, c.type || 'component');
    }

    const occs = c.evidence?.occurrences || [];
    if (occs.length > 0) compsWithOccurrences += 1;
    for (const o of occs) {
      if (o.location && String(o.location).includes('/') && /^\d+\.\d+\.\d+\.\d+\/\d+$/.test(String(o.location))) {
        semanticErrors.push(`${locLabel}: occurrence location "${o.location}" is a CIDR instead of address:port.`);
      }
    }
  });

  // Verify reference & dependency integrity
  comps.forEach((c, idx) => {
    const cp = c.cryptoProperties || {};
    if (cp.assetType === 'certificate') {
      const certP = cp.certificateProperties || {};
      if (certP.signatureAlgorithmRef && !refTypes.has(certP.signatureAlgorithmRef)) {
        semanticErrors.push(`components[${idx}].signatureAlgorithmRef "${certP.signatureAlgorithmRef}" does not resolve.`);
      }
      if (certP.subjectPublicKeyRef && !refTypes.has(certP.subjectPublicKeyRef)) {
        semanticErrors.push(`components[${idx}].subjectPublicKeyRef "${certP.subjectPublicKeyRef}" does not resolve.`);
      }
    } else if (cp.assetType === 'related-crypto-material') {
      const algRef = cp.relatedCryptoMaterialProperties?.algorithmRef;
      if (algRef && !refTypes.has(algRef)) {
        semanticErrors.push(`components[${idx}].algorithmRef "${algRef}" does not resolve.`);
      }
    } else if (cp.assetType === 'protocol') {
      for (const cs of cp.protocolProperties?.cipherSuites || []) {
        for (const aRef of cs.algorithms || []) {
          if (!refTypes.has(aRef)) {
            semanticErrors.push(`components[${idx}] cipherSuite "${cs.name}" references missing algorithm "${aRef}".`);
          }
        }
      }
    }
  });

  for (const dep of deps) {
    if (!refTypes.has(dep.ref)) {
      semanticErrors.push(`dependencies ref "${dep.ref}" does not resolve.`);
    }
    for (const target of dep.dependsOn || []) {
      if (!refTypes.has(target)) {
        semanticErrors.push(`dependencies[${dep.ref}] target "${target}" does not resolve.`);
      }
    }
  }

  // Completeness score (strictly separate from Schema Validity!)
  let scoreParts = 0;
  let scoreMax = 5;
  if (comps.length > 0) scoreParts += 1;
  else completenessNotes.push('No cryptographic components present in CBOM.');

  if (svcs.length > 0) scoreParts += 1;
  else completenessNotes.push('No CycloneDX services entries linking endpoints.');

  if (deps.length > 0) scoreParts += 1;
  else completenessNotes.push('No dependency graph edges present.');

  if (comps.length > 0 && compsWithOccurrences === comps.length) scoreParts += 1;
  else if (comps.length > 0) completenessNotes.push(`${comps.length - compsWithOccurrences} component(s) lack endpoint occurrence locations.`);

  if (certCount === 0) {
    scoreParts += 1;
  } else {
    const hashRatio = certsWithVerifiedHash / certCount;
    const refRatio = certsWithPkAndSig / certCount;
    scoreParts += (hashRatio * 0.5) + (refRatio * 0.5);
    if (certsWithVerifiedHash < certCount) {
      completenessNotes.push(`${certCount - certsWithVerifiedHash} certificate(s) lack verified DER SHA-256 hashes.`);
    }
    if (certsWithPkAndSig < certCount) {
      completenessNotes.push(`${certCount - certsWithPkAndSig} certificate(s) lack signatureAlgorithmRef or subjectPublicKeyRef.`);
    }
  }

  const completenessPct = comps.length === 0 ? 0 : Math.round((scoreParts / scoreMax) * 100);

  return {
    schema_valid: schemaErrors.length === 0,
    schema_errors: schemaErrors,
    semantic_valid: semanticErrors.length === 0,
    semantic_errors: semanticErrors,
    completeness_pct: completenessPct,
    completeness_notes: completenessNotes,
  };
}

/**
 * Reconcile document-local bom-refs on an ingested CBOM into canonical global Zeno bom-refs
 * while preserving original document-local ref in properties and keeping all occurrences.
 */
export function reconcileIngestedCbom(cbom) {
  const refMap = new Map();
  const comps = Array.isArray(cbom.components) ? cbom.components : [];

  for (const c of comps) {
    const oldRef = c['bom-ref'] || `local:${shaHex(JSON.stringify(c)).slice(0, 12)}`;
    const cp = c.cryptoProperties || {};
    let canonicalRef = oldRef;

    if (cp.assetType === 'certificate') {
      const sha256Hash = (c.hashes || []).find((h) => String(h.alg || '').toUpperCase() === 'SHA-256')?.content;
      if (sha256Hash) {
        canonicalRef = `cert:sha256:${sha256Hash.toLowerCase().slice(0, 16)}`;
      } else {
        const certP = cp.certificateProperties || {};
        canonicalRef = `cert:prov:${shaHex(`${certP.subjectName || c.name}|${certP.issuerName || ''}|${certP.serialNumber || ''}|${certP.notValidAfter || ''}`).slice(0, 16)}`;
      }
    } else if (cp.assetType === 'algorithm') {
      const ap = cp.algorithmProperties || {};
      canonicalRef = `alg:${slug(c.name)}:${shaHex(`${ap.primitive || ''}|${c.name}|${ap.mode || ''}|${ap.parameterSetIdentifier || ''}`).slice(0, 8)}`;
    } else if (cp.assetType === 'related-crypto-material') {
      const rcm = cp.relatedCryptoMaterialProperties || {};
      const h = (c.hashes || [])[0]?.content;
      canonicalRef = `key:${slug(rcm.type || 'mat')}:${(h || shaHex(`${c.name}|${rcm.size || ''}`)).slice(0, 16)}`;
    } else if (cp.assetType === 'protocol') {
      const pp = cp.protocolProperties || {};
      const firstLoc = c.evidence?.occurrences?.[0]?.location || c.name;
      canonicalRef = `proto:${slug(pp.type || 'tls')}:${slug(pp.version || 'unknown')}:${shaHex(`${firstLoc}|${pp.version || ''}`).slice(0, 10)}`;
    }
    refMap.set(oldRef, canonicalRef);
  }

  const mergedComps = new Map();
  for (const c of comps) {
    const oldRef = c['bom-ref'];
    const newRef = refMap.get(oldRef) || oldRef;
    const cloned = structuredClone(c);
    cloned['bom-ref'] = newRef;

    // Rewrite internal references
    const cp = cloned.cryptoProperties || {};
    if (cp.certificateProperties) {
      if (cp.certificateProperties.signatureAlgorithmRef) {
        cp.certificateProperties.signatureAlgorithmRef = refMap.get(cp.certificateProperties.signatureAlgorithmRef) || cp.certificateProperties.signatureAlgorithmRef;
      }
      if (cp.certificateProperties.subjectPublicKeyRef) {
        cp.certificateProperties.subjectPublicKeyRef = refMap.get(cp.certificateProperties.subjectPublicKeyRef) || cp.certificateProperties.subjectPublicKeyRef;
      }
    }
    if (cp.relatedCryptoMaterialProperties?.algorithmRef) {
      cp.relatedCryptoMaterialProperties.algorithmRef = refMap.get(cp.relatedCryptoMaterialProperties.algorithmRef) || cp.relatedCryptoMaterialProperties.algorithmRef;
    }
    if (cp.protocolProperties?.cipherSuites) {
      cp.protocolProperties.cipherSuites = cp.protocolProperties.cipherSuites.map((cs) => ({
        ...cs,
        algorithms: (cs.algorithms || []).map((r) => refMap.get(r) || r),
      }));
    }

    const props = Array.isArray(cloned.properties) ? [...cloned.properties] : [];
    if (oldRef && oldRef !== newRef) {
      props.push({ name: 'cbom.original_document_ref', value: oldRef });
    }
    cloned.properties = props;

    if (!mergedComps.has(newRef)) {
      mergedComps.set(newRef, cloned);
    } else {
      const existing = mergedComps.get(newRef);
      const occSet = new Set([
        ...(existing.evidence?.occurrences || []).map((o) => o.location),
        ...(cloned.evidence?.occurrences || []).map((o) => o.location),
      ].filter(Boolean));
      existing.evidence = { occurrences: Array.from(occSet).sort().map((location) => ({ location })) };
    }
  }

  const rewrittenDeps = (cbom.dependencies || []).map((d) => ({
    ref: refMap.get(d.ref) || d.ref,
    dependsOn: Array.from(new Set((d.dependsOn || []).map((t) => refMap.get(t) || t))),
  }));

  return {
    reconciledCbom: {
      ...cbom,
      components: Array.from(mergedComps.values()),
      dependencies: rewrittenDeps,
    },
    reconciledRefCount: refMap.size,
    deduplicatedComponentCount: mergedComps.size,
  };
}

/**
 * Diff two CBOM documents for Snapshot / Scan Comparison (Sections 2 & 15).
 */
export function compareCbomDocuments(cbomA, cbomB) {
  const mapA = new Map((cbomA?.components || []).map((c) => [c['bom-ref'], c]));
  const mapB = new Map((cbomB?.components || []).map((c) => [c['bom-ref'], c]));

  const added = [];
  const removed = [];
  const unchanged = [];

  for (const [ref, comp] of mapB.entries()) {
    if (!mapA.has(ref)) {
      added.push({ ref, name: comp.name, assetType: comp.cryptoProperties?.assetType || comp.type });
    } else {
      unchanged.push({ ref, name: comp.name, assetType: comp.cryptoProperties?.assetType || comp.type });
    }
  }
  for (const [ref, comp] of mapA.entries()) {
    if (!mapB.has(ref)) {
      removed.push({ ref, name: comp.name, assetType: comp.cryptoProperties?.assetType || comp.type });
    }
  }

  return {
    added_count: added.length,
    removed_count: removed.length,
    unchanged_count: unchanged.length,
    added,
    removed,
  };
}
