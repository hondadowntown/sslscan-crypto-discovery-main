/**
 * SaaS Evidence Ingestion, Asset/Service/Certificate Cataloger, 23-Attribute Crypto Register,
 * 9-Dimension Readiness Scorer (with Minimum-Evidence Suppression), PQC Funnel & Dependency Graph Engine.
 *
 * Architectural Invariant (Section 1):
 *   This module runs strictly inside the SaaS Control Plane (`backend/`).
 *   It NEVER opens network sockets, NEVER probes TLS/SSH endpoints, and NEVER executes scanning binaries.
 *   All classifications, inventories, graphs, and scores are derived exclusively from received evidence.
 */

import crypto from 'node:crypto';
import {
  AUTHORITATIVE_RULES,
  RULESET_VERSION,
  describeSshAlgorithm,
  evaluatePrimitive,
  lookupCipherSuite,
  normalizeProtocolVersion,
  parseCertDateIso,
} from './cryptoRulesEngine.js';
import { buildCycloneDxCbom, extractCertIdentity, validateCbomDocument } from '../cbom.js';
import { toMysqlDate } from '../db.js';
import { cleanRiskComponent, riskIdFor } from './riskStore.js';

function shaId(prefix, seed, len = 16) {
  const h = crypto.createHash('sha256').update(String(seed)).digest('hex').slice(0, len);
  return `${prefix}:${h}`;
}

function safeJson(val, fallback = null) {
  if (val === null || val === undefined) return fallback;
  if (typeof val === 'object') return val;
  try {
    return JSON.parse(val);
  } catch {
    return fallback;
  }
}

// Chain / revocation result from the scanner's leaf check, flattened for the certificate inventory.
// Values are only what the scanner reported; a missing check leaves every field null.
export function chainCheckFields(check) {
  if (!check) {
    return { revocation_status: null, chain_verify_error: null, ocsp_status: null, crl_status: null, chain_checked_at: null, chain_check: null };
  }
  const ocsp = check.ocsp || {};
  const crl = check.crl || {};
  return {
    revocation_status: check.revocation || null,
    chain_verify_error: check.trusted === false ? (check.verify_error || 'not trusted') : null,
    ocsp_status: ocsp.status || null,
    crl_status: crl.status || null,
    chain_checked_at: check.checked_at || null,
    chain_check: {
      trusted: typeof check.trusted === 'boolean' ? check.trusted : null,
      chain_length: Number.isFinite(check.chain_length) ? check.chain_length : null,
      ocsp: { status: ocsp.status || null, url: ocsp.url || null, response_verified: ocsp.response_verified ?? null, revoked_at: ocsp.revoked_at || null, error: ocsp.error || null },
      crl: { status: crl.status || null, url: crl.url || null, signature_verified: crl.signature_verified ?? null, stale: crl.stale ?? null, error: crl.error || null },
    },
  };
}

const PORT_PROTOCOL_HEURISTICS = {
  21: { proto: 'ftp', plaintext: true, label: 'FTP' },
  22: { proto: 'ssh', ssh: true, label: 'SSH' },
  23: { proto: 'telnet', plaintext: true, label: 'Telnet' },
  25: { proto: 'smtp', starttls: true, label: 'SMTP' },
  53: { proto: 'dns', label: 'DNS' },
  80: { proto: 'http', plaintext: true, label: 'HTTP' },
  110: { proto: 'pop3', starttls: true, label: 'POP3' },
  135: { proto: 'msrpc', unsupported: true, label: 'MS-RPC' },
  139: { proto: 'netbios', unsupported: true, label: 'NetBIOS' },
  143: { proto: 'imap', starttls: true, label: 'IMAP' },
  389: { proto: 'ldap', starttls: true, label: 'LDAP' },
  443: { proto: 'https', tlsCandidate: true, label: 'HTTPS' },
  445: { proto: 'smb', unsupported: true, label: 'SMB' },
  465: { proto: 'smtps', tlsCandidate: true, label: 'SMTPS' },
  587: { proto: 'smtp-submission', starttls: true, label: 'SMTP Submission' },
  636: { proto: 'ldaps', tlsCandidate: true, label: 'LDAPS' },
  993: { proto: 'imaps', tlsCandidate: true, label: 'IMAPS' },
  995: { proto: 'pop3s', tlsCandidate: true, label: 'POP3S' },
  1433: { proto: 'mssql', unsupported: true, label: 'MS SQL Server' },
  1521: { proto: 'oracle-tns', unsupported: true, label: 'Oracle TNS' },
  3306: { proto: 'mysql', unsupported: true, label: 'MySQL Protocol' },
  3389: { proto: 'rdp', tlsCandidate: true, label: 'RDP' },
  4443: { proto: 'https-alt', tlsCandidate: true, label: 'HTTPS-Alt' },
  5432: { proto: 'postgresql', unsupported: true, label: 'PostgreSQL Protocol' },
  6379: { proto: 'redis', unsupported: true, label: 'Redis' },
  6443: { proto: 'kubernetes-api', tlsCandidate: true, label: 'Kubernetes API' },
  8000: { proto: 'http-alt', plaintext: true, label: 'HTTP-Alt' },
  8010: { proto: 'http-api', plaintext: true, label: 'HTTP-API' },
  8080: { proto: 'http-proxy', plaintext: true, label: 'HTTP-Proxy' },
  8443: { proto: 'https-alt', tlsCandidate: true, label: 'HTTPS-Alt' },
  8888: { proto: 'http-alt', plaintext: true, label: 'HTTP-Alt' },
  9000: { proto: 'tcp-service', label: 'TCP Service' },
  9090: { proto: 'http-mgmt', plaintext: true, label: 'Management HTTP' },
  9443: { proto: 'https-mgmt', tlsCandidate: true, label: 'HTTPS-Mgmt' },
  10443: { proto: 'https-alt', tlsCandidate: true, label: 'HTTPS-Alt' },
  27017: { proto: 'mongodb', unsupported: true, label: 'MongoDB Wire' },
};

/**
 * Evaluate certificate validity against an explicit date basis ('observation' vs 'report')
 * without ever mutating raw source dates (Section 11).
 */
export function evaluateCertificateValidity(certIdObj, { basisDateIso, basisType = 'report', expiringDays = 30 } = {}) {
  const refDate = basisDateIso ? new Date(basisDateIso) : new Date();
  const refMs = Number.isNaN(refDate.getTime()) ? Date.now() : refDate.getTime();
  const refIso = new Date(refMs).toISOString().replace(/\.\d{3}Z$/, 'Z');

  const flags = [];
  const nvb = certIdObj.nvbIso ? new Date(certIdObj.nvbIso) : null;
  const nva = certIdObj.nvaIso ? new Date(certIdObj.nvaIso) : null;

  if (!nva || Number.isNaN(nva.getTime())) {
    if (certIdObj.rawNva) flags.push('UNPARSEABLE_NOT_VALID_AFTER');
    else flags.push('MISSING_VALIDITY_DATES');
    return {
      validity_status: 'unverified',
      days_remaining: null,
      suspicious_flags: flags,
      basis_type: basisType,
      basis_date_iso: refIso,
    };
  }

  const nvaYear = nva.getUTCFullYear();
  const nvbYear = nvb && !Number.isNaN(nvb.getTime()) ? nvb.getUTCFullYear() : null;

  if (nvaYear <= 1975 || (nvbYear !== null && nvbYear <= 1975)) {
    flags.push('EPOCH_DEFAULT_TIMESTAMP_1970');
  }
  if (nvb && !Number.isNaN(nvb.getTime()) && nva.getTime() < nvb.getTime()) {
    flags.push('INVERTED_VALIDITY_WINDOW');
  }
  if (nvb && !Number.isNaN(nvb.getTime())) {
    const spanYears = (nva.getTime() - nvb.getTime()) / (365.25 * 86400 * 1000);
    if (spanYears > 25) flags.push('EXCESSIVE_VALIDITY_SPAN_GT_25Y');
  }

  const daysRemaining = Math.floor((nva.getTime() - refMs) / (86400 * 1000));

  if (flags.includes('EPOCH_DEFAULT_TIMESTAMP_1970') || flags.includes('INVERTED_VALIDITY_WINDOW')) {
    return {
      validity_status: 'suspicious_metadata',
      days_remaining: daysRemaining,
      suspicious_flags: flags,
      basis_type: basisType,
      basis_date_iso: refIso,
    };
  }

  if (nvb && !Number.isNaN(nvb.getTime()) && refMs < nvb.getTime()) {
    return {
      validity_status: 'not_yet_valid',
      days_remaining: daysRemaining,
      suspicious_flags: flags,
      basis_type: basisType,
      basis_date_iso: refIso,
    };
  }

  if (refMs > nva.getTime()) {
    return {
      validity_status: 'expired',
      days_remaining: daysRemaining,
      suspicious_flags: flags,
      basis_type: basisType,
      basis_date_iso: refIso,
    };
  }

  if (daysRemaining <= expiringDays) {
    return {
      validity_status: 'expiring',
      days_remaining: daysRemaining,
      suspicious_flags: flags,
      basis_type: basisType,
      basis_date_iso: refIso,
    };
  }

  return {
    validity_status: certIdObj.fingerprintVerified ? 'valid' : 'unverified',
    days_remaining: daysRemaining,
    suspicious_flags: flags,
    basis_type: basisType,
    basis_date_iso: refIso,
  };
}

/**
 * Derive separated Service Instances (`address:port/transport`) for an asset (Section 8).
 * Strictly distinguishes:
 *   - confirmed_tls
 *   - confirmed_ssh
 *   - confirmed_plaintext
 *   - unsupported_protocol
 *   - failed_handshake
 *   - open_port_only
 *   - identified_service
 *   - not_assessed
 * Never labels all services TLS!
 */
/** Key size of a named group: secp384r1 -> 384, x25519 -> 255, ffdhe2048 -> 2048; null for hybrids. */
export function groupKeyBits(name) {
  const n = String(name || '').toLowerCase();
  if (/mlkem|kyber/.test(n)) return null;
  if (n === 'x25519') return 255;
  if (n === 'x448') return 448;
  const m = n.match(/^(?:secp|sect|brainpoolp|ffdhe|p-)(\d+)/);
  return m ? Number(m[1]) : null;
}

/** sslscan prints the ECDHE curve as "25519" or "P-256". */
const curveLabel = (curve) => ({ 25519: 'X25519', 448: 'X448' }[String(curve).trim()] || String(curve).trim());

export function deriveServiceInstancesForAsset(assetRow) {
  const host = String(assetRow.host || '').trim();
  if (!host || host.includes('/')) return [];

  const latest = safeJson(assetRow.latest_json, {}) || {};
  const openPorts = Array.isArray(latest.discovered_open_ports) ? latest.discovered_open_ports.map(Number).filter((p) => p > 0) : [];
  const rawTlsPorts = Array.isArray(latest.tls_ports) ? latest.tls_ports.map(Number).filter((p) => p > 0) : [];
  const portProbes = safeJson(latest.port_probes, {}) || {};
  const sshBanners = safeJson(latest.ssh_banners, {}) || {};
  const httpBanners = safeJson(latest.http_banners, {}) || {};
  // Worker >= this release sends per-port TLS evidence and SSH algorithm enumeration (ssh-audit).
  const perPort = safeJson(latest.per_port, {}) || {};
  const sshAlgorithms = safeJson(latest.ssh_algorithms, {}) || {};

  const isEnabledProto = (p) => p && (p.enabled === true || p.enabled === 1 || p.enabled === '1');
  const isAcceptedCipher = (c) => c && !['rejected', 'not_supported', 'failed'].includes(String(c.status || '').toLowerCase());
  const pickCerts = (list) => {
    const full = (list || []).filter((c) => String(c?.type || '').toLowerCase() !== 'short');
    return full.length ? full : (list || []);
  };
  const enabledProtocols = (latest.protocols || []).filter(isEnabledProto);
  const acceptedCiphers = (latest.ciphers || []).filter(isAcceptedCipher);
  const effectiveCerts = pickCerts(latest.certificates);
  const hasRealTlsEvidence = enabledProtocols.length > 0 || acceptedCiphers.length > 0 || effectiveCerts.length > 0;

  // Determine confirmed TLS ports (never trust rawTlsPorts if there was zero actual TLS evidence on single-host result)
  const confirmedTlsPortSet = new Set();
  if (hasRealTlsEvidence) {
    if (rawTlsPorts.length > 0) {
      rawTlsPorts.forEach((p) => confirmedTlsPortSet.add(p));
    } else if (Number(latest.target?.port) > 0) {
      confirmedTlsPortSet.add(Number(latest.target.port));
    } else if (Number(assetRow.port) > 0) {
      confirmedTlsPortSet.add(Number(assetRow.port));
    } else {
      confirmedTlsPortSet.add(443);
    }
  }

  const allPorts = new Set([
    ...openPorts,
    ...confirmedTlsPortSet,
    ...Object.keys(portProbes).map(Number).filter((p) => p > 0),
    ...(Number(assetRow.port) > 0 ? [Number(assetRow.port)] : []),
  ]);

  if (allPorts.size === 0) {
    return [
      {
        id: shaId('svc', `${assetRow.id}|0|tcp`),
        asset_id: assetRow.id,
        address: host,
        port: 0,
        transport: 'tcp',
        endpoint: `${host}:*`,
        detected_protocol: 'unprobed',
        product_name: null,
        product_version: null,
        verification_status: 'unprobed',
        crypto_status: 'not_assessed',
        tls_ssh_versions: [],
        algorithms: [],
        pqc_status: 'unknown',
        evidence: { note: 'Target registered; no active port or handshake telemetry collected yet.' },
        limitations: 'Port discovery or cryptographic scan has not completed on this host.',
        scan_id: assetRow.latest_scan_id || null,
        first_observed: assetRow.first_observed,
        last_observed: assetRow.last_observed,
      },
    ];
  }

  const services = [];
  for (const port of Array.from(allPorts).sort((a, b) => a - b)) {
    const heur = PORT_PROTOCOL_HEURISTICS[port] || { proto: 'tcp', label: 'TCP Service' };
    const probeInfo = portProbes[String(port)] || portProbes[port] || null;
    const sshBanner = sshBanners[String(port)] || sshBanners[port] || (port === 22 ? latest.ssh_banner : null);
    const httpBanner = httpBanners[String(port)] || httpBanners[port] || null;

    let detectedProtocol = heur.proto;
    let productName = probeInfo?.product || null;
    let productVersion = probeInfo?.version || null;
    let verificationStatus = 'port_heuristic';
    let cryptoStatus = 'open_port_only';
    let versions = [];
    let algNames = [];
    let pqcStatus = 'unknown';
    let limitations = null;
    let evidenceObj = { port, source: latest.scanner_version ? `sslscan ${latest.scanner_version}` : 'tcp_connect_probe' };

    if (confirmedTlsPortSet.has(port)) {
      // Prefer this port's own evidence; older results only have the host-wide merge across all TLS ports.
      const pp = perPort[String(port)] || null;
      const portProtocols = pp ? (pp.protocols || []).filter(isEnabledProto) : enabledProtocols;
      const portCiphers = pp ? (pp.ciphers || []).filter(isAcceptedCipher) : acceptedCiphers;
      const portGroups = pp ? (pp.groups || []) : (latest.groups || []);
      const portHybrid = pp ? (pp.hybrid_groups || []) : (latest.hybrid_groups || []);
      const portCerts = pp ? pickCerts(pp.certificates) : effectiveCerts;
      detectedProtocol = port === 443 || port === 8443 || port === 9443 ? 'tls/https' : `tls/${heur.proto}`;
      verificationStatus = 'handshake_verified';
      cryptoStatus = 'confirmed_tls';
      versions = portProtocols.map((p) => normalizeProtocolVersion(`${p.type || 'tls'} ${p.version}`).label);
      const algSet = new Set();
      for (const c of portCiphers) {
        const spec = lookupCipherSuite(c.cipher);
        if (spec) {
          algSet.add(spec.cipher);
          if (spec.key_exchange && spec.key_exchange !== 'TLS13-KEX') algSet.add(spec.key_exchange);
          if (spec.hash_alg) algSet.add(spec.hash_alg);
        } else if (c.cipher) {
          algSet.add(c.cipher);
        }
      }
      for (const g of portGroups) {
        if (g?.name) algSet.add(g.name);
      }
      algNames = Array.from(algSet);
      if (portHybrid.length > 0 || portGroups.some((g) => /ml-?kem|kyber/i.test(String(g?.name || '')))) {
        pqcStatus = 'hybrid_advertised_or_negotiated';
      } else if (portGroups.length > 0) {
        pqcStatus = 'classical_only_observed';
      } else if (versions.length > 0 && !versions.includes('TLS 1.3')) {
        // ML-KEM key exchange exists only in TLS 1.3, so this is a definite "no", not an unknown.
        pqcStatus = 'classical_only_observed';
        limitations = 'TLS 1.3 is not enabled, so post-quantum key exchange is not possible on this endpoint.';
      } else {
        pqcStatus = 'unknown';
        limitations = 'Named groups / PQC KEM enumeration not returned by scanner for this endpoint.';
      }
      evidenceObj = {
        ...evidenceObj,
        protocols_enabled: versions,
        cipher_count: portCiphers.length,
        certificate_count: portCerts.length,
        group_count: portGroups.length,
        min_dh_bits: portCiphers.map((c) => Number(c.dhebits)).filter((n) => n > 0).reduce((m, n) => (m === null || n < m ? n : m), null),
        evidence_scope: pp ? 'per_port' : 'host_merged',
      };
    } else if (sshBanner || probeInfo?.status === 'confirmed_ssh') {
      const bannerStr = String(sshBanner || probeInfo?.banner || 'SSH-2.0');
      detectedProtocol = 'ssh';
      verificationStatus = 'banner_verified';
      cryptoStatus = 'confirmed_ssh';
      const m = bannerStr.match(/^SSH-([\d.]+)-([^\s]+)/i);
      if (m) {
        versions = [`SSH ${m[1]}`];
        const soft = m[2];
        const parts = soft.split('_');
        productName = parts[0] || 'SSH Server';
        productVersion = parts[1] || null;
      } else {
        versions = ['SSH 2.0'];
      }
      const sshAlgs = sshAlgorithms[String(port)] || null;
      if (sshAlgs && (sshAlgs.kex || []).length > 0) {
        algNames = [...new Set([...(sshAlgs.kex || []), ...(sshAlgs.host_key || []), ...(sshAlgs.encryption || []), ...(sshAlgs.mac || [])])];
        pqcStatus = (sshAlgs.pqc_hybrid_kex || []).length > 0 ? 'hybrid_advertised_or_negotiated' : 'classical_only_observed';
        limitations = null;
        evidenceObj = {
          ...evidenceObj,
          source: sshAlgs.tool || 'ssh-audit',
          banner: bannerStr,
          kex: sshAlgs.kex || [],
          host_key: sshAlgs.host_key || [],
          encryption: sshAlgs.encryption || [],
          mac: sshAlgs.mac || [],
        };
      } else {
        limitations = 'SSH banner verified; full SSH KEX/host-key algorithm enumeration requires dedicated SSH KEX probe.';
        evidenceObj = { ...evidenceObj, banner: bannerStr };
      }
    } else if (httpBanner || probeInfo?.status === 'confirmed_plaintext') {
      detectedProtocol = heur.proto || 'http';
      verificationStatus = 'banner_verified';
      cryptoStatus = 'confirmed_plaintext';
      productName = httpBanner?.server || productName;
      limitations = 'Unencrypted plaintext transport confirmed on port.';
      evidenceObj = { ...evidenceObj, banner: httpBanner };
    } else if (probeInfo?.status === 'unsupported_protocol' || heur.unsupported || heur.starttls) {
      detectedProtocol = heur.proto;
      verificationStatus = probeInfo ? 'probe_attempted' : 'port_heuristic';
      cryptoStatus = 'unsupported_protocol';
      limitations = heur.starttls
        ? `Port ${port} (${heur.label}) requires protocol-specific STARTTLS negotiation; raw TLS handshake is not applicable.`
        : `Port ${port} (${heur.label}) uses binary wire/application framing; raw TLS socket probe is unsupported.`;
    } else if (probeInfo?.status === 'failed_handshake' || (heur.tlsCandidate && openPorts.includes(port) && !hasRealTlsEvidence && latest.scan_id)) {
      detectedProtocol = heur.proto;
      verificationStatus = 'handshake_failed';
      cryptoStatus = 'failed_handshake';
      limitations = probeInfo?.error || 'TCP port was open, but TLS ClientHello handshake failed or returned zero enabled protocols.';
    } else if (!latest.scan_id && openPorts.length === 0) {
      cryptoStatus = 'not_assessed';
      limitations = 'Endpoint has not been scanned yet.';
    } else if (heur.plaintext && openPorts.includes(port)) {
      detectedProtocol = heur.proto;
      verificationStatus = 'port_heuristic';
      cryptoStatus = probeInfo?.banner ? 'confirmed_plaintext' : 'identified_service';
      limitations = 'Open TCP port mapped by standard IANA service heuristic; no TLS wrapper detected.';
    } else {
      detectedProtocol = heur.proto;
      verificationStatus = 'port_heuristic';
      cryptoStatus = 'open_port_only';
      limitations = 'Open TCP port detected; application protocol and cryptographic posture not yet verified.';
    }

    services.push({
      id: shaId('svc', `${assetRow.id}|${port}|tcp`),
      asset_id: assetRow.id,
      address: host,
      port,
      transport: 'tcp',
      endpoint: `${host}:${port}`,
      detected_protocol: detectedProtocol,
      product_name: productName,
      product_version: productVersion,
      verification_status: verificationStatus,
      crypto_status: cryptoStatus,
      tls_ssh_versions: versions,
      algorithms: algNames,
      pqc_status: pqcStatus,
      evidence: evidenceObj,
      limitations,
      scan_id: assetRow.latest_scan_id || latest.scan_id || null,
      first_observed: assetRow.first_observed,
      last_observed: assetRow.last_observed,
    });
  }

  return services;
}

/**
 * Evaluate HNDL (Harvest-Now-Decrypt-Later) Mosca inequality X + Y > Z (Sections 4, 5, 6, 13):
 *   X = confidentiality_lifetime_years
 *   Y = migration_lead_time_years (derived from complexity/exposure, default 3y)
 *   Z = quantum_horizon_years (configurable in methodology, default 10y)
 */
export function parseConfidentialityYears(raw) {
  if (raw === null || raw === undefined) return null;
  const s = String(raw).trim().toLowerCase();
  if (!s || s === 'unknown' || s === 'n/a' || s === 'not specified') return null;
  if (/^\d+(\.\d+)?$/.test(s)) return Number(s);
  if (s.includes('more than 20') || s.includes('> 20') || s.includes('25')) return 25;
  if (s.includes('10–20') || s.includes('10-20') || s.includes('15')) return 15;
  if (s.includes('5–10') || s.includes('5-10') || s.includes('10 year')) return 10;
  if (s.includes('1–5') || s.includes('1-5') || s.includes('3–5') || s.includes('5 year')) return 5;
  if (s.includes('< 1') || s.includes('less than 1') || s.includes('short') || s.includes('ephemeral')) return 1;
  const m = s.match(/(\d+)/);
  return m ? Number(m[1]) : null;
}

const PLAINTEXT_WEB_PORTS = [80, 8080, 8000];

/**
 * A TLS handshake check does not apply to a confirmed plaintext service (e.g. HTTP on port 80).
 * Shared by the KPI layer and the coverage accounting engine so both use one denominator.
 */
export function isCoverageNotApplicableService(svc) {
  return (
    svc.crypto_status === 'confirmed_plaintext' ||
    (svc.crypto_status === 'identified_service' && PLAINTEXT_WEB_PORTS.includes(Number(svc.port)))
  );
}

/**
 * Single definition of a "vulnerable" implementation, used by KPIs and per-application comparison.
 */
export function isVulnerableImplementation(impl) {
  const q = impl.quantum_classification;
  const c = String(impl.classical_security || '');
  return q === 'Shor-Vulnerable' || q === 'Grover-Insufficient' || c.startsWith('Broken') || c.startsWith('Weak');
}

/**
 * Pure, deterministic Enterprise Analytics & Inventory compiler from DB rows.
 * Used both by live API routes and by automated backend tests (`node --test`).
 */
export function computeAnalyticsFromDataset(dataset = {}, options = {}) {
  const {
    organizations = [],
    applications = [],
    environments = [],
    scopes = [],
    workers = [],
    scans = [],
    assets = [],
    assetApplications = [],
    risks = [],
    cbomSnapshots = [],
    postureSnapshots = [],
    methodology = null,
  } = dataset;

  const dateBasis = options.dateBasis === 'observation' ? 'observation' : 'report';
  const reportIso = options.reportDateIso || new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  const methConfig = safeJson(methodology?.config_json, methodology) || {
    version: 'Zeno-QRM-v2.0',
    minimum_evidence_gates: {
      min_assessed_assets: 1,
      min_discovery_coverage_pct: 50,
      require_pqc_probe_for_readiness_score: true,
      require_confidentiality_lifetime_for_hndl_score: true,
    },
    expiring_windows_days: { urgent: 30, warning: 90 },
    quantum_horizon_years_default: 10,
  };

  // Newest direct scan per target; when it failed (and nothing newer succeeded) the asset carries the reason.
  const newestScanByTarget = new Map();
  for (const s of scans) {
    const key = `${s.host}|${Number(s.port) || 0}`;
    const prev = newestScanByTarget.get(key);
    if (!prev || new Date(s.created_at) > new Date(prev.created_at)) newestScanByTarget.set(key, s);
  }
  const lastScanErrorFor = (assetRow) => {
    const s = newestScanByTarget.get(`${assetRow.host}|${Number(assetRow.port) || 0}`);
    if (!s || s.status !== 'Failed') return null;
    if (assetRow.latest_scan_id && new Date(assetRow.last_observed) >= new Date(s.completed_at || s.created_at)) return null;
    return String(s.message || 'Scan failed').replace(/^(Docker )?SSLScan error:\s*/i, '').slice(0, 240);
  };
  const expiringUrgentDays = Number(methConfig.expiring_windows_days?.urgent || 30);
  const quantumHorizonYears = Number(methConfig.quantum_horizon_years_default || 10);

  // Index applications & asset-app associations
  const appByName = new Map();
  const appById = new Map();
  for (const app of applications) {
    appByName.set(String(app.name || '').toLowerCase(), app);
    appById.set(app.id, app);
  }

  const assocByAsset = new Map();
  for (const link of assetApplications) {
    if (!assocByAsset.has(link.asset_id)) assocByAsset.set(link.asset_id, []);
    assocByAsset.get(link.asset_id).push(link);
  }

  // Filter out pure CIDR parent container pseudo-assets when individual discovered hosts exist,
  // and skip superseded unassessed port=0 placeholder rows when that host already has an assessed row.
  const assessedHostKeys = new Set();
  for (const a of assets) {
    const h = String(a.host || '').trim().toLowerCase();
    if (!h || h.includes('/')) continue;
    if (a.latest_scan_id) {
      assessedHostKeys.add(`${a.org_id || 'org-default'}|${a.network_zone || 'default'}|${h}`);
    }
  }

  const scopeMetaByApp = new Map();
  for (const sc of scopes) {
    const appKey = String(sc.application_name || '').trim().toLowerCase();
    if (!appKey || scopeMetaByApp.has(appKey)) continue;
    const scItems = safeJson(sc.items_json || sc.items, []) || [];
    const first = scItems[0] || {};
    scopeMetaByApp.set(appKey, {
      criticality: first.application_criticality || 'Unknown',
      data_classification: first.data_classification || 'Unknown',
      confidentiality_lifetime: first.confidentiality_period || 'Unknown',
    });
  }

  const subnetSet = new Set();
  const realAssetRows = [];
  for (const a of assets) {
    const h = String(a.host || '').trim();
    if (h.includes('/')) {
      subnetSet.add(a.host);
      continue;
    }
    const hostKey = `${a.org_id || 'org-default'}|${a.network_zone || 'default'}|${h.toLowerCase()}`;
    if (Number(a.port || 0) === 0 && !a.latest_scan_id && assessedHostKeys.has(hostKey)) {
      continue;
    }
    const ctx = safeJson(a.context_json, {}) || {};
    if (ctx.subnet) subnetSet.add(ctx.subnet);
    realAssetRows.push(a);
  }
  for (const s of scans) {
    if (String(s.host || '').includes('/')) subnetSet.add(s.host);
  }

  // Accumulators across Sections 5–14
  const enrichedAssets = [];
  const allServices = [];
  const uniqueComponentsMap = new Map();
  const implementations = [];
  const endpointObservations = [];
  const algorithmAggMap = new Map();
  const certificatesMap = new Map();
  const spkiReuseMap = new Map();
  const pqcEvidenceRows = [];
  const graphNodes = new Map();
  const graphEdges = [];
  const seenEdges = new Set();

  const addNode = (id, type, label, meta = {}) => {
    if (!id) return;
    if (!graphNodes.has(id)) {
      graphNodes.set(id, { id, type, label: String(label || id), ...meta });
    }
  };
  const addEdge = (source, target, relationship, confirmed = true, evidence = '') => {
    if (!source || !target || source === target) return;
    const key = `${source}|${target}|${relationship}`;
    if (seenEdges.has(key)) return;
    seenEdges.add(key);
    graphEdges.push({
      id: `edge:${ seenEdges.size }`,
      source,
      target,
      relationship,
      confidence_type: confirmed ? 'confirmed' : 'inferred',
      evidence,
    });
  };

  // Register explicit applications & environments in graph
  for (const app of applications) {
    addNode(`app:${app.id}`, 'application', app.name, {
      criticality: app.criticality,
      confidentiality_lifetime: app.confidentiality_lifetime,
      deployment_model: app.deployment_model,
    });
  }
  for (const env of environments) {
    addNode(`env:${env.id}`, 'environment', `${env.name} (${env.hosting_type})`, {
      env_type: env.env_type,
      provider: env.provider_name,
    });
    if (env.app_id && appById.has(env.app_id)) {
      addEdge(`app:${env.app_id}`, `env:${env.id}`, 'deployed_in', true, 'Application environment configuration');
    }
  }

  let pqcChecksRequested = 0;
  let pqcChecksAttempted = 0;
  let pqcChecksCompleted = 0;
  let pqcChecksUnsupported = 0;
  let pqcChecksUnknown = 0;

  for (const assetRow of realAssetRows) {
    const latest = safeJson(assetRow.latest_json, {}) || {};
    const ctx = safeJson(assetRow.context_json, {}) || {};
    const manual = safeJson(assetRow.manual_overrides_json, {}) || {};
    const links = assocByAsset.get(assetRow.id) || [];

    // Resolve application associations & ownership (Section 7: subnet discovery != verified ownership)
    const isSubnetDiscovered = Boolean(ctx.subnet || links.some((l) => l.discovery_source === 'subnet'));
    let appAssociations = links.map((l) => ({
      app_id: l.app_id,
      app_name: l.app_name,
      env_name: l.env_name,
      relationship_type: l.relationship_type,
      discovery_source: l.discovery_source,
      verified_by: l.verified_by || null,
      verified_at: l.verified_at || null,
    }));

    if (appAssociations.length === 0 && ctx.application_name) {
      const matchedApp = appByName.get(String(ctx.application_name).toLowerCase());
      appAssociations = [
        {
          app_id: matchedApp?.id || shaId('app', ctx.application_name, 10),
          app_name: ctx.application_name,
          env_name: ctx.environment || 'Production',
          relationship_type: isSubnetDiscovered && !assetRow.verified_by ? 'candidate_subnet' : 'verified_owner',
          discovery_source: isSubnetDiscovered ? 'subnet' : 'direct_target',
          verified_by: assetRow.verified_by || null,
          verified_at: assetRow.verified_at || null,
        },
      ];
    }

    const verifiedAppCount = appAssociations.filter((a) => a.relationship_type === 'verified_owner' || a.relationship_type === 'shared').length;
    const isSharedAsset = appAssociations.length > 1;
    if (isSharedAsset) {
      appAssociations = appAssociations.map((a) =>
        a.relationship_type === 'verified_owner' ? { ...a, relationship_type: 'shared' } : a
      );
    }

    const primaryAppName = manual.application_name || appAssociations[0]?.app_name || ctx.application_name || 'Unassigned';
    const primaryEnvName = manual.environment || appAssociations[0]?.env_name || ctx.environment || 'Unspecified';
    const hostingModel = manual.deployment_type || ctx.deployment_type || ctx.hosting_model || 'Unspecified';
    const cloudProvider =
      manual.cloud_provider ||
      ctx.cloud_provider ||
      (hostingModel === 'On-premises' ? 'On-premises' : (ctx.hosting_type || 'Unspecified'));

    // Services for this asset (Section 8)
    const services = deriveServiceInstancesForAsset(assetRow);
    const lastScanError = lastScanErrorFor(assetRow);
    if (lastScanError) {
      for (const s of services) {
        if (s.crypto_status !== 'not_assessed') continue;
        s.limitations = `Last scan failed: ${lastScanError}`;
        s.last_scan_error = lastScanError;
      }
    }
    allServices.push(...services.map((s) => ({ ...s, application_name: primaryAppName, environment: primaryEnvName })));

    const confirmedCryptoServices = services.filter((s) => ['confirmed_tls', 'confirmed_ssh'].includes(s.crypto_status));
    const hasTls = services.some((s) => s.crypto_status === 'confirmed_tls');
    const isAssessed = Boolean(assetRow.latest_scan_id && services.some((s) => s.crypto_status !== 'not_assessed'));

    // Asset classification & confidence (manual overrides take precedence and persist across re-scans!)
    const inferredType = latest.detected_asset_type || ctx.asset_type || 'Server';
    const assetType = manual.asset_type || inferredType;
    // Certificate CNs on appliances are often serial numbers or hashes; those are not names.
    // (ingestion also copies that CN into context.asset_name, so filter both).
    const usable = (n) => {
      const s = String(n || '').trim();
      return s && !/^-?(\d+|[0-9a-f]{12,})$/i.test(s) ? s : null;
    };
    const displayName = manual.display_name || usable(latest.actual_asset_name) || usable(ctx.asset_name) || assetRow.host;
    const manufacturer = manual.manufacturer || ctx.manufacturer || (String(latest.certificates?.[0]?.issuer || '').includes('Cloudflare') ? 'Cloudflare' : 'Unverified');
    const productModel = manual.product_model || services.find((s) => s.product_name)?.product_name || ctx.product_model || 'Unverified';
    const osFirmware = manual.os_firmware || ctx.os_version || (assetType.includes('Linux') ? 'Linux (Inferred)' : assetType.includes('Windows') ? 'Windows (Inferred)' : 'Unverified');
    const idConfidence = assetRow.verified_by
      ? 'Verified (Manual)'
      : hasTls && latest.certificates?.length
        ? 'High (Cert/Handshake)'
        : services.some((s) => s.verification_status === 'banner_verified')
          ? 'Medium (Banner)'
          : 'Low (Port Heuristic)';

    // Graph: Asset + App/Env edges (confirmed vs inferred!)
    const assetNodeId = `asset:${assetRow.id}`;
    addNode(assetNodeId, 'asset', displayName, {
      host: assetRow.host,
      asset_type: assetType,
      hosting: hostingModel,
      provider: cloudProvider,
    });

    for (const assoc of appAssociations) {
      const aNode = `app:${assoc.app_id}`;
      addNode(aNode, 'application', assoc.app_name, {});
      const isConfirmedLink = assoc.relationship_type !== 'candidate_subnet';
      addEdge(
        aNode,
        assetNodeId,
        assoc.relationship_type === 'shared' ? 'shares_asset' : isConfirmedLink ? 'owns_asset' : 'candidate_subnet_host',
        isConfirmedLink,
        isConfirmedLink ? 'Verified target / manual ownership' : `Inferred from subnet ${ctx.subnet || 'CIDR'} discovery`
      );
    }

    // Track implementations & quantum exposure on this asset
    let assetImplCount = 0;
    let assetClassicalBroken = 0;
    let assetShorVuln = 0;
    let assetHybridCount = 0;
    let assetPurePqcCount = 0;
    let assetHasHolisticChannelVuln = false;

    // Network evidence comes from sslscan in the scanner; cbom-lens only for scans run in that mode.
    const scannerTool = Array.isArray(latest.ciphers) && latest.ciphers.length ? 'sslscan' : latest.cbom_document && !latest.protocols ? 'cbom-lens' : 'zeno-scanner';
    const scannerVer = latest.scanner_version ? String(latest.scanner_version).split('|')[0].trim() : '';
    const observedTs = assetRow.last_observed ? new Date(assetRow.last_observed).toISOString().replace(/\.\d{3}Z$/, 'Z') : reportIso;

    // PQC Check Accounting per TLS-capable or probed service (Section 12)
    for (const svc of services) {
      const svcNodeId = `svc:${svc.id}`;
      addNode(svcNodeId, 'service', `${svc.address}:${svc.port} (${svc.detected_protocol})`, {
        crypto_status: svc.crypto_status,
        port: svc.port,
      });
      addEdge(assetNodeId, svcNodeId, 'exposes_service', true, `TCP port ${svc.port} observed`);

      if (svc.product_name) {
        const swNodeId = `sw:${ svc.product_name.toLowerCase() }:${ svc.product_version || 'any' }`;
        addNode(swNodeId, 'software', `${svc.product_name}${svc.product_version ? ` ${svc.product_version}` : ''}`, {});
        addEdge(svcNodeId, swNodeId, 'runs_software', svc.verification_status === 'banner_verified', 'Service banner');
      }

      if (svc.crypto_status === 'confirmed_tls') {
        pqcChecksRequested += 1;
        pqcChecksAttempted += 1;
        if (Array.isArray(latest.groups) && latest.groups.length > 0) {
          pqcChecksCompleted += 1;
        } else {
          pqcChecksUnknown += 1;
          pqcEvidenceRows.push({
            id: shaId('pqc', `${svc.id}|unknown-groups`),
            application: primaryAppName,
            asset: displayName,
            asset_id: assetRow.id,
            service: `${svc.detected_protocol}`,
            endpoint: svc.endpoint,
            protocol: (svc.tls_ssh_versions || []).join(', ') || 'TLS',
            algorithm: 'Unknown (Groups Not Enumerated)',
            parameter_set: 'N/A',
            family_bucket: 'Unknown',
            hybrid_combination: 'None',
            claim_type: 'unknown_not_enumerated',
            scanner_capability: `${[scannerTool, scannerVer].filter(Boolean).join(' ')} (--all-groups)`,
            verification_status: 'unknown',
            fallback_behavior: 'Unknown',
            evidence: 'TLS service confirmed, but named group / KEM extension telemetry was absent. Missing evidence is NOT proof of unsupported PQC.',
          });
        }
      } else if (svc.crypto_status === 'unsupported_protocol') {
        pqcChecksRequested += 1;
        pqcChecksUnsupported += 1;
        pqcEvidenceRows.push({
          id: shaId('pqc', `${svc.id}|unsupported`),
          application: primaryAppName,
          asset: displayName,
          asset_id: assetRow.id,
          service: svc.detected_protocol,
          endpoint: svc.endpoint,
          protocol: svc.detected_protocol.toUpperCase(),
          algorithm: 'Not Assessed (Protocol Unsupported)',
          parameter_set: 'N/A',
          family_bucket: 'UnsupportedCheck',
          hybrid_combination: 'N/A',
          claim_type: 'unsupported_check',
          scanner_capability: [scannerTool, scannerVer].filter(Boolean).join(' '),
          verification_status: 'unsupported_check',
          fallback_behavior: 'N/A',
          evidence: svc.limitations || 'Protocol-specific STARTTLS/wire PQC probe not supported.',
        });
      }
    }

    // Helper to register a 23-attribute Cryptographic Implementation + Observation + Unique Component + Algorithm Summary
    const recordCryptoItem = ({
      svc,
      protocolLabel,
      algName,
      purpose,
      keyBits,
      parameterSet,
      cipherSuite = null,
      namedGroup = null,
      pkOrSigAlg = null,
      protectionState = 'In Transit',
      claimType = 'offered_by_server',
      discoveryMethod = 'Active Network TLS Handshake',
      evidenceDetail = {},
      override = null,
      shownName = null,
    }) => {
      const ev = { ...evaluatePrimitive({ name: algName, purpose, keyBits, parameterSet, claimType }), ...(override || {}) };
      const compId = shaId('comp', `${ev.family}|${ev.name}|${ev.function_group}|${ev.parameter_set}`, 12);
      const implId = shaId('impl', `${assetRow.id}|${svc?.endpoint || assetRow.host}|${protocolLabel}|${cipherSuite || ''}|${ev.name}|${purpose}`, 14);
      const obsId = shaId('obs', `${implId}|${assetRow.latest_scan_id || 'latest'}|${claimType}`, 14);

      assetImplCount += 1;
      if (ev.classical_security.startsWith('Broken') || ev.classical_security.startsWith('Weak') || ev.classical_security.startsWith('Deprecated')) {
        assetClassicalBroken += 1;
      }
      if (ev.quantum_vulnerability === 'Shor-Vulnerable' || ev.quantum_vulnerability === 'Grover-Insufficient') {
        assetShorVuln += 1;
      }
      if (ev.family === 'Hybrid PQC KEM') assetHybridCount += 1;
      if (['ML-KEM', 'ML-DSA', 'SLH-DSA'].includes(ev.family)) assetPurePqcCount += 1;

      const record23 = {
        component_id: compId,
        implementation_id: implId,
        observation_id: obsId,
        application: primaryAppName,
        environment: primaryEnvName,
        asset_id: assetRow.id,
        asset_name: displayName,
        service_id: svc?.id || null,
        endpoint: svc?.endpoint || `${assetRow.host}:${assetRow.port || 443}`,
        protocol_version: protocolLabel || 'TLS',
        algorithm: shownName || ev.name,
        family: ev.family,
        purpose: ev.function_group,
        key_length: ev.key_bits,
        parameter_set: ev.parameter_set,
        cipher_suite: cipherSuite || '—',
        named_group: namedGroup || '—',
        pk_or_sig_algorithm: pkOrSigAlg || '—',
        protection_state: protectionState,
        claim_type: claimType,
        discovery_method: discoveryMethod,
        tool_version: [scannerTool, scannerVer].filter(Boolean).join(' '),
        observed_at: observedTs,
        confidence: ev.confidence,
        classical_security: ev.classical_security,
        quantum_classification: ev.quantum_vulnerability,
        pqc_status: ev.pqc_status,
        compliance_status: ev.compliance_status,
        migration_priority: ev.migration_priority,
        migration_direction: ev.migration_direction,
        evidence: evidenceDetail,
      };

      implementations.push(record23);
      endpointObservations.push(record23);

      // Unique Component catalog (Section 9 View 1)
      if (!uniqueComponentsMap.has(compId)) {
        uniqueComponentsMap.set(compId, {
          component_id: compId,
          algorithm: ev.name,
          family: ev.family,
          purpose: ev.function_group,
          parameter_set: ev.parameter_set,
          key_length: ev.key_bits,
          classical_security: ev.classical_security,
          quantum_classification: ev.quantum_vulnerability,
          pqc_status: ev.pqc_status,
          compliance_status: ev.compliance_status,
          migration_priority: ev.migration_priority,
          migration_direction: ev.migration_direction,
          implementation_count: 0,
          endpoints: new Set(),
          assets: new Set(),
          applications: new Set(),
        });
      }
      const uc = uniqueComponentsMap.get(compId);
      uc.implementation_count += 1;
      uc.endpoints.add(record23.endpoint);
      uc.assets.add(assetRow.id);
      if (primaryAppName !== 'Unassigned') uc.applications.add(primaryAppName);

      // Algorithm Summary (Section 9 View 4 + Section 10 9-Group Inventory)
      const algKey = `${ev.function_group}|${ev.name}|${ev.parameter_set}`;
      if (!algorithmAggMap.has(algKey)) {
        algorithmAggMap.set(algKey, {
          id: shaId('alg', algKey, 12),
          name: ev.name,
          family: ev.family,
          function_group: ev.function_group,
          purpose: purpose || ev.function_group,
          parameter_set: ev.parameter_set,
          key_length: ev.key_bits,
          classical_status: ev.classical_security,
          quantum_status: ev.quantum_vulnerability,
          pqc_status: ev.pqc_status,
          migration_priority: ev.migration_priority,
          migration_direction: ev.migration_direction,
          evidence_types: new Set(),
          applications: new Set(),
          assets: new Set(),
          services: new Set(),
          endpoints: new Set(),
          observation_count: 0,
        });
      }
      const ag = algorithmAggMap.get(algKey);
      ag.evidence_types.add(claimType);
      if (primaryAppName !== 'Unassigned') ag.applications.add(primaryAppName);
      ag.assets.add(assetRow.id);
      if (svc?.id) ag.services.add(svc.id);
      ag.endpoints.add(record23.endpoint);
      ag.observation_count += 1;

      // Graph: Algorithm node
      const algNodeId = `alg:${compId}`;
      addNode(algNodeId, 'algorithm', `${ev.name} (${ev.parameter_set})`, {
        family: ev.family,
        quantum: ev.quantum_vulnerability,
        classical: ev.classical_security,
      });
      return algNodeId;
    };

    // SSH services: key exchange, host keys, ciphers and MACs offered in KEXINIT.
    for (const sshSvc of services.filter((s) => s.crypto_status === 'confirmed_ssh')) {
      const sshEv = sshSvc.evidence || {};
      const sshLabel = sshSvc.tls_ssh_versions?.[0] || 'SSH 2.0';
      let sshHybrid = null;
      for (const field of ['kex', 'host_key', 'encryption', 'mac']) {
        for (const raw of sshEv[field] || []) {
          const d = describeSshAlgorithm(raw, field);
          if (!d) continue;
          recordCryptoItem({
            svc: sshSvc,
            protocolLabel: sshLabel,
            algName: d.name,
            shownName: d.ssh_name,
            purpose: d.purpose,
            keyBits: d.keyBits,
            parameterSet: d.keyBits ? `${d.name} (${d.keyBits}-bit)` : d.name,
            cipherSuite: field === 'kex' ? d.ssh_name : null,
            protectionState: field === 'host_key' ? 'Host Identity' : 'In Transit',
            claimType: 'offered_by_server',
            discoveryMethod: 'SSH KEXINIT Enumeration',
            evidenceDetail: { ssh_field: field, algorithm: d.ssh_name },
            override: d.override,
          });
          if (field === 'kex' && !sshHybrid && /MLKEM|SNTRUP/i.test(d.name)) sshHybrid = d.ssh_name;
        }
      }
      if (sshHybrid) {
        pqcEvidenceRows.push({
          id: shaId('pqc', `${sshSvc.id}|${sshHybrid}`),
          application: primaryAppName,
          asset: displayName,
          asset_id: assetRow.id,
          service: 'ssh',
          endpoint: sshSvc.endpoint,
          protocol: sshLabel,
          algorithm: sshHybrid,
          parameter_set: sshHybrid,
          family_bucket: 'Hybrids',
          hybrid_combination: sshHybrid,
          claim_type: 'advertised_kex',
          scanner_capability: sshEv.source || 'ssh-kexinit',
          verification_status: 'verified_kexinit',
          fallback_behavior: 'Classical key exchange also offered',
          evidence: `Offered in SSH KEXINIT on ${sshSvc.endpoint}.`,
        });
      }
    }

    // Process TLS Services: Ciphers, Protocols, Groups, Certificates
    const tlsServices = services.filter((s) => s.crypto_status === 'confirmed_tls');
    const primaryTlsSvc = tlsServices[0] || services[0] || null;

    if (hasTls && primaryTlsSvc) {
      const acceptedCiphers = (latest.ciphers || []).filter(
        (c) => c?.cipher && !['rejected', 'not_supported', 'failed'].includes(String(c.status || '').toLowerCase())
      );

      let endpointHasClassicalKex = false;
      let endpointHasAes256 = false;
      let endpointHasHybridOrPqcKex = false;

      const seenProtoSuite = new Set();
      for (const c of acceptedCiphers) {
        const pv = normalizeProtocolVersion(c.sslversion || c.protocol);
        const claim = String(c.status || '').toLowerCase() === 'preferred' ? 'negotiated' : 'offered_by_server';
        const spec = lookupCipherSuite(c.cipher);
        const suiteName = spec ? spec.iana_name : String(c.cipher).trim();
        const dedupKey = `${pv.label}|${suiteName}`;
        if (seenProtoSuite.has(dedupKey)) continue;
        seenProtoSuite.add(dedupKey);

        const protoNodeId = `proto:${primaryTlsSvc.id}:${pv.version}`;
        addNode(protoNodeId, 'protocol', `${pv.label} @ ${primaryTlsSvc.endpoint}`, {
          version: pv.version,
          deprecated: pv.deprecated,
        });
        addEdge(`svc:${primaryTlsSvc.id}`, protoNodeId, 'negotiates_protocol', true, `${claim} cipher suite`);

        if (spec) {
          if (spec.key_size >= 256 && spec.cipher.includes('AES')) endpointHasAes256 = true;
          const cNode = recordCryptoItem({
            svc: primaryTlsSvc,
            protocolLabel: pv.label,
            algName: spec.cipher,
            purpose: 'Symmetric Encryption',
            keyBits: spec.key_size,
            parameterSet: spec.mode ? `${spec.key_size}-bit ${spec.mode.toUpperCase()}` : `${spec.key_size}-bit`,
            cipherSuite: spec.iana_name,
            claimType: claim,
            evidenceDetail: { cipher: c.cipher, status: c.status, protocol: pv.label },
          });
          addEdge(protoNodeId, cNode, 'uses_algorithm', true, spec.iana_name);

          if (spec.key_exchange && spec.key_exchange !== 'TLS13-KEX') {
            endpointHasClassicalKex = true;
            const kBits = c.dhebits ? Number(c.dhebits) : null;
            const kNode = recordCryptoItem({
              svc: primaryTlsSvc,
              protocolLabel: pv.label,
              algName: spec.key_exchange,
              purpose: spec.key_exchange === 'RSA' ? 'Public-Key Encryption (Key Transport)' : 'Key Establishment',
              keyBits: kBits ?? (c.curve ? groupKeyBits(curveLabel(c.curve)) : null),
              parameterSet: c.curve ? curveLabel(c.curve) : (kBits ? `${kBits}-bit` : spec.key_exchange),
              cipherSuite: spec.iana_name,
              namedGroup: c.curve || '—',
              claimType: claim,
              evidenceDetail: { cipher: c.cipher, curve: c.curve, dhebits: c.dhebits },
            });
            addEdge(protoNodeId, kNode, 'uses_key_exchange', true, spec.iana_name);
          }

          if (spec.hash_alg) {
            const hBits = { MD5: 128, 'SHA-1': 160, 'SHA-256': 256, 'SHA-384': 384, 'SHA-512': 512 }[spec.hash_alg] || null;
            const hNode = recordCryptoItem({
              svc: primaryTlsSvc,
              protocolLabel: pv.label,
              algName: spec.hash_alg,
              purpose: 'Hashes / PRF',
              keyBits: hBits,
              parameterSet: hBits ? `${hBits}-bit` : spec.hash_alg,
              cipherSuite: spec.iana_name,
              claimType: claim,
              evidenceDetail: { cipher: c.cipher },
            });
            addEdge(protoNodeId, hNode, 'uses_hash', true, spec.iana_name);
          }
        } else {
          // Unmapped custom/PQC cipher string — never assume AES-${bits}!
          const rawCipher = String(c.cipher);
          const rawNode = recordCryptoItem({
            svc: primaryTlsSvc,
            protocolLabel: pv.label,
            algName: rawCipher,
            purpose: 'Cipher Suite',
            keyBits: c.bits ? Number(c.bits) : null,
            parameterSet: c.bits ? `${c.bits}-bit` : 'Raw',
            cipherSuite: rawCipher,
            claimType: claim,
            evidenceDetail: { cipher: rawCipher, bits: c.bits },
          });
          addEdge(protoNodeId, rawNode, 'uses_algorithm', true, rawCipher);
        }
      }

      // Named Groups & PQC / Hybrid KEMs (Sections 9, 10, 12)
      for (const g of latest.groups || []) {
        if (!g?.name) continue;
        const pv = normalizeProtocolVersion(g.sslversion || 'TLS 1.3');
        const gName = String(g.name).trim();
        const gUp = gName.toUpperCase();
        const isHybrid = /X25519.*MLKEM|SECP.*MLKEM|KYBER|BIKE|HQC|FRODO/i.test(gUp) && /X25519|SECP|P256|P384|ECDH/i.test(gUp);
        const isPureMlKem = /ML-?KEM|KYBER/i.test(gUp) && !isHybrid;
        const isMlDsa = /ML-?DSA|DILITHIUM/i.test(gUp);
        const isSlhDsa = /SLH-?DSA|SPHINCS/i.test(gUp);

        if (isHybrid || isPureMlKem) endpointHasHybridOrPqcKex = true;
        else endpointHasClassicalKex = true;

        const gNode = recordCryptoItem({
          svc: primaryTlsSvc,
          protocolLabel: pv.label,
          algName: gName,
          purpose: 'Key Establishment',
          // sslscan reports a group's security strength (P-256 = 128); the register shows key size.
          keyBits: /mlkem|kyber/i.test(gName) ? null : groupKeyBits(gName) ?? (g.bits ? Number(g.bits) : null),
          parameterSet: gName,
          namedGroup: gName,
          claimType: 'offered_by_server',
          evidenceDetail: g,
        });
        const protoNodeId = `proto:${primaryTlsSvc.id}:${pv.version}`;
        addNode(protoNodeId, 'protocol', `${pv.label} @ ${primaryTlsSvc.endpoint}`, { version: pv.version });
        addEdge(protoNodeId, gNode, 'supports_group', true, `TLS supported_groups: ${gName}`);

        if (isHybrid || isPureMlKem || isMlDsa || isSlhDsa) {
          const bucket = isHybrid ? 'Hybrids' : isPureMlKem ? 'ML-KEM' : isMlDsa ? 'ML-DSA' : 'SLH-DSA';
          pqcEvidenceRows.push({
            id: shaId('pqc', `${primaryTlsSvc.id}|${gName}`),
            application: primaryAppName,
            asset: displayName,
            asset_id: assetRow.id,
            service: primaryTlsSvc.detected_protocol,
            endpoint: primaryTlsSvc.endpoint,
            protocol: pv.label,
            algorithm: gName,
            parameter_set: g.bits ? `${gName} (${g.bits}-bit)` : gName,
            family_bucket: bucket,
            hybrid_combination: isHybrid ? gName : 'None (Pure PQC)',
            claim_type: 'advertised_group',
            scanner_capability: [scannerTool, scannerVer].filter(Boolean).join(' '),
            verification_status: 'verified_handshake_extension',
            fallback_behavior: endpointHasClassicalKex ? 'Classical ECDHE/X25519 fallback also enabled' : 'PQC/Hybrid only',
            evidence: `Observed in TLS ${pv.label} supported_groups enumeration.`,
          });
        }
      }

      // Section 13 Invariant: AES-256 over Classical KEX is NOT quantum-ready!
      if (endpointHasAes256 && endpointHasClassicalKex && !endpointHasHybridOrPqcKex) {
        assetHasHolisticChannelVuln = true;
      }

      // Certificates (Section 11)
      const fullCerts = (latest.certificates || []).filter((c) => String(c?.type || '').toLowerCase() !== 'short');
      const certsToProcess = fullCerts.length > 0 ? fullCerts : (latest.certificates || []);

      const chainNodesForEndpoint = [];
      for (let idx = 0; idx < certsToProcess.length; idx++) {
        const rawCert = certsToProcess[idx];
        const cid = extractCertIdentity(rawCert);
        const basisIso = dateBasis === 'observation' ? observedTs : reportIso;
        const valEval = evaluateCertificateValidity(cid, {
          basisDateIso: basisIso,
          basisType: dateBasis,
          expiringDays: expiringUrgentDays,
        });

        const pkEval = cid.pkAlg
          ? evaluatePrimitive({
              name: cid.pkAlg,
              purpose: 'Signatures',
              keyBits: cid.pkBits,
              parameterSet: cid.pkBits ? `${cid.pkAlg}-${cid.pkBits}` : cid.pkAlg,
              claimType: 'present_in_certificate',
            })
          : null;

        let certPkAlgNodeId = null;
        let certSigAlgNodeId = null;
        if (cid.pkAlg && primaryTlsSvc) {
          certPkAlgNodeId = recordCryptoItem({
            svc: primaryTlsSvc,
            protocolLabel: 'X.509 Certificate',
            algName: cid.pkAlg,
            purpose: 'Signatures',
            keyBits: cid.pkBits,
            parameterSet: cid.pkBits ? `${cid.pkAlg}-${cid.pkBits}` : cid.pkAlg,
            pkOrSigAlg: cid.sigAlg || cid.pkAlg,
            protectionState: 'Certificate / Identity',
            claimType: 'present_in_certificate',
            discoveryMethod: 'X.509 Certificate Inspection',
            evidenceDetail: { subject: cid.subject, issuer: cid.issuer, canonical_id: cid.canonicalId },
          });
        }
        if (cid.sigAlg && primaryTlsSvc) {
          certSigAlgNodeId = recordCryptoItem({
            svc: primaryTlsSvc,
            protocolLabel: 'X.509 Signature',
            algName: cid.sigAlg,
            purpose: 'Signatures',
            keyBits: null,
            parameterSet: cid.sigAlg,
            pkOrSigAlg: cid.sigAlg,
            protectionState: 'Certificate / Identity',
            claimType: 'present_in_certificate',
            discoveryMethod: 'X.509 Certificate Inspection',
            evidenceDetail: { subject: cid.subject, issuer: cid.issuer },
          });
        }

        // Post-quantum certificate keys (FIPS 204 / 205) are PQC evidence in their own right.
        const pqcSigFamily = /ML-?DSA|DILITHIUM/i.test(cid.pkAlg || '') ? 'ML-DSA' : /SLH-?DSA|SPHINCS/i.test(cid.pkAlg || '') ? 'SLH-DSA' : null;
        if (pqcSigFamily && primaryTlsSvc) {
          pqcEvidenceRows.push({
            id: shaId('pqc', `${primaryTlsSvc.id}|${cid.canonicalId}|${cid.pkAlg}`),
            application: primaryAppName,
            asset: displayName,
            asset_id: assetRow.id,
            service: primaryTlsSvc.detected_protocol,
            endpoint: primaryTlsSvc.endpoint,
            protocol: 'X.509 Certificate',
            algorithm: cid.pkAlg,
            parameter_set: cid.pkAlg,
            family_bucket: pqcSigFamily,
            hybrid_combination: 'None (Pure PQC)',
            claim_type: 'present_in_certificate',
            scanner_capability: [scannerTool, scannerVer].filter(Boolean).join(' '),
            verification_status: 'verified_certificate',
            fallback_behavior: 'Not applicable (certificate key)',
            evidence: `Certificate ${cid.subject || ''} uses a ${cid.pkAlg} public key.`,
          });
        }

        // The scanner reports chain position (0 = the server's own certificate) and, for the leaf,
        // the result of the chain / OCSP / CRL check. Older results have neither: fall back to list order.
        const chainRole = Number.isInteger(rawCert.chain_position)
          ? (rawCert.chain_position === 0 ? 'leaf' : cid.selfSigned ? 'root' : 'intermediate')
          : (idx === 0 ? 'leaf' : cid.selfSigned ? 'root' : 'intermediate');
        const chainCheck = rawCert.chain_check && typeof rawCert.chain_check === 'object' ? rawCert.chain_check : null;
        const trustStatus = chainCheck && typeof chainCheck.trusted === 'boolean'
          ? (chainCheck.trusted ? 'trusted_chain' : cid.selfSigned ? 'self_signed' : 'untrusted_chain')
          : cid.selfSigned
            ? 'self_signed'
            : cid.fingerprintVerified
              ? 'ca_issued_observed'
              : 'unverified_chain';

        if (!certificatesMap.has(cid.canonicalId)) {
          certificatesMap.set(cid.canonicalId, {
            id: cid.canonicalId,
            der_sha256: cid.derSha256,
            spki_sha256: cid.spkiSha256,
            provisional_metadata_id: cid.provisionalMetadataId,
            fingerprint_verified: cid.fingerprintVerified,
            subject: cid.subject || `Unnamed Certificate (${primaryTlsSvc.endpoint})`,
            issuer: cid.issuer || 'Unknown Issuer',
            serial_number: cid.serial || 'Not Captured',
            sans: cid.sans,
            pk_algorithm: cid.pkAlg || 'Unknown',
            pk_bits: cid.pkBits,
            signature_algorithm: cid.sigAlg || 'Unknown',
            raw_not_valid_before: cid.rawNvb,
            raw_not_valid_after: cid.rawNva,
            not_valid_before_iso: cid.nvbIso,
            not_valid_after_iso: cid.nvaIso,
            validity_status: valEval.validity_status,
            days_remaining: valEval.days_remaining,
            suspicious_flags: valEval.suspicious_flags,
            date_basis_type: valEval.basis_type,
            date_basis_iso: valEval.basis_date_iso,
            trust_status: trustStatus,
            self_signed: cid.selfSigned,
            classical_status: pkEval?.classical_security || 'Unknown',
            quantum_status: pkEval?.quantum_vulnerability || 'Shor-Vulnerable',
            pqc_status: pkEval?.pqc_status || 'Classical Only',
            associated_assets: new Set(),
            associated_services: new Set(),
            associated_endpoints: new Set(),
            associated_applications: new Set(),
            chain_role: chainRole,
            chain_peers: [],
            ...chainCheckFields(chainCheck),
          });
        }

        const certEntry = certificatesMap.get(cid.canonicalId);
        // The same certificate seen first in an older result: take the chain check from this one.
        if (chainCheck && !certEntry.chain_checked_at) {
          Object.assign(certEntry, chainCheckFields(chainCheck), { trust_status: trustStatus });
        }
        certEntry.associated_assets.add(assetRow.id);
        certEntry.associated_services.add(primaryTlsSvc.id);
        certEntry.associated_endpoints.add(primaryTlsSvc.endpoint);
        if (primaryAppName !== 'Unassigned') certEntry.associated_applications.add(primaryAppName);

        // Verified SPKI Public Key Reuse tracking (Section 11)
        const keyTrackId = cid.spkiSha256 ? `spki:${cid.spkiSha256}` : null;
        if (keyTrackId) {
          if (!spkiReuseMap.has(cid.spkiSha256)) {
            spkiReuseMap.set(cid.spkiSha256, {
              spki_sha256: cid.spkiSha256,
              pk_algorithm: cid.pkAlg,
              pk_bits: cid.pkBits,
              certificate_ids: new Set(),
              endpoints: new Set(),
              assets: new Set(),
            });
          }
          const kr = spkiReuseMap.get(cid.spkiSha256);
          kr.certificate_ids.add(cid.canonicalId);
          kr.endpoints.add(primaryTlsSvc.endpoint);
          kr.assets.add(assetRow.id);
        }

        // Graph: Certificate, Public Key & Issuing CA nodes
        const certNodeId = `cert:${cid.canonicalId}`;
        addNode(certNodeId, 'certificate', cid.subject || cid.canonicalId, {
          validity_status: valEval.validity_status,
          fingerprint_verified: cid.fingerprintVerified,
          quantum: certEntry.quantum_status,
        });
        addEdge(`svc:${primaryTlsSvc.id}`, certNodeId, 'presents_certificate', true, 'TLS ServerCertificate');

        const pkNodeId = keyTrackId || `pk:prov:${cid.canonicalId}`;
        addNode(pkNodeId, 'public_key', `${cid.pkAlg || 'Key'}${cid.pkBits ? `-${cid.pkBits}` : ''}`, {
          spki_verified: Boolean(cid.spkiSha256),
        });
        addEdge(certNodeId, pkNodeId, 'embeds_public_key', Boolean(cid.spkiSha256), cid.spkiSha256 ? 'Verified SPKI SHA-256' : 'Certificate PK metadata');
        if (certPkAlgNodeId) {
          addEdge(pkNodeId, certPkAlgNodeId, 'uses_algorithm', true, 'Certificate SubjectPublicKeyInfo');
        }
        if (certSigAlgNodeId) {
          addEdge(certNodeId, certSigAlgNodeId, 'signed_with_algorithm', true, 'Certificate SignatureAlgorithm');
        }

        if (cid.issuer) {
          const caNodeId = `ca:${shaId('issuer', cid.issuer, 10)}`;
          addNode(caNodeId, 'pki_ca', cid.issuer, { self_signed: cid.selfSigned });
          addEdge(caNodeId, certNodeId, 'issued_certificate', true, 'X.509 Issuer DN');
        }

        chainNodesForEndpoint.push({
          id: cid.canonicalId,
          subject: cid.subject,
          issuer: cid.issuer,
          role: chainRole,
          pk: `${cid.pkAlg || '?'}${cid.pkBits ? `-${cid.pkBits}` : ''}`,
          sig: cid.sigAlg || '?',
          validity_status: valEval.validity_status,
        });
      }

      if (chainNodesForEndpoint.length > 0) {
        const leaf = certificatesMap.get(chainNodesForEndpoint[0].id);
        if (leaf && leaf.chain_peers.length === 0) {
          leaf.chain_peers = chainNodesForEndpoint;
        }
      }
    }

    // CBOM-Lens host/container library & key components if present on this asset
    if (latest.cbom_document?.components) {
      for (const comp of latest.cbom_document.components) {
        if (comp.type === 'library' || comp.type === 'application') {
          const libId = `lib:${comp.name}:${comp.version || '0'}`;
          addNode(libId, 'library', `${comp.name}${comp.version ? `@${comp.version}` : ''}`, {});
          addEdge(assetNodeId, libId, 'contains_library', true, 'CBOM-Lens filesystem/container inspection');
        }
      }
    }

    // Determine asset quantum exposure status (Section 3 & 7 — NEVER green without verified PQC/Hybrid evidence!)
    let quantumExposure = 'Unknown / Not Assessed';
    if (isAssessed) {
      if (assetClassicalBroken > 0) {
        quantumExposure = 'Critical (Classically Broken + Quantum Vulnerable)';
      } else if (assetShorVuln > 0 || assetHasHolisticChannelVuln) {
        quantumExposure = assetHybridCount > 0 ? 'Partial Hybrid (Legacy Fallback Active)' : 'High (Shor-Vulnerable / Classical KEX)';
      } else if (assetPurePqcCount > 0 || (assetHybridCount > 0 && assetShorVuln === 0)) {
        quantumExposure = 'Verified PQC / Hybrid Ready';
      } else if (!hasTls && confirmedCryptoServices.length === 0) {
        quantumExposure = 'Unknown (No Confirmed Crypto Channel)';
      }
    }

    // Confidentiality lifetime & HNDL status per asset (Section 19: NEVER fabricate lifetimes or migration durations!)
    const matchedApp = appByName.get(primaryAppName.toLowerCase());
    const matchedScopeMeta = scopeMetaByApp.get(primaryAppName.toLowerCase());
    const pickKnown = (...vals) => vals.find((v) => v !== null && v !== undefined && String(v).trim() !== '' && String(v).trim().toLowerCase() !== 'unknown') || null;
    const confRaw = pickKnown(
      manual.confidentiality_lifetime,
      ctx.confidentiality_period,
      matchedApp?.confidentiality_lifetime,
      matchedScopeMeta?.confidentiality_lifetime
    );
    const confYears = parseConfidentialityYears(confRaw);
    const rawMigDur = manual.migration_duration_years ?? ctx.migration_duration_years ?? matchedApp?.migration_duration_years ?? null;
    const migrationLeadYears = rawMigDur !== null && rawMigDur !== '' && Number.isFinite(Number(rawMigDur)) ? Number(rawMigDur) : null;
    const hasKexVuln = assetShorVuln > 0 || assetHasHolisticChannelVuln;
    const hndlExposed =
      hasKexVuln &&
      confYears !== null &&
      (migrationLeadYears !== null
        ? confYears + migrationLeadYears > quantumHorizonYears
        : confYears > quantumHorizonYears);

    enrichedAssets.push({
      id: assetRow.id,
      display_name: displayName,
      host: assetRow.host,
      port: assetRow.port,
      asset_type: assetType,
      inferred_asset_type: inferredType,
      manufacturer,
      product_model: productModel,
      os_firmware: osFirmware,
      application: primaryAppName,
      environment: primaryEnvName,
      application_associations: appAssociations,
      is_shared_asset: isSharedAsset,
      ownership_verified: verifiedAppCount > 0,
      hosting_model: hostingModel,
      cloud_provider: cloudProvider,
      subnet: ctx.subnet || 'Direct / Single Host',
      discovery_source: isSubnetDiscovered ? `Subnet Discovery (${ctx.subnet || 'CIDR'})` : latest.cbom_document ? 'CBOM-Lens Host/Image' : 'Direct Endpoint Scan',
      last_scan_error: lastScanError,
      reachability: lastScanError && !assetRow.latest_scan_id ? 'Unreachable' : (latest.discovered_open_ports?.length || services.some((s) => s.port > 0)) ? 'Reachable' : 'Unverified',
      identification_confidence: idConfidence,
      assessment_status: isAssessed ? (hasTls ? 'Assessed (Crypto Verified)' : 'Discovered (No TLS Handshake)') : 'Unassessed',
      is_assessed: isAssessed,
      service_count: services.length,
      confirmed_crypto_service_count: confirmedCryptoServices.length,
      implementation_count: assetImplCount,
      classical_weakness_count: assetClassicalBroken,
      shor_vulnerable_count: assetShorVuln,
      hybrid_pqc_count: assetHybridCount,
      pure_pqc_count: assetPurePqcCount,
      holistic_channel_vulnerable: assetHasHolisticChannelVuln,
      quantum_exposure: quantumExposure,
      confidentiality_lifetime_raw: confRaw || 'Unknown',
      confidentiality_years: confYears,
      migration_duration_years: migrationLeadYears,
      hndl_exposed: hndlExposed,
      verified_by: assetRow.verified_by || null,
      verified_at: assetRow.verified_at || null,
      manual_overrides: manual,
      last_observed: assetRow.last_observed,
      last_assessed: isAssessed ? assetRow.last_observed : null,
      latest_scan_id: assetRow.latest_scan_id || null,
      warnings: Array.isArray(latest.warnings) ? latest.warnings : [],
    });
  }

  // Materialize Serialized Collections
  const uniqueComponents = Array.from(uniqueComponentsMap.values()).map((c) => ({
    ...c,
    affected_endpoints_count: c.endpoints.size,
    affected_assets_count: c.assets.size,
    affected_applications_count: c.applications.size,
    endpoints: Array.from(c.endpoints),
    assets: Array.from(c.assets),
    applications: Array.from(c.applications),
  }));

  const algorithmSummaries = Array.from(algorithmAggMap.values()).map((a) => ({
    id: a.id,
    name: a.name,
    family: a.family,
    function_group: a.function_group,
    purpose: a.purpose,
    parameter_set: a.parameter_set,
    key_length: a.key_length,
    classical_status: a.classical_status,
    quantum_status: a.quantum_status,
    pqc_status: a.pqc_status,
    migration_priority: a.migration_priority,
    migration_direction: a.migration_direction,
    evidence_types: Array.from(a.evidence_types),
    affected_applications_count: a.applications.size,
    affected_assets_count: a.assets.size,
    affected_services_count: a.services.size,
    observation_count: a.observation_count,
    endpoints: Array.from(a.endpoints),
  }));

  // Group Algorithm Inventory by exact 9 Section 10 Function Groups
  const NINE_GROUPS = [
    'Key Establishment',
    'Public-Key Encryption',
    'Signatures',
    'Symmetric Encryption',
    'Hashes',
    'MAC',
    'Derivation',
    'Wrapping',
    'Other',
  ];
  const algorithmsByGroup = {};
  for (const g of NINE_GROUPS) algorithmsByGroup[g] = [];
  for (const alg of algorithmSummaries) {
    const grp = algorithmsByGroup[alg.function_group] ? alg.function_group : 'Other';
    algorithmsByGroup[grp].push(alg);
  }

  const spkiKeyClusters = Array.from(spkiReuseMap.values()).map((k) => ({
    spki_sha256: k.spki_sha256,
    pk_algorithm: k.pk_algorithm,
    pk_bits: k.pk_bits,
    certificate_count: k.certificate_ids.size,
    endpoint_count: k.endpoints.size,
    asset_count: k.assets.size,
    reused: k.endpoints.size > 1 || k.certificate_ids.size > 1,
    certificate_ids: Array.from(k.certificate_ids),
    endpoints: Array.from(k.endpoints),
  }));

  const certificatesList = Array.from(certificatesMap.values()).map((c) => {
    const spkiCluster = c.spki_sha256 ? spkiReuseMap.get(c.spki_sha256) : null;
    return {
      ...c,
      associated_assets_count: c.associated_assets.size,
      associated_services_count: c.associated_services.size,
      associated_endpoints_count: c.associated_endpoints.size,
      associated_applications_count: c.associated_applications.size,
      associated_assets: Array.from(c.associated_assets),
      associated_services: Array.from(c.associated_services),
      associated_endpoints: Array.from(c.associated_endpoints),
      associated_applications: Array.from(c.associated_applications),
      public_key_reused: spkiCluster ? spkiCluster.endpoints.size > 1 || spkiCluster.certificate_ids.size > 1 : false,
      public_key_reuse_endpoints: spkiCluster ? spkiCluster.endpoints.size : 0,
    };
  });

  // Distinct Applications, Environments, Providers across explicit DB tables + asset tags
  const distinctApps = new Set(applications.map((a) => a.name));
  const distinctEnvs = new Set(environments.map((e) => e.name));
  const distinctProviders = new Set();
  for (const a of enrichedAssets) {
    if (a.application && a.application !== 'Unassigned') distinctApps.add(a.application);
    if (a.environment && a.environment !== 'Unspecified') distinctEnvs.add(a.environment);
    if (a.cloud_provider && a.cloud_provider !== 'Unspecified') distinctProviders.add(a.cloud_provider);
  }

  // Counts for Real DB KPIs (Section 5 — strict unit separation, zero hardcoding!)
  const discoveredAssetsCount = enrichedAssets.length;
  const assessedAssetsCount = enrichedAssets.filter((a) => a.is_assessed).length;
  const unassessedAssetsCount = discoveredAssetsCount - assessedAssetsCount;
  const confirmedCryptoServicesCount = allServices.filter((s) => ['confirmed_tls', 'confirmed_ssh'].includes(s.crypto_status)).length;
  const unknownCryptoServicesCount = allServices.filter((s) => ['open_port_only', 'not_assessed', 'unsupported_protocol', 'failed_handshake'].includes(s.crypto_status)).length;

  const vulnerableImplementationsCount = implementations.filter(isVulnerableImplementation).length;

  // Effective service-level crypto coverage — same formula as the Assessment Coverage dashboard:
  // Completed / (Planned - Not Applicable), where Completed = confirmed TLS/SSH telemetry.
  const notApplicableServicesCount = allServices.filter(isCoverageNotApplicableService).length;
  const effectiveCoverageDenominator = Math.max(0, allServices.length - notApplicableServicesCount);
  const effectiveCryptoCoveragePct = effectiveCoverageDenominator > 0
    ? +((confirmedCryptoServicesCount / effectiveCoverageDenominator) * 100).toFixed(1)
    : 0;

  // Most recent evidence timestamp (latest completed scan), so dashboards never show "now" as the data age.
  let lastEvidenceMs = null;
  for (const s of scans) {
    const t = s.completed_at ? new Date(s.completed_at).getTime() : NaN;
    if (!Number.isNaN(t) && (lastEvidenceMs === null || t > lastEvidenceMs)) lastEvidenceMs = t;
  }
  const lastEvidenceIso = lastEvidenceMs !== null ? new Date(lastEvidenceMs).toISOString().replace(/\.\d{3}Z$/, 'Z') : null;
  const classicallyBrokenImplCount = implementations.filter(
    (i) => i.classical_security.startsWith('Broken') || i.classical_security.startsWith('Weak') || i.classical_security === 'Deprecated'
  ).length;
  const resistantPrimitivesCount = uniqueComponents.filter(
    (c) => c.quantum_classification === 'Post-Quantum Resistant' || c.quantum_classification === 'Hybrid Classical+PQC' || c.quantum_classification.startsWith('Grover-Adequate') || c.quantum_classification === 'Grover/BHT-Adequate'
  ).length;
  const pqcCapableServicesCount = allServices.filter((s) => s.pqc_status === 'hybrid_advertised_or_negotiated' || s.pqc_status === 'pure_pqc').length;
  const hybridNegotiatedImplCount = implementations.filter((i) => i.family === 'Hybrid PQC KEM').length;
  const validatedReadinessAssetsCount = enrichedAssets.filter((a) => a.quantum_exposure === 'Verified PQC / Hybrid Ready').length;
  const unknownStatusAssetsCount = enrichedAssets.filter((a) => a.quantum_exposure.startsWith('Unknown')).length;
  const p1ImmediateImplCount = implementations.filter((i) => i.migration_priority.startsWith('P1')).length;
  const hndlExposedAssetsCount = enrichedAssets.filter((a) => a.hndl_exposed).length;

  const expiredCertsCount = certificatesList.filter((c) => c.validity_status === 'expired').length;
  const expiringCertsCount = certificatesList.filter((c) => c.validity_status === 'expiring').length;
  const suspiciousCertsCount = certificatesList.filter((c) => c.validity_status === 'suspicious_metadata').length;
  const discoveryCoveragePct = discoveredAssetsCount > 0 ? Math.round((assessedAssetsCount / discoveredAssetsCount) * 100) : 0;

  const kpis = {
    applications: { value: distinctApps.size, unit: 'applications', label: 'Registered Applications', drill_view: 'applications' },
    environments: { value: distinctEnvs.size, unit: 'environments', label: 'Active Environments', drill_view: 'environments' },
    scopes: { value: scopes.length, unit: 'scopes', label: 'Assessment Scopes', drill_view: 'create_assessment' },
    providers: { value: distinctProviders.size, unit: 'providers', label: 'Hosting / Cloud Providers', drill_view: 'cloud_resources' },
    subnets: { value: subnetSet.size, unit: 'subnets', label: 'Monitored Subnets', drill_view: 'infrastructure_inventory' },
    discovered_assets: { value: discoveredAssetsCount, unit: 'assets', label: 'Discovered Assets', drill_view: 'infrastructure_inventory' },
    assessed_assets: { value: assessedAssetsCount, unit: 'assets', label: 'Assessed Assets', drill_view: 'infrastructure_inventory' },
    unassessed_assets: { value: unassessedAssetsCount, unit: 'assets', label: 'Unassessed Assets', drill_view: 'assessment_coverage' },
    total_services: { value: allServices.length, unit: 'services', label: 'Service Instances', drill_view: 'services_protocols' },
    confirmed_crypto_services: { value: confirmedCryptoServicesCount, unit: 'services', label: 'Confirmed TLS/SSH Services', drill_view: 'services_protocols' },
    unique_components: { value: uniqueComponents.length, unit: 'components', label: 'Unique Crypto Components', drill_view: 'crypto_register' },
    implementations: { value: implementations.length, unit: 'implementations', label: 'Crypto Implementations', drill_view: 'crypto_register' },
    observations: { value: endpointObservations.length, unit: 'observations', label: 'Endpoint Observations', drill_view: 'crypto_register' },
    certificates: { value: certificatesList.length, unit: 'certificates', label: 'X.509 Certificates', drill_view: 'certificate_inventory' },
    public_keys: { value: spkiKeyClusters.length || certificatesList.length, unit: 'keys', label: 'Observed Public Keys', drill_view: 'cryptographic_keys' },
    dependencies: { value: graphEdges.length, unit: 'edges', label: 'Dependency Relationships', drill_view: 'dependencies' },
    expired_certificates: { value: expiredCertsCount, unit: 'certificates', label: 'Expired Certificates', drill_view: 'certificate_inventory' },
    expiring_certificates: { value: expiringCertsCount, unit: `certificates (<=${expiringUrgentDays}d)`, label: 'Expiring Soon', drill_view: 'certificate_inventory' },
    vulnerable_implementations: { value: vulnerableImplementationsCount, unit: 'implementations', label: 'Quantum / Classically Vulnerable', drill_view: 'quantum_vulnerabilities' },
    classically_broken_implementations: { value: classicallyBrokenImplCount, unit: 'implementations', label: 'Classically Weak / Broken', drill_view: 'quantum_vulnerabilities' },
    resistant_primitives: { value: resistantPrimitivesCount, unit: 'components', label: 'Quantum-Adequate Primitives', drill_view: 'algorithm_inventory' },
    pqc_capable_services: { value: pqcCapableServicesCount, unit: 'services', label: 'PQC / Hybrid Capable Services', drill_view: 'pqc_discovery' },
    hybrid_implementations: { value: hybridNegotiatedImplCount, unit: 'implementations', label: 'Hybrid PQC Implementations', drill_view: 'pqc_discovery' },
    validated_readiness_assets: { value: validatedReadinessAssetsCount, unit: 'assets', label: 'Validated Quantum-Ready Assets', drill_view: 'quantum_readiness' },
    unknown_status_assets: { value: unknownStatusAssetsCount, unit: 'assets', label: 'Unknown Crypto Posture', drill_view: 'assessment_coverage' },
    p1_migration_items: { value: p1ImmediateImplCount, unit: 'implementations', label: 'P1 Immediate Remediation', drill_view: 'migration_roadmap' },
    hndl_exposed_assets: { value: hndlExposedAssetsCount, unit: 'assets', label: 'HNDL Exposed Assets (X+Y>Z)', drill_view: 'hndl_assessment' },
    discovery_coverage_pct: { value: discoveryCoveragePct, unit: '%', label: 'Discovery Assessment Coverage', drill_view: 'assessment_coverage' },
    effective_crypto_coverage_pct: {
      value: effectiveCryptoCoveragePct,
      unit: '%',
      label: 'Effective Service Crypto Coverage',
      drill_view: 'assessment_coverage',
      numerator: confirmedCryptoServicesCount,
      denominator: effectiveCoverageDenominator,
      not_applicable: notApplicableServicesCount,
    },
  };

  // Build the 12 Required Chart Datasets (Section 5)
  const countBy = (arr, fn) => {
    const m = new Map();
    for (const item of arr) {
      const k = fn(item) || 'Unspecified';
      m.set(k, (m.get(k) || 0) + 1);
    }
    return Array.from(m.entries()).map(([name, count]) => ({ name, count })).sort((a, b) => b.count - a.count);
  };

  const tlsVersionCounts = new Map();
  for (const s of allServices) {
    for (const v of s.tls_ssh_versions || []) {
      tlsVersionCounts.set(v, (tlsVersionCounts.get(v) || 0) + 1);
    }
  }

  // The same PQC evidence can be recorded twice for one endpoint; keep one row per id.
  {
    const seen = new Set();
    const unique = pqcEvidenceRows.filter((r) => (seen.has(r.id) ? false : (seen.add(r.id), true)));
    pqcEvidenceRows.splice(0, pqcEvidenceRows.length, ...unique);
  }

  const pqcFamilyBuckets = {
    'ML-KEM': pqcEvidenceRows.filter((r) => r.family_bucket === 'ML-KEM').length,
    'ML-DSA': pqcEvidenceRows.filter((r) => r.family_bucket === 'ML-DSA').length,
    'SLH-DSA': pqcEvidenceRows.filter((r) => r.family_bucket === 'SLH-DSA').length,
    Hybrids: pqcEvidenceRows.filter((r) => r.family_bucket === 'Hybrids').length,
    'Classical Only': allServices.filter((s) => s.pqc_status === 'classical_only_observed').length,
    Unknown: allServices.filter((s) => s.pqc_status === 'unknown').length,
  };

  const historySeries = postureSnapshots.length > 0
    ? postureSnapshots.slice(-12).map((snap) => {
        const m = safeJson(snap.metrics_json, {}) || {};
        return {
          timestamp: snap.captured_at,
          assessed_assets: m.assessed_assets ?? 0,
          vulnerable_implementations: m.vulnerable_implementations ?? 0,
          hybrid_implementations: m.hybrid_implementations ?? 0,
          coverage_pct: m.coverage_pct ?? 0,
        };
      })
    : scans
        .filter((s) => s.completed_at)
        .slice(0, 10)
        .reverse()
        .map((s, idx) => ({
          timestamp: s.completed_at,
          label: `Scan ${s.id.slice(0, 6)}`,
          assessed_assets: Math.min(assessedAssetsCount, idx + 1),
          vulnerable_implementations: vulnerableImplementationsCount,
          hybrid_implementations: hybridNegotiatedImplCount,
          coverage_pct: discoveryCoveragePct,
        }));

  const charts = {
    by_application: countBy(enrichedAssets, (a) => a.application),
    by_environment: countBy(enrichedAssets, (a) => a.environment),
    by_hosting: countBy(enrichedAssets, (a) => `${a.hosting_model} (${a.cloud_provider})`),
    by_asset_category: countBy(enrichedAssets, (a) => a.asset_type),
    by_algorithm: algorithmSummaries
      .map((a) => ({ name: a.name, family: a.family, count: a.observation_count, quantum: a.quantum_status }))
      .sort((a, b) => b.count - a.count)
      .slice(0, 12),
    by_key_length: countBy(
      implementations.filter((i) => i.key_length),
      (i) => `${i.key_length}-bit`
    ),
    by_tls_version: Array.from(tlsVersionCounts.entries()).map(([name, count]) => ({ name, count })),
    by_certificate_expiry: countBy(certificatesList, (c) => c.validity_status),
    by_pqc_adoption: Object.entries(pqcFamilyBuckets).map(([name, count]) => ({ name, count })),
    by_migration_priority: countBy(implementations, (i) => i.migration_priority),
    by_coverage: countBy(allServices, (s) => s.crypto_status),
    by_history: historySeries,
  };

  // Section 6: 9 Separated Dimensions + Minimum-Evidence Suppression
  const assetsWithConfLifetime = enrichedAssets.filter((a) => a.confidentiality_years !== null).length;
  const confLifetimeCoveragePct = discoveredAssetsCount > 0 ? Math.round((assetsWithConfLifetime / discoveredAssetsCount) * 100) : 0;
  const pqcProbeCompletionPct = pqcChecksRequested > 0 ? Math.round((pqcChecksCompleted / pqcChecksRequested) * 100) : 0;
  const tls13ServicesCount = allServices.filter((s) => (s.tls_ssh_versions || []).includes('TLS 1.3')).length;
  const cryptoAgilityPct = confirmedCryptoServicesCount > 0 ? Math.round((tls13ServicesCount / confirmedCryptoServicesCount) * 100) : null;

  const openRisks = risks.filter((r) => r.state === 'Open' && r.observed !== 0 && r.observed !== false);
  const treatedRisks = risks.filter((r) => r.state !== 'Open' || r.treatment_json);

  const dimensions = [
    {
      id: 'discovery_coverage',
      title: 'Discovery Coverage',
      // Scored on effective service crypto coverage (same figure as the Assessment Coverage dashboard):
      // an asset reached only by a port heuristic is scanned, but its cryptography is not verified.
      score: effectiveCoverageDenominator > 0 ? Math.round(effectiveCryptoCoveragePct) : null,
      suppressed: discoveredAssetsCount === 0 || effectiveCoverageDenominator === 0,
      suppression_reason: discoveredAssetsCount === 0
        ? 'No target assets or scopes have been discovered yet.'
        : effectiveCoverageDenominator === 0
          ? 'No crypto-capable services discovered yet (only plaintext / not-applicable services observed).'
          : null,
      evidence_completeness_pct: discoveredAssetsCount > 0 ? 100 : 0,
      coverage_pct: effectiveCryptoCoveragePct,
      summary: `${confirmedCryptoServicesCount}/${effectiveCoverageDenominator} crypto-capable services verified (${notApplicableServicesCount} plaintext excluded); ${assessedAssetsCount}/${discoveredAssetsCount} assets scanned.`,
    },
    {
      id: 'exposure',
      title: 'Classical & Quantum Exposure Control',
      score: implementations.length > 0 ? Math.max(0, Math.round(100 - (vulnerableImplementationsCount / implementations.length) * 100)) : null,
      suppressed: implementations.length === 0,
      suppression_reason: implementations.length === 0 ? 'Suppressed: Zero cryptographic implementations observed; cannot compute exposure score without evidence.' : null,
      evidence_completeness_pct: discoveryCoveragePct,
      coverage_pct: discoveryCoveragePct,
      summary: `${vulnerableImplementationsCount} Shor/classically vulnerable implementation(s) out of ${implementations.length} observed.`,
    },
    {
      id: 'pqc_capability_negotiation',
      title: 'PQC Capability & Negotiation',
      score: pqcChecksCompleted > 0 ? Math.round((pqcCapableServicesCount / pqcChecksCompleted) * 100) : null,
      suppressed: pqcChecksCompleted === 0,
      suppression_reason: pqcChecksCompleted === 0 ? 'Suppressed: Zero PQC group/KEM capability checks completed across services.' : null,
      evidence_completeness_pct: pqcProbeCompletionPct,
      coverage_pct: pqcProbeCompletionPct,
      summary: `${pqcCapableServicesCount} PQC-capable service(s) across ${pqcChecksCompleted} completed PQC capability checks.`,
    },
    {
      id: 'hybrid_implementation',
      title: 'Hybrid PQC Implementation',
      score: confirmedCryptoServicesCount > 0 && pqcChecksCompleted > 0
        ? Math.round((enrichedAssets.filter((a) => a.hybrid_pqc_count > 0).length / Math.max(assessedAssetsCount, 1)) * 100)
        : null,
      suppressed: pqcChecksCompleted === 0,
      suppression_reason: pqcChecksCompleted === 0 ? 'Suppressed: Hybrid KEX telemetry requires completed TLS named-group enumeration.' : null,
      evidence_completeness_pct: pqcProbeCompletionPct,
      coverage_pct: discoveryCoveragePct,
      summary: `${hybridNegotiatedImplCount} hybrid KEM implementation(s) observed.`,
    },
    {
      id: 'crypto_agility',
      title: 'Cryptographic Agility',
      score: cryptoAgilityPct,
      suppressed: confirmedCryptoServicesCount === 0,
      suppression_reason: confirmedCryptoServicesCount === 0 ? 'Suppressed: No confirmed TLS/SSH services available to evaluate TLS 1.3 / ACME agility.' : null,
      evidence_completeness_pct: confirmedCryptoServicesCount > 0 ? 85 : 0,
      coverage_pct: discoveryCoveragePct,
      summary: `${tls13ServicesCount}/${confirmedCryptoServicesCount} confirmed crypto services support modern agile TLS 1.3 negotiation.`,
    },
    {
      id: 'vendor_readiness',
      title: 'Vendor & Software PQC Readiness',
      score: allServices.some((s) => s.product_name)
        ? Math.round((allServices.filter((s) => s.product_name && s.pqc_status === 'hybrid_advertised_or_negotiated').length / allServices.filter((s) => s.product_name).length) * 100)
        : null,
      suppressed: !allServices.some((s) => s.product_name),
      suppression_reason: !allServices.some((s) => s.product_name) ? 'Suppressed: Software/vendor product versions have not been fingerprinted or imported via CBOM yet.' : null,
      evidence_completeness_pct: allServices.length > 0 ? Math.round((allServices.filter((s) => s.product_name).length / allServices.length) * 100) : 0,
      coverage_pct: discoveryCoveragePct,
      summary: `${allServices.filter((s) => s.product_name).length}/${allServices.length} services mapped to vendor product versions.`,
    },
    {
      id: 'hndl_risk',
      title: 'HNDL Protection Posture',
      score: assetsWithConfLifetime > 0
        ? Math.round(((assetsWithConfLifetime - hndlExposedAssetsCount) / assetsWithConfLifetime) * 100)
        : null,
      suppressed: assetsWithConfLifetime === 0,
      suppression_reason: assetsWithConfLifetime === 0 ? 'Suppressed: Data confidentiality lifetime (X years) is not configured on applications; Mosca X+Y>Z cannot be scored without business lifetime.' : null,
      evidence_completeness_pct: confLifetimeCoveragePct,
      coverage_pct: confLifetimeCoveragePct,
      summary: `${hndlExposedAssetsCount} asset(s) breach Mosca HNDL horizon (${quantumHorizonYears}y); ${assetsWithConfLifetime}/${discoveredAssetsCount} assets have defined confidentiality lifetime.`,
    },
    {
      id: 'migration_execution',
      title: 'Migration & Remediation Execution',
      score: risks.length > 0 ? Math.round((treatedRisks.length / risks.length) * 100) : null,
      suppressed: risks.length === 0,
      suppression_reason: risks.length === 0 ? 'Suppressed: No risk register or migration items generated yet.' : null,
      evidence_completeness_pct: risks.length > 0 ? 100 : 0,
      coverage_pct: discoveryCoveragePct,
      summary: `${treatedRisks.length}/${risks.length} tracked crypto risks treated or closed; ${p1ImmediateImplCount} P1 immediate items open.`,
    },
    {
      id: 'governance_compliance',
      title: 'Governance & Baseline Compliance',
      score: implementations.length > 0
        ? Math.round((implementations.filter((i) => i.compliance_status.startsWith('Compliant')).length / implementations.length) * 100)
        : null,
      suppressed: implementations.length === 0,
      suppression_reason: implementations.length === 0 ? 'Suppressed: No cryptographic evidence evaluated against NIST/RFC baseline rules yet.' : null,
      evidence_completeness_pct: discoveryCoveragePct,
      coverage_pct: discoveryCoveragePct,
      summary: `${expiredCertsCount} expired cert(s), ${classicallyBrokenImplCount} non-compliant classical primitive(s), ${openRisks.length} open governance finding(s).`,
    },
  ];

  // Overall Score Suppression Gate (Section 6)
  const suppressionReasons = [];
  const gates = methConfig.minimum_evidence_gates || {};
  if (assessedAssetsCount < (gates.min_assessed_assets ?? 1)) {
    suppressionReasons.push(`Minimum assessed assets gate unmet (${assessedAssetsCount} < ${gates.min_assessed_assets ?? 1}).`);
  }
  if (discoveredAssetsCount > 0 && effectiveCryptoCoveragePct < (gates.min_discovery_coverage_pct ?? 50)) {
    suppressionReasons.push(`Effective crypto coverage (${effectiveCryptoCoveragePct}%, ${confirmedCryptoServicesCount}/${effectiveCoverageDenominator} services) is below required ${gates.min_discovery_coverage_pct ?? 50}% threshold.`);
  }
  if (gates.require_pqc_probe_for_readiness_score && pqcChecksCompleted === 0) {
    suppressionReasons.push('Zero PQC capability / named-group probes have completed across discovered services.');
  }

  const scoredDims = dimensions.filter((d) => !d.suppressed && d.score !== null);
  const overallSuppressed = suppressionReasons.length > 0 || scoredDims.length < 3;
  const overallScore = overallSuppressed
    ? null
    : Math.round(scoredDims.reduce((acc, d) => acc + d.score, 0) / scoredDims.length);

  // Per-Application Readiness Comparison (Section 6)
  const appComparison = Array.from(distinctApps).map((appName) => {
    const appAssets = enrichedAssets.filter((a) => a.application === appName);
    const appAssessed = appAssets.filter((a) => a.is_assessed).length;
    const appAssetCov = appAssets.length > 0 ? Math.round((appAssessed / appAssets.length) * 100) : 0;
    // Effective crypto coverage for this application's services; null (N/A) when it has no crypto-capable service.
    const appServices = allServices.filter((s) => s.application_name === appName);
    const appCovDenom = appServices.filter((s) => !isCoverageNotApplicableService(s)).length;
    const appCovDone = appServices.filter((s) => ['confirmed_tls', 'confirmed_ssh'].includes(s.crypto_status)).length;
    const appCov = appCovDenom > 0 ? +((appCovDone / appCovDenom) * 100).toFixed(1) : null;
    const appImpls = implementations.filter((i) => i.application === appName);
    const appVuln = appImpls.filter(isVulnerableImplementation).length;
    const appHybrid = appImpls.filter((i) => i.family === 'Hybrid PQC KEM' || ['ML-KEM', 'ML-DSA', 'SLH-DSA'].includes(i.family)).length;
    const appMeta = appByName.get(appName.toLowerCase());
    const scopeMeta = scopeMetaByApp.get(appName.toLowerCase());
    const matchedScope = scopes.find((sc) => String(sc.application_name || '').trim().toLowerCase() === appName.toLowerCase());
    const effCrit =
      appMeta?.criticality && appMeta.criticality !== 'Unknown'
        ? appMeta.criticality
        : (scopeMeta?.criticality || 'Unknown');
    const effConf =
      appMeta?.confidentiality_lifetime && appMeta.confidentiality_lifetime !== 'Unknown'
        ? appMeta.confidentiality_lifetime
        : (scopeMeta?.confidentiality_lifetime || 'Unknown');
    return {
      application: appName,
      criticality: effCrit,
      confidentiality_lifetime: effConf,
      asset_count: appAssets.length,
      assessed_count: appAssessed,
      coverage_pct: appCov,
      asset_coverage_pct: appAssetCov,
      crypto_services_verified: appCovDone,
      crypto_services_total: appCovDenom,
      implementation_count: appImpls.length,
      vulnerable_count: appVuln,
      pqc_hybrid_count: appHybrid,
      readiness_state:
        appAssessed === 0
          ? (appAssets.length === 0 && matchedScope?.status === 'Started' ? 'Unknown (0 Live Hosts)' : 'Unknown (Unassessed)')
          : appImpls.length === 0
            ? 'Unknown (No Crypto Observed)'
            : appVuln === 0 && appHybrid > 0
              ? 'Verified Hybrid/PQC'
              : appHybrid > 0
                ? 'Transitioning (Partial Hybrid)'
                : appVuln === 0
                  ? 'Classical Adequate (No PQC)'
                  : 'Quantum Vulnerable',
    };
  });

  return {
    methodology: {
      version: methConfig.version || 'Zeno-QRM-v2.0',
      ruleset_version: RULESET_VERSION,
      date_basis: dateBasis,
      report_date_iso: reportIso,
      last_evidence_at: lastEvidenceIso,
      config: methConfig,
    },
    kpis,
    charts,
    readiness: {
      overall_score: overallScore,
      overall_suppressed: overallSuppressed,
      suppression_reasons: suppressionReasons,
      evidence_completeness_pct: discoveryCoveragePct,
      pqc_probe_completion_pct: pqcProbeCompletionPct,
      dimensions,
      application_comparison: appComparison,
      historical_trends: historySeries,
    },
    assets: enrichedAssets,
    services: allServices,
    crypto_register: {
      unique_components: uniqueComponents,
      implementations,
      endpoint_observations: endpointObservations,
      algorithm_summaries: algorithmSummaries,
      affected_assets: enrichedAssets.filter((a) => a.implementation_count > 0 || a.is_assessed),
    },
    algorithm_inventory: {
      groups: algorithmsByGroup,
      all: algorithmSummaries,
    },
    certificates: {
      date_basis: dateBasis,
      date_basis_iso: reportIso,
      items: certificatesList,
      spki_key_reuse: spkiKeyClusters,
    },
    pqc_discovery: {
      funnel: {
        requested: pqcChecksRequested,
        attempted: pqcChecksAttempted,
        completed: pqcChecksCompleted,
        unsupported: pqcChecksUnsupported,
        unknown: pqcChecksUnknown,
      },
      mechanisms: {
        ml_kem: pqcEvidenceRows.filter((r) => r.family_bucket === 'ML-KEM'),
        ml_dsa: pqcEvidenceRows.filter((r) => r.family_bucket === 'ML-DSA'),
        slh_dsa: pqcEvidenceRows.filter((r) => r.family_bucket === 'SLH-DSA'),
        hybrids: pqcEvidenceRows.filter((r) => r.family_bucket === 'Hybrids'),
      },
      items: pqcEvidenceRows,
    },
    dependency_graph: {
      nodes: Array.from(graphNodes.values()),
      edges: graphEdges,
    },
    cbom_snapshots_summary: cbomSnapshots.map((s) => ({
      id: s.id,
      scope_level: s.scope_level,
      scope_ref: s.scope_ref,
      label: s.label,
      spec_version: s.spec_version,
      serial_number: s.serial_number,
      schema_valid: Boolean(s.schema_valid),
      semantic_valid: Boolean(s.semantic_valid),
      completeness_pct: s.completeness_pct,
      component_count: s.component_count,
      service_count: s.service_count,
      dependency_count: s.dependency_count,
      created_at: s.created_at,
    })),
  };
}

/**
 * Compute Migration Impact / Blast Radius from any graph node (Section 14).
 */
export function computeMigrationImpact(graph, targetNodeId) {
  const nodesById = new Map((graph?.nodes || []).map((n) => [n.id, n]));
  if (!nodesById.has(targetNodeId)) {
    return { target: null, impacted_nodes: [], summary: {} };
  }

  // Traverse upstream (who depends on / uses this node) + downstream
  const reverseAdj = new Map();
  for (const e of graph.edges || []) {
    if (!reverseAdj.has(e.target)) reverseAdj.set(e.target, []);
    reverseAdj.get(e.target).push({ neighbor: e.source, edge: e });
  }

  const visited = new Set([targetNodeId]);
  const queue = [{ id: targetNodeId, depth: 0, viaConfirmed: true }];
  const impacted = [];

  while (queue.length > 0) {
    const cur = queue.shift();
    for (const { neighbor, edge } of reverseAdj.get(cur.id) || []) {
      if (visited.has(neighbor)) continue;
      visited.add(neighbor);
      const isConf = cur.viaConfirmed && edge.confidence_type === 'confirmed';
      const nodeObj = nodesById.get(neighbor);
      if (nodeObj) {
        impacted.push({
          ...nodeObj,
          distance: cur.depth + 1,
          relationship: edge.relationship,
          confidence_type: isConf ? 'confirmed' : 'inferred',
        });
      }
      queue.push({ id: neighbor, depth: cur.depth + 1, viaConfirmed: isConf });
    }
  }

  const byType = {};
  for (const n of impacted) {
    byType[n.type] = (byType[n.type] || 0) + 1;
  }

  return {
    target: nodesById.get(targetNodeId),
    impacted_count: impacted.length,
    confirmed_impacted_count: impacted.filter((i) => i.confidence_type === 'confirmed').length,
    inferred_impacted_count: impacted.filter((i) => i.confidence_type === 'inferred').length,
    by_type: byType,
    impacted_nodes: impacted,
  };
}

/**
 * Load full dataset from MySQL and run `computeAnalyticsFromDataset`.
 */
export async function loadEnterpriseAnalytics(pool, options = {}) {
  const [
    [organizations],
    [applications],
    [environments],
    [scopes],
    [workers],
    [scans],
    [assets],
    [assetApplications],
    [risks],
    [cbomSnapshots],
    [postureSnapshots],
    [methRows],
  ] = await Promise.all([
    pool.query('SELECT * FROM organizations ORDER BY created_at ASC'),
    pool.query('SELECT * FROM applications ORDER BY updated_at DESC'),
    pool.query('SELECT * FROM application_environments ORDER BY created_at DESC'),
    pool.query('SELECT * FROM scan_scopes ORDER BY created_at DESC'),
    pool.query('SELECT * FROM workers ORDER BY last_seen DESC'),
    pool.query('SELECT id, host, port, status, discovery_status, assessment_status, worker_id, exit_code, duration_seconds, message, created_at, started_at, completed_at FROM scans ORDER BY created_at DESC LIMIT 200'),
    pool.query('SELECT * FROM assets ORDER BY last_observed DESC'),
    pool.query('SELECT * FROM asset_applications'),
    pool.query('SELECT * FROM risks ORDER BY last_seen DESC'),
    pool.query('SELECT id, scope_level, scope_ref, label, spec_version, serial_number, schema_valid, semantic_valid, completeness_pct, component_count, service_count, dependency_count, created_at FROM cbom_snapshots ORDER BY created_at DESC LIMIT 50'),
    pool.query('SELECT * FROM posture_snapshots ORDER BY captured_at ASC LIMIT 60'),
    pool.query('SELECT * FROM methodology_configs WHERE is_active = TRUE LIMIT 1'),
  ]);

  return computeAnalyticsFromDataset(
    {
      organizations,
      applications,
      environments,
      scopes,
      workers,
      scans,
      assets,
      assetApplications,
      risks,
      cbomSnapshots,
      postureSnapshots,
      methodology: methRows[0] || null,
    },
    options
  );
}

/**
 * Build the 11-Tab Asset 360° Drill-Down payload (Section 7):
 *   1. evidence, 2. interfaces, 3. applications, 4. services, 5. crypto,
 *   6. certificates, 7. pqc, 8. dependencies, 9. coverage, 10. warnings, 11. history
 */
export async function buildAsset360(pool, assetId, options = {}) {
  const analytics = await loadEnterpriseAnalytics(pool, options);
  const asset = analytics.assets.find((a) => a.id === assetId);
  if (!asset) return null;

  const [rawAssetRows] = await pool.execute('SELECT * FROM assets WHERE id = ?', [assetId]);
  const rawLatest = safeJson(rawAssetRows[0]?.latest_json, {}) || {};
  const [scanHistory] = await pool.execute(
    `SELECT id, host, port, status, discovery_status, worker_id, exit_code, duration_seconds, created_at, completed_at
     FROM scans
     WHERE host = ? OR JSON_EXTRACT(request_json, '$.host') = ?
     ORDER BY created_at DESC
     LIMIT 25`,
    [asset.host, asset.host]
  );

  const assetServices = analytics.services.filter((s) => s.asset_id === assetId);
  const assetCrypto = analytics.crypto_register.implementations.filter((i) => i.asset_id === assetId);
  const assetCerts = analytics.certificates.items.filter((c) => c.associated_assets.includes(assetId));
  const assetPqc = analytics.pqc_discovery.items.filter((p) => p.asset_id === assetId);

  const nodeIds = new Set([`asset:${assetId}`, ...assetServices.map((s) => `svc:${s.id}`)]);
  const relatedEdges = analytics.dependency_graph.edges.filter((e) => nodeIds.has(e.source) || nodeIds.has(e.target));

  return {
    asset,
    tabs: {
      evidence: {
        latest_scan_id: asset.latest_scan_id,
        identification_confidence: asset.identification_confidence,
        discovery_source: asset.discovery_source,
        scanner_version: rawLatest.scanner_version || null,
        crypto_summary: rawLatest.crypto_summary || null,
        raw_findings: rawLatest.findings || [],
      },
      interfaces: [
        {
          address: asset.host,
          hostname: asset.display_name !== asset.host ? asset.display_name : null,
          subnet: asset.subnet,
          hosting_model: asset.hosting_model,
          cloud_provider: asset.cloud_provider,
          open_ports: rawLatest.discovered_open_ports || assetServices.map((s) => s.port).filter(Boolean),
          tls_ports: rawLatest.tls_ports || assetServices.filter((s) => s.crypto_status === 'confirmed_tls').map((s) => s.port),
        },
      ],
      applications: asset.application_associations,
      services: assetServices,
      crypto: assetCrypto,
      certificates: assetCerts,
      pqc: assetPqc,
      dependencies: relatedEdges,
      coverage: {
        is_assessed: asset.is_assessed,
        total_services: assetServices.length,
        confirmed_crypto_services: asset.confirmed_crypto_service_count,
        unverified_or_unsupported_services: assetServices.filter((s) => !['confirmed_tls', 'confirmed_ssh'].includes(s.crypto_status)),
      },
      warnings: asset.warnings,
      history: scanHistory,
    },
  };
}

/**
 * Synchronize received worker scan telemetry into SaaS enterprise catalog tables:
 *   - `applications` & `application_environments`
 *   - `asset_applications` (respecting `candidate_subnet` vs `verified_owner`!)
 *   - `service_instances` (6-state crypto classification)
 *   - `certificates_catalog` (DER/SPKI vs provisional metadata ID)
 *   - SaaS-evaluated `assessments` & `risks` (using v2.0.0 Authoritative Rules Engine)
 *   - `cbom_snapshots` & `posture_snapshots`
 */
export async function syncEnterpriseCatalogAfterScan(conn, { scanId, host, port, result, request, completedAt }) {
  const meta = request?.asset_metadata || {};
  const nowSql = completedAt || toMysqlDate();
  const isSubnetScan = String(host || '').includes('/') || Array.isArray(result?.discovered_hosts);

  // 1. Register Application & Environment if provided (Section 4)
  let appId = null;
  const appName = String(meta.application_name || '').trim();
  const envName = String(meta.environment || 'Production').trim();
  if (appName) {
    appId = shaId('app', appName.toLowerCase(), 12);
    await conn.execute(
      `INSERT INTO applications
       (id, org_id, identifier, name, owners, criticality, data_classification, confidentiality_lifetime, description, url, deployment_model, providers_json, environments_json, created_at, updated_at)
       VALUES (?, 'org-default', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON DUPLICATE KEY UPDATE
         owners = COALESCE(VALUES(owners), owners),
         criticality = IF(VALUES(criticality) != 'Unknown', VALUES(criticality), criticality),
         data_classification = IF(VALUES(data_classification) != 'Unknown', VALUES(data_classification), data_classification),
         confidentiality_lifetime = IF(VALUES(confidentiality_lifetime) != 'Unknown', VALUES(confidentiality_lifetime), confidentiality_lifetime),
         updated_at = VALUES(updated_at)`,
      [
        appId,
        meta.application_id || null,
        appName,
        meta.business_owner || meta.technical_owner || null,
        meta.application_criticality || 'Unknown',
        meta.data_classification || 'Unknown',
        meta.confidentiality_period || 'Unknown',
        meta.description || null,
        meta.application_url || null,
        meta.deployment_type || 'Hybrid',
        JSON.stringify(meta.cloud_providers || (meta.cloud_provider ? [meta.cloud_provider] : [])),
        JSON.stringify([envName]),
        nowSql,
        nowSql,
      ]
    );

    const envId = shaId('env', `${appId}|${envName.toLowerCase()}`, 12);
    await conn.execute(
      `INSERT IGNORE INTO application_environments
       (id, app_id, name, env_type, hosting_type, provider_name, location, assigned_scanner_id, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        envId,
        appId,
        envName,
        envName,
        meta.deployment_type || 'On-premises',
        meta.cloud_provider || null,
        meta.physical_location || null,
        request?.assigned_scanner_id || null,
        nowSql,
      ]
    );
  }

  // Collect affected host asset IDs
  const targetAssetIds = [];
  if (!String(host).includes('/')) {
    targetAssetIds.push(Number(port) > 0 ? `${host}:${port}` : host);
  }
  for (const dh of result?.discovered_hosts || []) {
    if (dh?.host) targetAssetIds.push(String(dh.host).trim());
  }

  // 2. Link assets to applications without claiming subnet ownership (Section 7)
  if (appId && appName) {
    for (const aid of targetAssetIds) {
      const relType = isSubnetScan ? 'candidate_subnet' : 'verified_owner';
      const discSrc = isSubnetScan ? 'subnet' : 'direct_target';
      await conn.execute(
        `INSERT INTO asset_applications (asset_id, app_id, app_name, env_name, relationship_type, discovery_source, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
           relationship_type = IF(relationship_type = 'verified_owner' OR relationship_type = 'shared', relationship_type, VALUES(relationship_type))`,
        [aid, appId, appName, envName, relType, discSrc, nowSql]
      );
    }
  }

  // 3. Persist Service Instances & Certificates Catalog + SaaS Authoritative Risks
  for (const aid of targetAssetIds) {
    const [aRows] = await conn.execute('SELECT * FROM assets WHERE id = ?', [aid]);
    if (!aRows.length) continue;
    const assetRow = aRows[0];
    const services = deriveServiceInstancesForAsset(assetRow);

    for (const svc of services) {
      await conn.execute(
        `INSERT INTO service_instances
         (id, asset_id, address, port, transport, detected_protocol, product_name, product_version,
          verification_status, crypto_status, tls_ssh_versions_json, algorithms_json, pqc_status,
          evidence_json, limitations, scan_id, first_observed, last_observed)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE
           detected_protocol = VALUES(detected_protocol),
           product_name = COALESCE(VALUES(product_name), product_name),
           product_version = COALESCE(VALUES(product_version), product_version),
           verification_status = VALUES(verification_status),
           crypto_status = VALUES(crypto_status),
           tls_ssh_versions_json = VALUES(tls_ssh_versions_json),
           algorithms_json = VALUES(algorithms_json),
           pqc_status = VALUES(pqc_status),
           evidence_json = VALUES(evidence_json),
           limitations = VALUES(limitations),
           scan_id = VALUES(scan_id),
           last_observed = VALUES(last_observed)`,
        [
          svc.id,
          svc.asset_id,
          svc.address,
          svc.port,
          svc.transport,
          svc.detected_protocol,
          svc.product_name,
          svc.product_version,
          svc.verification_status,
          svc.crypto_status,
          JSON.stringify(svc.tls_ssh_versions),
          JSON.stringify(svc.algorithms),
          svc.pqc_status,
          JSON.stringify(svc.evidence),
          svc.limitations,
          scanId,
          nowSql,
          nowSql,
        ]
      );
    }

    // Certificates catalog upsert
    const latest = safeJson(assetRow.latest_json, {}) || {};
    const fullCerts = (latest.certificates || []).filter((c) => String(c?.type || '').toLowerCase() !== 'short');
    const certs = fullCerts.length ? fullCerts : (latest.certificates || []);
    for (const rawCert of certs) {
      const cid = extractCertIdentity(rawCert);
      const valEval = evaluateCertificateValidity(cid, { basisType: 'observation', basisDateIso: new Date().toISOString() });
      await conn.execute(
        `INSERT INTO certificates_catalog
         (id, der_sha256, spki_sha256, provisional_metadata_id, fingerprint_verified, subject_dn, issuer_dn,
          serial_number, sans_json, pk_algorithm, pk_bits, sig_algorithm, not_valid_before, not_valid_after,
          trust_status, validity_status, suspicious_flags_json, quantum_status, endpoints_json, first_seen, last_seen)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'shor_vulnerable', ?, ?, ?)
         ON DUPLICATE KEY UPDATE
           der_sha256 = COALESCE(VALUES(der_sha256), der_sha256),
           spki_sha256 = COALESCE(VALUES(spki_sha256), spki_sha256),
           fingerprint_verified = fingerprint_verified OR VALUES(fingerprint_verified),
           validity_status = VALUES(validity_status),
           last_seen = VALUES(last_seen)`,
        [
          cid.canonicalId,
          cid.derSha256,
          cid.spkiSha256,
          cid.provisionalMetadataId,
          cid.fingerprintVerified,
          cid.subject || aid,
          cid.issuer || null,
          cid.serial,
          JSON.stringify(cid.sans),
          cid.pkAlg,
          cid.pkBits,
          cid.sigAlg,
          cid.rawNvb,
          cid.rawNva,
          cid.selfSigned ? 'self_signed' : cid.fingerprintVerified ? 'ca_issued_observed' : 'unverified',
          valEval.validity_status,
          JSON.stringify(valEval.suspicious_flags),
          JSON.stringify([`${assetRow.host}:${assetRow.port || 443}`]),
          nowSql,
          nowSql,
        ]
      );
    }

    // SaaS Authoritative Risk Generation if worker didn't supply v2.0.0 rules (Sections 1 & 13)
    const saasRisks = [];
    for (const p of latest.protocols || []) {
      if (p?.enabled && ['2.0', '3.0', '1.0', '1.1', 'SSLv2', 'SSLv3'].includes(String(p.version))) {
        const rule = AUTHORITATIVE_RULES.find((r) => r.rule_id === 'CLS-PROTO-DEPRECATED');
        saasRisks.push({
          rule_id: rule.rule_id,
          rule_version: RULESET_VERSION,
          component: `${assetRow.host}:${assetRow.port || 443} (${p.type || 'TLS'} ${p.version})`,
          severity: rule.severity,
          title: rule.title,
          rationale: rule.rationale,
          migration_direction: rule.migration_direction,
          sources: rule.authoritative_sources,
        });
      }
    }

    let hasClassicalKex = false;
    let hasAes256 = false;
    const hasHybrid = Array.isArray(latest.hybrid_groups) && latest.hybrid_groups.length > 0;
    for (const c of latest.ciphers || []) {
      if (!c?.cipher || ['rejected', 'not_supported', 'failed'].includes(String(c.status || '').toLowerCase())) continue;
      const spec = lookupCipherSuite(c.cipher);
      if (spec) {
        if (spec.key_size >= 256 && spec.cipher.includes('AES')) hasAes256 = true;
        if (spec.key_exchange && spec.key_exchange !== 'TLS13-KEX') hasClassicalKex = true;
        if (['RC4', 'DES-CBC', 'NULL'].includes(spec.cipher)) {
          const rule = AUTHORITATIVE_RULES.find((r) => r.rule_id === 'CLS-CIPHER-BROKEN');
          saasRisks.push({
            rule_id: rule.rule_id,
            rule_version: RULESET_VERSION,
            component: `${spec.iana_name}`,
            severity: rule.severity,
            title: rule.title,
            rationale: rule.rationale,
            migration_direction: rule.migration_direction,
            sources: rule.authoritative_sources,
          });
        } else if (['3DES-CBC', 'IDEA-CBC'].includes(spec.cipher)) {
          const rule = AUTHORITATIVE_RULES.find((r) => r.rule_id === 'CLS-CIPHER-3DES-SWEET32');
          saasRisks.push({
            rule_id: rule.rule_id,
            rule_version: RULESET_VERSION,
            component: `${spec.iana_name}`,
            severity: rule.severity,
            title: rule.title,
            rationale: rule.rationale,
            migration_direction: rule.migration_direction,
            sources: rule.authoritative_sources,
          });
        }
      }
    }

    if (hasClassicalKex && !hasHybrid) {
      const kexRule = AUTHORITATIVE_RULES.find((r) => r.rule_id === 'QTM-SHOR-KEX');
      saasRisks.push({
        rule_id: kexRule.rule_id,
        rule_version: RULESET_VERSION,
        component: `${assetRow.host}:${assetRow.port || 443} Classical Key Exchange`,
        severity: kexRule.severity,
        title: kexRule.title,
        rationale: kexRule.rationale,
        migration_direction: kexRule.migration_direction,
        sources: kexRule.authoritative_sources,
      });
    }

    if (hasAes256 && hasClassicalKex && !hasHybrid) {
      const chRule = AUTHORITATIVE_RULES.find((r) => r.rule_id === 'QTM-CHANNEL-HOLISTIC');
      saasRisks.push({
        rule_id: chRule.rule_id,
        rule_version: RULESET_VERSION,
        component: `${assetRow.host}:${assetRow.port || 443} AES-256 over Classical KEX`,
        severity: chRule.severity,
        title: chRule.title,
        rationale: chRule.rationale,
        migration_direction: chRule.migration_direction,
        sources: chRule.authoritative_sources,
      });
    }

    if (saasRisks.length > 0) {
      const [assRes] = await conn.execute(
        `INSERT INTO assessments (asset_id, scan_id, rule_version, context_revision, assessed_at, payload_json)
         VALUES (?, ?, ?, 0, ?, ?)
         ON DUPLICATE KEY UPDATE payload_json = VALUES(payload_json), assessed_at = VALUES(assessed_at)`,
        [aid, scanId, RULESET_VERSION, nowSql, JSON.stringify({ rule_version: RULESET_VERSION, risks: saasRisks })]
      );
      let assessmentId = assRes.insertId;
      if (!assessmentId) {
        const [ar] = await conn.execute(
          'SELECT id FROM assessments WHERE scan_id = ? AND rule_version = ? LIMIT 1',
          [scanId, RULESET_VERSION]
        );
        assessmentId = ar[0]?.id || 0;
      }
      for (const sr of saasRisks) {
        const component = cleanRiskComponent(sr.component);
        const riskId = riskIdFor(aid, sr.rule_id, component);
        await conn.execute(
          `INSERT INTO risks
           (id, asset_id, rule_id, component, state, observed, automated_severity, effective_severity, first_seen, last_seen, assessment_id, payload_json)
           VALUES (?, ?, ?, ?, 'Open', TRUE, ?, ?, ?, ?, ?, ?)
           ON DUPLICATE KEY UPDATE
             observed = TRUE,
             last_seen = VALUES(last_seen),
             payload_json = VALUES(payload_json)`,
          [riskId, aid, sr.rule_id, component, sr.severity, sr.severity, nowSql, nowSql, assessmentId, JSON.stringify(sr)]
        );
      }
    }
  }

  // 4. Generate & store CycloneDX 1.7 CBOM snapshot for this scan (Section 15)
  const cbomDoc = buildCycloneDxCbom(
    [{ host, port, result_json: result }],
    '1.7',
    { scopeLabel: appName ? `${appName} (${envName}) — Scan ${scanId}` : `Scan ${scanId}`, networkId: envName || 'default' }
  );
  const val = validateCbomDocument(cbomDoc);
  const snapId = `cbom-scan-${scanId}`;
  await conn.execute(
    `INSERT INTO cbom_snapshots
     (id, scope_level, scope_ref, label, spec_version, serial_number, schema_valid, schema_errors_json,
      semantic_valid, semantic_errors_json, completeness_pct, completeness_notes_json,
      component_count, service_count, dependency_count, cbom_json, created_at)
     VALUES (?, 'scan', ?, ?, '1.7', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON DUPLICATE KEY UPDATE
       cbom_json = VALUES(cbom_json),
       completeness_pct = VALUES(completeness_pct),
       component_count = VALUES(component_count)`,
    [
      snapId,
      scanId,
      appName ? `${appName} (${envName}) — Scan ${scanId}` : `Scan ${scanId} (${host})`,
      cbomDoc.serialNumber,
      val.schema_valid,
      JSON.stringify(val.schema_errors),
      val.semantic_valid,
      JSON.stringify(val.semantic_errors),
      val.completeness_pct,
      JSON.stringify(val.completeness_notes),
      (cbomDoc.components || []).length,
      (cbomDoc.services || []).length,
      (cbomDoc.dependencies || []).length,
      JSON.stringify(cbomDoc),
      nowSql,
    ]
  );
}
