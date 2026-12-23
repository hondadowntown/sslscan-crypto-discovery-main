"""Canonical CycloneDX 1.7 CBOM builder, certificate deduplicator, and observation/diagnostic emitter.

Implements Group A (A1–A9) and Group C (C1–C3) directly at the mapper stage so that
every CBOM validates offline against the vendored CycloneDX 1.7 JSON schema.
"""

from __future__ import annotations

import base64
import hashlib
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from .cipher_suites import (
    CipherSuiteSpec,
    hash_output_bits,
    lookup_cipher_suite,
    normalize_protocol_version,
    normalize_sig_algorithm,
    parse_cert_date_iso,
)

AGENT_VERSION = "2.0.0"
CBOM_SCHEMA_VERSION = "1.7"
_UUID_NS = uuid.UUID("7a4e3c1b-91d2-4d7f-b9a1-3f2b6c8e4d10")


def utc_now_iso() -> str:
    """Return a timezone-aware UTC ISO 8601 timestamp with Z suffix."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def deterministic_uuid(seed: str) -> str:
    return f"urn:uuid:{uuid.uuid5(_UUID_NS, seed)}"


def _clean_dn(raw: str | None) -> str:
    return str(raw or "").strip()


def _cert_der_sha256(cert: dict[str, Any]) -> tuple[str, bool]:
    """Return ``(sha256_hex, from_der)``.

    Uses raw DER bytes or PEM when available; otherwise derives a deterministic
    canonical fingerprint from full certificate fields so identical certificates
    across endpoints deduplicate reliably without ever using bare CN alone.
    """
    der_b64 = cert.get("der_b64") or cert.get("der")
    if isinstance(der_b64, (bytes, bytearray)):
        return sha256_hex(bytes(der_b64)), True
    if isinstance(der_b64, str) and der_b64.strip():
        try:
            return sha256_hex(base64.b64decode(der_b64.strip())), True
        except Exception:
            pass

    pem = cert.get("pem")
    if isinstance(pem, str) and "BEGIN CERTIFICATE" in pem:
        body = "".join(
            ln.strip() for ln in pem.splitlines()
            if ln.strip() and not ln.strip().startswith("-----")
        )
        try:
            return sha256_hex(base64.b64decode(body)), True
        except Exception:
            pass

    if isinstance(cert.get("sha256"), str) and len(cert["sha256"].strip()) == 64:
        return cert["sha256"].strip().lower(), True

    # Deterministic fallback when raw DER is absent in historical fixtures
    subj = _clean_dn(cert.get("subject"))
    issuer = _clean_dn(cert.get("issuer"))
    serial = str(cert.get("serial") or cert.get("serial_number") or "").strip()
    nvb = parse_cert_date_iso(cert.get("not_valid_before")) or str(cert.get("not_valid_before") or "")
    nva = parse_cert_date_iso(cert.get("not_valid_after")) or str(cert.get("not_valid_after") or "")
    pk_alg = str(cert.get("public_key_algorithm") or cert.get("pk_algorithm") or "").upper()
    pk_bits = str(cert.get("public_key_bits") or cert.get("pk_bits") or "")
    sig_alg, _, _ = normalize_sig_algorithm(cert.get("signature_algorithm"))
    canonical = f"v1|{subj}|{issuer}|{serial}|{nvb}|{nva}|{pk_alg}|{pk_bits}|{sig_alg}"
    return sha256_hex(canonical.encode("utf-8")), False


def _filter_full_certificates(certs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Eliminate sslscan's bare-CN ``type='short'`` duplicate entries when full certs exist.

    Also merges ``self_signed`` boolean from matching short entries if the full entry
    lacked it (sslscan sometimes sets ``self_signed=True`` only on the short summary).
    """
    fulls = [c for c in certs if str(c.get("type") or "").lower() != "short"]
    shorts = [c for c in certs if str(c.get("type") or "").lower() == "short"]
    if not fulls:
        return shorts

    # Propagate self_signed=True from matching short cert onto full cert
    for fc in fulls:
        if fc.get("self_signed"):
            continue
        f_subj = _clean_dn(fc.get("subject"))
        f_iss = _clean_dn(fc.get("issuer"))
        if f_subj and f_iss and f_subj == f_iss:
            fc = dict(fc)
        for sc in shorts:
            s_nva = sc.get("not_valid_after")
            if s_nva and s_nva == fc.get("not_valid_after") and sc.get("self_signed"):
                fc["self_signed"] = True
                break
    return fulls


def _evaluate_cert_validity(
    nvb_iso: str | None,
    nva_iso: str | None,
    scan_dt: datetime,
    target: str,
) -> list[dict[str, Any]]:
    """Generate Group C2 certificate validity diagnostics without modifying source dates."""
    diags: list[dict[str, Any]] = []

    def _parse(iso_s: str | None) -> datetime | None:
        if not iso_s:
            return None
        try:
            return datetime.fromisoformat(iso_s.replace("Z", "+00:00")).astimezone(timezone.utc)
        except ValueError:
            return None

    dt_before = _parse(nvb_iso)
    dt_after = _parse(nva_iso)

    if dt_before is not None and dt_before.year < 1990:
        is_epoch = (1969 <= dt_before.year <= 1972) and (dt_after is None or dt_after.year <= 1975)
        diags.append({
            "code": "epoch_default_validity",
            "severity": "high",
            "target": target,
            "message": (
                f"Certificate has implausible pre-1990/epoch-default validity "
                f"({nvb_iso} to {nva_iso or 'unknown'})."
            ),
            "details": {"not_valid_before": nvb_iso, "not_valid_after": nva_iso, "epoch_default": is_epoch},
        })

    if dt_after is not None and dt_after < scan_dt:
        diags.append({
            "code": "expired_at_scan_time",
            "severity": "high",
            "target": target,
            "message": f"Certificate expired at {nva_iso} (before scan time {scan_dt.strftime('%Y-%m-%dT%H:%M:%SZ')}).",
            "details": {"not_valid_after": nva_iso},
        })

    if dt_before is not None and dt_before > scan_dt:
        diags.append({
            "code": "not_yet_valid",
            "severity": "medium",
            "target": target,
            "message": f"Certificate is not valid until {nvb_iso} (after scan time).",
            "details": {"not_valid_before": nvb_iso},
        })

    if dt_before is not None and dt_after is not None:
        span_days = (dt_after - dt_before).days
        if span_days > (20 * 365 + 5):
            diags.append({
                "code": "validity_longer_than_20_years",
                "severity": "low",
                "target": target,
                "message": f"Certificate validity spans {round(span_days / 365.25, 1)} years (> 20 years).",
                "details": {"not_valid_before": nvb_iso, "not_valid_after": nva_iso, "years": round(span_days / 365.25, 1)},
            })

    return diags


@dataclass
class EndpointInput:
    """Normalized per-endpoint evidence passed to the CBOM mapper."""

    address: str
    port: int
    protocol: str = "tls"  # "tls", "ssh", "http", "database", "smb", "unknown"
    hostname: str | None = None  # DNS/rDNS or operator-supplied name (never cert CN!)
    sni: str | None = None
    asset_category: str = "unknown"
    asset_category_confidence: float = 0.5
    asset_category_rule: str = "default"
    ciphers: list[dict[str, Any]] = field(default_factory=list)
    groups: list[dict[str, Any]] = field(default_factory=list)
    certificates: list[dict[str, Any]] = field(default_factory=list)
    # SSH: {"kex": [...], "host_key": [...], "encryption": [...], "mac": [...]} as read from SSH_MSG_KEXINIT
    ssh_algorithms: dict[str, Any] = field(default_factory=dict)
    # Other algorithms and keys, one dict each: name ("algorithm"), primitive, function, claim_type, locator,
    # params, key_size. Used for IKE, SQL Server TDS, JWKS, DNSSEC and read-only login inventories.
    extra_algorithms: list[dict[str, Any]] = field(default_factory=list)
    tool_name: str = "sslscan"
    tool_version: str = "unknown"
    raw_evidence_file: str | None = None


@dataclass
class CBOMBuildResult:
    cbom: dict[str, Any]
    diagnostics: list[dict[str, Any]]
    observations: list[dict[str, Any]]
    tested_not_supported_groups: list[dict[str, Any]]
    shared_certificates: list[dict[str, Any]]


def _slug(val: str) -> str:
    return re.sub(r"[^a-z0-9._-]+", "-", val.lower()).strip("-") or "unknown"


def build_canonical_cbom(
    *,
    job_id: str,
    target_scope: str,
    endpoints: list[EndpointInput],
    tools: list[dict[str, str]],
    scan_timestamp: str,
    scanner_id: str = "cryptoinv-agent",
    network_id: str = "default",
    authorisation_ref: str = "",
    scan_profile: str = "standard",
) -> CBOMBuildResult:
    """Build a CycloneDX 1.7 CBOM with full services, dependencies, primitives, and certs.

    Guarantees:
    - Idempotent bom-refs and serialNumber for identical inputs.
    - No CIDR in any ``evidence.occurrences[].location`` (always ``address:port``).
    - No duplicate certificates (deduplicated by DER SHA-256).
    - Cipher suites modelled under ``protocol`` components referencing primitive ``algorithm`` components.
    - No protocol version embedded in algorithm names.
    - ISO 8601 UTC dates throughout.
    """
    scan_dt = datetime.fromisoformat(scan_timestamp.replace("Z", "+00:00")).astimezone(timezone.utc)

    components_by_ref: dict[str, dict[str, Any]] = {}
    comp_occurrences: dict[str, set[str]] = {}
    services: list[dict[str, Any]] = []
    dependencies_map: dict[str, set[str]] = {}
    diagnostics: list[dict[str, Any]] = []
    observations: list[dict[str, Any]] = []
    tested_not_supported: list[dict[str, Any]] = []
    cert_endpoints: dict[str, list[str]] = {}
    cert_meta_by_ref: dict[str, dict[str, Any]] = {}

    def _add_occurrence(ref: str, loc: str) -> None:
        comp_occurrences.setdefault(ref, set()).add(loc)

    def _ensure_component(
        ref: str,
        name: str,
        crypto_props: dict[str, Any],
        loc: str,
        *,
        evidence_kind: str,
        hashes: list[dict[str, str]] | None = None,
        extra_props: list[dict[str, str]] | None = None,
    ) -> str:
        if ref not in components_by_ref:
            props: list[dict[str, str]] = [
                {"name": "scope.network_id", "value": network_id},
                {"name": "evidence.kind", "value": evidence_kind},
            ]
            if extra_props:
                props.extend(extra_props)
            comp: dict[str, Any] = {
                "bom-ref": ref,
                "type": "cryptographic-asset",
                "name": name,
                "cryptoProperties": crypto_props,
                "properties": props,
                "evidence": {"occurrences": []},
            }
            if hashes:
                comp["hashes"] = hashes
            components_by_ref[ref] = comp
        _add_occurrence(ref, loc)
        return ref

    def _add_observation(
        ep: EndpointInput,
        loc: str,
        component_ref: str,
        claim_type: str,
        function: str,
        algorithm: str,
        locator: str,
        params: dict[str, Any] | None = None,
    ) -> None:
        oid = sha256_hex(
            f"{job_id}|{network_id}|{loc}|{component_ref}|{claim_type}|{function}|{algorithm}|{locator}".encode("utf-8")
        )[:16]
        observations.append({
            "observation_id": f"OBS-{oid}",
            "component_ref": component_ref,
            "scope_network_id": network_id,
            "endpoint": {"address": ep.address, "port": ep.port, "protocol": ep.protocol},
            "claim_type": claim_type,
            "function": function,
            "algorithm": algorithm,
            "parameters": params or {},
            "tool": ep.tool_name,
            "tool_version": ep.tool_version,
            "raw_evidence_file": ep.raw_evidence_file,
            "locator": locator,
            "timestamp": scan_timestamp,
        })

    def _ensure_primitive_alg(
        name: str,
        primitive: str,
        loc: str,
        *,
        evidence_kind: str,
        mode: str | None = None,
        key_size: int | None = None,
        tag_length: int | None = None,
        curve: str | None = None,
    ) -> str:
        # Never allow protocol versions inside algorithm names (A4)
        clean_name = re.sub(r"\s*\((?:TLS|SSL)[^)]*\)\s*$", "", name.strip(), flags=re.IGNORECASE)
        ref_key = f"{primitive}|{clean_name}|{mode or ''}|{key_size or ''}|{tag_length or ''}|{curve or ''}"
        ref = f"alg:{_slug(clean_name)}:{sha256_hex(ref_key.encode('utf-8'))[:8]}"
        alg_props: dict[str, Any] = {"primitive": primitive}
        if mode:
            alg_props["mode"] = mode
        if key_size is not None and key_size > 0:
            alg_props["parameterSetIdentifier"] = str(key_size)
        if curve:
            alg_props["curve"] = curve
        extra_props: list[dict[str, str]] = []
        if tag_length is not None:
            extra_props.append({"name": "crypto.tag_length_bits", "value": str(tag_length)})
        return _ensure_component(
            ref,
            clean_name,
            {"assetType": "algorithm", "algorithmProperties": alg_props},
            loc,
            evidence_kind=evidence_kind,
            extra_props=extra_props,
        )

    for ep in endpoints:
        if "/" in ep.address:
            diagnostics.append({
                "code": "cidr_endpoint_rejected",
                "severity": "error",
                "target": ep.address,
                "message": f"Skipped CIDR '{ep.address}' as endpoint; occurrences must be address:port.",
            })
            continue

        loc = f"{ep.address}:{ep.port}"
        svc_ref = f"svc:{sha256_hex(f'{network_id}|{ep.protocol}|{loc}'.encode('utf-8'))[:16]}"
        svc_props: list[dict[str, str]] = [
            {"name": "scope.network_id", "value": network_id},
            {"name": "endpoint.address", "value": ep.address},
            {"name": "endpoint.port", "value": str(ep.port)},
            {"name": "endpoint.protocol", "value": ep.protocol},
            {"name": "asset.category", "value": ep.asset_category},
            {"name": "asset.category_confidence", "value": f"{ep.asset_category_confidence:.2f}"},
            {"name": "asset.category_rule", "value": ep.asset_category_rule},
        ]
        if ep.sni:
            svc_props.append({"name": "endpoint.sni", "value": ep.sni})

        # A1: service name comes from DNS/hostname or operator name, never certificate CN
        services.append({
            "bom-ref": svc_ref,
            "name": ep.hostname or ep.address,
            "endpoints": [f"{ep.protocol}://{loc}"],
            "properties": svc_props,
        })
        svc_deps = dependencies_map.setdefault(svc_ref, set())

        # --- Certificates (A2, A3, A7, C2) ---
        for cert in _filter_full_certificates(ep.certificates):
            digest, from_der = _cert_der_sha256(cert)
            cert_ref = f"cert:sha256:{digest[:16]}"
            subj = _clean_dn(cert.get("subject")) or f"Unknown Subject ({loc})"
            issuer = _clean_dn(cert.get("issuer")) or None
            serial = str(cert.get("serial") or cert.get("serial_number") or "").strip() or None
            nvb_iso = parse_cert_date_iso(cert.get("not_valid_before"))
            nva_iso = parse_cert_date_iso(cert.get("not_valid_after"))

            if cert.get("not_valid_before") and not nvb_iso:
                diagnostics.append({
                    "code": "unparseable_cert_date",
                    "severity": "warning",
                    "target": loc,
                    "message": f"Could not parse notValidBefore date '{cert.get('not_valid_before')}'.",
                })
            if cert.get("not_valid_after") and not nva_iso:
                diagnostics.append({
                    "code": "unparseable_cert_date",
                    "severity": "warning",
                    "target": loc,
                    "message": f"Could not parse notValidAfter date '{cert.get('not_valid_after')}'.",
                })

            diagnostics.extend(_evaluate_cert_validity(nvb_iso, nva_iso, scan_dt, loc))

            # A3: Signature algorithm component
            sig_ref: str | None = None
            raw_sig = cert.get("signature_algorithm")
            if raw_sig:
                sig_name, sig_hash, _ = normalize_sig_algorithm(raw_sig)
                sig_ref = _ensure_primitive_alg(
                    sig_name,
                    "signature",
                    loc,
                    evidence_kind="present_in_certificate",
                )
                dependencies_map.setdefault(cert_ref, set()).add(sig_ref)
                if sig_hash and sig_hash != "unknown":
                    h_ref = _ensure_primitive_alg(
                        sig_hash,
                        "hash",
                        loc,
                        evidence_kind="present_in_certificate",
                        key_size=hash_output_bits(sig_hash),
                    )
                    dependencies_map.setdefault(sig_ref, set()).add(h_ref)
                _add_observation(ep, loc, sig_ref, "present_in_certificate", "certificate_signature", sig_name, "certificate.signature_algorithm")

            # A3: Subject public key (related-crypto-material) derived ONLY from cert public key
            pk_ref: str | None = None
            pk_alg = str(cert.get("public_key_algorithm") or cert.get("pk_algorithm") or "").strip().upper()
            raw_bits = cert.get("public_key_bits") if cert.get("public_key_bits") is not None else cert.get("pk_bits")
            pk_bits: int | None = int(raw_bits) if raw_bits is not None and str(raw_bits).isdigit() else None
            if pk_alg:
                pk_primitive = "pke" if pk_alg == "RSA" else "signature"
                pk_alg_ref = _ensure_primitive_alg(
                    pk_alg,
                    pk_primitive,
                    loc,
                    evidence_kind="present_in_certificate",
                    key_size=pk_bits,
                )
                pk_ref = f"key:pub:{digest[:16]}"
                rcm_props: dict[str, Any] = {
                    "type": "public-key",
                    "algorithmRef": pk_alg_ref,
                }
                if pk_bits is not None and pk_bits > 0:
                    rcm_props["size"] = pk_bits
                pk_label = f"{pk_alg}-{pk_bits} Public Key" if pk_bits else f"{pk_alg} Public Key"
                _ensure_component(
                    pk_ref,
                    pk_label,
                    {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": rcm_props},
                    loc,
                    evidence_kind="present_in_certificate",
                )
                dependencies_map.setdefault(pk_ref, set()).add(pk_alg_ref)
                dependencies_map.setdefault(cert_ref, set()).add(pk_ref)
                _add_observation(
                    ep,
                    loc,
                    pk_ref,
                    "present_in_certificate",
                    "certificate_public_key",
                    pk_alg,
                    "certificate.subject_public_key",
                    {"key_bits": pk_bits},
                )

            cert_props: dict[str, Any] = {
                "subjectName": subj,
                "certificateFormat": "X.509",
            }
            if serial:
                cert_props["serialNumber"] = serial
            if issuer:
                cert_props["issuerName"] = issuer
            if nvb_iso:
                cert_props["notValidBefore"] = nvb_iso
            if nva_iso:
                cert_props["notValidAfter"] = nva_iso
            if sig_ref:
                cert_props["signatureAlgorithmRef"] = sig_ref
            if pk_ref:
                cert_props["subjectPublicKeyRef"] = pk_ref

            cert_extra_props: list[dict[str, str]] = [
                {"name": "certificate.fingerprint_source", "value": "der_sha256" if from_der else "canonical_fields_sha256"},
            ]
            if cert.get("self_signed") is not None:
                cert_extra_props.append({"name": "certificate.self_signed", "value": "true" if cert.get("self_signed") else "false"})

            _ensure_component(
                cert_ref,
                subj,
                {"assetType": "certificate", "certificateProperties": cert_props},
                loc,
                evidence_kind="present_in_certificate",
                hashes=[{"alg": "SHA-256", "content": digest}],
                extra_props=cert_extra_props,
            )
            svc_deps.add(cert_ref)
            cert_endpoints.setdefault(cert_ref, [])
            if loc not in cert_endpoints[cert_ref]:
                cert_endpoints[cert_ref].append(loc)
            cert_meta_by_ref[cert_ref] = {"subject": subj, "issuer": issuer, "sha256": digest}
            _add_observation(
                ep,
                loc,
                cert_ref,
                "present_in_certificate",
                "certificate",
                subj,
                "certificate",
                {"sha256": digest, "not_valid_before": nvb_iso, "not_valid_after": nva_iso},
            )

        # --- Protocols & Cipher Suites (A4, A5) ---
        suites_by_proto: dict[tuple[str, str], list[dict[str, Any]]] = {}
        for c in ep.ciphers:
            raw_cname = str(c.get("cipher") or "").strip()
            if not raw_cname:
                continue
            status_val = str(c.get("status") or "accepted").lower()
            if status_val in ("rejected", "not_supported", "failed"):
                continue
            proto_type, proto_ver = normalize_protocol_version(c.get("sslversion") or c.get("protocol"))
            suites_by_proto.setdefault((proto_type, proto_ver), []).append(c)

        for (proto_type, proto_ver), clist in sorted(suites_by_proto.items()):
            proto_ref = f"proto:{proto_type}:{_slug(proto_ver)}:{sha256_hex(f'{network_id}|{loc}|{proto_type}|{proto_ver}'.encode('utf-8'))[:10]}"
            proto_deps = dependencies_map.setdefault(proto_ref, set())
            cipher_suite_objs: list[dict[str, Any]] = []
            seen_suite_names: set[str] = set()

            for c in clist:
                raw_cname = str(c.get("cipher") or "").strip()
                spec: CipherSuiteSpec | None = lookup_cipher_suite(raw_cname)
                ev_kind = "negotiated" if str(c.get("status") or "").lower() == "preferred" else "offered_by_server"

                if spec is None:
                    diagnostics.append({
                        "code": "unmapped_cipher_suite",
                        "severity": "warning",
                        "target": loc,
                        "message": f"Cipher suite '{raw_cname}' ({proto_ver}) is not in the mapping table; emitted without guessed primitive fields.",
                    })
                    if raw_cname not in seen_suite_names:
                        seen_suite_names.add(raw_cname)
                        cipher_suite_objs.append({"name": raw_cname})
                    continue

                if spec.iana_name in seen_suite_names:
                    continue
                seen_suite_names.add(spec.iana_name)

                suite_alg_refs: list[str] = []

                # 1) Cipher primitive
                c_ref = _ensure_primitive_alg(
                    spec.cipher,
                    spec.primitive,
                    loc,
                    evidence_kind=ev_kind,
                    mode=spec.mode,
                    key_size=spec.key_size,
                    tag_length=spec.tag_length,
                )
                suite_alg_refs.append(c_ref)
                proto_deps.add(c_ref)

                # 2) Key exchange primitive (for TLS <= 1.2)
                if spec.key_exchange not in ("TLS13-KEX", ""):
                    kex_prim = "pke" if spec.key_exchange == "RSA" else "key-agree"
                    k_ref = _ensure_primitive_alg(spec.key_exchange, kex_prim, loc, evidence_kind=ev_kind)
                    suite_alg_refs.append(k_ref)
                    proto_deps.add(k_ref)

                # 3) Authentication primitive
                if spec.authentication not in ("TLS13-AUTH", "ANON", ""):
                    a_ref = _ensure_primitive_alg(spec.authentication, "signature", loc, evidence_kind=ev_kind)
                    if a_ref not in suite_alg_refs:
                        suite_alg_refs.append(a_ref)
                    proto_deps.add(a_ref)

                # 4) Hash primitive
                if spec.hash_alg:
                    h_ref = _ensure_primitive_alg(
                        spec.hash_alg,
                        "hash",
                        loc,
                        evidence_kind=ev_kind,
                        key_size=hash_output_bits(spec.hash_alg),
                    )
                    suite_alg_refs.append(h_ref)
                    proto_deps.add(h_ref)

                cipher_suite_objs.append({
                    "name": spec.iana_name,
                    "identifiers": list(spec.identifiers),
                    "algorithms": suite_alg_refs,
                })
                _add_observation(
                    ep,
                    loc,
                    proto_ref,
                    "negotiated" if ev_kind == "negotiated" else "offered",
                    "cipher_suite",
                    spec.iana_name,
                    f"cipher:{proto_ver}:{spec.iana_name}",
                    {"key_size": spec.key_size, "tag_length": spec.tag_length, "mode": spec.mode},
                )

            proto_label = f"TLS {proto_ver}" if not proto_ver.startswith("SSL") else proto_ver
            _ensure_component(
                proto_ref,
                f"{proto_label} ({loc})",
                {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": proto_type,
                        "version": proto_ver,
                        "cipherSuites": cipher_suite_objs,
                    },
                },
                loc,
                evidence_kind="offered_by_server",
            )
            svc_deps.add(proto_ref)

        # --- Key-Agreement Groups (A6: accepted only; tested-not-supported -> coverage) ---
        for g in ep.groups:
            gname = str(g.get("name") or "").strip()
            if not gname:
                continue
            g_accepted = g.get("accepted")
            g_status = str(g.get("status") or "").lower()
            if g_accepted is False or g_status in ("not_supported", "rejected", "tested_not_supported"):
                tested_not_supported.append({
                    "endpoint": loc,
                    "group": gname,
                    "probe_tool": ep.tool_name,
                    "status": "tested_not_supported",
                })
                continue

            is_kem = any(k in gname.upper() for k in ("MLKEM", "ML-KEM", "KYBER"))
            ev_kind = "negotiated" if g_status == "negotiated" else "offered_by_server"
            g_bits = int(g["bits"]) if g.get("bits") is not None and str(g["bits"]).isdigit() else None
            g_ref = _ensure_primitive_alg(
                gname,
                "kem" if is_kem else "key-agree",
                loc,
                evidence_kind=ev_kind,
                key_size=g_bits,
                curve=gname if not is_kem else None,
            )
            svc_deps.add(g_ref)
            _add_observation(
                ep,
                loc,
                g_ref,
                "negotiated" if ev_kind == "negotiated" else "offered",
                "key_exchange_group",
                gname,
                f"group:{gname}",
                {"bits": g_bits, "hybrid_pqc": is_kem},
            )

        # --- SSH algorithms offered by the server (SSH_MSG_KEXINIT) ---
        ssh = ep.ssh_algorithms or {}
        for field_name, function in (("kex", "ssh_key_exchange"), ("host_key", "ssh_host_key"),
                                     ("encryption", "ssh_cipher"), ("mac", "ssh_mac")):
            for aname in ssh.get(field_name) or []:
                aname = str(aname).strip()
                if not aname or aname.lower() == "none" or aname.startswith("ext-info-") or aname.startswith("kex-strict-"):
                    continue
                low = aname.lower()
                if field_name == "kex":
                    primitive = "kem" if any(k in low for k in ("mlkem", "sntrup", "kyber")) else "key-agree"
                elif field_name == "host_key":
                    primitive = "signature"
                elif field_name == "mac":
                    primitive = "mac"
                elif "gcm" in low or "chacha20-poly1305" in low:
                    primitive = "ae"
                elif "arcfour" in low or "rc4" in low:
                    primitive = "stream-cipher"
                else:
                    primitive = "block-cipher"
                a_ref = _ensure_primitive_alg(aname, primitive, loc, evidence_kind="offered_by_server")
                svc_deps.add(a_ref)
                _add_observation(ep, loc, a_ref, "offered", function, aname, f"ssh:{field_name}:{aname}",
                                 {"hybrid_pqc": primitive == "kem"} if field_name == "kex" else {})

        # --- Algorithms and keys from asset-type checks and logins ---
        for rec in ep.extra_algorithms or []:
            aname = str(rec.get("algorithm") or "").strip()
            if not aname:
                continue
            claim = str(rec.get("claim_type") or "observed")
            a_ref = _ensure_primitive_alg(aname, str(rec.get("primitive") or "unknown"), loc, evidence_kind=claim,
                                          key_size=rec.get("key_size"))
            svc_deps.add(a_ref)
            _add_observation(ep, loc, a_ref, claim, str(rec.get("function") or "algorithm"), aname,
                             str(rec.get("locator") or aname), rec.get("params") or {})

    # Finalize sorted occurrences on every component
    components: list[dict[str, Any]] = []
    for ref in sorted(components_by_ref.keys()):
        comp = components_by_ref[ref]
        locs = sorted(comp_occurrences.get(ref, set()))
        comp["evidence"] = {"occurrences": [{"location": loc} for loc in locs]}
        components.append(comp)

    # A2: shared_certificate observations when a distinct cert appears on >1 endpoint
    shared_certificates: list[dict[str, Any]] = []
    for cert_ref, eps in sorted(cert_endpoints.items()):
        if len(eps) > 1:
            meta = cert_meta_by_ref[cert_ref]
            shared_entry = {
                "flag": "shared_certificate",
                "component_ref": cert_ref,
                "subject": meta["subject"],
                "sha256": meta["sha256"],
                "endpoints": sorted(eps),
                "endpoint_count": len(eps),
            }
            shared_certificates.append(shared_entry)
            observations.append({
                "observation_id": f"OBS-{sha256_hex(f'shared|{job_id}|{cert_ref}'.encode('utf-8'))[:16]}",
                "component_ref": cert_ref,
                "scope_network_id": network_id,
                "claim_type": "present_in_certificate",
                "function": "shared_certificate",
                "algorithm": meta["subject"],
                "parameters": {"endpoints": sorted(eps), "endpoint_count": len(eps)},
                "tool": scanner_id,
                "tool_version": AGENT_VERSION,
                "raw_evidence_file": None,
                "locator": "certificate.shared",
                "timestamp": scan_timestamp,
            })

    # Build CycloneDX dependencies array (only referencing valid bom-refs)
    valid_refs = set(components_by_ref.keys()) | {s["bom-ref"] for s in services}
    dependencies: list[dict[str, Any]] = []
    for ref in sorted(dependencies_map.keys()):
        if ref not in valid_refs:
            continue
        deps = sorted(d for d in dependencies_map[ref] if d in valid_refs and d != ref)
        if deps:
            dependencies.append({"ref": ref, "dependsOn": deps})

    # A9: metadata.tools (agent + underlying scanners)
    tool_components: list[dict[str, Any]] = [
        {"type": "application", "name": "cryptoinv-agent", "version": AGENT_VERSION}
    ]
    seen_tools = {"cryptoinv-agent"}
    for t in tools:
        tname = str(t.get("name") or "").strip()
        tver = str(t.get("version") or "unknown").strip()
        if tname and tname not in seen_tools:
            seen_tools.add(tname)
            tool_components.append({"type": "application", "name": tname, "version": tver})

    meta_props: list[dict[str, str]] = [
        {"name": "scan.job_id", "value": job_id},
        {"name": "scanner.id", "value": scanner_id},
        {"name": "scope.network_id", "value": network_id},
        {"name": "scan.profile", "value": scan_profile},
        {"name": "cbom.schema_version", "value": CBOM_SCHEMA_VERSION},
    ]
    if authorisation_ref:
        meta_props.append({"name": "scope.authorisation_ref", "value": authorisation_ref})

    # Idempotent serialNumber derived from job_id + scope + sorted refs
    serial_seed = f"{job_id}|{network_id}|{target_scope}|" + ",".join(sorted(valid_refs))
    cbom: dict[str, Any] = {
        "$schema": "http://cyclonedx.org/schema/bom-1.7.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": CBOM_SCHEMA_VERSION,
        "serialNumber": deterministic_uuid(serial_seed),
        "version": 1,
        "metadata": {
            "timestamp": scan_timestamp,
            "component": {
                "bom-ref": f"scope:{sha256_hex(f'{network_id}|{target_scope}'.encode('utf-8'))[:12]}",
                "type": "application",
                "name": target_scope,
                "properties": [{"name": "scope.network_id", "value": network_id}],
            },
            "tools": {"components": tool_components},
            "properties": meta_props,
        },
        "components": components,
        "services": services,
        "dependencies": dependencies,
    }

    return CBOMBuildResult(
        cbom=cbom,
        diagnostics=diagnostics,
        observations=observations,
        tested_not_supported_groups=tested_not_supported,
        shared_certificates=shared_certificates,
    )
