"""Canonical findings evaluator, port coverage builder, asset classifier, and bundle assembler.

Implements Group B (B1–B10) and Group C (C1–C3) so that a single canonical JSON bundle
drives the CBOM, coverage.json, findings.json, manifest.json, and generated text report.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .cbom_builder import (
    AGENT_VERSION,
    CBOM_SCHEMA_VERSION,
    CBOMBuildResult,
    EndpointInput,
    _cert_der_sha256,
    _filter_full_certificates,
    build_canonical_cbom,
    sha256_hex,
    utc_now_iso,
)
from .cipher_suites import (
    hash_output_bits,
    is_deprecated_protocol,
    lookup_cipher_suite,
    normalize_protocol_version,
    normalize_sig_algorithm,
    parse_cert_date_iso,
)

RULES_PATH = Path(__file__).resolve().parent / "rules" / "findings_rules.yaml"

# Default TCP ports scanned during subnet/host discovery
DEFAULT_SCANNED_PORTS: tuple[int, ...] = (22, 80, 443, 445, 1433, 3306, 5432, 8080, 8443)

# Protocols requiring a dedicated STARTTLS/protocol-upgrade probe (not raw TLS)
NON_RAW_TLS_PORTS: dict[int, str] = {
    445: "smb",
    3306: "mysql",
    5432: "postgresql",
    1433: "mssql",
    1521: "oracle",
}

# Hybrid PQC probe support check: tools/versions known to probe ML-KEM / hybrid groups
HYBRID_PQC_CAPABLE_TOOLS: tuple[str, ...] = ("pqcscan", "openssl-3.5", "oqs")


def load_findings_rules(path: Path = RULES_PATH) -> dict[str, Any]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    by_id = {r["rule_id"]: r for r in (data.get("rules") or []) if "rule_id" in r}
    return {"rules_version": str(data.get("rules_version") or "1.0.0"), "rules": by_id}


def classify_host_category(
    open_ports: list[int],
    certificates: list[dict[str, Any]],
    hostname: str | None = None,
) -> tuple[str, float, str]:
    """Classify a host into typed categories with confidence and documented rule (Group B9).

    Avoids catch-all buckets like 'Web servers / embedded & media servers'.
    """
    ports = set(int(p) for p in open_ports)
    cert_text = " ".join(
        f"{c.get('subject', '')} {c.get('issuer', '')}" for c in (certificates or [])
    ).lower()
    host_text = (hostname or "").lower()

    if ports & {3306, 5432, 1433, 1521, 6379, 27017}:
        return "database_service", 0.90, "open_database_port"
    if "routerlogin" in cert_text or "netgear" in cert_text or "router" in host_text or "gateway" in host_text:
        return "network_router", 0.90, "router_certificate_or_hostname_signature"
    if "tcl tv" in cert_text or "widevine" in cert_text or "cast ica" in cert_text or "dtv" in cert_text or "samsung seri" in cert_text:
        return "smart_tv_media_device", 0.90, "media_cast_or_dtv_certificate_signature"
    if "embeddedsofteware" in cert_text or "embedded" in cert_text:
        return "embedded_iot_device", 0.85, "embedded_firmware_certificate_signature"
    if 445 in ports and not (ports & {80, 443, 8080, 8443}):
        return "file_share_smb_host", 0.85, "smb_port_445_only"
    if ports == {80}:
        return "http_plaintext_service", 0.80, "port_80_only_no_tls"
    if ports & {443, 8443}:
        # Check for 32-hex device-ID CNs typical of embedded appliances
        for c in certificates or []:
            subj = str(c.get("subject") or "")
            if re.search(r"CN=[0-9a-f]{32}\b", subj, flags=re.IGNORECASE):
                return "embedded_iot_device", 0.80, "hex_device_cn_tls_appliance"
        return "tls_web_service", 0.75, "tls_port_443_or_8443"
    if 22 in ports:
        return "ssh_server", 0.90, "ssh_port_22"
    return "unclassified_host", 0.30, "no_matching_fingerprint_rule"


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        return datetime.fromisoformat(str(raw).replace("Z", "+00:00")).astimezone(timezone.utc)
    except ValueError:
        return None


def _compute_timing(
    *,
    created_at: str | None,
    queued_at: str | None,
    started_at: str | None,
    finished_at: str | None,
    reported_duration: float | None = None,
) -> dict[str, Any]:
    """Compute separated queue_duration_seconds and execution_duration_seconds (Group B7)."""
    dt_created = _parse_iso_dt(created_at)
    dt_queued = _parse_iso_dt(queued_at) or dt_created
    dt_started = _parse_iso_dt(started_at)
    dt_finished = _parse_iso_dt(finished_at)

    exec_dur: float | None = None
    queue_dur: float | None = None
    wall_dur: float | None = None

    if dt_started and dt_finished:
        exec_dur = round(max(0.0, (dt_finished - dt_started).total_seconds()), 2)
    elif reported_duration is not None:
        exec_dur = round(float(reported_duration), 2)

    if dt_queued and dt_started:
        queue_dur = round(max(0.0, (dt_started - dt_queued).total_seconds()), 2)
    elif dt_created and dt_finished and exec_dur is not None:
        wall_total = max(0.0, (dt_finished - dt_created).total_seconds())
        queue_dur = round(max(0.0, wall_total - exec_dur), 2)

    if dt_created and dt_finished:
        wall_dur = round(max(0.0, (dt_finished - dt_created).total_seconds()), 2)

    return {
        "created_at": dt_created.strftime("%Y-%m-%dT%H:%M:%SZ") if dt_created else created_at,
        "queued_at": dt_queued.strftime("%Y-%m-%dT%H:%M:%SZ") if dt_queued else queued_at,
        "started_at": dt_started.strftime("%Y-%m-%dT%H:%M:%SZ") if dt_started else started_at,
        "finished_at": dt_finished.strftime("%Y-%m-%dT%H:%M:%SZ") if dt_finished else finished_at,
        "execution_duration_seconds": exec_dur,
        "queue_duration_seconds": queue_dur,
        "total_wall_seconds": wall_dur,
    }


def _check_pqc_probe_capability(tools: list[dict[str, str]]) -> tuple[bool, str]:
    """Determine whether the configured toolset actually probes hybrid PQC groups (Group B6)."""
    for t in tools:
        name = str(t.get("name") or "").lower()
        ver = str(t.get("version") or "").lower()
        if "pqcscan" in name:
            return True, f"pqcscan {t.get('version', 'installed')}"
        if "openssl" in name and re.search(r"3\.[5-9]|4\.", ver):
            return True, f"openssl {t.get('version', '')}"
    return False, "No hybrid PQC probe tool (e.g. pqcscan or OpenSSL >= 3.5 hybrid probe) executed"


def build_canonical_bundle(
    *,
    job_id: str,
    target_scope: str,
    hosts_data: list[dict[str, Any]],
    tools: list[dict[str, str]],
    scan_timestamp: str,
    scanner_id: str = "cryptoinv-agent",
    network_id: str = "default",
    authorisation_ref: str = "",
    scan_profile: str = "standard",
    created_at: str | None = None,
    queued_at: str | None = None,
    started_at: str | None = None,
    finished_at: str | None = None,
    reported_duration: float | None = None,
    scanned_ports_default: tuple[int, ...] = DEFAULT_SCANNED_PORTS,
    probe_method: str = "tcp_connect_and_sslscan",
    status: str = "Completed",
    application_name: str = "",
    environment: str = "",
    hosting_type: str = "",
) -> dict[str, Any]:
    """Build the complete canonical JSON bundle (CBOM, findings, coverage, diagnostics, manifest).

    Every count in the report, CSV, and dashboard is derived strictly from this JSON bundle.
    """
    rules_doc = load_findings_rules()
    rules = rules_doc["rules"]
    scan_dt = _parse_iso_dt(scan_timestamp) or datetime.now(timezone.utc)
    ts_utc = scan_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

    # Determine address space size if target_scope is a CIDR
    total_addresses = len(hosts_data)
    if "/" in target_scope:
        try:
            net = ipaddress.ip_network(target_scope, strict=False)
            total_addresses = max(0, net.num_addresses - (2 if net.version == 4 and net.prefixlen <= 30 else 0))
        except ValueError:
            pass

    pqc_probed, pqc_probe_desc = _check_pqc_probe_capability(tools)
    sslscan_ver = next((t.get("version", "unknown") for t in tools if t.get("name") == "sslscan"), "unknown")

    endpoints: list[EndpointInput] = []
    host_records: list[dict[str, Any]] = []
    per_host_coverage: list[dict[str, Any]] = []
    extra_diagnostics: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    # Separate key-size summaries (Group B10)
    public_key_sizes: dict[str, set[int]] = {}
    symmetric_key_sizes: dict[str, set[int]] = {}
    hash_sizes: dict[str, set[int]] = {}

    # Track per-rule affected endpoints for single canonical findings list (Group B1 & B2)
    rule_hits: dict[str, dict[str, Any]] = {}

    def _record_finding_hit(
        rule_id: str,
        endpoint_loc: str,
        host_ip: str,
        detail: str,
        evidence_ref: str = "",
    ) -> None:
        rdef = rules.get(rule_id)
        if not rdef:
            return
        entry = rule_hits.setdefault(
            rule_id,
            {
                "rule_id": rule_id,
                "category": rdef["category"],
                "severity": rdef["severity"],
                "title": rdef["title"],
                "affected_endpoints": set(),
                "affected_hosts": set(),
                "evidence_refs": set(),
                "details": [],
            },
        )
        entry["affected_endpoints"].add(endpoint_loc)
        entry["affected_hosts"].add(host_ip)
        if evidence_ref:
            entry["evidence_refs"].add(evidence_ref)
        entry["details"].append({"endpoint": endpoint_loc, "host": host_ip, "detail": detail})

    tls_host_count = 0
    non_tls_host_count = 0

    for h in hosts_data:
        ip = str(h.get("host") or h.get("ip") or "").strip()
        if not ip:
            continue
        open_ports = sorted(set(int(p.get("port") if isinstance(p, dict) else p) for p in (h.get("open_ports") or [])))
        tls_ports_raw = sorted(set(int(p) for p in (h.get("tls_ports") or [])))
        scanned_ports = sorted(set(int(p) for p in (h.get("ports_scanned") or scanned_ports_default)) | set(open_ports))
        closed_ports = sorted(set(scanned_ports) - set(open_ports))
        filtered_ports = sorted(set(int(p) for p in (h.get("filtered_ports") or [])))

        full_certs = _filter_full_certificates(list(h.get("certificates") or []))
        ciphers = list(h.get("ciphers") or [])
        groups = list(h.get("groups") or [])

        # B9: Asset name from DNS/operator only; certificate CN kept separate
        dns_name = h.get("dns_name") or h.get("hostname") or None
        cert_cn = None
        if full_certs:
            m_cn = re.search(r"CN=([^/,]+)", str(full_certs[0].get("subject") or ""))
            if m_cn:
                cert_cn = m_cn.group(1).strip()

        cat, cat_conf, cat_rule = classify_host_category(open_ports, full_certs, dns_name)

        # Determine whether TLS was actually observed (has ciphers or certs)
        has_tls_evidence = bool(ciphers or full_certs)
        if has_tls_evidence:
            tls_host_count += 1
        else:
            non_tls_host_count += 1

        # Determine non-TLS port assessment status (Group B4)
        unsupported_proto_ports = [p for p in open_ports if p in NON_RAW_TLS_PORTS]
        if has_tls_evidence:
            tls_assessment_status = "assessed"
            tls_assessment_note = f"TLS assessed on port(s) {', '.join(str(p) for p in (tls_ports_raw or open_ports))}"
        elif unsupported_proto_ports:
            protos_str = ", ".join(f"{NON_RAW_TLS_PORTS[p].upper()}:{p}" for p in unsupported_proto_ports)
            tls_assessment_status = "not_assessed: TLS probe unsupported for this protocol"
            tls_assessment_note = (
                f"not_assessed: TLS probe unsupported for this protocol ({protos_str}); "
                f"no protocol-specific STARTTLS/encryption negotiation probe was executed."
            )
            extra_diagnostics.append({
                "code": "tls_probe_unsupported",
                "severity": "info",
                "target": ip,
                "message": tls_assessment_note,
            })
            warnings.append({
                "code": "TLS_PROBE_UNSUPPORTED",
                "target": ip,
                "stage": "collect",
                "message": tls_assessment_note,
            })
        else:
            tls_assessment_status = "no_tls_observed on scanned ports"
            tls_assessment_note = (
                f"no_tls_observed on scanned ports ({', '.join(str(p) for p in scanned_ports)}); "
                f"open port(s): {', '.join(str(p) for p in open_ports) or 'none'}."
            )
            primary_port = open_ports[0] if open_ports else 80
            _record_finding_hit(
                "SVC-NO-TLS-OBSERVED",
                f"{ip}:{primary_port}",
                ip,
                tls_assessment_note,
            )

        # Per-host port coverage (Group B5)
        per_host_coverage.append({
            "identity": {"scope": target_scope, "network_id": network_id, "address": ip},
            "address": ip,
            "ports_scanned": scanned_ports,
            "open_ports": open_ports,
            "closed_ports": closed_ports,
            "filtered_ports": filtered_ports,
            "not_scanned_note": "Ports outside the configured probe list were not scanned.",
            "probe_method": probe_method,
            "tls_ports": tls_ports_raw if has_tls_evidence else [],
            "tls_assessment_status": tls_assessment_status,
        })

        # Build EndpointInput(s) for CBOM
        if has_tls_evidence:
            ep_ports = tls_ports_raw or [p for p in open_ports if p in (443, 8443, 8080)] or [443]
            for idx, pnum in enumerate(ep_ports):
                endpoints.append(
                    EndpointInput(
                        address=ip,
                        port=pnum,
                        protocol="tls",
                        hostname=dns_name or ip,
                        sni=h.get("sni"),
                        asset_category=cat,
                        asset_category_confidence=cat_conf,
                        asset_category_rule=cat_rule,
                        ciphers=ciphers if idx == 0 else [],
                        groups=groups if idx == 0 else [],
                        certificates=full_certs if idx == 0 else [],
                        tool_name="sslscan",
                        tool_version=sslscan_ver,
                        raw_evidence_file=h.get("raw_evidence_file"),
                    )
                )
        else:
            for pnum in (open_ports or [0]):
                proto_name = NON_RAW_TLS_PORTS.get(pnum, "http" if pnum in (80, 8080) else "tcp")
                endpoints.append(
                    EndpointInput(
                        address=ip,
                        port=pnum,
                        protocol=proto_name,
                        hostname=dns_name or ip,
                        asset_category=cat,
                        asset_category_confidence=cat_conf,
                        asset_category_rule=cat_rule,
                        tool_name="tcp_connect",
                        tool_version=AGENT_VERSION,
                    )
                )

        # Evaluate findings per host (Group B2 & B3)
        primary_tls_port = (tls_ports_raw[0] if tls_ports_raw else (open_ports[0] if open_ports else 443))
        primary_loc = f"{ip}:{primary_tls_port}"

        host_protocols: set[str] = set()
        host_weak_ciphers: set[str] = set()
        host_deprecated_protos: set[str] = set()
        host_cert_issues: list[str] = []

        for c in ciphers:
            cname = str(c.get("cipher") or "").strip()
            if not cname:
                continue
            _, pver = normalize_protocol_version(c.get("sslversion") or c.get("protocol"))
            proto_label = pver if pver.startswith("SSL") else f"TLS {pver}"
            host_protocols.add(proto_label)
            if is_deprecated_protocol(pver):
                host_deprecated_protos.add(proto_label)
            spec = lookup_cipher_suite(cname)
            if spec:
                if spec.key_size and spec.key_size > 0:
                    symmetric_key_sizes.setdefault(spec.cipher, set()).add(spec.key_size)
                if spec.hash_alg:
                    hbits = hash_output_bits(spec.hash_alg)
                    if hbits:
                        hash_sizes.setdefault(spec.hash_alg, set()).add(hbits)
                if spec.weak:
                    host_weak_ciphers.add(f"{spec.iana_name} ({spec.weak_reason})")

        if host_deprecated_protos:
            _record_finding_hit(
                "TLS-DEPRECATED-PROTO",
                primary_loc,
                ip,
                f"Deprecated protocol(s) enabled: {', '.join(sorted(host_deprecated_protos))}",
            )
            warnings.append({
                "code": "DEPRECATED_PROTOCOL",
                "target": primary_loc,
                "stage": "evaluate",
                "message": f"Deprecated protocol(s) enabled: {', '.join(sorted(host_deprecated_protos))}",
            })

        if host_weak_ciphers:
            _record_finding_hit(
                "TLS-WEAK-CIPHER",
                primary_loc,
                ip,
                f"Weak cipher suite(s): {', '.join(sorted(host_weak_ciphers))}",
            )

        for cert in full_certs:
            digest, _ = _cert_der_sha256(cert)
            cert_ref = f"cert:sha256:{digest[:16]}"
            pk_alg = str(cert.get("public_key_algorithm") or cert.get("pk_algorithm") or "").upper()
            raw_bits = cert.get("public_key_bits") if cert.get("public_key_bits") is not None else cert.get("pk_bits")
            pk_bits = int(raw_bits) if raw_bits is not None and str(raw_bits).isdigit() else None
            if pk_alg and pk_bits:
                public_key_sizes.setdefault(pk_alg, set()).add(pk_bits)
                if pk_alg == "RSA" and pk_bits < 2048:
                    _record_finding_hit("CERT-WEAK-KEY", primary_loc, ip, f"{pk_alg}-{pk_bits} (< 2048 bits)", cert_ref)
                    host_cert_issues.append(f"RSA-{pk_bits}")

            sig_name, sig_hash, sig_weak = normalize_sig_algorithm(cert.get("signature_algorithm"))
            if sig_hash and sig_hash != "unknown":
                hbits = hash_output_bits(sig_hash)
                if hbits:
                    hash_sizes.setdefault(sig_hash, set()).add(hbits)
            if sig_weak:
                _record_finding_hit("CERT-WEAK-SIG", primary_loc, ip, f"Weak signature algorithm: {sig_name}", cert_ref)
                host_cert_issues.append(f"weak_sig:{sig_name}")

            nvb_iso = parse_cert_date_iso(cert.get("not_valid_before"))
            nva_iso = parse_cert_date_iso(cert.get("not_valid_after"))
            dt_before = _parse_iso_dt(nvb_iso)
            dt_after = _parse_iso_dt(nva_iso)

            # Group B3: classify epoch-default / pre-1990 as invalid_validity_period, past valid dates as expired
            if dt_before is not None and dt_before.year < 1990:
                _record_finding_hit(
                    "CERT-INVALID-VALIDITY",
                    primary_loc,
                    ip,
                    f"invalid_validity_period ({nvb_iso} to {nva_iso or 'unknown'})",
                    cert_ref,
                )
                host_cert_issues.append("invalid_validity_period")
            elif dt_after is not None and dt_after < scan_dt:
                _record_finding_hit(
                    "CERT-EXPIRED",
                    primary_loc,
                    ip,
                    f"expired at {nva_iso}",
                    cert_ref,
                )
                host_cert_issues.append("expired")

            if cert.get("self_signed") or (
                cert.get("subject") and cert.get("issuer") and str(cert["subject"]).strip() == str(cert["issuer"]).strip()
            ):
                _record_finding_hit("CERT-SELF-SIGNED", primary_loc, ip, f"Self-signed certificate: {cert.get('subject')}", cert_ref)
                host_cert_issues.append("self_signed")

        # Group B6: Honest PQC assessment per host
        has_hybrid = any(
            any(k in str(g.get("name") or "").upper() for k in ("MLKEM", "ML-KEM", "KYBER"))
            and g.get("accepted") is not False
            for g in groups
        )
        if not has_tls_evidence:
            host_pqc_status = "not_applicable"
        elif has_hybrid:
            host_pqc_status = "hybrid_pqc_observed"
        elif not pqc_probed:
            host_pqc_status = "not_assessed"
        else:
            host_pqc_status = "no_hybrid_or_pqc_detected"
            _record_finding_hit(
                "QUANTUM-CLASSICAL-KEX",
                primary_loc,
                ip,
                f"No hybrid or post-quantum key exchange detected in tested set ({pqc_probe_desc})",
            )

        host_records.append({
            "identity": {"scope": target_scope, "network_id": network_id, "address": ip},
            "address": ip,
            "dns_name": dns_name,
            "certificate_cn": cert_cn,
            "category": cat,
            "category_confidence": cat_conf,
            "category_rule": cat_rule,
            "open_ports": open_ports,
            "ports_scanned": scanned_ports,
            "tls_ports": tls_ports_raw if has_tls_evidence else [],
            "tls_assessment_status": tls_assessment_status,
            "protocols": sorted(host_protocols),
            "pqc_status": host_pqc_status,
            "cert_issues": host_cert_issues,
        })

    # Build canonical CycloneDX 1.7 CBOM (Group A1–A9)
    cbom_res: CBOMBuildResult = build_canonical_cbom(
        job_id=job_id,
        target_scope=target_scope,
        endpoints=endpoints,
        tools=tools,
        scan_timestamp=ts_utc,
        scanner_id=scanner_id,
        network_id=network_id,
        authorisation_ref=authorisation_ref,
        scan_profile=scan_profile,
    )

    # Record CERT-SHARED findings from CBOM shared_certificates (Group A2 & B2)
    for sc in cbom_res.shared_certificates:
        for ep_loc in sc["endpoints"]:
            ep_ip = ep_loc.rsplit(":", 1)[0]
            _record_finding_hit(
                "CERT-SHARED",
                ep_loc,
                ep_ip,
                f"Shared certificate ({sc['subject']}) used across {sc['endpoint_count']} endpoints",
                sc["component_ref"],
            )

    # Finalize single canonical findings list (Group B1)
    canonical_findings: list[dict[str, Any]] = []
    for rule_id in sorted(rule_hits.keys()):
        hit = rule_hits[rule_id]
        eps = sorted(hit["affected_endpoints"])
        hosts_list = sorted(hit["affected_hosts"])
        fid = f"FND-{sha256_hex(f'{job_id}|{rule_id}'.encode('utf-8'))[:10]}"
        canonical_findings.append({
            "finding_id": fid,
            "rule_id": rule_id,
            "category": hit["category"],
            "severity": hit["severity"],
            "title": hit["title"],
            "affected_endpoint_count": len(eps),
            "affected_host_count": len(hosts_list),
            "affected_endpoints": eps,
            "affected_hosts": hosts_list,
            "evidence_refs": sorted(hit["evidence_refs"]),
            "details": hit["details"],
        })

    all_diagnostics = cbom_res.diagnostics + extra_diagnostics
    if warnings and status.lower() == "completed":
        status = "Completed with Warnings"

    timing = _compute_timing(
        created_at=created_at,
        queued_at=queued_at,
        started_at=started_at,
        finished_at=finished_at or ts_utc,
        reported_duration=reported_duration,
    )

    distinct_certs = [
        c for c in cbom_res.cbom["components"]
        if (c.get("cryptoProperties") or {}).get("assetType") == "certificate"
    ]

    # Group B6: PQC summary statement (no 'PQC-ready' ratio!)
    pqc_summary = {
        "probed": pqc_probed,
        "probe_tool": pqc_probe_desc,
        "tls_hosts_assessed": tls_host_count if pqc_probed else 0,
        "non_tls_hosts_not_applicable": non_tls_host_count,
        "statement": (
            f"No hybrid or post-quantum key exchange detected in the tested set ({pqc_probe_desc})."
            if pqc_probed
            else f"not_assessed: {pqc_probe_desc}."
        ),
    }

    coverage_doc = {
        "schema_version": "2.0",
        "job_id": job_id,
        "scope": target_scope,
        "network_id": network_id,
        "timestamp": ts_utc,
        "live_hosts": len(host_records),
        "total_addresses": total_addresses,
        "tls_hosts": tls_host_count,
        "non_tls_hosts": non_tls_host_count,
        "tested_not_supported_groups": cbom_res.tested_not_supported_groups,
        "hosts": per_host_coverage,
    }

    key_length_summary = {
        "public_keys": {alg: sorted(bits) for alg, bits in sorted(public_key_sizes.items())},
        "symmetric_keys": {alg: sorted(bits) for alg, bits in sorted(symmetric_key_sizes.items())},
        "hash_outputs": {alg: sorted(bits) for alg, bits in sorted(hash_sizes.items())},
    }

    manifest_doc = {
        "job_id": job_id,
        "timestamp": ts_utc,
        "status": status,
        "scope": target_scope,
        "network_id": network_id,
        "scanner_id": scanner_id,
        "agent_version": AGENT_VERSION,
        "cbom_schema_version": CBOM_SCHEMA_VERSION,
        "rules_version": rules_doc["rules_version"],
        "application": application_name,
        "environment": environment,
        "hosting_type": hosting_type,
        "timing": timing,
        "counts": {
            "live_hosts": len(host_records),
            "total_addresses": total_addresses,
            "tls_hosts": tls_host_count,
            "non_tls_hosts": non_tls_host_count,
            "endpoints": len(cbom_res.cbom["services"]),
            "distinct_certificates": len(distinct_certs),
            "findings": len(canonical_findings),
            "observations": len(cbom_res.observations),
            "diagnostics": len(all_diagnostics),
            "warnings": len(warnings),
        },
        "warnings": warnings,
    }

    return {
        "manifest": manifest_doc,
        "cbom": cbom_res.cbom,
        "coverage": coverage_doc,
        "findings": canonical_findings,
        "observations": cbom_res.observations,
        "diagnostics": all_diagnostics,
        "shared_certificates": cbom_res.shared_certificates,
        "hosts": host_records,
        "key_length_summary": key_length_summary,
        "pqc_summary": pqc_summary,
    }
