"""Regression test suite for scan b1b80b4200b6 (Group A, Group B, Group C & Acceptance Criteria)."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from cryptoinv_agent.cbom_builder import EndpointInput, build_canonical_cbom
from cryptoinv_agent.cbom_validator import validate_cbom_17
from cryptoinv_agent.cipher_suites import lookup_cipher_suite, parse_cert_date_iso
from cryptoinv_agent.findings import build_canonical_bundle
from cryptoinv_agent.report import render_text_report

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures" / "regression"
RAW_SCAN_FIXTURE = FIXTURE_DIR / "scan-b1b80b4200b6-raw.json"


def _load_sample_bundle() -> dict[str, Any]:
    raw = json.loads(RAW_SCAN_FIXTURE.read_text(encoding="utf-8"))
    result = raw["result"]
    meta = (raw.get("request") or {}).get("asset_metadata") or {}
    return build_canonical_bundle(
        job_id=raw["id"],
        target_scope=raw["host"],
        hosts_data=result["discovered_hosts"],
        tools=[
            {"name": "sslscan", "version": "2.1.5"},
            {"name": "openssl", "version": "3.5.9"},
        ],
        scan_timestamp=raw["completed_at"],
        scanner_id=raw.get("worker_id") or "docker-sslscan-worker",
        network_id="lan-192-168-2",
        authorisation_ref="AUTH-RENTCAR-2026",
        scan_profile="standard",
        created_at=raw.get("created_at"),
        queued_at=raw.get("created_at"),
        started_at=raw.get("started_at"),
        finished_at=raw.get("completed_at"),
        reported_duration=float(raw.get("duration_seconds") or 0),
        status=raw.get("status") or "Completed with Warnings",
        application_name=meta.get("application_name") or "RentCar",
        environment=meta.get("environment") or "Development",
        hosting_type=meta.get("hosting_type") or "On-premises",
    )


def test_cipher_suite_mapping_table_group_a5() -> None:
    rc4 = lookup_cipher_suite("RC4-MD5")
    assert rc4 is not None
    assert rc4.primitive == "stream-cipher"
    assert rc4.key_size == 128
    assert rc4.hash_alg == "MD5"
    assert rc4.weak is True

    ccm8_128 = lookup_cipher_suite("TLS_DHE_RSA_WITH_AES_128_CCM_8")
    assert ccm8_128 is not None
    assert ccm8_128.primitive == "ae"
    assert ccm8_128.mode == "ccm"
    assert ccm8_128.key_size == 128
    assert ccm8_128.tag_length == 64

    ccm8_256 = lookup_cipher_suite("AES256-CCM8")
    assert ccm8_256 is not None
    assert ccm8_256.key_size == 256
    assert ccm8_256.tag_length == 64

    des = lookup_cipher_suite("EDH-RSA-DES-CBC-SHA")
    assert des is not None
    assert des.key_size == 56

    des3 = lookup_cipher_suite("DES-CBC3-SHA")
    assert des3 is not None
    assert des3.key_size == 112

    idea = lookup_cipher_suite("IDEA-CBC-SHA")
    assert idea is not None
    assert idea.key_size == 128

    chacha = lookup_cipher_suite("ECDHE-RSA-CHACHA20-POLY1305")
    assert chacha is not None
    assert chacha.key_size == 256
    assert chacha.tag_length == 128

    assert lookup_cipher_suite("TOTALLY-UNKNOWN-CIPHER-XYZ") is None


def test_cert_date_iso_conversion_group_a7() -> None:
    assert parse_cert_date_iso("Dec 31 16:00:24 1969 GMT") == "1969-12-31T16:00:24Z"
    assert parse_cert_date_iso("Jan  1 00:00:00 1970 GMT") == "1970-01-01T00:00:00Z"


def test_tested_not_supported_groups_go_to_coverage_a6() -> None:
    res = build_canonical_cbom(
        job_id="grp-test",
        target_scope="10.0.0.10",
        endpoints=[
            EndpointInput(
                address="10.0.0.10",
                port=443,
                groups=[
                    {"name": "x25519", "bits": 253, "accepted": True, "status": "negotiated"},
                    {"name": "brainpoolP256r1", "bits": 256, "accepted": False, "status": "not_supported"},
                ],
            )
        ],
        tools=[{"name": "sslscan", "version": "2.1.5"}],
        scan_timestamp="2026-12-03T16:08:53Z",
        network_id="corp-1",
    )
    comp_names = {c["name"] for c in res.cbom["components"]}
    assert "x25519" in comp_names
    assert "brainpoolP256r1" not in comp_names
    assert len(res.tested_not_supported_groups) == 1
    assert res.tested_not_supported_groups[0]["group"] == "brainpoolP256r1"


def test_acceptance_regression_b1b80b4200b6() -> None:
    bundle = _load_sample_bundle()
    cbom = bundle["cbom"]
    manifest = bundle["manifest"]
    coverage = bundle["coverage"]
    findings = bundle["findings"]
    report_txt = render_text_report(bundle)

    # 1. Schema validation (CycloneDX 1.7 offline vendored schema)
    schema_errors = validate_cbom_17(cbom)
    assert schema_errors == [], f"CycloneDX 1.7 schema errors: {schema_errors}"

    # 2. All bom-ref values are unique and every reference resolves
    all_refs = [c["bom-ref"] for c in cbom["components"]] + [s["bom-ref"] for s in cbom["services"]]
    assert len(all_refs) == len(set(all_refs)), "Duplicate bom-ref found"
    ref_set = set(all_refs)
    for dep in cbom.get("dependencies") or []:
        assert dep["ref"] in ref_set
        for target_ref in dep.get("dependsOn") or []:
            assert target_ref in ref_set
    for comp in cbom["components"]:
        cp = comp.get("cryptoProperties") or {}
        if cp.get("assetType") == "certificate":
            cert_p = cp["certificateProperties"]
            if cert_p.get("signatureAlgorithmRef"):
                assert cert_p["signatureAlgorithmRef"] in ref_set
            if cert_p.get("subjectPublicKeyRef"):
                assert cert_p["subjectPublicKeyRef"] in ref_set
        elif cp.get("assetType") == "protocol":
            for cs in cp["protocolProperties"].get("cipherSuites") or []:
                for alg_ref in cs.get("algorithms") or []:
                    assert alg_ref in ref_set

    # 3. Live hosts / addresses = 20 / 254; TLS / non-TLS = 16 / 4
    assert coverage["live_hosts"] == 20
    assert coverage["total_addresses"] == 254
    assert coverage["tls_hosts"] == 16
    assert coverage["non_tls_hosts"] == 4

    # 4. Distinct certificates in CBOM:
    # Raw scan b1b80b4200b6 has 16 TLS hosts with 15 distinct certificates (.2 and .40 share identical
    # Mar 19 14:16:12 2024 GMT Netgear cert; .23, .36, .45 have distinct timestamps seconds apart),
    # and ZERO bare-CN duplicates (old buggy CBOM had 24 duplicate pairs).
    certs = [c for c in cbom["components"] if c["cryptoProperties"]["assetType"] == "certificate"]
    assert len(certs) == 15
    assert all("/" in c["name"] or "CN=" in c["name"] for c in certs)

    # 5. Shared certificate detection on real data (.2 and .40 share exact same Netgear cert)
    shared_netgear = [
        c for c in certs
        if "routerlogin.net" in c["name"] and len(c["evidence"]["occurrences"]) > 1
    ]
    assert len(shared_netgear) == 1
    assert sorted(o["location"] for o in shared_netgear[0]["evidence"]["occurrences"]) == [
        "192.168.2.2:443",
        "192.168.2.40:443",
    ]
    shared_obs = [o for o in bundle["observations"] if o["function"] == "shared_certificate"]
    assert any(o["component_ref"] == shared_netgear[0]["bom-ref"] and o["parameters"]["endpoint_count"] == 2 for o in shared_obs)

    # 6. Certificates with 1024-bit RSA = 6 endpoints (.55, .98, .100, .105, .108, .122), key size in CBOM
    by_rule = {f["rule_id"]: f for f in findings}
    assert set(by_rule["CERT-WEAK-KEY"]["affected_hosts"]) == {
        "192.168.2.55",
        "192.168.2.98",
        "192.168.2.100",
        "192.168.2.105",
        "192.168.2.108",
        "192.168.2.122",
    }
    pub_keys = [
        c for c in cbom["components"]
        if c["cryptoProperties"]["assetType"] == "related-crypto-material"
        and c["cryptoProperties"]["relatedCryptoMaterialProperties"]["type"] == "public-key"
    ]
    assert any(pk["cryptoProperties"]["relatedCryptoMaterialProperties"].get("size") == 1024 for pk in pub_keys)

    # 7. MD5 signature = .55 flagged, signature algorithm present in CBOM
    assert by_rule["CERT-WEAK-SIG"]["affected_hosts"] == ["192.168.2.55"]
    sig_names = {
        c["name"] for c in cbom["components"]
        if c["cryptoProperties"]["assetType"] == "algorithm"
        and c["cryptoProperties"]["algorithmProperties"]["primitive"] == "signature"
    }
    assert "MD5-RSA" in sig_names

    # 8. SSL 3.0 / TLS 1.0 / TLS 1.1 findings = 10 hosts
    assert set(by_rule["TLS-DEPRECATED-PROTO"]["affected_hosts"]) == {
        "192.168.2.2",
        "192.168.2.23",
        "192.168.2.36",
        "192.168.2.40",
        "192.168.2.45",
        "192.168.2.55",
        "192.168.2.98",
        "192.168.2.100",
        "192.168.2.105",
        "192.168.2.108",
    }

    # 9. Expired or invalid validity = .98, .100, .105, .108, .122
    invalid_or_expired = set(by_rule.get("CERT-INVALID-VALIDITY", {}).get("affected_hosts", [])) | set(
        by_rule.get("CERT-EXPIRED", {}).get("affected_hosts", [])
    )
    assert {"192.168.2.98", "192.168.2.100", "192.168.2.105", "192.168.2.108", "192.168.2.122"}.issubset(
        invalid_or_expired
    )

    # 10. Weak ciphers = .55 only
    assert by_rule["TLS-WEAK-CIPHER"]["affected_hosts"] == ["192.168.2.55"]

    # 11. 192.168.2.15 (MySQL/SMB) = not_assessed, NOT "unencrypted"
    cov_by_ip = {h["address"]: h for h in coverage["hosts"]}
    assert cov_by_ip["192.168.2.15"]["tls_assessment_status"].startswith("not_assessed")
    assert "unencrypted database" not in report_txt.lower()

    # 12. .102, .112, .113 = no_tls_observed on scanned ports
    for ip in ("192.168.2.102", "192.168.2.112", "192.168.2.113"):
        assert cov_by_ip[ip]["tls_assessment_status"] == "no_tls_observed on scanned ports"
        assert len(cov_by_ip[ip]["ports_scanned"]) > 0

    # 13. RC4 primitive = stream-cipher
    rc4_comps = [c for c in cbom["components"] if c["name"] == "RC4"]
    assert rc4_comps
    assert rc4_comps[0]["cryptoProperties"]["algorithmProperties"]["primitive"] == "stream-cipher"

    # 14. Algorithm names contain no protocol version
    alg_comps = [c for c in cbom["components"] if c["cryptoProperties"]["assetType"] == "algorithm"]
    for ac in alg_comps:
        assert not re.search(r"\((?:TLS|SSL)[^)]*\)", ac["name"], flags=re.IGNORECASE), ac["name"]

    # 15. Every location is address:port, none is a CIDR
    for comp in cbom["components"]:
        for occ in comp["evidence"]["occurrences"]:
            loc = occ["location"]
            assert "/" not in loc, f"CIDR found in occurrence: {loc}"
            assert ":" in loc, f"Expected address:port, got: {loc}"

    # 16. Findings counts reconcile: header == manifest == detail list
    assert manifest["counts"]["findings"] == len(findings)
    assert f"Findings             : {len(findings)} findings" in report_txt
    assert f"FINDINGS SUMMARY ({len(findings)} findings)" in report_txt

    # 17. Report contains no 'PQC-ready' ratio
    assert "pqc-ready" not in report_txt.lower()

    # 18. Timestamps agree in UTC across CBOM, manifest, coverage, and report
    assert cbom["metadata"]["timestamp"] == manifest["timestamp"] == coverage["timestamp"]
    assert f"Report Timestamp UTC : {manifest['timestamp']}" in report_txt

    # 19. Idempotence: regenerating from identical raw evidence gives identical IDs
    bundle2 = _load_sample_bundle()
    assert bundle2["cbom"]["serialNumber"] == cbom["serialNumber"]
    assert [c["bom-ref"] for c in bundle2["cbom"]["components"]] == [c["bom-ref"] for c in cbom["components"]]
    assert [f["finding_id"] for f in bundle2["findings"]] == [f["finding_id"] for f in findings]


def test_shared_certificate_deduplication_5_endpoints() -> None:
    """Verify A2: identical DER certificate across 5 Netgear endpoints -> 1 component, 5 occurrences."""
    shared_cert = {
        "type": "full",
        "subject": "/C=US/ST=California/L=San Jose/O=Netgear/CN=www.routerlogin.net",
        "issuer": "/C=US/ST=California/L=San Jose/O=Netgear/CN=www.routerlogin.net",
        "signature_algorithm": "Signature Algorithm: sha256WithRSAEncryption",
        "public_key_algorithm": "RSA",
        "public_key_bits": 2048,
        "self_signed": True,
        "not_valid_before": "Mar 19 14:16:12 2024 GMT",
        "not_valid_after": "Mar 14 14:16:12 2044 GMT",
        "der": b"synthetic-netgear-shared-der-bytes-v1",
    }
    short_dup = {
        "type": "short",
        "subject": "www.routerlogin.net",
        "issuer": "www.routerlogin.net",
        "self_signed": True,
    }
    ips = ["192.168.2.2", "192.168.2.23", "192.168.2.36", "192.168.2.40", "192.168.2.45"]
    res = build_canonical_cbom(
        job_id="shared-netgear-test",
        target_scope="192.168.2.0/24",
        endpoints=[
            EndpointInput(address=ip, port=443, certificates=[shared_cert, short_dup])
            for ip in ips
        ],
        tools=[{"name": "sslscan", "version": "2.1.5"}],
        scan_timestamp="2026-12-03T16:08:53Z",
        network_id="lan-192-168-2",
    )
    assert validate_cbom_17(res.cbom) == []
    certs = [c for c in res.cbom["components"] if c["cryptoProperties"]["assetType"] == "certificate"]
    assert len(certs) == 1
    assert sorted(o["location"] for o in certs[0]["evidence"]["occurrences"]) == sorted(f"{ip}:443" for ip in ips)
    assert len(res.shared_certificates) == 1
    assert res.shared_certificates[0]["flag"] == "shared_certificate"
    assert res.shared_certificates[0]["endpoint_count"] == 5
