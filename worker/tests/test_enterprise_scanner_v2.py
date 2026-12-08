"""Comprehensive Isolated-Fixture Validation Suite for Zeno Quantum Clarity Scanner (All 7 Engines).

Zero customer or third-party network scanning — uses exclusively isolated fixtures,
ephemeral localhost/OpenSSL artifacts, and recorded tool outputs.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from cryptoinv_agent.artifact_inspector import ArtifactType, ArtifactUsageState, inspect_artifact_path
from cryptoinv_agent.bundle import CANONICAL_BUNDLE_DIRS, CANONICAL_BUNDLE_FILES, generate_canonical_run_bundle
from cryptoinv_agent.cbom import (
    build_cbom_from_normalized_observations,
    estimate_classical_security_strength_bits,
    quarantine_invalid_cbom,
    validate_cbom_full,
)
from cryptoinv_agent.certificates import (
    build_certificate_record,
    compute_verified_fingerprints,
    deduplicate_certificates_and_detect_key_reuse,
)
from cryptoinv_agent.cloud_adapters import (
    CLOUD_PROVIDER_CATALOG,
    discover_cloud_provider,
    normalize_cloud_resource_crypto,
    register_custom_cloud_provider,
)
from cryptoinv_agent.config import ScopeLimitsConfig
from cryptoinv_agent.coverage_warnings import CheckExecutionState, CoverageAndWarningsTracker
from cryptoinv_agent.db_adapters import SUPPORTED_DB_ENGINES, assess_database_crypto, build_db_probe_plan
from cryptoinv_agent.engine import (
    build_observations,
    classify_host_and_service_reachability,
    compute_zone_scoped_asset_id,
    expand_targets,
    parse_asset_string,
)
from cryptoinv_agent.fingerprint import build_infrastructure_profile
from cryptoinv_agent.infra_protocol_adapters import (
    enforce_non_intrusive_and_window_policy,
    parse_rdp_crypto_metadata,
    parse_smb_crypto_metadata,
    parse_snmpv3_crypto_metadata,
    parse_vpn_ipsec_ike_metadata,
)
from cryptoinv_agent.models import (
    AssetEvidence,
    AssetInput,
    CheckStatus,
    HostReachabilityState,
    InfrastructureCategory,
    LivenessProbeResult,
    ObservationClaimType,
    ServiceDiscoveryState,
    ToolCapability,
    ToolCheckResult,
)
from cryptoinv_agent.normalized_schema import compute_network_aware_asset_id, normalize_and_separate_telemetry
from cryptoinv_agent.parsers import decompose_tls_cipher_suite
from cryptoinv_agent.pki_kms_hsm import build_pki_kms_hsm_inventory
from cryptoinv_agent.pqc_discovery import PqcObservationState, build_pqc_discovery_record, classify_pqc_identifier
from cryptoinv_agent.protocol_matrix import DEFAULT_PROTOCOL_COLLECTOR_MATRIX, verify_service_protocol
from cryptoinv_agent.readonly_adapters import READONLY_ADAPTER_CATALOG, run_readonly_adapter
from cryptoinv_agent.runner import COLLECTOR_QUALIFICATION_CATALOG, detect_external_tools, select_collectors_for_target
from cryptoinv_agent.saas_protocol import SaasOutboundClient, ensure_outbound_https
from cryptoinv_agent.security_controls import (
    append_scanner_audit_log,
    validate_job_authorization_and_lease,
    validate_no_saas_arbitrary_command,
    verify_binary_sha256,
    verify_signed_update_manifest,
)


def test_engine1_infrastructure_scope_ipv6_zones_and_profiling() -> None:
    a1 = AssetInput(target="10.0.0.1-10.0.0.3, 10.0.1.0/30, api.corp.local", network_zone="onprem-dc1", deployment_model="on_premises")
    a2 = AssetInput(target="10.0.0.1", network_zone="aws-vpc-prod", deployment_model="cloud", cloud_provider="AWS")
    a3 = AssetInput(target="2001:db8::/64", network_zone="ipv6-edge", deployment_model="hybrid")
    exp = expand_targets([a1, a2, a3], max_subnet_hosts=256, max_ipv6_hosts=8, max_addresses=100)
    assert len([x for x in exp if x.network_zone == "ipv6-edge"]) == 8
    assert compute_zone_scoped_asset_id("org-1", "onprem-dc1", "10.0.0.1") != compute_zone_scoped_asset_id("org-1", "aws-vpc-prod", "10.0.0.1")
    assert parse_asset_string("[2001:db8::10]:8443").port == 8443

    # Closed port != host offline
    reach, svc, is_live = classify_host_and_service_reachability([LivenessProbeResult(port=443, status="closed")], ["10.0.0.5"], explicit_port=443, is_ip_literal=True)
    assert reach == HostReachabilityState.LIVE and svc == "port_closed" and is_live is True

    # Port-only + Cert-CN-only must remain unknown
    p_unk = build_infrastructure_profile(input_target="10.0.1.50", resolved_ips=["10.0.1.50"], open_ports=[443], checks=[ToolCheckResult(check="sslscan", tool="sslscan", status=CheckStatus.OK, parsed={"certificates": [{"subject": "CN=fw.corp"}]})])
    assert p_unk.infrastructure_category == InfrastructureCategory.UNKNOWN and p_unk.classification_basis == "unknown"

    # Corroborated Nmap + MAC OUI -> observed firewall
    p_fw = build_infrastructure_profile(input_target="10.0.0.1", resolved_ips=["10.0.0.1"], open_ports=[443], checks=[ToolCheckResult(check="nmap", tool="nmap", status=CheckStatus.OK, parsed={"mac_address": "00:09:0F:11:22:33", "os_name": "FortiOS", "services": [{"product": "FortiGate"}]})])
    assert p_fw.infrastructure_category == InfrastructureCategory.FIREWALL and p_fw.classification_basis == "observed"


def test_engine2_network_crypto_protocols_tls13_ssh_db_and_ot() -> None:
    assert len(DEFAULT_PROTOCOL_COLLECTOR_MATRIX) >= 23
    # Unverified port stays open_port and blocks generic TLS
    unv = verify_service_protocol(443)
    assert unv.service_state == ServiceDiscoveryState.OPEN_PORT and unv.generic_tls_allowed is False
    # SSH on port 443 verified via banner -> ssh, generic TLS blocked
    ssh_443 = verify_service_protocol(443, banner="SSH-2.0-OpenSSH_9.9")
    assert ssh_443.verified_protocol == "ssh" and ssh_443.generic_tls_allowed is False

    # TLS 1.3 cipher suite must NOT infer KEX or authentication
    parts_13 = decompose_tls_cipher_suite("TLS_AES_256_GCM_SHA384", protocol_version="TLSv1.3", claim_type=ObservationClaimType.NEGOTIATED)
    assert "key_exchange" not in {x["function"] for x in parts_13}
    # TLS 1.2 CBC decomposes cipher + symmetric + hash + mac + kex + auth
    parts_12 = decompose_tls_cipher_suite("ECDHE-RSA-AES256-SHA384", protocol_version="TLSv1.2", claim_type=ObservationClaimType.OFFERED)
    assert {"cipher", "symmetric", "hash", "mac", "key_exchange", "host_authentication"}.issubset({x["function"] for x in parts_12})

    # DB adapter: failed generic TLS != no encryption, at-rest requires separate authorization
    for eng in ("mysql", "mariadb", "mssql", "oracle", "postgresql", "mongodb"):
        assert eng in SUPPORTED_DB_ENGINES and build_db_probe_plan(eng, "10.0.5.10")["supported"] is True
    db_res = assess_database_crypto(engine="oracle", host="10.0.5.10", port=1521, generic_tls_failed=True, authorized_readonly_config_access=False)
    assert db_res.tls_capability == "unknown" and db_res.tde["status"] == "not_assessed_requires_authorized_readonly_access"

    # SMB / RDP / SNMPv3 / VPN + OT window guard
    assert parse_smb_crypto_metadata({"dialects": ["SMB 3.1.1"], "signing_required": True})["signing"]["required"] is True
    assert parse_rdp_crypto_metadata({"security_layers": ["CredSSP (NLA)"]})["nla_credssp_supported"] is True
    assert parse_snmpv3_crypto_metadata({"security_level": "authPriv", "priv_protocol": "AES-256"})["security_level"] == "authPriv"
    assert parse_vpn_ipsec_ike_metadata({"protocol": "IKEv2", "encryption_algorithms": ["AES-256-GCM"]})["protocol"] == "IKEv2"
    assert enforce_non_intrusive_and_window_policy(infrastructure_category="ot", profile="conservative_ot", customer_approved_window=False)["allowed"] is False


def test_engine3_certificates_and_pqc_discovery() -> None:
    # Ephemeral OpenSSL cert -> exact byte-for-byte DER SHA-256 & SPKI SHA-256
    with tempfile.TemporaryDirectory() as td:
        key_p, cert_p = Path(td) / "k.pem", Path(td) / "c.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout", str(key_p), "-out", str(cert_p), "-days", "30", "-nodes", "-subj", "/CN=unit.local"], check=True, capture_output=True)
        pem = cert_p.read_text()
        ossl_der = subprocess.check_output(["openssl", "x509", "-in", str(cert_p), "-noout", "-fingerprint", "-sha256"]).decode().split("=")[1].strip().replace(":", "").lower()
        ossl_pub = subprocess.check_output(["openssl", "x509", "-in", str(cert_p), "-noout", "-pubkey"]).decode()
        ossl_spki = hashlib.sha256(base64.b64decode(re.sub(r"-----[^-]+-----|\s+", "", ossl_pub))).hexdigest()

        der_h, spki_h = compute_verified_fingerprints(pem=pem)
        assert der_h == ossl_der and spki_h == ossl_spki

        c1 = build_certificate_record({"pem": pem, "not_valid_before": "Jan  1 00:00:00 1970 GMT"}, endpoint="10.0.1.1:443")
        c2 = build_certificate_record({"pem": pem}, endpoint="10.0.1.2:443")
        c_prov = build_certificate_record({"subject": "CN=meta-only"}, endpoint="10.0.1.3:443")
        assert "suspicious_epoch_1970_default" in c1.suspicious_date_flags
        assert c_prov.identity_type == "provisional" and c_prov.der_sha256 is None and c_prov.provisional_id.startswith("PROV-CERT-")
        dedup = deduplicate_certificates_and_detect_key_reuse([c1, c2, c_prov])
        assert dedup["verified_unique_count"] == 1 and len(dedup["key_reuse_clusters"]) == 1

    # PQC standardized vs experimental + toolchain honesty
    assert classify_pqc_identifier("X25519MLKEM768")["variant_class"] == "standardized"
    assert classify_pqc_identifier("X25519Kyber768Draft00")["variant_class"] == "experimental_or_proprietary"
    rec_unsup = build_pqc_discovery_record(endpoint="10.0.1.1:443", protocol="tls", tools={"pqcscan": ToolCapability(name="pqcscan", available=False, status="unsupported")}, probe_attempted=True)
    assert rec_unsup.state == PqcObservationState.UNSUPPORTED and rec_unsup.quantum_assessment_authority == "saas"


def test_engines_4_5_6_7_readonly_cloud_software_and_pki_kms_hsm() -> None:
    # Engine 4: Read-only least-privilege adapters (11 domains)
    assert len(READONLY_ADAPTER_CATALOG) == 11
    os.environ["ZENO_UNIT_RO_REF"] = "local-only-secret"
    ro = run_readonly_adapter(domain="linux", target="app01", separately_authorized=True, credential_ref="env:ZENO_UNIT_RO_REF", observed_config_metadata={"luks": "AES-XTS-256", "luks_passphrase": "drop-me"})
    assert ro.secrets_stripped_count == 1 and "luks_passphrase" not in ro.collected_metadata and "local-only-secret" not in str(ro.model_dump())

    # Engine 5: Multi-cloud & local KSA adapters (zero flag-based algorithm inference)
    assert len(CLOUD_PROVIDER_CATALOG) >= 8
    c_rec = normalize_cloud_resource_crypto({"resource_type": "block_storage", "resource_id": "vol-1", "encryption_enabled": True}, provider="aws", account_or_tenancy_id="123", region="me-central-1")
    assert c_rec.observed_algorithm is None and c_rec.algorithm_status == "unknown_not_inferred_from_flag"
    register_custom_cloud_provider("ksa_unit_cloud", display_name="KSA Unit Cloud", provider_type="local_ksa", api_adapter=lambda _: [{"resource_type": "kms", "resource_id": "k1", "encryption_enabled": True, "algorithm": "AES-256-GCM"}])
    assert discover_cloud_provider(provider="ksa_unit_cloud", account_or_tenancy_id="t1", region="ruh-1", separately_authorized=True)["status"] == "collected"

    # Engine 6: Software / Artifact inspector (10 types, 6 states, zero source/secret leakage)
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "app.py"
        p.write_text('SECRET_CODE = "DO_NOT_EXPORT"\nALG = "ML-KEM-768"')
        sw = inspect_artifact_path(p, artifact_type=ArtifactType.SOURCE, separately_authorized=True)
        assert sw["status"] == "inspected" and "DO_NOT_EXPORT" not in json.dumps(sw)

    # Engine 7: PKI / KMS / HSM inventory & relationships
    km = build_pki_kms_hsm_inventory(
        separately_authorized=True,
        ca_nodes=[{"ca_id": "ca-1", "name": "Root", "role": "root_ca"}],
        keys=[{"key_id": "k-1", "provider": "Vault", "algorithm": "RSA", "key_size_bits": 3072, "linked_certificate_ids": ["cert-1"], "linked_service_endpoints": ["10.0.1.1:443"], "private_key": "STRIP"}],
    )
    assert km["status"] == "collected" and km["secrets_stripped"] == 1 and len(km["relationships"]) == 3


def test_cbom_coverage_bundle_saas_protocol_security_and_performance() -> None:
    # Collector qualification & selection
    caps = detect_external_tools()
    assert len(COLLECTOR_QUALIFICATION_CATALOG) >= 15
    assert "sslscan" not in [x["tool"] for x in select_collectors_for_target(verified_protocol="ssh", profile="full", capabilities=caps)["selected"]]

    # Performance + deduplication + CBOM 1.7 + canonical 17-file bundle reconciliation
    t0 = time.monotonic()
    raw_500 = [
        {"ip": f"10.0.{i // 250}.{i % 250 + 1}", "port": 443, "protocol": "tls", "protocol_version": "TLSv1.3", "algorithm": "RSA-2048", "purpose": "certificate_public_key", "key_length": 2048, "claim_type": "certificate_present", "verification": "verified", "collector": "sslscan", "collector_version": "2.2.3"}
        for i in range(500)
    ]
    norm = normalize_and_separate_telemetry(raw_500, organization_id="org-perf", network_zone="dc-1", job_id="job-perf", run_id="run-perf")
    cbom = build_cbom_from_normalized_observations(norm)
    val = validate_cbom_full(cbom)
    elapsed = time.monotonic() - t0
    assert val["valid"] is True and norm["counts"]["unique_components"] == 1 and norm["counts"]["total_observations"] == 500
    assert elapsed < 3.0, f"Performance regression: 500 obs + CBOM 1.7 took {elapsed:.2f}s"

    # Coverage + error/empty-output handling
    tr = CoverageAndWarningsTracker("job-cov")
    assert tr.run_isolated_check(lambda: (_ for _ in ()).throw(TimeoutError("t/o")), scope="s", subnet="10.0.0.0/24", asset_id="a1", service="10.0.0.1:443", module="sslscan")["state"] == "timed_out"
    assert tr.run_isolated_check(lambda: "", scope="s", subnet="10.0.0.0/24", asset_id="a1", service="10.0.0.1:443", module="pqcscan")["state"] == "not_verified"
    assert tr.run_isolated_check(lambda: {"ok": True}, scope="s", subnet="10.0.0.0/24", asset_id="a1", service="10.0.0.1:443", module="openssl")["state"] == "completed"

    # Canonical 17-file + 4-dir bundle + durable SaaS outbound queue + anti-RCE security
    with tempfile.TemporaryDirectory() as td:
        b = generate_canonical_run_bundle(Path(td) / "bundle", job_id="j1", run_id="r1", normalized_telemetry=norm, coverage=tr.summarize(), executed_modules=["infrastructure", "services", "cryptographic_observations"])
        for fname in CANONICAL_BUNDLE_FILES:
            assert (Path(b["bundle_dir"]) / fname).exists()
        for dname in CANONICAL_BUNDLE_DIRS:
            assert (Path(b["bundle_dir"]) / dname).is_dir()

        state = {"ok": False}
        client = SaasOutboundClient(base_url="https://saas.example.com", worker_id="w1", token="tok", queue_dir=Path(td) / "q", transport=lambda m, u, h, bd: (200, {"ingestion_accepted": True, "receipt_id": "r1"}) if state["ok"] else (503, {"error": "down"}))
        r1 = client.submit_results("j1", {"observations": []})
        assert r1["completion_confirmed"] is False
        state["ok"] = True
        assert client.flush_durable_queue()["accepted"] == 1
        assert client.ack_control("j1", "cancelled")["http_status"] == 200

        assert validate_no_saas_arbitrary_command({"script": "evil"})[0] is False
        assert validate_job_authorization_and_lease(authorisation_ref="AUTH-OK", now_utc=datetime(2026, 12, 7, tzinfo=timezone.utc))[0] is True


def test_architecture_enhancement_7engines_13profiles_distributed_tokens_chunks_and_signed_manifests() -> None:
    from cryptoinv_agent.bundle import sign_bundle_manifest, verify_bundle_checksums, verify_bundle_manifest_signature
    from cryptoinv_agent.engines import (
        DISCOVERY_ENGINES_REGISTRY,
        IndependentEvidenceState,
        build_collector_capability_register,
        reconcile_distributed_scanner_assets,
    )
    from cryptoinv_agent.models import ScanProfile
    from cryptoinv_agent.profiles import PROFILE_DEFINITIONS

    # 1. All 7 independent engines + 13 profiles + 7 independent evidence states
    assert set(DISCOVERY_ENGINES_REGISTRY.keys()) == {"infrastructure", "network_cryptography", "post_quantum", "authenticated", "cloud", "software", "key_management"}
    assert len(list(ScanProfile)) == 13 and len(PROFILE_DEFINITIONS) == 13
    assert len(list(IndependentEvidenceState)) == 7

    # 2. Collector Capability Register
    reg = build_collector_capability_register()
    assert len(reg) >= 15 and all("protocols_supported" in r and "validation_status" in r and "permissions_required" in r for r in reg)

    # 3. PQC standardized / legacy / experimental + separated buckets
    assert classify_pqc_identifier("ML-KEM-768")["variant_class"] == "standardized"
    assert classify_pqc_identifier("RSA-2048")["variant_class"] == "legacy"
    assert classify_pqc_identifier("X25519Kyber768Draft00")["variant_class"] == "experimental_or_proprietary"

    # 4. Distributed multi-scanner reconciliation (same zone merges; different zones stay distinct!)
    recon = reconcile_distributed_scanner_assets([
        {"scanner_id": "scn-a", "organization_id": "org-1", "network_zone": "dc1", "assets": [{"ip": "10.0.1.5", "open_ports": [443]}]},
        {"scanner_id": "scn-b", "organization_id": "org-1", "network_zone": "dc1", "assets": [{"ip": "10.0.1.5", "open_ports": [22]}]},
        {"scanner_id": "scn-c", "organization_id": "org-1", "network_zone": "aws-vpc", "assets": [{"ip": "10.0.1.5", "open_ports": [443]}]},
    ])
    assert recon["reconciled_asset_count"] == 2
    dc1 = next(a for a in recon["assets"] if a["network_zone"] == "dc1")
    assert dc1["open_ports"] == [22, 443] and dc1["observed_by_scanners"] == ["scn-a", "scn-b"]

    # 5. Short-lived machine token exchange, incremental chunk submission & signed manifest + checksum verification
    with tempfile.TemporaryDirectory() as td:
        def mock_tx(method, url, headers, body):
            if url.endswith("/token/exchange"):
                return 201, {"ok": True, "machine_token": "zscn_mtok_shortlived123", "expires_at_utc": "2026-12-08T13:00:00Z"}
            if url.endswith("/results/chunk"):
                return 200, {"ok": True, "chunk_accepted": True}
            return 200, {"ok": True}

        client = SaasOutboundClient(base_url="https://saas.example.com", worker_id="scn-1", token="zscn_enroll_once", queue_dir=Path(td) / "q", transport=mock_tx)
        ex = client.exchange_enrollment_for_machine_token("zscn_enroll_once", token_store_path=Path(td) / "tok.json")
        assert ex["ok"] is True and client.token == "zscn_mtok_shortlived123"
        chk = client.submit_incremental_chunk("scan-1", chunk_index=0, total_chunks=2, domain="observations", records=[{"alg": "ML-KEM-768"}], collected_at_utc="2026-12-08T12:00:00Z")
        assert chk["execution_status"] == "completed" and chk["delivery_status"] == "delivered" and chk["chunk_accepted"] is True

        norm = normalize_and_separate_telemetry([{"ip": "10.0.1.5", "port": 443, "protocol": "tls", "algorithm": "AES-256-GCM", "purpose": "symmetric", "key_length": 256, "claim_type": "negotiated", "verification": "verified", "collector": "openssl", "collector_version": "3.5.9"}])
        b = generate_canonical_run_bundle(Path(td) / "signed_bundle", job_id="j-s", run_id="r-s", normalized_telemetry=norm)
        sig = sign_bundle_manifest(b["manifest"], b"test-signing-key")
        assert verify_bundle_manifest_signature(b["manifest"], sig, b"test-signing-key") is True
        assert verify_bundle_manifest_signature({**b["manifest"], "job_id": "tampered"}, sig, b"test-signing-key") is False
        cs = verify_bundle_checksums(b["bundle_dir"])
        assert cs["verified"] is True and cs["checked"] >= 15
