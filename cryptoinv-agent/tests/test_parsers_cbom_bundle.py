from __future__ import annotations

import json

from cryptoinv_agent.bundle import CoverageEntry, TargetRunStatus, write_run_bundle
from cryptoinv_agent.cbom import map_observations_to_cbom, validate_cbom
from cryptoinv_agent.collectors import check_private_key_leak, redact_text
from cryptoinv_agent.config import FileSinkConfig
from cryptoinv_agent.parsers import (
    EndpointRef,
    parse_nmap_ssl_xml,
    parse_openssl_sclient,
    parse_pqcscan_json,
    parse_ssh_audit_json,
    parse_testssl_json,
)
from cryptoinv_agent.sinks import FileSink


EP_TLS = EndpointRef(address="10.20.1.40", port=443, protocol="https", sni="pay.example.com")
EP_SSH = EndpointRef(address="10.20.1.40", port=22, protocol="ssh")


def test_parsers_and_cbom_validation(tmp_path) -> None:
    testssl_raw = json.dumps([
        {"id": "cipher_x", "finding": "TLS_AES_256_GCM_SHA384"},
        {"id": "cert_keySize", "finding": "RSA 2048 bits"},
    ])
    nmap_raw = """<nmaprun><host><ports><port portid="443"><script id="ssl-enum-ciphers"><table><elem key="name">TLS_AES_128_GCM_SHA256</elem><elem key="strength">A</elem></table></script></port></ports></host></nmaprun>"""
    openssl_raw = "CONNECTED(00000003)\nProtocol  : TLSv1.3\nCipher    : TLS_AES_256_GCM_SHA384\nServer Temp Key: X25519MLKEM768, 253 bits\nPeer signature type: ECDSA\n"
    pqc_raw = json.dumps({"supported_groups": ["X25519MLKEM768"], "negotiated_group": "X25519MLKEM768"})
    ssh_raw = json.dumps({"kex": [{"algorithm": "sntrup761x25519-sha512@openssh.com"}], "key": [{"algorithm": "ssh-ed25519"}], "enc": [{"algorithm": "chacha20-poly1305@openssh.com"}], "mac": [{"algorithm": "hmac-sha2-256"}]})

    obs = []
    obs += parse_testssl_json(testssl_raw, source_asset_id="SA-1", endpoint=EP_TLS, evidence_file="evidence/t.json").observations
    obs += parse_nmap_ssl_xml(nmap_raw, source_asset_id="SA-1", endpoint=EP_TLS, evidence_file="evidence/n.xml").observations
    obs += parse_openssl_sclient(openssl_raw, source_asset_id="SA-1", endpoint=EP_TLS, evidence_file="evidence/o.txt").observations
    obs += parse_pqcscan_json(pqc_raw, source_asset_id="SA-1", endpoint=EP_TLS, evidence_file="evidence/p.json").observations
    obs += parse_ssh_audit_json(ssh_raw, source_asset_id="SA-1", endpoint=EP_SSH, evidence_file="evidence/s.json").observations

    assert any(o.claim_type == "negotiated" and o.algorithm == "TLS_AES_256_GCM_SHA384" for o in obs)
    assert any(o.function == "mac" and o.algorithm == "hmac-sha2-256" for o in obs)

    cbom_res = map_observations_to_cbom(obs, quarantine_dir=tmp_path / "q", target_label="SA-1")
    assert cbom_res.valid
    assert cbom_res.errors == []
    assert validate_cbom(cbom_res.bom) == []

    run_dir, manifest = write_run_bundle(
        tmp_path / "runs",
        client_id="client-a",
        engagement_id="ENG-1",
        authorisation_ref="SOW-1",
        profile="full",
        status="succeeded",
        started_at="2026-11-30T00:00:00Z",
        tool_versions={"openssl": "3.0"},
        target_statuses=[TargetRunStatus(source_asset_id="SA-1", target="10.20.1.40", status="succeeded", cbom_file="cbom/SA-1.cdx.json")],
        target_cboms={"SA-1": cbom_res.bom},
        combined_cbom=cbom_res.bom,
        observations=obs,
        coverage=[CoverageEntry(source_asset_id="SA-1", target="10.20.1.40:443", check="openssl", outcome="completed")],
        evidence_files={"o.txt": openssl_raw},
        log_lines=["Bearer secret123"],
        redaction_patterns=[r"(?i)(bearer\s+)[A-Za-z0-9._-]+"],
    )
    assert (run_dir / "checksums.sha256").exists()
    assert "[REDACTED]" in (run_dir / "logs" / "redacted-run.log").read_text(encoding="utf-8")

    delivery = FileSink(FileSinkConfig(type="file", path=str(tmp_path / "out"), zip_bundle=True)).deliver(run_dir, manifest)
    assert delivery.status == "delivered"


def test_malformed_output_and_private_key_rejection() -> None:
    bad = parse_testssl_json("{not-json", source_asset_id="SA-1", endpoint=EP_TLS, evidence_file="e.json")
    assert bad.observations == []
    assert bad.diagnostics
    assert check_private_key_leak("-----BEGIN RSA PRIVATE KEY-----\nABC")
    assert redact_text("token Bearer abc.def", [r"(?i)(bearer\s+)[A-Za-z0-9._-]+"]) == "token [REDACTED]"
