"""Pytest suite for cryptoinv-agent."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from cryptoinv_agent.adapters import (
    run_cbomkit_theia_check,
    run_nmap_check,
    run_openssl_check,
    run_pqcscan_check,
    run_ssh_audit_check,
    run_testssl_check,
)
from cryptoinv_agent.api import create_app
from cryptoinv_agent.cbom_validator import validate_cbom_17
from cryptoinv_agent.cli import app as cli_app
from cryptoinv_agent.engine import build_cyclonedx_cbom, load_assets_file, sanitize_json
from cryptoinv_agent.models import (
    AssetEvidence,
    AssetInput,
    CheckStatus,
    OutputSink,
    ToolCapability,
    ToolCheckResult,
    validate_target,
)
from cryptoinv_agent.runner import detect_external_tools, run_tool
from cryptoinv_agent.storage import SQLiteJobStore


@pytest.mark.parametrize(
    "good",
    [
        "example.com",
        "sub.domain-01.internal",
        "10.0.0.1",
        "192.168.1.0/24",
        "2001:db8::1",
        "2001:db8::/32",
    ],
)
def test_validate_target_accepts_valid(good: str) -> None:
    assert validate_target(good) == good


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "-oX /tmp/pwn",
        "example.com;rm -rf /",
        "example.com|id",
        "example.com&&whoami",
        "$(whoami).evil.com",
        "../etc/passwd",
        "not a host",
    ],
)
def test_validate_target_rejects_unsafe(bad: str) -> None:
    with pytest.raises(ValueError):
        validate_target(bad)


def test_run_tool_enforces_output_cap_and_timeout() -> None:
    res = run_tool(
        [sys.executable, "-c", "print('A' * 50000)"],
        timeout=5.0,
        max_output_bytes=4096,
    )
    assert res.exit_code == 0
    assert res.truncated is True
    assert len(res.stdout.encode("utf-8")) <= 4096

    res_timeout = run_tool(
        [sys.executable, "-c", "import time; time.sleep(5)"],
        timeout=0.3,
        max_output_bytes=4096,
    )
    assert res_timeout.timed_out is True


def test_missing_tools_return_unsupported(tmp_path: Path) -> None:
    empty_tools: dict[str, ToolCapability] = {
        name: ToolCapability(name=name, available=False, status="unsupported")
        for name in ("nmap", "testssl.sh", "ssh-audit", "pqcscan", "cbomkit-theia", "openssl", "sslscan")
    }
    assert run_openssl_check("example.com", 443, empty_tools, tmp_path, "t").status == CheckStatus.UNSUPPORTED
    assert run_nmap_check("example.com", 443, empty_tools, tmp_path, "t").status == CheckStatus.UNSUPPORTED
    assert run_testssl_check("example.com", 443, empty_tools, tmp_path, "t").status == CheckStatus.UNSUPPORTED
    assert run_ssh_audit_check("example.com", 22, empty_tools, tmp_path, "t").status == CheckStatus.UNSUPPORTED
    assert run_pqcscan_check("example.com", 443, empty_tools, tmp_path, "t").status == CheckStatus.UNSUPPORTED
    assert run_cbomkit_theia_check(str(tmp_path), empty_tools, tmp_path, "t").status == CheckStatus.UNSUPPORTED


def test_sqlite_store_uses_wal(tmp_path: Path) -> None:
    db_file = tmp_path / "jobs.db"
    store = SQLiteJobStore(db_file)
    rec = store.create("job001", [AssetInput(target="10.0.0.1", port=443)], OutputSink.FILE, "", str(tmp_path))
    assert rec.job_id == "job001"
    fetched = store.get("job001")
    assert fetched is not None
    assert fetched.total_assets == 1

    conn = sqlite3.connect(str(db_file))
    mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    conn.close()
    assert str(mode).lower() == "wal"


def test_cbom_and_secret_sanitization() -> None:
    ev = AssetEvidence(
        input_target="10.0.0.5",
        port=443,
        live=True,
        resolved_name="api.internal",
        asset_type="Web Server",
        open_ports=[443],
        checks=[
            ToolCheckResult(
                check="openssl_tls_handshake",
                tool="openssl",
                status=CheckStatus.OK,
                parsed={"negotiated_protocol": "TLSv1.3", "negotiated_cipher": "TLS_AES_256_GCM_SHA384"},
            )
        ],
    )
    cbom = build_cyclonedx_cbom("job-cbom", [ev], detect_external_tools())
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.7"
    assert len(cbom["components"]) == 3
    names = {c["name"] for c in cbom["components"]}
    assert "AES-256-GCM" in names and "SHA-384" in names
    assert any(c["cryptoProperties"]["assetType"] == "protocol" for c in cbom["components"])
    assert len(cbom["services"]) == 1
    assert validate_cbom_17(cbom) == []

    from cryptoinv_agent.engine import build_observations, classify_asset_type
    from cryptoinv_agent.config import DEFAULT_PORT_PROTOCOL_MAP

    obs = build_observations("job-cbom", [ev], detect_external_tools())
    # One negotiated suite is recorded as the protocol version, the suite and its parts (cipher, hash).
    assert {(o.function, o.algorithm) for o in obs} == {
        ("protocol_version", "TLSv1.3"),
        ("cipher", "TLS_AES_256_GCM_SHA384"),
        ("symmetric", "AES-256-GCM"),
        ("hash", "SHA-384"),
    }
    assert all(o.claim_type == "negotiated" for o in obs)

    atype, conf, _ = classify_asset_type(22, DEFAULT_PORT_PROTOCOL_MAP)
    assert atype == "ssh_server"
    assert conf >= 0.9

    redacted = sanitize_json({
        "header": "Authorization: Bearer super-secret-token-123",
        "key": "-----BEGIN RSA PRIVATE KEY-----\nMIIE...",
    })
    assert "super-secret-token-123" not in json.dumps(redacted)
    assert "BEGIN RSA PRIVATE KEY" not in json.dumps(redacted)


def test_load_assets_formats(tmp_path: Path) -> None:
    txt = tmp_path / "assets.txt"
    txt.write_text("# comment\nexample.com:443\n10.0.0.0/24\n", encoding="utf-8")
    loaded_txt = load_assets_file(txt)
    assert len(loaded_txt) == 2
    assert loaded_txt[0].port == 443

    js = tmp_path / "assets.json"
    js.write_text(json.dumps({"assets": [{"target": "10.0.0.2", "port": 8443}]}), encoding="utf-8")
    loaded_js = load_assets_file(js)
    assert len(loaded_js) == 1
    assert loaded_js[0].target == "10.0.0.2"


def test_fastapi_health_and_auth(tmp_path: Path) -> None:
    app = create_app(db_path=tmp_path / "api.db", output_dir=tmp_path / "out", api_token="secret-tok")
    client = TestClient(app)

    r_health = client.get("/health")
    assert r_health.status_code == 200
    assert r_health.json()["status"] == "ok"

    r_unauth = client.get("/api/v1/scans")
    assert r_unauth.status_code == 401

    r_auth = client.get("/api/v1/scans", headers={"Authorization": "Bearer secret-tok"})
    assert r_auth.status_code == 200
    assert r_auth.json() == []


def test_typer_cli_doctor_and_status(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(cli_app, ["doctor"])
    assert res.exit_code == 0
    payload = json.loads(res.stdout)
    assert payload["agent"] == "cryptoinv-agent"
    assert "clock_utc" in payload
    assert "permissions" in payload
    assert "openssl" in payload["tools"]

    res_status = runner.invoke(cli_app, ["job", "status", "--db-path", str(tmp_path / "cli.db")])
    assert res_status.exit_code == 0
    assert json.loads(res_status.stdout)["jobs"] == []


def test_yaml_targets_and_cli_dry_run_and_job_commands(tmp_path: Path) -> None:
    targets_yaml = tmp_path / "targets.yaml"
    targets_yaml.write_text(
        """
schema_version: 1
client_id: client-a
engagement_id: ENG-2026-001
location: {location_id: onprem-dc1, site: DC1, zone: prod, environment: production}
authorisation_ref: "SOW-1234"
targets:
  - {source_asset_id: SA-0001, name: payments-gw-01, host: pay.example.com, ports: [443, 22], sni: pay.example.com}
  - {source_asset_id: SA-0002, address: 10.20.1.99}
exclusions:
  - {address: 10.20.1.99, reason: shared appliance}
""",
        encoding="utf-8",
    )
    db_path = tmp_path / "jobs.db"
    out_dir = tmp_path / "bundles"
    runner = CliRunner()

    res = runner.invoke(
        cli_app,
        [
            "scan",
            "--targets",
            str(targets_yaml),
            "--profile",
            "full",
            "--dry-run",
            "--db-path",
            str(db_path),
            "--output-dir",
            str(out_dir),
        ],
    )
    assert res.exit_code == 0, res.stdout
    job = json.loads(res.stdout)
    job_id = job["job_id"]
    assert job["status"] == "succeeded"
    assert job["total_assets"] == 3
    bundle_dir = out_dir / job_id
    assert (bundle_dir / "cbom" / "run.cdx.json").exists()
    assert (bundle_dir / "context" / "observations.json").exists()
    assert (bundle_dir / "context" / "coverage.json").exists()
    assert (bundle_dir / "logs" / "redacted-run.log").exists()
    assert (bundle_dir / "checksums.sha256").exists()

    res_results = runner.invoke(cli_app, ["job", "results", job_id, "--db-path", str(db_path)])
    assert res_results.exit_code == 0
    manifest = json.loads(res_results.stdout)
    assert manifest["authorisation_ref"] == "SOW-1234"
    assert manifest["location"]["location_id"] == "onprem-dc1"
    assert manifest["cbom_schema_valid"] is True

    # Verify missing authorisation_ref and disallowed CIDR are rejected
    from cryptoinv_agent.config import load_targets_yaml

    bad_auth = tmp_path / "no_auth.yaml"
    bad_auth.write_text("schema_version: 1\ntargets:\n  - {host: example.com}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="authorisation_ref"):
        load_targets_yaml(bad_auth)

    cidr_file = tmp_path / "cidr.yaml"
    cidr_file.write_text("schema_version: 1\nauthorisation_ref: SOW-1\ntargets:\n  - {cidr: 10.20.2.0/28}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="allow_cidr_discovery"):
        load_targets_yaml(cidr_file)

    res_cancel = runner.invoke(cli_app, ["job", "cancel", job_id, "--db-path", str(db_path)])
    assert res_cancel.exit_code == 0


def test_api_v1_jobs_hashed_token_security_and_limits(tmp_path: Path) -> None:
    from cryptoinv_agent.config import AgentConfig, ApiSecurityConfig, hash_bearer_token, validate_bind_security

    # Non-loopback without TLS+auth must be refused
    with pytest.raises(ValueError):
        validate_bind_security(ApiSecurityConfig(host="0.0.0.0", port=8090))

    # Non-loopback WITH TLS + hashed token passes
    tok_hash = hash_bearer_token("top-secret-token")
    validate_bind_security(
        ApiSecurityConfig(
            host="0.0.0.0",
            port=8443,
            tls_certfile="/etc/ssl/cert.pem",
            tls_keyfile="/etc/ssl/key.pem",
            bearer_token_hashes=[tok_hash],
        )
    )

    cfg = AgentConfig(
        db_path=str(tmp_path / "api.db"),
        output_dir=str(tmp_path / "out"),
        api=ApiSecurityConfig(
            bearer_token_hashes=[tok_hash],
            max_request_bytes=4096,
            rate_limit_per_minute=20,
        ),
    )
    app = create_app(config=cfg)
    client = TestClient(app)

    assert client.get("/healthz").status_code == 200
    assert client.get("/version").json()["agent"] == "cryptoinv-agent"
    assert client.get("/api/v1/tools").status_code == 401

    headers = {"Authorization": "Bearer top-secret-token"}
    assert client.get("/api/v1/tools", headers=headers).status_code == 200

    r_post = client.post(
        "/api/v1/jobs",
        headers=headers,
        json={"targets": ["example.com:443"], "profile": "discover", "dry_run": True},
    )
    assert r_post.status_code == 202
    jid = r_post.json()["job_id"]
    assert client.get(f"/api/v1/jobs/{jid}", headers=headers).status_code == 200
    assert client.get(f"/api/v1/jobs/{jid}/results", headers=headers).status_code == 200
    assert client.delete(f"/api/v1/jobs/{jid}", headers=headers).status_code == 200

    # Oversized body rejected with 413
    r_big = client.post(
        "/api/v1/jobs",
        headers={**headers, "Content-Length": "999999"},
        content=b"{}",
    )
    assert r_big.status_code == 413


def test_watch_folder_processes_targets_yaml(tmp_path: Path) -> None:
    from cryptoinv_agent.cli import process_watch_folder_once
    from cryptoinv_agent.config import AgentConfig

    watch_dir = tmp_path / "watch"
    watch_dir.mkdir()
    dropped = watch_dir / "targets.yaml"
    dropped.write_text(
        "schema_version: 1\nauthorisation_ref: WATCH-1\nprofile: discover\ntargets:\n  - {host: 192.0.2.1, ports: [443]}\n",
        encoding="utf-8",
    )
    store = SQLiteJobStore(tmp_path / "watch.db")
    out_dir = tmp_path / "watch_out"
    ids = process_watch_folder_once(watch_dir, store, out_dir, AgentConfig())
    assert len(ids) == 1
    assert not dropped.exists()
    assert len(list((watch_dir / "processed").glob("*.yaml"))) == 1


def test_allow_list_out_of_scope_and_child_cancel(tmp_path: Path) -> None:
    import threading
    from cryptoinv_agent.config import check_target_in_scope

    # Exclusion always wins even when in allow_cidrs
    st, _ = check_target_in_scope(
        "10.20.1.99", ["10.20.1.99"],
        allow_cidrs=["10.20.0.0/16"], allow_domain_suffixes=[], exclusions=["10.20.1.99"],
    )
    assert st == "excluded"

    # Outside allow_cidrs -> out_of_scope
    st2, _ = check_target_in_scope(
        "192.168.1.5", ["192.168.1.5"],
        allow_cidrs=["10.20.0.0/16"], allow_domain_suffixes=[], exclusions=[],
    )
    assert st2 == "out_of_scope"

    # Hostname matching domain suffix & resolved IP inside allow_cidrs -> allowed
    st3, _ = check_target_in_scope(
        "pay.example.com", ["10.20.1.10"],
        allow_cidrs=["10.20.0.0/16"], allow_domain_suffixes=["example.com"], exclusions=[],
    )
    assert st3 == "allowed"

    # Live child process kill on cancel_event
    ev = threading.Event()
    timer = threading.Timer(0.25, ev.set)
    timer.start()
    try:
        res = run_tool([sys.executable, "-c", "import time; time.sleep(10)"], timeout=5.0, cancel_event=ev)
    finally:
        timer.cancel()
    assert res.cancelled is True
    assert res.duration_seconds < 3.0


def test_bundle_zip_and_api_dead_letter(tmp_path: Path) -> None:
    from cryptoinv_agent.config import AgentConfig, ApiSinkConfig, FileSinkConfig
    from cryptoinv_agent.engine import _deliver_api, execute_scan_job
    from cryptoinv_agent.models import ScanProfile, ScanRequest

    cfg = AgentConfig(
        db_path=str(tmp_path / "z.db"),
        output_dir=str(tmp_path / "runs"),
        file_sink=FileSinkConfig(zip_bundle=True, retention_days=30),
        api_sink=ApiSinkConfig(method="PUT", max_retries=1, base_backoff_seconds=0.05),
    )
    store = SQLiteJobStore(Path(cfg.db_path))
    req = ScanRequest(
        assets=[AssetInput(target="10.20.1.1", port=443)],
        profile=ScanProfile.DISCOVER,
        dry_run=True,
        authorisation_ref="SOW-ZIP",
    )
    store.create("zipjob1", req.assets, req.sink, "", cfg.output_dir)
    rec = execute_scan_job(store, "zipjob1", req, default_output_dir=Path(cfg.output_dir), config=cfg)
    assert rec.status.value == "succeeded"
    assert (Path(cfg.output_dir) / "zipjob1.zip").exists()

    dl_dir = tmp_path / "dead-letter"
    st, err = _deliver_api(
        "zipjob1",
        "http://127.0.0.1:1/unreachable",
        "",
        {"ok": True},
        bundle_hash="abc123",
        method="PUT",
        max_retries=1,
        base_backoff=0.05,
        dead_letter_dir=dl_dir,
        timeout=0.5,
    )
    assert st == "dead_lettered"
    assert err is not None
    assert (dl_dir / "zipjob1.json").exists()


def test_example_configs_and_startup_validation_reports_all_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    from cryptoinv_agent.config import (
        AgentConfig,
        ApiSecurityConfig,
        ApiSinkConfig,
        load_agent_config,
        load_targets_yaml,
        validate_agent_config,
    )

    root = Path(__file__).resolve().parent.parent
    cfg = load_agent_config(root / "config" / "agent.yaml.example")
    assert cfg.limits.global_concurrency == 8
    assert cfg.file_sink.retention_days == 30

    req = load_targets_yaml(root / "config" / "targets.yaml.example", allow_cidr_discovery=True)
    assert req.authorisation_ref == "SOW-1234"
    assert req.location is not None and req.location.location_id == "onprem-dc1"

    # Env override check
    monkeypatch.setenv("CRYPTOINV_LOG_LEVEL", "DEBUG")
    cfg_env = load_agent_config(root / "config" / "agent.yaml.example")
    assert cfg_env.log_level == "DEBUG"

    # Multi-error startup validation reports every error at once
    bad_cfg = AgentConfig(
        log_level="BOGUS",
        allow_cidrs=["not-a-cidr"],
        redaction_patterns=["[unclosed"],
        api_sink=ApiSinkConfig(method="DELETE"),
        api=ApiSecurityConfig(host="0.0.0.0", port=8090),
    )
    errs = validate_agent_config(bad_cfg)
    assert len(errs) >= 5


def test_declarative_profiles_registry() -> None:
    from cryptoinv_agent.models import ScanProfile
    from cryptoinv_agent.profiles import PROFILE_DEFINITIONS

    for prof in (ScanProfile.DISCOVER, ScanProfile.TLS, ScanProfile.SSH, ScanProfile.FULL):
        spec = PROFILE_DEFINITIONS[prof]
        assert spec.expected_coverage_statement
    assert PROFILE_DEFINITIONS[ScanProfile.DISCOVER].checks == ()
    assert any(c.tool == "openssl" for c in PROFILE_DEFINITIONS[ScanProfile.TLS].checks)
    assert any(c.tool == "ssh-audit" for c in PROFILE_DEFINITIONS[ScanProfile.SSH].checks)


def test_private_key_leak_rejected_and_metrics_endpoint(tmp_path: Path) -> None:
    from cryptoinv_agent.engine import PrivateKeyLeakError, assert_no_private_key_leak

    with pytest.raises(PrivateKeyLeakError):
        assert_no_private_key_leak({"blob": "-----BEGIN PRIVATE KEY-----\nABC"})

    app = create_app(db_path=tmp_path / "m.db", output_dir=tmp_path / "out")
    client = TestClient(app)
    r = client.get("/metrics")
    assert r.status_code == 200
    assert "cryptoinv_jobs_total" in r.text
    assert "cryptoinv_tools_available" in r.text


def test_malformed_tool_output_handled_gracefully(tmp_path: Path) -> None:
    from cryptoinv_agent.adapters import run_sslscan_check

    # Fake sslscan script that writes malformed XML to --xml=<path>
    fake_bin = tmp_path / "fake_sslscan.py"
    fake_bin.write_text(
        "import sys\n"
        "for a in sys.argv[1:]:\n"
        "    if a.startswith('--xml='):\n"
        "        open(a.split('=',1)[1], 'w').write('<ssltest><broken')\n",
        encoding="utf-8",
    )
    wrapper = tmp_path / "fake_sslscan.sh"
    wrapper.write_text(f"#!/bin/sh\nexec {sys.executable} {fake_bin} \"$@\"\n", encoding="utf-8")
    wrapper.chmod(0o755)

    tools = {"sslscan": ToolCapability(name="sslscan", available=True, status="available", path=str(wrapper), version="fake")}
    res = run_sslscan_check("127.0.0.1", 443, tools, tmp_path / "raw", "malformed", timeout=5.0)
    assert res.status == CheckStatus.FAILED
    assert res.error is not None and "XML parse error" in res.error
    assert res.raw_evidence_file is not None


def test_local_fixture_servers_integration(tmp_path: Path) -> None:
    import socket
    import ssl
    import threading
    from cryptoinv_agent.config import AgentConfig
    from cryptoinv_agent.engine import execute_scan_job
    from cryptoinv_agent.models import ScanProfile, ScanRequest

    tools = detect_external_tools()
    if not (tools.get("openssl") and tools["openssl"].available and tools["openssl"].path):
        pytest.skip("openssl binary required for local TLS fixture integration test")

    # 1. Generate self-signed cert for local TLS fixture
    cert_file = tmp_path / "server.crt"
    key_file = tmp_path / "server.key"
    gen = run_tool(
        [
            tools["openssl"].path,
            "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key_file), "-out", str(cert_file),
            "-days", "1", "-subj", "/CN=127.0.0.1",
        ],
        timeout=15.0,
    )
    assert gen.exit_code == 0, gen.stderr

    # Start local TLS server
    tls_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    tls_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tls_sock.bind(("127.0.0.1", 0))
    tls_port = tls_sock.getsockname()[1]
    tls_sock.listen(16)
    tls_sock.settimeout(0.2)

    # Start local non-crypto plain TCP server
    plain_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    plain_sock.bind(("127.0.0.1", 0))
    plain_port = plain_sock.getsockname()[1]
    plain_sock.listen(8)
    plain_sock.settimeout(0.2)

    # Pick a closed port
    closed_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    closed_probe.bind(("127.0.0.1", 0))
    closed_port = closed_probe.getsockname()[1]
    closed_probe.close()

    stop = threading.Event()

    def serve_tls() -> None:
        while not stop.is_set():
            try:
                conn, _ = tls_sock.accept()
                try:
                    with tls_ctx.wrap_socket(conn, server_side=True) as sconn:
                        sconn.settimeout(1.0)
                        try:
                            sconn.recv(64)
                        except OSError:
                            pass
                except OSError:
                    pass
                finally:
                    conn.close()
            except TimeoutError:
                continue
            except OSError:
                break

    def serve_plain() -> None:
        while not stop.is_set():
            try:
                conn, _ = plain_sock.accept()
                conn.sendall(b"HELLO PLAIN\r\n")
                conn.close()
            except TimeoutError:
                continue
            except OSError:
                break

    t1 = threading.Thread(target=serve_tls, daemon=True)
    t2 = threading.Thread(target=serve_plain, daemon=True)
    t1.start()
    t2.start()

    try:
        cfg = AgentConfig(
            db_path=str(tmp_path / "int.db"),
            output_dir=str(tmp_path / "runs"),
            port_protocol_map={tls_port: "tls_endpoint"},
        )
        store = SQLiteJobStore(Path(cfg.db_path))
        req = ScanRequest(
            assets=[
                AssetInput(target="127.0.0.1", port=tls_port, source_asset_id="FIX-TLS"),
                AssetInput(target="127.0.0.1", port=plain_port, source_asset_id="FIX-PLAIN"),
                AssetInput(target="127.0.0.1", port=closed_port, source_asset_id="FIX-CLOSED"),
            ],
            profile=ScanProfile.STANDARD,
            authorisation_ref="INT-TEST-1",
            timeout=10,
        )
        store.create("intjob1", req.assets, req.sink, "", cfg.output_dir)
        rec = execute_scan_job(store, "intjob1", req, default_output_dir=Path(cfg.output_dir), tools=tools, config=cfg)
        assert rec.status.value == "succeeded"
        bundle = Path(cfg.output_dir) / "intjob1"
        cbom = json.loads((bundle / "cbom" / "run.cdx.json").read_text(encoding="utf-8"))
        assert validate_cbom_17(cbom) == []
        assert len(cbom["components"]) >= 1
        cov = json.loads((bundle / "context" / "coverage.json").read_text(encoding="utf-8"))
        # The closed port answers with a TCP RST, so its host counts as live with no crypto service.
        assert cov["live_assets"] == 3
        assert cov["not_live"] == 0
        assert cov["assets_without_crypto_services"] >= 1
        log_lines = [ln for ln in (bundle / "logs" / "redacted-run.log").read_text(encoding="utf-8").splitlines() if ln.strip()]
        assert all(json.loads(ln)["run_id"] == "intjob1" for ln in log_lines)
    finally:
        stop.set()
        tls_sock.close()
        plain_sock.close()
        t1.join(timeout=2.0)
        t2.join(timeout=2.0)
