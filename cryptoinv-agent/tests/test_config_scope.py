from __future__ import annotations

import pytest
from pydantic import ValidationError

from cryptoinv_agent.config import AgentConfig, load_config
from cryptoinv_agent.scope import ExclusionSpec, ScopeEnforcer, TargetSpec, validate_hostname


def test_non_loopback_requires_tls_and_auth() -> None:
    with pytest.raises(ValueError, match="tls_cert"):
        AgentConfig.model_validate({"server": {"host": "0.0.0.0"}})

    with pytest.raises(ValueError, match="auth_tokens_hashed"):
        AgentConfig.model_validate({
            "server": {"host": "0.0.0.0", "tls_cert": "/tmp/c.pem", "tls_key": "/tmp/k.pem"}
        })


def test_load_config_reports_all_errors(tmp_path) -> None:
    bad_cfg = tmp_path / "bad.yaml"
    bad_cfg.write_text("server:\n  port: 99999\nlimits:\n  global_concurrency: 999\n", encoding="utf-8")
    with pytest.raises(ValueError) as exc:
        load_config(bad_cfg)
    msg = str(exc.value)
    assert "server.port" in msg
    assert "limits.global_concurrency" in msg


def test_command_injection_rejected_in_hostname() -> None:
    for payload in ["example.com; rm -rf /", "127.0.0.1 && id", "host`whoami`", "a/b", "$(id)"]:
        with pytest.raises((ValueError, ValidationError)):
            validate_hostname(payload)
        with pytest.raises(ValidationError):
            TargetSpec(source_asset_id="SA-1", host=payload)


def test_scope_dns_resolving_outside_allowlist_is_out_of_scope() -> None:
    cfg = AgentConfig.model_validate({
        "scope": {"allowed_cidrs": ["10.0.0.0/8"], "allowed_domains": ["example.com"]}
    })
    enforcer = ScopeEnforcer(cfg.scope, resolver=lambda _h: ["93.184.215.14"])
    decisions = enforcer.evaluate(TargetSpec(source_asset_id="SA-1", host="pay.example.com", ports=[443]))
    assert len(decisions) == 1
    assert decisions[0].status == "out_of_scope"
    assert not decisions[0].in_scope


def test_exclusions_always_win_over_allowlist() -> None:
    cfg = AgentConfig.model_validate({
        "scope": {"allowed_cidrs": ["10.0.0.0/8"], "allowed_domains": ["example.com"]}
    })
    exclusions = [ExclusionSpec(address="10.20.1.99", reason="shared appliance")]
    enforcer = ScopeEnforcer(cfg.scope, exclusions=exclusions, resolver=lambda _h: ["10.20.1.99"])
    d1 = enforcer.evaluate(TargetSpec(source_asset_id="SA-1", address="10.20.1.99"))[0]
    d2 = enforcer.evaluate(TargetSpec(source_asset_id="SA-2", host="gw.example.com"))[0]
    assert d1.status == "excluded"
    assert d2.status == "excluded"
    assert not enforcer.recheck_address("10.20.1.99", "gw.example.com")
