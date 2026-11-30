from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

from cryptoinv_agent.bundle import CoverageEntry, RunManifest, RunStatus, TargetRunStatus, write_run_bundle
from cryptoinv_agent.cbom import map_observations_to_cbom
from cryptoinv_agent.collectors import ToolStatus, detect_tools, run_tool
from cryptoinv_agent.config import AgentConfig
from cryptoinv_agent.fingerprint import classify_endpoint
from cryptoinv_agent.liveness import check_tcp_liveness
from cryptoinv_agent.parsers import (
    EndpointRef,
    Observation,
    parse_nmap_ssl_xml,
    parse_openssl_sclient,
    parse_pqcscan_json,
    parse_ssh_audit_json,
    parse_testssl_json,
)
from cryptoinv_agent.scope import ScanTargetFile, ScopeEnforcer
from cryptoinv_agent.sinks import deliver_bundle

ProfileName = Literal["discover", "tls", "ssh", "full"]


class DryRunPlan(BaseModel):
    dry_run: bool = True
    profile: str
    resolved_targets: list[dict[str, Any]] = Field(default_factory=list)
    skipped_targets: list[dict[str, Any]] = Field(default_factory=list)


class ScanExecutionOutcome(BaseModel):
    status: RunStatus
    run_dir: Path
    manifest: RunManifest


def _tool_args_for_tls(tool_name: str, tool_path: str, address: str, port: int, sni: str | None) -> list[str]:
    target = f"{address}:{port}"
    if tool_name == "nmap":
        return [tool_path, "-sT", "-Pn", "-p", str(port), "--script", "ssl-cert,ssl-enum-ciphers", "-oX", "-", address]
    if tool_name == "testssl":
        args = [tool_path, "--quiet", "--jsonfile", "-", "--color", "0"]
        if sni:
            args.extend(["--sni", sni])
        args.append(target)
        return args
    if tool_name == "pqcscan":
        return [tool_path, "--json", target]
    if tool_name == "openssl":
        args = [tool_path, "s_client", "-connect", target]
        if sni:
            args.extend(["-servername", sni])
        return args
    return [tool_path]


def _tool_args_for_ssh(tool_name: str, tool_path: str, address: str, port: int) -> list[str]:
    if tool_name == "ssh_audit":
        return [tool_path, "--json", "-p", str(port), address]
    if tool_name == "pqcscan":
        return [tool_path, "--ssh", "--json", f"{address}:{port}"]
    return [tool_path]


def build_dry_run_plan(
    cfg: AgentConfig,
    target_file: ScanTargetFile,
    profile: ProfileName,
    *,
    tool_statuses: dict[str, ToolStatus] | None = None,
) -> DryRunPlan:
    enforcer = ScopeEnforcer(cfg.scope, exclusions=target_file.exclusions)
    tools = tool_statuses or detect_tools(cfg.tools)
    resolved: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []

    for t in target_file.targets[: cfg.limits.max_targets_per_job]:
        for dec in enforcer.evaluate(t):
            if not dec.in_scope:
                skipped.append(dec.model_dump())
                continue
            for ip in dec.resolved_ips:
                for port in dec.ports:
                    planned_tools: list[list[str]] = []
                    if profile in ("tls", "full"):
                        for name, spec in [
                            ("nmap", cfg.tools.nmap.path),
                            ("testssl", cfg.tools.testssl.path),
                            ("pqcscan", cfg.tools.pqcscan.path),
                            ("openssl", cfg.tools.openssl.path),
                        ]:
                            if tools.get(name, ToolStatus(name=name, path=spec, available=False)).available:
                                planned_tools.append(_tool_args_for_tls(name, spec, ip, port, dec.sni))
                    if profile in ("ssh", "full") and port == 22:
                        for name, spec in [("ssh_audit", cfg.tools.ssh_audit.path), ("pqcscan", cfg.tools.pqcscan.path)]:
                            if tools.get(name, ToolStatus(name=name, path=spec, available=False)).available:
                                planned_tools.append(_tool_args_for_ssh(name, spec, ip, port))
                    resolved.append({
                        "source_asset_id": dec.source_asset_id,
                        "address": ip,
                        "port": port,
                        "sni": dec.sni,
                        "planned_commands": planned_tools,
                    })
    return DryRunPlan(profile=profile, resolved_targets=resolved, skipped_targets=skipped)


def execute_scan(
    cfg: AgentConfig,
    target_file: ScanTargetFile,
    profile: ProfileName = "full",
    *,
    cancel_event: threading.Event | None = None,
    tool_statuses: dict[str, ToolStatus] | None = None,
    enforcer: ScopeEnforcer | None = None,
) -> ScanExecutionOutcome:
    started_at = datetime.now(timezone.utc).isoformat()
    tools = tool_statuses or detect_tools(cfg.tools)
    scope = enforcer or ScopeEnforcer(cfg.scope, exclusions=target_file.exclusions)
    cancel = cancel_event or threading.Event()

    log_lines: list[str] = [
        json.dumps({"ts": started_at, "event": "scan_started", "profile": profile, "client": target_file.client_id})
    ]
    observations: list[Observation] = []
    coverage: list[CoverageEntry] = []
    evidence_files: dict[str, str] = {}
    target_statuses: list[TargetRunStatus] = []
    target_cboms: dict[str, dict[str, Any]] = {}
    lock = threading.Lock()
    rate_interval = 1.0 / max(0.1, cfg.limits.rate_per_sec)
    last_conn_ts = [0.0]

    def _rate_limit() -> None:
        with lock:
            now = time.monotonic()
            wait = rate_interval - (now - last_conn_ts[0])
            if wait > 0:
                time.sleep(wait)
            last_conn_ts[0] = time.monotonic()

    targets_slice = target_file.targets[: cfg.limits.max_targets_per_job]
    if len(target_file.targets) > cfg.limits.max_targets_per_job:
        log_lines.append(json.dumps({"event": "target_cap_applied", "max_targets": cfg.limits.max_targets_per_job}))

    def _process_target(target_spec: Any) -> None:
        if cancel.is_set():
            with lock:
                target_statuses.append(TargetRunStatus(source_asset_id=target_spec.source_asset_id, target=target_spec.host or target_spec.address or "", status="cancelled"))
                coverage.append(CoverageEntry(source_asset_id=target_spec.source_asset_id, target=target_spec.source_asset_id, check="target", outcome="cancelled"))
            return

        decisions = scope.evaluate(target_spec)
        for dec in decisions:
            if not dec.in_scope:
                st: Literal["out_of_scope", "excluded", "not_live"] = "excluded" if dec.status == "excluded" else "out_of_scope"
                with lock:
                    target_statuses.append(TargetRunStatus(source_asset_id=dec.source_asset_id, target=dec.target_input, status=st))
                    coverage.append(CoverageEntry(source_asset_id=dec.source_asset_id, target=dec.target_input, check="scope", outcome="out_of_scope", detail=dec.reason))
                continue

            for ip in dec.resolved_ips:
                target_obs: list[Observation] = []
                had_failure = False
                any_live = False

                for port in dec.ports:
                    if cancel.is_set():
                        break
                    if not scope.recheck_address(ip, target_spec.host):
                        with lock:
                            coverage.append(CoverageEntry(source_asset_id=dec.source_asset_id, target=f"{ip}:{port}", check="scope_recheck", outcome="out_of_scope"))
                        continue

                    _rate_limit()
                    live = check_tcp_liveness(dec.source_asset_id, ip, port, timeout_sec=3.0)
                    if live.status != "live":
                        with lock:
                            coverage.append(CoverageEntry(source_asset_id=dec.source_asset_id, target=f"{ip}:{port}", check="liveness", outcome="not_live", detail=live.detail))
                        continue

                    any_live = True
                    fp = classify_endpoint(ip, port, cfg.port_protocol_map, sni=dec.sni, active_probe=True)
                    ep = EndpointRef(address=ip, port=port, protocol=fp.protocol, sni=dec.sni)
                    with lock:
                        coverage.append(CoverageEntry(source_asset_id=dec.source_asset_id, target=f"{ip}:{port}", check="fingerprint", outcome="completed", detail=f"{fp.asset_type} ({fp.confidence})"))

                    if profile == "discover":
                        continue

                    if fp.asset_type in ("tls_endpoint", "starttls_service", "database_tls") and profile in ("tls", "full"):
                        tls_tools = [
                            ("nmap", cfg.tools.nmap.path, parse_nmap_ssl_xml, "xml"),
                            ("testssl", cfg.tools.testssl.path, parse_testssl_json, "json"),
                            ("pqcscan", cfg.tools.pqcscan.path, parse_pqcscan_json, "json"),
                            ("openssl", cfg.tools.openssl.path, parse_openssl_sclient, "txt"),
                        ]
                        for t_name, t_path, parser_fn, ext in tls_tools:
                            if cancel.is_set():
                                break
                            ts_obj = tools.get(t_name)
                            if not ts_obj or not ts_obj.available:
                                with lock:
                                    coverage.append(CoverageEntry(source_asset_id=dec.source_asset_id, target=f"{ip}:{port}", check=t_name, outcome="unsupported", detail="Tool not installed"))
                                continue
                            args = _tool_args_for_tls(t_name, ts_obj.path, ip, port, dec.sni)
                            res = run_tool(t_name, args, timeout_sec=cfg.limits.check_timeout_sec, max_output_bytes=cfg.limits.max_output_bytes, cancel_event=cancel)
                            ev_name = f"{dec.source_asset_id}_{ip}_{port}_{t_name}.{ext}".replace(":", "_")
                            with lock:
                                evidence_files[ev_name] = res.stdout or res.stderr
                            if res.cancelled:
                                with lock:
                                    coverage.append(CoverageEntry(source_asset_id=dec.source_asset_id, target=f"{ip}:{port}", check=t_name, outcome="cancelled"))
                                break
                            if res.timed_out or res.private_key_rejected or res.returncode not in (0, None):
                                had_failure = True
                                with lock:
                                    coverage.append(CoverageEntry(source_asset_id=dec.source_asset_id, target=f"{ip}:{port}", check=t_name, outcome="failed", detail=res.stderr[:200]))
                                continue
                            parsed = parser_fn(res.stdout, source_asset_id=dec.source_asset_id, endpoint=ep, evidence_file=f"evidence/{ev_name}", tool_version=ts_obj.version or "unknown")
                            target_obs.extend(parsed.observations)
                            with lock:
                                coverage.append(CoverageEntry(source_asset_id=dec.source_asset_id, target=f"{ip}:{port}", check=t_name, outcome="completed", detail=f"{len(parsed.observations)} observations"))

                    elif fp.asset_type == "ssh_server" and profile in ("ssh", "full"):
                        for t_name, t_path, parser_fn in [
                            ("ssh_audit", cfg.tools.ssh_audit.path, parse_ssh_audit_json),
                            ("pqcscan", cfg.tools.pqcscan.path, parse_pqcscan_json),
                        ]:
                            if cancel.is_set():
                                break
                            ts_obj = tools.get(t_name)
                            if not ts_obj or not ts_obj.available:
                                with lock:
                                    coverage.append(CoverageEntry(source_asset_id=dec.source_asset_id, target=f"{ip}:{port}", check=t_name, outcome="unsupported", detail="Tool not installed"))
                                continue
                            args = _tool_args_for_ssh(t_name, ts_obj.path, ip, port)
                            res = run_tool(t_name, args, timeout_sec=cfg.limits.check_timeout_sec, max_output_bytes=cfg.limits.max_output_bytes, cancel_event=cancel)
                            ev_name = f"{dec.source_asset_id}_{ip}_{port}_{t_name}.json".replace(":", "_")
                            with lock:
                                evidence_files[ev_name] = res.stdout or res.stderr
                            if res.timed_out or res.private_key_rejected:
                                had_failure = True
                                with lock:
                                    coverage.append(CoverageEntry(source_asset_id=dec.source_asset_id, target=f"{ip}:{port}", check=t_name, outcome="failed"))
                                continue
                            parsed = parser_fn(res.stdout, source_asset_id=dec.source_asset_id, endpoint=ep, evidence_file=f"evidence/{ev_name}", tool_version=ts_obj.version or "unknown")
                            target_obs.extend(parsed.observations)
                            with lock:
                                coverage.append(CoverageEntry(source_asset_id=dec.source_asset_id, target=f"{ip}:{port}", check=t_name, outcome="completed"))
                    else:
                        with lock:
                            coverage.append(CoverageEntry(source_asset_id=dec.source_asset_id, target=f"{ip}:{port}", check="crypto_scan", outcome="skipped", detail=f"no_supported_check for {fp.asset_type}"))

                cbom_file: str | None = None
                if target_obs:
                    cbom_res = map_observations_to_cbom(target_obs, quarantine_dir=Path(cfg.output.quarantine_dir), target_label=f"{dec.source_asset_id}_{ip}")
                    if cbom_res.valid:
                        cbom_key = f"{dec.source_asset_id}_{ip}"
                        cbom_file = f"cbom/{cbom_key}.cdx.json"
                        with lock:
                            target_cboms[cbom_key] = cbom_res.bom

                t_status: Literal["succeeded", "partial", "failed", "not_live", "cancelled"]
                if cancel.is_set():
                    t_status = "cancelled"
                elif not any_live:
                    t_status = "not_live"
                elif had_failure:
                    t_status = "partial"
                else:
                    t_status = "succeeded"

                with lock:
                    observations.extend(target_obs)
                    target_statuses.append(TargetRunStatus(source_asset_id=dec.source_asset_id, target=ip, status=t_status, cbom_file=cbom_file))

    with ThreadPoolExecutor(max_workers=cfg.limits.global_concurrency) as pool:
        pool.map(_process_target, targets_slice)

    combined_cbom: dict[str, Any] | None = None
    if observations:
        combined_res = map_observations_to_cbom(observations, quarantine_dir=Path(cfg.output.quarantine_dir), target_label="run")
        if combined_res.valid:
            combined_cbom = combined_res.bom

    run_status: RunStatus
    if cancel.is_set():
        run_status = "cancelled"
    elif any(t.status == "partial" or t.status == "failed" for t in target_statuses):
        run_status = "partial"
    else:
        run_status = "succeeded"

    run_dir, manifest = write_run_bundle(
        Path(cfg.output.runs_dir),
        client_id=target_file.client_id,
        engagement_id=target_file.engagement_id,
        authorisation_ref=target_file.authorisation_ref,
        profile=profile,
        status=run_status,
        started_at=started_at,
        tool_versions={k: v.version for k, v in tools.items()},
        target_statuses=target_statuses,
        target_cboms=target_cboms,
        combined_cbom=combined_cbom,
        observations=observations,
        coverage=coverage,
        evidence_files=evidence_files,
        log_lines=log_lines,
        redaction_patterns=cfg.redaction.patterns,
    )
    deliver_bundle(cfg.output.sinks, run_dir, manifest)
    return ScanExecutionOutcome(status=run_status, run_dir=run_dir, manifest=manifest)
