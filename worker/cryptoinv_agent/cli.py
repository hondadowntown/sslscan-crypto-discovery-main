"""Typer CLI (`cryptoinv` / `cryptoinv-agent`) with YAML config, job commands & watch folder."""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import typer
import uvicorn

from . import SCHEMA_VERSION, __version__
from .api import create_app
from .config import (
    AgentConfig,
    load_agent_config,
    load_targets_yaml,
    validate_bind_security,
)
from .engine import execute_scan_job, load_assets_file, parse_asset_string, request_job_cancel
from .models import AssetInput, OutputSink, ScanProfile, ScanRequest
from .runner import detect_external_tools
from .storage import SQLiteJobStore

app = typer.Typer(
    name="cryptoinv",
    help="Enterprise Cryptographic Discovery Collector (CycloneDX 1.7 CBOM + raw evidence).",
    no_args_is_help=True,
)
job_app = typer.Typer(help="Inspect, cancel, or fetch results for scan jobs.", no_args_is_help=True)
app.add_typer(job_app, name="job")


def _default_db(cfg: AgentConfig) -> Path:
    return Path(os.environ.get("CRYPTOINV_DB_PATH", cfg.db_path))


def _default_output_dir(cfg: AgentConfig) -> Path:
    return Path(os.environ.get("CRYPTOINV_OUTPUT_DIR", cfg.output_dir))


def process_watch_folder_once(
    watch_dir: Path,
    store: SQLiteJobStore,
    output_dir: Path,
    cfg: AgentConfig,
) -> list[str]:
    """Scan any newly dropped *.yaml / *.yml target files in watch_dir and archive them to processed/."""
    started_ids: list[str] = []
    if not watch_dir.exists():
        return started_ids
    processed_dir = watch_dir / "processed"
    processed_dir.mkdir(parents=True, exist_ok=True)
    for fpath in sorted(watch_dir.iterdir()):
        if not fpath.is_file() or fpath.suffix.lower() not in (".yaml", ".yml"):
            continue
        req = load_targets_yaml(fpath, allow_cidr_discovery=cfg.allow_cidr_discovery)
        req.sink = cfg.default_sink
        req.sink_url = cfg.sink_url
        req.sink_token = cfg.sink_token
        req.output_dir = str(output_dir)
        job_id = uuid.uuid4().hex[:12]
        store.create(job_id, req.assets, req.sink, req.sink_url, str(output_dir))
        execute_scan_job(store, job_id, req, default_output_dir=output_dir, config=cfg)
        dest = processed_dir / f"{job_id}-{fpath.name}"
        fpath.replace(dest)
        started_ids.append(job_id)
    return started_ids


def _watch_loop(
    watch_dir: Path,
    store: SQLiteJobStore,
    output_dir: Path,
    cfg: AgentConfig,
    stop_ev: threading.Event,
) -> None:
    while not stop_ev.is_set():
        try:
            process_watch_folder_once(watch_dir, store, output_dir, cfg)
        except Exception:
            pass
        stop_ev.wait(cfg.watch_interval_seconds)


@app.command("doctor")
def doctor_cmd(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to agent.yaml"),
) -> None:
    """Check installed external tools, versions, permissions, UTC clock, and config."""
    cfg = load_agent_config(config)
    tools = detect_external_tools()
    out_dir = _default_output_dir(cfg)
    db_path = _default_db(cfg)
    out_writable = os.access(out_dir if out_dir.exists() else out_dir.parent, os.W_OK)
    db_writable = os.access(db_path.parent if db_path.parent.exists() else Path("."), os.W_OK)

    bind_ok = True
    bind_error = ""
    try:
        validate_bind_security(cfg.api)
    except ValueError as exc:
        bind_ok = False
        bind_error = str(exc)

    typer.echo(
        json.dumps(
            {
                "agent": "cryptoinv-agent",
                "version": __version__,
                "schema_version": SCHEMA_VERSION,
                "clock_utc": datetime.now(timezone.utc).isoformat(),
                "config_file": str(config) if config else None,
                "db_path": str(db_path),
                "output_dir": str(out_dir),
                "permissions": {
                    "output_dir_writable": out_writable,
                    "db_dir_writable": db_writable,
                },
                "bind_security_ok": bind_ok,
                "bind_security_error": bind_error or None,
                "tools": {k: v.model_dump() for k, v in tools.items()},
            },
            indent=2,
        )
    )


@app.command("scan")
def scan_cmd(
    targets: str | None = typer.Option(None, "--targets", help="Path to targets.yaml/.json/.csv/.txt OR comma-separated targets"),
    target: list[str] | None = typer.Option(None, "--target", "-t", help="Inline target (repeatable: --target host:443 --target 10.0.0.5:22)"),
    input_file: Path | None = typer.Option(None, "--input", "-i", help="Alias for asset list file (.yaml, .txt, .csv, .json)"),
    profile: ScanProfile = typer.Option(ScanProfile.FULL, "--profile", help="Scan profile: discover, standard, or full"),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to agent.yaml"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Plan targets and checks without sending network probes"),
    sink: OutputSink | None = typer.Option(None, "--sink", help="Delivery sink override: file, api, or both"),
    sink_url: str | None = typer.Option(None, "--sink-url", help="Target API endpoint override"),
    sink_token: str | None = typer.Option(None, "--sink-token", envvar="OUTPUT_API_TOKEN", help="Bearer token for API sink"),
    output_dir: Path | None = typer.Option(None, "--output-dir", "-o", help="Output directory override"),
    db_path: Path | None = typer.Option(None, "--db-path", help="SQLite WAL database path override"),
    timeout: int = typer.Option(15, "--timeout", min=2, max=120, help="Per-tool timeout in seconds"),
) -> None:
    """Scan assets from targets.yaml or inline --target flags and deliver CBOM + raw evidence."""
    cfg = load_agent_config(config)
    base_req: ScanRequest | None = None
    assets: list[AssetInput] = []

    if targets:
        p = Path(targets)
        if p.exists() and p.is_file():
            if p.suffix.lower() in (".yaml", ".yml"):
                base_req = load_targets_yaml(p, allow_cidr_discovery=cfg.allow_cidr_discovery)
                assets.extend(base_req.assets)
            else:
                assets.extend(load_assets_file(p))
        else:
            for item in targets.split(","):
                if item.strip():
                    assets.append(parse_asset_string(item))

    if input_file is not None:
        if input_file.suffix.lower() in (".yaml", ".yml"):
            base_req = load_targets_yaml(input_file, allow_cidr_discovery=cfg.allow_cidr_discovery)
            assets.extend(base_req.assets)
        else:
            assets.extend(load_assets_file(input_file))

    for inline in target or []:
        if inline.strip():
            assets.append(parse_asset_string(inline))

    if not assets:
        typer.echo("Error: provide --targets, --target, or --input with at least one valid asset.", err=True)
        raise typer.Exit(code=2)

    resolved_out = output_dir or _default_output_dir(cfg)
    resolved_db = db_path or _default_db(cfg)
    req = ScanRequest(
        assets=assets,
        profile=profile,
        dry_run=dry_run,
        authorisation_ref=base_req.authorisation_ref if base_req else "",
        client_id=base_req.client_id if base_req else "",
        engagement_id=base_req.engagement_id if base_req else "",
        location=base_req.location if base_req else None,
        exclusions=base_req.exclusions if base_req else [],
        sink=sink or cfg.default_sink,
        sink_url=sink_url if sink_url is not None else cfg.sink_url,
        sink_token=sink_token if sink_token is not None else cfg.sink_token,
        output_dir=str(resolved_out),
        timeout=timeout,
    )

    store = SQLiteJobStore(resolved_db)
    job_id = uuid.uuid4().hex[:12]
    store.create(job_id, req.assets, req.sink, req.sink_url, str(resolved_out))
    rec = execute_scan_job(store, job_id, req, default_output_dir=resolved_out, config=cfg)
    typer.echo(rec.model_dump_json(indent=2))
    if rec.status.value not in ("succeeded", "partial", "completed", "cancelled"):
        raise typer.Exit(code=1)


@job_app.command("status")
def job_status_cmd(
    job_id: str | None = typer.Argument(None, help="Job ID (omit to list recent jobs)"),
    db_path: Path | None = typer.Option(None, "--db-path", help="SQLite WAL database path"),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to agent.yaml"),
) -> None:
    """Show job status or list recent jobs."""
    cfg = load_agent_config(config)
    store = SQLiteJobStore(db_path or _default_db(cfg))
    if job_id:
        rec = store.get(job_id)
        if not rec:
            typer.echo(json.dumps({"error": f"Job not found: {job_id}"}), err=True)
            raise typer.Exit(code=1)
        typer.echo(rec.model_dump_json(indent=2))
    else:
        typer.echo(json.dumps({"jobs": [j.model_dump() for j in store.list_recent()]}, indent=2))


@job_app.command("cancel")
def job_cancel_cmd(
    job_id: str = typer.Argument(..., help="Job ID to cancel"),
    db_path: Path | None = typer.Option(None, "--db-path", help="SQLite WAL database path"),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to agent.yaml"),
) -> None:
    """Cancel a queued or running job."""
    cfg = load_agent_config(config)
    store = SQLiteJobStore(db_path or _default_db(cfg))
    if not request_job_cancel(job_id, store):
        typer.echo(json.dumps({"error": f"Job not found: {job_id}"}), err=True)
        raise typer.Exit(code=1)
    rec = store.get(job_id)
    typer.echo(json.dumps({"job_id": job_id, "status": rec.status.value if rec else "cancelled"}, indent=2))


@job_app.command("results")
def job_results_cmd(
    job_id: str = typer.Argument(..., help="Job ID to inspect result manifest"),
    db_path: Path | None = typer.Option(None, "--db-path", help="SQLite WAL database path"),
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to agent.yaml"),
) -> None:
    """Print the result manifest.json for a completed/cancelled job."""
    cfg = load_agent_config(config)
    store = SQLiteJobStore(db_path or _default_db(cfg))
    rec = store.get(job_id)
    if not rec:
        typer.echo(json.dumps({"error": f"Job not found: {job_id}"}), err=True)
        raise typer.Exit(code=1)
    manifest_path = Path(rec.output_dir) / rec.job_id / "manifest.json"
    if not manifest_path.exists():
        typer.echo(json.dumps({"error": f"Manifest not found: {manifest_path}"}), err=True)
        raise typer.Exit(code=1)
    typer.echo(manifest_path.read_text(encoding="utf-8"))


@app.command("status")
def status_compat_cmd(
    job_id: str | None = typer.Argument(None, help="Job ID (omit to list recent jobs)"),
    db_path: Path | None = typer.Option(None, "--db-path", help="SQLite WAL database path"),
) -> None:
    """Alias for `cryptoinv job status`."""
    job_status_cmd(job_id=job_id, db_path=db_path, config=None)


@app.command("serve")
def serve_cmd(
    config: Path | None = typer.Option(None, "--config", "-c", help="Path to agent.yaml"),
    host: str | None = typer.Option(None, "--host", help="Bind host override (default: 127.0.0.1)"),
    port: int | None = typer.Option(None, "--port", help="Bind port override (default: 8090)"),
    output_dir: Path | None = typer.Option(None, "--output-dir", help="Default output directory"),
    db_path: Path | None = typer.Option(None, "--db-path", help="SQLite WAL database path"),
    api_token: str | None = typer.Option(None, "--api-token", envvar="CRYPTOINV_API_TOKEN", help="Optional Bearer token"),
    watch_dir: Path | None = typer.Option(None, "--watch-dir", help="Optional directory to watch for dropped targets.yaml files"),
) -> None:
    """Start the local FastAPI + uvicorn API (and optional watch folder)."""
    cfg = load_agent_config(config)
    if host is not None:
        cfg.api.host = host
    if port is not None:
        cfg.api.port = port
    if api_token:
        from .config import hash_bearer_token

        cfg.api.bearer_token_hashes.append(hash_bearer_token(api_token))

    try:
        validate_bind_security(cfg.api)
    except ValueError as exc:
        typer.echo(f"SECURITY ERROR: {exc}", err=True)
        raise typer.Exit(code=2) from exc

    resolved_db = db_path or _default_db(cfg)
    resolved_out = output_dir or _default_output_dir(cfg)
    fastapi_app = create_app(config=cfg, db_path=resolved_db, output_dir=resolved_out, api_token="")

    stop_ev = threading.Event()
    resolved_watch = watch_dir or (Path(cfg.watch_dir) if cfg.watch_dir else None)
    if resolved_watch is not None:
        store = SQLiteJobStore(resolved_db)
        watcher = threading.Thread(
            target=_watch_loop,
            args=(resolved_watch, store, resolved_out, cfg, stop_ev),
            daemon=True,
        )
        watcher.start()

    uvicorn_kwargs: dict[str, Any] = {
        "host": cfg.api.host,
        "port": cfg.api.port,
        "log_level": "info",
    }
    if cfg.api.tls_certfile and cfg.api.tls_keyfile:
        uvicorn_kwargs["ssl_certfile"] = cfg.api.tls_certfile
        uvicorn_kwargs["ssl_keyfile"] = cfg.api.tls_keyfile
    if cfg.api.tls_ca_certs:
        uvicorn_kwargs["ssl_ca_certs"] = cfg.api.tls_ca_certs

    try:
        uvicorn.run(fastapi_app, **uvicorn_kwargs)
    finally:
        stop_ev.set()


if __name__ == "__main__":
    app()
