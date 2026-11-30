from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
import uvicorn

from cryptoinv_agent.api import JobStore, create_app
from cryptoinv_agent.collectors import detect_tools
from cryptoinv_agent.config import load_config
from cryptoinv_agent.engine import ProfileName, build_dry_run_plan, execute_scan
from cryptoinv_agent.scope import ScanTargetFile, TargetSpec, load_target_file

app = typer.Typer(help="cryptoinv-agent: VM-hosted cryptographic asset discovery CLI")
job_app = typer.Typer(help="Inspect or manage local scan jobs")
app.add_typer(job_app, name="job")


@app.command()
def doctor(config: Optional[Path] = typer.Option(None, "--config", help="Path to agent.yaml")) -> None:
    """Check external tools, versions, and configuration."""
    cfg = load_config(config)
    tools = detect_tools(cfg.tools)
    typer.echo(json.dumps({k: v.model_dump() for k, v in tools.items()}, indent=2))


@app.command()
def scan(
    targets: Optional[Path] = typer.Option(None, "--targets", help="Path to targets.yaml"),
    target: list[str] = typer.Option([], "--target", help="Inline target host:port"),
    profile: str = typer.Option("full", "--profile", help="discover | tls | ssh | full"),
    config: Optional[Path] = typer.Option(None, "--config", help="Path to agent.yaml"),
    dry_run: bool = typer.Option(False, "--dry-run", help="Print resolved targets & commands without probing"),
) -> None:
    """Run a cryptographic discovery scan from targets.yaml or inline --target flags."""
    cfg = load_config(config)
    if profile not in cfg.enabled_profiles:
        raise typer.BadParameter(f"Profile {profile!r} is not enabled in config.")
    prof: ProfileName = profile

    if targets is not None:
        target_file = load_target_file(targets)
    elif target:
        parsed_specs: list[TargetSpec] = []
        for idx, item in enumerate(target, start=1):
            if ":" in item:
                h, p_str = item.rsplit(":", 1)
                ports = [int(p_str)]
            else:
                h, ports = item, []
            parsed_specs.append(TargetSpec(source_asset_id=f"CLI-{idx:04d}", host=h, ports=ports))
        target_file = ScanTargetFile(
            client_id="cli",
            engagement_id="cli-run",
            authorisation_ref="CLI-AUTHORISED",
            targets=parsed_specs,
        )
    else:
        raise typer.BadParameter("Provide either --targets <file.yaml> or --target <host:port>.")

    if dry_run:
        plan = build_dry_run_plan(cfg, target_file, prof)
        typer.echo(plan.model_dump_json(indent=2))
        return

    outcome = execute_scan(cfg, target_file, prof)
    typer.echo(json.dumps({"status": outcome.status, "run_dir": str(outcome.run_dir), "run_id": outcome.manifest.run_id}, indent=2))


@app.command()
def serve(config: Optional[Path] = typer.Option(None, "--config", help="Path to agent.yaml")) -> None:
    """Start the FastAPI REST server."""
    cfg = load_config(config)
    api = create_app(cfg)
    uvicorn.run(
        api,
        host=cfg.server.host,
        port=cfg.server.port,
        ssl_certfile=cfg.server.tls_cert,
        ssl_keyfile=cfg.server.tls_key,
    )


@job_app.command("status")
def job_status(job_id: str, config: Optional[Path] = typer.Option(None, "--config")) -> None:
    cfg = load_config(config)
    rec = JobStore(cfg.state_db_path).get(job_id)
    if not rec:
        raise typer.Exit(code=1)
    typer.echo(rec.model_dump_json(indent=2))


@job_app.command("results")
def job_results(job_id: str, config: Optional[Path] = typer.Option(None, "--config")) -> None:
    cfg = load_config(config)
    rec = JobStore(cfg.state_db_path).get(job_id)
    if not rec or not rec.run_dir:
        raise typer.Exit(code=1)
    manifest = Path(rec.run_dir) / "manifest.json"
    typer.echo(manifest.read_text(encoding="utf-8"))


def main() -> None:
    app()


if __name__ == "__main__":
    main()
