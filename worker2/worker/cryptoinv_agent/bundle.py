"""Canonical Run Bundle Packaging, Checksums, Reconciliation & Quarantine (Prompt 19).

Generates all 17 structured/human-readable artifacts and 4 subdirectories from ONE
normalized dataset:
  - manifest.json
  - infrastructure-assets.json
  - services.json
  - cryptographic-observations.json
  - cryptographic-assets.json
  - certificates.json
  - pqc-observations.json
  - crypto-dependencies.json
  - cloud-resources.json
  - software-crypto.json
  - key-management.json
  - coverage.json
  - operational-warnings.json
  - limitations.json
  - cbom-1.7.json (quarantined to quarantine/ if invalid)
  - scan-report.txt (reconciled with structured data)
  - checksums.sha256
  - evidence/, stages/, logs/, quarantine/
"""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .cbom import build_cbom_from_normalized_observations
from .cbom_validator import quarantine_invalid_cbom, validate_cbom_full
from .engine import (
    PrivateKeyLeakError,
    assert_no_private_key_leak,
    execute_scan_job,
    sanitize_json,
    sha256_bytes,
)

BUNDLE_SCHEMA_VERSION = "2.0.0"

CANONICAL_BUNDLE_FILES: tuple[str, ...] = (
    "manifest.json",
    "infrastructure-assets.json",
    "services.json",
    "cryptographic-observations.json",
    "cryptographic-assets.json",
    "certificates.json",
    "pqc-observations.json",
    "crypto-dependencies.json",
    "cloud-resources.json",
    "software-crypto.json",
    "key-management.json",
    "coverage.json",
    "operational-warnings.json",
    "limitations.json",
    "cbom-1.7.json",
    "scan-report.txt",
    "checksums.sha256",
)

CANONICAL_BUNDLE_DIRS: tuple[str, ...] = ("evidence", "stages", "logs", "quarantine")


def _write_sanitized_json(path: Path, payload: Any) -> str:
    clean = sanitize_json(payload)
    assert_no_private_key_leak(clean)
    raw = json.dumps(clean, indent=2, default=str).encode("utf-8")
    path.write_bytes(raw)
    return sha256_bytes(raw)


def _module_envelope(module_name: str, items: list[Any], executed_modules: set[str]) -> dict[str, Any]:
    executed = module_name in executed_modules
    return {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "module": module_name,
        "executed": executed,
        "count": len(items) if executed else 0,
        "items": items if executed else [],
        "notice": "" if executed else f"Module '{module_name}' was not executed; zero records fabricated.",
    }


def generate_canonical_run_bundle(
    output_dir: Path | str,
    *,
    job_id: str,
    run_id: str,
    normalized_telemetry: dict[str, Any],
    infrastructure_assets: list[dict[str, Any]] | None = None,
    services: list[dict[str, Any]] | None = None,
    certificates: list[dict[str, Any]] | None = None,
    pqc_observations: list[dict[str, Any]] | None = None,
    crypto_dependencies: list[dict[str, Any]] | None = None,
    cloud_resources: list[dict[str, Any]] | None = None,
    software_crypto: list[dict[str, Any]] | None = None,
    key_management: list[dict[str, Any]] | None = None,
    coverage: dict[str, Any] | None = None,
    operational_warnings: list[dict[str, Any]] | None = None,
    limitations: list[str] | None = None,
    requested_modules: list[str] | None = None,
    available_modules: list[str] | None = None,
    executed_modules: list[str] | None = None,
    completed_modules: list[str] | None = None,
    cbom_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate all 17 canonical bundle files + 4 directories from one normalized dataset."""
    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    for d in CANONICAL_BUNDLE_DIRS:
        (root / d).mkdir(parents=True, exist_ok=True)

    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    exec_set = set(executed_modules or ["infrastructure", "services", "cryptographic_observations", "certificates", "pqc"])

    infra_list = list(infrastructure_assets or [])
    svc_list = list(services or [])
    obs_list = list(normalized_telemetry.get("observations") or [])
    comp_list = list(normalized_telemetry.get("components") or [])
    impl_list = list(normalized_telemetry.get("implementations") or [])
    cert_list = list(certificates or [])
    pqc_list = list(pqc_observations or [])
    dep_list = list(crypto_dependencies or [])
    cloud_list = list(cloud_resources or [])
    sw_list = list(software_crypto or [])
    km_list = list(key_management or [])
    warn_list = list(operational_warnings or [])
    lim_list = list(limitations or [])

    # Build & validate CycloneDX 1.7 CBOM from the exact same normalized dataset
    cbom_doc = cbom_override if cbom_override is not None else build_cbom_from_normalized_observations(normalized_telemetry)
    cbom_val = validate_cbom_full(cbom_doc)

    # Reconciled single-source counts
    counts = {
        "infrastructure_assets": len(infra_list) if "infrastructure" in exec_set else 0,
        "services": len(svc_list) if "services" in exec_set else 0,
        "cryptographic_observations": len(obs_list),
        "cryptographic_components": len(comp_list),
        "cryptographic_implementations": len(impl_list),
        "certificates": len(cert_list) if "certificates" in exec_set else 0,
        "pqc_observations": len(pqc_list) if "pqc" in exec_set else 0,
        "crypto_dependencies": len(dep_list),
        "cloud_resources": len(cloud_list) if "cloud" in exec_set else 0,
        "software_crypto": len(sw_list) if "software" in exec_set else 0,
        "key_management": len(km_list) if "key_management" in exec_set else 0,
        "operational_warnings": len(warn_list),
        "limitations": len(lim_list),
    }

    checksums: dict[str, str] = {}

    file_payloads: dict[str, Any] = {
        "infrastructure-assets.json": _module_envelope("infrastructure", infra_list, exec_set),
        "services.json": _module_envelope("services", svc_list, exec_set),
        "cryptographic-observations.json": {"schema_version": BUNDLE_SCHEMA_VERSION, "count": len(obs_list), "items": obs_list},
        "cryptographic-assets.json": {
            "schema_version": BUNDLE_SCHEMA_VERSION,
            "components_count": len(comp_list),
            "implementations_count": len(impl_list),
            "components": comp_list,
            "implementations": impl_list,
        },
        "certificates.json": _module_envelope("certificates", cert_list, exec_set),
        "pqc-observations.json": _module_envelope("pqc", pqc_list, exec_set),
        "crypto-dependencies.json": {"schema_version": BUNDLE_SCHEMA_VERSION, "count": len(dep_list), "items": dep_list},
        "cloud-resources.json": _module_envelope("cloud", cloud_list, exec_set),
        "software-crypto.json": _module_envelope("software", sw_list, exec_set),
        "key-management.json": _module_envelope("key_management", km_list, exec_set),
        "coverage.json": {"schema_version": BUNDLE_SCHEMA_VERSION, **(coverage or {})},
        "operational-warnings.json": {"schema_version": BUNDLE_SCHEMA_VERSION, "count": len(warn_list), "items": warn_list},
        "limitations.json": {"schema_version": BUNDLE_SCHEMA_VERSION, "count": len(lim_list), "items": lim_list},
    }

    for fname, payload in file_payloads.items():
        checksums[fname] = _write_sanitized_json(root / fname, payload)

    # CBOM 1.7: publish if valid, otherwise quarantine!
    cbom_quarantined = False
    if cbom_val["valid"]:
        checksums["cbom-1.7.json"] = _write_sanitized_json(root / "cbom-1.7.json", cbom_doc)
    else:
        cbom_quarantined = True
        quarantine_invalid_cbom(cbom_doc, cbom_val["errors"], root / "quarantine", "cbom-1.7.invalid.json")
        # Write explicit quarantine stub pointer so no invalid CBOM is published as valid
        checksums["cbom-1.7.json"] = _write_sanitized_json(
            root / "cbom-1.7.json",
            {"quarantined": True, "quarantine_path": "quarantine/cbom-1.7.invalid.json", "errors": cbom_val["errors"]},
        )

    # Human-readable scan-report.txt reconciled directly with structured counts
    report_lines = [
        "======================================================================",
        "  ZENO QUANTUM CLARITY — CANONICAL CRYPTOGRAPHIC DISCOVERY REPORT",
        "======================================================================",
        f"Job ID:            {job_id}",
        f"Run ID:            {run_id}",
        f"Generated UTC:     {ts}",
        f"Schema Version:    {BUNDLE_SCHEMA_VERSION}",
        f"Requested Modules: {', '.join(requested_modules or []) or 'none'}",
        f"Available Modules: {', '.join(available_modules or []) or 'none'}",
        f"Executed Modules:  {', '.join(sorted(exec_set)) or 'none'}",
        f"Completed Modules: {', '.join(completed_modules or []) or 'none'}",
        "",
        "--- RECONCILED INVENTORY COUNTS ---",
        *[f"  {k}: {v}" for k, v in counts.items()],
        "",
        f"CBOM 1.7 Valid:    {cbom_val['valid']} (quarantined={cbom_quarantined})",
        "",
        "--- LIMITATIONS ---",
        *([f"  - {l}" for l in lim_list] if lim_list else ["  - None recorded."]),
    ]
    report_bytes = ("\n".join(report_lines) + "\n").encode("utf-8")
    (root / "scan-report.txt").write_bytes(report_bytes)
    checksums["scan-report.txt"] = sha256_bytes(report_bytes)

    manifest = {
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "job_id": job_id,
        "run_id": run_id,
        "generated_at_utc": ts,
        "modules": {
            "requested": list(requested_modules or []),
            "available": list(available_modules or []),
            "executed": sorted(exec_set),
            "completed": list(completed_modules or []),
        },
        "reconciled_counts": counts,
        "cbom_validation": {"valid": cbom_val["valid"], "quarantined": cbom_quarantined, "error_count": len(cbom_val["errors"])},
        "directories": list(CANONICAL_BUNDLE_DIRS),
    }
    checksums["manifest.json"] = _write_sanitized_json(root / "manifest.json", manifest)

    # checksums.sha256 covering every generated file
    cs_lines = [f"{digest}  {fname}" for fname, digest in sorted(checksums.items())]
    (root / "checksums.sha256").write_text("\n".join(cs_lines) + "\n", encoding="utf-8")

    return {"bundle_dir": str(root), "manifest": manifest, "checksums": checksums}


def sign_bundle_manifest(manifest: dict[str, Any], signing_key: bytes) -> str:
    """Sign a canonical bundle manifest with HMAC-SHA256 for integrity verification (Scanner Item 12)."""
    canonical = json.dumps(manifest, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()


def verify_bundle_manifest_signature(manifest: dict[str, Any], signature_hex: str, signing_key: bytes) -> bool:
    expected = sign_bundle_manifest(manifest, signing_key)
    return hmac.compare_digest(expected, (signature_hex or "").strip().lower())


def verify_bundle_checksums(bundle_dir: Path | str) -> dict[str, Any]:
    """Verify every file listed in checksums.sha256 matches its on-disk SHA-256 digest."""
    root = Path(bundle_dir)
    cs_file = root / "checksums.sha256"
    if not cs_file.exists():
        return {"verified": False, "checked": 0, "mismatches": ["checksums.sha256 missing"]}
    mismatches: list[str] = []
    checked = 0
    for line in cs_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        expected_hash, fname = line.split("  ", 1)
        fpath = root / fname
        if not fpath.exists():
            mismatches.append(f"Missing file: {fname}")
            continue
        actual_hash = sha256_bytes(fpath.read_bytes())
        checked += 1
        if not hmac.compare_digest(expected_hash.lower(), actual_hash.lower()):
            mismatches.append(f"Checksum mismatch for {fname}")
    return {"verified": len(mismatches) == 0 and checked > 0, "checked": checked, "mismatches": mismatches}


__all__ = [
    "BUNDLE_SCHEMA_VERSION",
    "CANONICAL_BUNDLE_DIRS",
    "CANONICAL_BUNDLE_FILES",
    "PrivateKeyLeakError",
    "assert_no_private_key_leak",
    "execute_scan_job",
    "generate_canonical_run_bundle",
    "sanitize_json",
    "sha256_bytes",
    "sign_bundle_manifest",
    "verify_bundle_checksums",
    "verify_bundle_manifest_signature",
]
