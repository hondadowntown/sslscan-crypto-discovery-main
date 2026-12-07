"""Offline CycloneDX 1.7 JSON Schema validator using vendored official schemas."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

SCHEMA_DIR = Path(__file__).resolve().parent / "schemas"
SCHEMA_FILES: tuple[str, ...] = (
    "bom-1.7.schema.json",
    "spdx.schema.json",
    "jsf-0.82.schema.json",
    "cryptography-defs.schema.json",
)


@lru_cache(maxsize=1)
def _load_validator() -> Draft7Validator:
    resources: list[tuple[str, Resource[Any]]] = []
    main_schema: dict[str, Any] | None = None

    for fname in SCHEMA_FILES:
        path = SCHEMA_DIR / fname
        data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        res = Resource.from_contents(data, default_specification=DRAFT7)
        if fname == "bom-1.7.schema.json":
            main_schema = data
        schema_id = str(data.get("$id") or "")
        if schema_id:
            resources.append((schema_id, res))
        resources.append((fname, res))
        resources.append((f"http://cyclonedx.org/schema/{fname}", res))
        resources.append((f"https://cyclonedx.org/schema/{fname}", res))

    if main_schema is None:
        raise FileNotFoundError(f"Missing vendored CycloneDX schema in {SCHEMA_DIR}")

    registry: Registry[Any] = Registry().with_resources(resources)
    return Draft7Validator(main_schema, registry=registry)


def validate_cbom_17(cbom_doc: dict[str, Any]) -> list[str]:
    """Validate a CBOM dict against the vendored CycloneDX 1.7 JSON schema.

    Returns an empty list when valid, or a list of human-readable error strings.
    """
    validator = _load_validator()
    errors: list[str] = []
    for err in sorted(validator.iter_errors(cbom_doc), key=lambda e: list(e.path)):
        loc = ".".join(str(p) for p in err.path) or "<root>"
        errors.append(f"{loc}: {err.message}")
    return errors


def validate_cbom_semantic_and_integrity(cbom_doc: dict[str, Any]) -> list[str]:
    """Validate unique bom-refs, referential integrity, dependency/certificate associations & semantic accuracy."""
    errors: list[str] = []
    seen_refs: set[str] = set()
    all_refs: set[str] = set()

    def _register_ref(ref: str | None, loc: str) -> None:
        if not ref:
            return
        if ref in seen_refs:
            errors.append(f"{loc}: Duplicate bom-ref '{ref}'.")
        seen_refs.add(ref)
        all_refs.add(ref)

    meta_comp = (cbom_doc.get("metadata") or {}).get("component")
    if isinstance(meta_comp, dict) and meta_comp.get("bom-ref"):
        _register_ref(str(meta_comp["bom-ref"]), "metadata.component")

    for idx, comp in enumerate(cbom_doc.get("components") or []):
        if isinstance(comp, dict):
            _register_ref(comp.get("bom-ref"), f"components[{idx}]")
            cp = comp.get("cryptoProperties") or {}
            # Semantic check: security strength (classicalSecurityLevel) must not be confused with RSA/DH key length!
            if cp.get("assetType") == "algorithm":
                alg_p = cp.get("algorithmProperties") or {}
                csl = alg_p.get("classicalSecurityLevel")
                cname = str(comp.get("name") or "").upper()
                if isinstance(csl, int) and ("RSA-2048" in cname or "RSA2048" in cname) and csl >= 1024:
                    errors.append(f"components[{idx}]: Semantic error — RSA-2048 classicalSecurityLevel ({csl}) confuses key length with security strength (~112 bits).")

    for idx, svc in enumerate(cbom_doc.get("services") or []):
        if isinstance(svc, dict):
            _register_ref(svc.get("bom-ref"), f"services[{idx}]")

    # Referential integrity on certificate refs & protocol algorithm refs
    for idx, comp in enumerate(cbom_doc.get("components") or []):
        if not isinstance(comp, dict):
            continue
        cp = comp.get("cryptoProperties") or {}
        if cp.get("assetType") == "certificate":
            cert_p = cp.get("certificateProperties") or {}
            for ref_field in ("signatureAlgorithmRef", "subjectPublicKeyRef"):
                ref_val = cert_p.get(ref_field)
                if ref_val and ref_val not in all_refs:
                    errors.append(f"components[{idx}].cryptoProperties.certificateProperties.{ref_field}: Dangling bom-ref '{ref_val}'.")
        elif cp.get("assetType") == "protocol":
            proto_p = cp.get("protocolProperties") or {}
            for cs_idx, cs in enumerate(proto_p.get("cipherSuites") or []):
                for alg_ref in (cs.get("algorithms") or []):
                    if alg_ref not in all_refs:
                        errors.append(f"components[{idx}].cipherSuites[{cs_idx}]: Dangling algorithm ref '{alg_ref}'.")

    # Referential integrity on dependencies[]
    for idx, dep in enumerate(cbom_doc.get("dependencies") or []):
        if not isinstance(dep, dict):
            continue
        ref = dep.get("ref")
        if ref and ref not in all_refs:
            errors.append(f"dependencies[{idx}].ref: Dangling bom-ref '{ref}'.")
        for target in dep.get("dependsOn") or []:
            if target not in all_refs:
                errors.append(f"dependencies[{idx}].dependsOn: Dangling bom-ref '{target}'.")

    return errors


def validate_cbom_full(cbom_doc: dict[str, Any]) -> dict[str, Any]:
    """Run pinned CycloneDX 1.7 schema validation + unique bom-ref + referential integrity + semantic checks."""
    schema_errors = validate_cbom_17(cbom_doc)
    semantic_errors = validate_cbom_semantic_and_integrity(cbom_doc)
    all_errors = schema_errors + semantic_errors
    return {
        "valid": len(all_errors) == 0,
        "schema_valid": len(schema_errors) == 0,
        "semantic_valid": len(semantic_errors) == 0,
        "schema_errors": schema_errors,
        "semantic_errors": semantic_errors,
        "errors": all_errors,
    }


def quarantine_invalid_cbom(cbom_doc: dict[str, Any], errors: list[str], quarantine_dir: Path, filename: str = "invalid.cdx.json") -> Path:
    """Quarantine an invalid CBOM document alongside its validation errors; never publish as valid."""
    quarantine_dir.mkdir(parents=True, exist_ok=True)
    target = quarantine_dir / filename
    target.write_text(json.dumps(cbom_doc, indent=2, default=str), encoding="utf-8")
    err_path = quarantine_dir / f"{filename}.errors.json"
    err_path.write_text(json.dumps({"quarantined": True, "error_count": len(errors), "errors": errors}, indent=2), encoding="utf-8")
    return target
