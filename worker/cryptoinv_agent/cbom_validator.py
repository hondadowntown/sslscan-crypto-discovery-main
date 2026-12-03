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
