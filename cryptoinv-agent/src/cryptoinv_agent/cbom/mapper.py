from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jsonschema
from pydantic import BaseModel, Field

from cryptoinv_agent.parsers.models import Observation

SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "bom-1.7.schema.json"


class CBOMResult(BaseModel):
    valid: bool
    bom: dict[str, Any]
    errors: list[str] = Field(default_factory=list)


def _asset_type_for_observation(obs: Observation) -> str:
    if obs.function in ("certificate_public_key", "certificate_signature"):
        return "certificate" if obs.function == "certificate_signature" else "related-crypto-material"
    return "algorithm"


def validate_cbom(bom: dict[str, Any]) -> list[str]:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    return [f"{'/'.join(str(p) for p in err.path)}: {err.message}" for err in validator.iter_errors(bom)]


def map_observations_to_cbom(
    observations: list[Observation],
    *,
    quarantine_dir: Path | None = None,
    target_label: str = "run",
) -> CBOMResult:
    components: list[dict[str, Any]] = []
    services_by_ep: dict[str, dict[str, Any]] = {}
    seen_refs: set[str] = set()

    for idx, obs in enumerate(observations):
        ep_key = f"{obs.endpoint.protocol}://{obs.endpoint.address}:{obs.endpoint.port}"
        if ep_key not in services_by_ep:
            services_by_ep[ep_key] = {
                "bom-ref": f"svc-{len(services_by_ep) + 1}",
                "name": obs.endpoint.sni or obs.endpoint.address,
                "endpoints": [ep_key],
                "properties": [
                    {"name": "source_asset_id", "value": obs.source_asset_id},
                ],
            }

        bom_ref = f"crypto-{idx + 1}-{obs.observation_id}"
        if bom_ref in seen_refs:
            continue
        seen_refs.add(bom_ref)

        asset_type = _asset_type_for_observation(obs)
        crypto_props: dict[str, Any] = {"assetType": asset_type}
        if asset_type == "algorithm":
            algo_props: dict[str, Any] = {
                "primitive": obs.function,
                "executionEnvironment": "network-endpoint",
            }
            if "key_size_bits" in obs.parameters:
                algo_props["parameterSetIdentifier"] = str(obs.parameters["key_size_bits"])
            crypto_props["algorithmProperties"] = algo_props
        elif asset_type == "certificate":
            crypto_props["certificateProperties"] = {
                "signatureAlgorithmRef": obs.algorithm,
            }
        else:
            crypto_props["relatedCryptoMaterialProperties"] = {
                "type": "public-key",
                "size": obs.parameters.get("key_size_bits"),
            }

        components.append({
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": obs.algorithm,
            "cryptoProperties": crypto_props,
            "properties": [
                {"name": "claim_type", "value": obs.claim_type},
                {"name": "evidence_tool", "value": obs.evidence.tool},
                {"name": "evidence_locator", "value": obs.evidence.locator},
            ],
        })

    bom: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [{"type": "application", "name": "cryptoinv-agent", "version": "0.1.0"}],
            },
        },
        "components": components,
        "services": list(services_by_ep.values()),
    }

    errors = validate_cbom(bom)
    if errors and quarantine_dir is not None:
        quarantine_dir.mkdir(parents=True, exist_ok=True)
        q_file = quarantine_dir / f"{target_label}.invalid.cdx.json"
        q_file.write_text(json.dumps({"errors": errors, "bom": bom}, indent=2), encoding="utf-8")

    return CBOMResult(valid=len(errors) == 0, bom=bom, errors=errors)
