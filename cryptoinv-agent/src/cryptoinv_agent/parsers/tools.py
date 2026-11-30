from __future__ import annotations

import hashlib
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any

from .models import ClaimType, CryptoFunction, EndpointRef, EvidenceRef, Observation, ParseResult


def _obs_id(source_asset_id: str, endpoint: EndpointRef, fn: str, claim: str, alg: str, locator: str) -> str:
    raw = f"{source_asset_id}|{endpoint.address}:{endpoint.port}|{fn}|{claim}|{alg}|{locator}"
    return "obs-" + hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _make_obs(
    source_asset_id: str,
    endpoint: EndpointRef,
    function: CryptoFunction,
    claim_type: ClaimType,
    algorithm: str,
    tool: str,
    version: str,
    evidence_file: str,
    locator: str,
    timestamp: str,
    parameters: dict[str, Any] | None = None,
    limitations: list[str] | None = None,
) -> Observation:
    return Observation(
        observation_id=_obs_id(source_asset_id, endpoint, function, claim_type, algorithm, locator),
        source_asset_id=source_asset_id,
        endpoint=endpoint,
        function=function,
        claim_type=claim_type,
        algorithm=algorithm,
        parameters=parameters or {},
        evidence=EvidenceRef(
            tool=tool,
            version=version,
            file=evidence_file,
            locator=locator,
            source_timestamp=timestamp,
        ),
        limitations=limitations or [],
    )


def parse_testssl_json(
    raw_json: str,
    *,
    source_asset_id: str,
    endpoint: EndpointRef,
    evidence_file: str,
    tool_version: str = "3.0",
    timestamp: str | None = None,
) -> ParseResult:
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        return ParseResult(diagnostics=[f"testssl JSON parse error: {exc}"])

    entries = data if isinstance(data, list) else data.get("scanResult", [])
    if not isinstance(entries, list):
        return ParseResult(diagnostics=["testssl JSON unexpected root structure"])

    observations: list[Observation] = []
    for idx, item in enumerate(entries):
        if not isinstance(item, dict):
            continue
        item_id = str(item.get("id", f"idx_{idx}"))
        finding = str(item.get("finding", "")).strip()
        if not finding:
            continue

        if item_id.startswith("cipher"):
            observations.append(
                _make_obs(
                    source_asset_id,
                    endpoint,
                    "cipher",
                    "advertised",
                    finding.split()[0],
                    "testssl.sh",
                    tool_version,
                    evidence_file,
                    f"id={item_id}",
                    ts,
                    parameters={"raw_finding": finding},
                    limitations=["testssl_advertised_cipher_probe"],
                )
            )
        elif item_id in ("cert_keySize", "cert_signatureAlgorithm"):
            fn: CryptoFunction = "certificate_public_key" if item_id == "cert_keySize" else "certificate_signature"
            observations.append(
                _make_obs(
                    source_asset_id,
                    endpoint,
                    fn,
                    "present_in_certificate",
                    finding,
                    "testssl.sh",
                    tool_version,
                    evidence_file,
                    f"id={item_id}",
                    ts,
                )
            )
        elif "FS_" in item_id or "ecdh" in item_id.lower() or "kex" in item_id.lower():
            observations.append(
                _make_obs(
                    source_asset_id,
                    endpoint,
                    "key_exchange",
                    "advertised",
                    finding,
                    "testssl.sh",
                    tool_version,
                    evidence_file,
                    f"id={item_id}",
                    ts,
                )
            )
    return ParseResult(observations=observations)


def parse_nmap_ssl_xml(
    raw_xml: str,
    *,
    source_asset_id: str,
    endpoint: EndpointRef,
    evidence_file: str,
    tool_version: str = "7.94",
    timestamp: str | None = None,
) -> ParseResult:
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    try:
        root = ET.fromstring(raw_xml)
    except ET.ParseError as exc:
        return ParseResult(diagnostics=[f"nmap XML parse error: {exc}"])

    observations: list[Observation] = []
    for script in root.findall(".//script"):
        sid = script.get("id", "")
        if sid == "ssl-enum-ciphers":
            for table in script.findall(".//table"):
                name_elem = table.find("./elem[@key='name']")
                if name_elem is not None and name_elem.text:
                    kex_elem = table.find("./elem[@key='kex_info']")
                    strength_elem = table.find("./elem[@key='strength']")
                    params: dict[str, Any] = {}
                    if kex_elem is not None and kex_elem.text:
                        params["kex_info"] = kex_elem.text.strip()
                    if strength_elem is not None and strength_elem.text:
                        params["strength"] = strength_elem.text.strip()
                    observations.append(
                        _make_obs(
                            source_asset_id,
                            endpoint,
                            "cipher",
                            "advertised",
                            name_elem.text.strip(),
                            "nmap",
                            tool_version,
                            evidence_file,
                            f"script=ssl-enum-ciphers/name={name_elem.text.strip()}",
                            ts,
                            parameters=params,
                        )
                    )
        elif sid == "ssl-cert":
            sig_elem = script.find(".//elem[@key='sig_algo']")
            if sig_elem is not None and sig_elem.text:
                observations.append(
                    _make_obs(
                        source_asset_id,
                        endpoint,
                        "certificate_signature",
                        "present_in_certificate",
                        sig_elem.text.strip(),
                        "nmap",
                        tool_version,
                        evidence_file,
                        "script=ssl-cert/sig_algo",
                        ts,
                    )
                )
            pk_type = script.find(".//table[@key='pubkey']/elem[@key='type']")
            pk_bits = script.find(".//table[@key='pubkey']/elem[@key='bits']")
            if pk_type is not None and pk_type.text:
                pk_params: dict[str, Any] = {}
                if pk_bits is not None and pk_bits.text and pk_bits.text.strip().isdigit():
                    pk_params["key_size_bits"] = int(pk_bits.text.strip())
                observations.append(
                    _make_obs(
                        source_asset_id,
                        endpoint,
                        "certificate_public_key",
                        "present_in_certificate",
                        pk_type.text.strip().upper(),
                        "nmap",
                        tool_version,
                        evidence_file,
                        "script=ssl-cert/pubkey",
                        ts,
                        parameters=pk_params,
                    )
                )
    return ParseResult(observations=observations)


def parse_openssl_sclient(
    raw_text: str,
    *,
    source_asset_id: str,
    endpoint: EndpointRef,
    evidence_file: str,
    tool_version: str = "3.0",
    timestamp: str | None = None,
) -> ParseResult:
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    observations: list[Observation] = []

    proto_m = re.search(r"Protocol\s*:\s*([^\r\n]+)", raw_text)
    cipher_m = re.search(r"Cipher\s*:\s*([^\r\n]+)", raw_text)
    temp_key_m = re.search(r"Server Temp Key:\s*([^\r\n]+)", raw_text)
    peer_sig_m = re.search(r"Peer signature type:\s*([^\r\n]+)", raw_text)
    peer_digest_m = re.search(r"Peer signing digest:\s*([^\r\n]+)", raw_text)

    if cipher_m and cipher_m.group(1).strip() not in ("0000", "(NONE)"):
        params: dict[str, Any] = {}
        if proto_m:
            params["protocol_version"] = proto_m.group(1).strip()
        observations.append(
            _make_obs(
                source_asset_id,
                endpoint,
                "cipher",
                "negotiated",
                cipher_m.group(1).strip(),
                "openssl",
                tool_version,
                evidence_file,
                "s_client:Cipher",
                ts,
                parameters=params,
            )
        )

    if temp_key_m:
        observations.append(
            _make_obs(
                source_asset_id,
                endpoint,
                "key_exchange",
                "negotiated",
                temp_key_m.group(1).strip(),
                "openssl",
                tool_version,
                evidence_file,
                "s_client:Server Temp Key",
                ts,
            )
        )

    if peer_sig_m:
        sig_params: dict[str, Any] = {}
        if peer_digest_m:
            sig_params["digest"] = peer_digest_m.group(1).strip()
        observations.append(
            _make_obs(
                source_asset_id,
                endpoint,
                "host_authentication",
                "negotiated",
                peer_sig_m.group(1).strip(),
                "openssl",
                tool_version,
                evidence_file,
                "s_client:Peer signature type",
                ts,
                parameters=sig_params,
            )
        )

    if not observations and "CONNECTED" not in raw_text:
        return ParseResult(diagnostics=["openssl s_client did not complete handshake"])
    return ParseResult(observations=observations)


def parse_pqcscan_json(
    raw_json: str,
    *,
    source_asset_id: str,
    endpoint: EndpointRef,
    evidence_file: str,
    tool_version: str = "0.1",
    timestamp: str | None = None,
) -> ParseResult:
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        return ParseResult(diagnostics=[f"pqcscan JSON parse error: {exc}"])

    if not isinstance(data, dict):
        return ParseResult(diagnostics=["pqcscan JSON must be an object"])

    observations: list[Observation] = []
    for grp in data.get("supported_groups", []):
        if isinstance(grp, str) and grp.strip():
            observations.append(
                _make_obs(
                    source_asset_id,
                    endpoint,
                    "key_exchange",
                    "advertised",
                    grp.strip(),
                    "pqcscan",
                    tool_version,
                    evidence_file,
                    f"supported_groups:{grp.strip()}",
                    ts,
                )
            )
    if neg := data.get("negotiated_group"):
        observations.append(
            _make_obs(
                source_asset_id,
                endpoint,
                "key_exchange",
                "negotiated",
                str(neg).strip(),
                "pqcscan",
                tool_version,
                evidence_file,
                "negotiated_group",
                ts,
            )
        )
    return ParseResult(observations=observations)


def parse_ssh_audit_json(
    raw_json: str,
    *,
    source_asset_id: str,
    endpoint: EndpointRef,
    evidence_file: str,
    tool_version: str = "3.0",
    timestamp: str | None = None,
) -> ParseResult:
    ts = timestamp or datetime.now(timezone.utc).isoformat()
    try:
        data = json.loads(raw_json)
    except json.JSONDecodeError as exc:
        return ParseResult(diagnostics=[f"ssh-audit JSON parse error: {exc}"])

    if not isinstance(data, dict):
        return ParseResult(diagnostics=["ssh-audit JSON must be an object"])

    observations: list[Observation] = []
    mapping: list[tuple[str, CryptoFunction]] = [
        ("kex", "key_exchange"),
        ("key", "host_authentication"),
        ("enc", "cipher"),
        ("mac", "mac"),
    ]
    for field, fn in mapping:
        for item in data.get(field, []):
            alg = item.get("algorithm") if isinstance(item, dict) else str(item)
            if alg:
                observations.append(
                    _make_obs(
                        source_asset_id,
                        endpoint,
                        fn,
                        "advertised",
                        str(alg),
                        "ssh-audit",
                        tool_version,
                        evidence_file,
                        f"{field}:{alg}",
                        ts,
                    )
                )
    return ParseResult(observations=observations)
