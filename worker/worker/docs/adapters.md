# Adding New Asset Types, Collectors, Parsers & CBOM Mappings

This guide explains how to extend **cryptoinv-agent** cleanly while preserving strict typing (`mypy --strict`), zero shell-string execution, and CycloneDX 1.7 schema validity.

## 1. Register a New Asset Type
1. Open `cryptoinv_agent/config.py` and add the default port mapping to `DEFAULT_PORT_PROTOCOL_MAP` (for example, `5671: "mq_tls"` or `1194: "vpn_service"`).
2. Operators can also override `port_protocol_map` in `agent.yaml` without code changes.
3. Update `classify_asset_type()` in `cryptoinv_agent/engine.py` if custom confidence heuristics are needed.

## 2. Add a New External Tool Collector
1. Register the binary and its `--version` argument tuple in `EXTERNAL_TOOL_SPECS` inside `cryptoinv_agent/runner.py`.
2. Add the upstream repository URL in `TOOL_UPSTREAM_URLS` inside `cryptoinv_agent/engine.py` and document its version & licence in `THIRD_PARTY.md`.
3. Write a typed adapter function in `cryptoinv_agent/adapters.py`:
   - Check `tools.get("<tool>")` first; if missing, immediately return `_unsupported("<check_name>", "<tool>")` (never fail silently).
   - Validate `host` with `validate_target(host)` and verify `1 <= port <= 65535`.
   - Build an explicit `list[str]` `argv` (never a shell string) and call `run_tool(argv, timeout=timeout, max_output_bytes=max_output_bytes, cancel_event=cancel_event)`.
   - Save the raw output into `raw_dir` using `_write_raw(...)` and return a `ToolCheckResult`.
4. Add the `CheckSpec` entry to the appropriate declarative profile(s) in `cryptoinv_agent/profiles.py`.

## 3. Add a Parser -> Typed Observations (`context/observations.json`)
1. In `build_observations()` (`cryptoinv_agent/engine.py`), add an `elif chk.tool == "<tool>":` branch.
2. Emit `ObservationRecord` entries with exact provenance:
   - `claim_type`: `"advertised"` (offered list), `"negotiated"` (live handshake), or `"present_in_certificate"` (X.509).
   - `function`: one of `key_exchange`, `host_authentication`, `certificate_public_key`, `certificate_signature`, `cipher`, `mac`, `hash`, `other`.
   - Never invent values (e.g., never infer private-key size or map a generic "encrypted" flag to a specific algorithm).

## 4. Map to CycloneDX 1.7 CBOM (`cbom/run.cdx.json`)
1. In `build_cyclonedx_cbom()` (`cryptoinv_agent/engine.py`), map the parsed cryptographic objects into `components` (`type: "cryptographic-asset"`, `cryptoProperties`) using deterministic local `bom-ref` identifiers.
2. Run `pytest` — `validate_cbom_17()` automatically validates the output offline against the vendored `bom-1.7.schema.json`. Any schema-invalid CBOM is quarantined to `quarantine/` and never delivered.
3. Add unit tests (including a negative malformed-output test and missing-tool `UNSUPPORTED` test) in `tests/test_agent.py`, then verify `mypy cryptoinv_agent tests` and `pytest -v` both pass.
