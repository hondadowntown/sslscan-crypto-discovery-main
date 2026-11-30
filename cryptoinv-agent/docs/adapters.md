# Adding Adapters (Asset Types, Collectors, Parsers, Mappings)

1. **Asset Type (`fingerprint/classifier.py`):** Add the new `AssetType` literal and banner/handshake detection rule in `classify_endpoint()`.
2. **Collector (`engine.py` & `collectors/runner.py`):** Register the tool in `ToolsConfig`, detect its version in `detect_tools()`, and build an argument list (never a shell string) in `engine.py`.
3. **Parser (`parsers/tools.py`):** Convert raw tool output into typed `Observation` records with `claim_type` (`advertised`, `negotiated`, or `present_in_certificate`) and exact `EvidenceRef` locators. Never invent values.
4. **CBOM Mapping (`cbom/mapper.py`):** Map `Observation.function` to `algorithm`, `certificate`, or `related-crypto-material` and validate against `cbom/schemas/bom-1.7.schema.json`.
