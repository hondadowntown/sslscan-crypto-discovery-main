# Operator Guide — cryptoinv-agent

## 1. Scope Approval & Target Preparation
1. Obtain written authorisation (`authorisation_ref`, e.g., `SOW-1234`) before creating a target list.
2. Prepare `targets.yaml` using `config/targets.yaml.example`. Every file **must** include `schema_version: 1`, `authorisation_ref`, and `targets`. Add `exclusions` for any sensitive/shared appliances — exclusions always win over inclusions.
3. Verify `allow_cidrs` and `allow_domain_suffixes` in `/etc/cryptoinv-agent/agent.yaml`. Any target (or DNS-resolved IP) outside the allow-list is automatically skipped and recorded as `out_of_scope`.

## 2. Pre-Flight Check & Dry Run
Run `doctor` to confirm installed tools, writable directories, UTC clock, and bind security:
```bash
cryptoinv doctor --config /etc/cryptoinv-agent/agent.yaml
```
Run a **dry run** first to review resolved targets and exact planned tool arguments without sending a single network packet:
```bash
cryptoinv scan --targets targets.yaml --profile full --config /etc/cryptoinv-agent/agent.yaml --dry-run
```

## 3. Running a Scan
Execute the approved scan via CLI (or submit `POST /api/v1/jobs` to the local REST API, or drop `targets.yaml` into `watch_dir`):
```bash
cryptoinv scan --targets targets.yaml --profile full --config /etc/cryptoinv-agent/agent.yaml
```
If you need to abort a running job, cancel it immediately (this terminates active child processes and still writes `manifest.json` with `status: "cancelled"`):
```bash
cryptoinv job cancel <job_id> --config /etc/cryptoinv-agent/agent.yaml
```

## 4. Reading Coverage (`context/coverage.json`)
Inspect `<output_dir>/<job_id>/context/coverage.json` and `manifest.json`:
- `live_assets` vs `not_live` — confirms which targets responded to TCP probes.
- `out_of_scope` & `excluded` — confirms scope safety controls operated as expected.
- `attempted_checks`, `completed_checks`, `timed_out_checks`, `unsupported_checks` — highlights any missing tools or timeouts so **unknown is never mistaken for safe**.
- `cbom_schema_valid` — confirms `cbom/run.cdx.json` passed offline CycloneDX 1.7 schema validation (invalid CBOMs are placed in `quarantine/` and never delivered).

## 5. Delivering Results
- **File sink (`default_sink: file`):** Share `<output_dir>/<job_id>/` (or `<job_id>.zip` when `file_sink.zip_bundle: true`) along with `checksums.sha256`. Verify integrity with `cd <job_id> && sha256sum -c checksums.sha256`.
- **API sink (`default_sink: api` or `both`):** Set `sink_url` in `agent.yaml` and supply the token via environment variable (`OUTPUT_API_TOKEN`) or `api_sink.token_file` (mode `0600`). Check `delivery_status` in `manifest.json`; failed deliveries after exponential backoff retries are preserved in `dead-letter/<job_id>.json` for replay.
