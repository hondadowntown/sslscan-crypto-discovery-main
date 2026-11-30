# cryptoinv-agent

VM-hosted cryptographic asset discovery agent (**CLI + REST API**) producing **CycloneDX 1.7 CBOM** bundles with raw evidence and coverage manifests.

## Ubuntu 22.04 / 24.04 Installation

```bash
sudo apt-get update
sudo apt-get install -y python3.12 python3.12-venv nmap openssl
sudo useradd --system --create-home --shell /usr/sbin/nologin cryptoinv
python3 -m pip install .
```

## Quick Start (CLI)

```bash
cryptoinv doctor --config agent.example.yaml
cryptoinv scan --targets targets.example.yaml --profile full --config agent.example.yaml --dry-run
cryptoinv scan --targets targets.example.yaml --profile full --config agent.example.yaml
cryptoinv serve --config agent.example.yaml
```

## REST API (`/api/v1`)

- `GET /api/v1/healthz`
- `GET /api/v1/version`
- `GET /api/v1/tools`
- `POST /api/v1/jobs` (returns `202` + `job_id`)
- `GET /api/v1/jobs/{id}`
- `GET /api/v1/jobs/{id}/results`
- `DELETE /api/v1/jobs/{id}` (cancel)

```bash
curl -s -H "Authorization: Bearer dev-token" \
  -H "Content-Type: application/json" \
  -d '{"client_id":"c1","engagement_id":"E1","authorisation_ref":"SOW-1","targets":[{"source_asset_id":"SA-1","address":"127.0.0.1","ports":[443]}]}' \
  http://127.0.0.1:8443/api/v1/jobs
```

## Supported Checks Matrix

| Asset Type | Tools | Evidence | Limitations |
|---|---|---|---|
| `tls_endpoint` / `starttls_service` | `nmap`, `testssl.sh`, `pqcscan`, `openssl s_client` | XML/JSON + negotiated handshake | Missing tools marked `unsupported` |
| `ssh_server` | `ssh-audit`, `pqcscan` | JSON | Missing tools marked `unsupported` |
| `unknown_service` | `liveness` + `fingerprint` | TCP/banner | Marked `skipped` (`no_supported_check`) |
