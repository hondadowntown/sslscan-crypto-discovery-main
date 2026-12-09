# cryptoinv-agent — Enterprise Cryptographic Discovery Collector

**cryptoinv-agent** is an independent Python 3.12 cryptographic discovery collector for Linux (`Ubuntu 22.04/24.04 LTS`, `linux/amd64` & `linux/arm64`). It accepts targets via **CLI**, **REST API (`/api/v1`)**, or **Watch Folder**, checks liveness, identifies asset types, invokes external scanning tools safely (`subprocess` argument lists only), validates CycloneDX **1.7** CBOMs offline against vendored official schemas, and delivers run bundles to **file** or **API** sinks.

---

## Module Layout

```text
worker/
  cryptoinv_agent/
    cli.py            # Typer CLI (cryptoinv / cryptoinv-agent)
    api.py            # FastAPI + uvicorn REST API (/api/v1, /healthz, /version, /tools, /metrics)
    config.py         # agent.yaml & targets.yaml loader, CRYPTOINV_* env overrides, bind security
    scope.py          # Allow-list (CIDRs & domain suffixes), exclusions, hard limits
    liveness.py       # DNS resolution + TCP connect liveness probes with latency
    fingerprint.py    # Configurable port-to-protocol asset typing with confidence
    collectors.py     # Safe subprocess runner + external tool adapters
    parsers.py        # Typed observation builder (observations.json)
    cbom.py           # CycloneDX 1.7 CBOM mapper + offline vendored schema validator
    bundle.py         # Atomic run bundle writer, SHA-256 checksums, private-key leak guard
    sinks.py          # File sink (optional .zip + retention) & HTTPS API sink (retry + dead-letter)
    profiles.py       # Declarative profiles: discover, tls, ssh, standard, full
    storage.py        # SQLite (WAL) job state store
    schemas/          # Vendored CycloneDX 1.7 official JSON schemas (Apache-2.0)
  config/
    agent.yaml.example
    targets.yaml.example
  deploy/
    cryptoinv-agent.service
  docs/
    adapters.md
    supported-checks.md
    operator-guide.md
  fixtures/
    sample-targets.yaml
  samples/
    RUN-fixture-sample/
  tests/
    test_agent.py
  THIRD_PARTY.md
  requirements.lock
  pyproject.toml
  Dockerfile
```

---

## Ubuntu 22.04 / 24.04 LTS Installation (Wheel + systemd)

```bash
# 1. Create unprivileged service user & directories
sudo useradd --system --no-create-home --shell /usr/sbin/nologin cryptoinv
sudo mkdir -p /opt/cryptoinv-agent /etc/cryptoinv-agent /var/lib/cryptoinv-agent/runs
sudo chown -R cryptoinv:cryptoinv /var/lib/cryptoinv-agent

# 2. Install OS tools (Nmap is optional / client-installed per NPSL licence)
sudo apt-get update
sudo apt-get install -y python3.12 python3.12-venv openssl sslscan

# 3. Install hash-pinned dependencies and the wheel
sudo python3.12 -m venv /opt/cryptoinv-agent/venv
sudo /opt/cryptoinv-agent/venv/bin/pip install --require-hashes -r requirements.lock
sudo /opt/cryptoinv-agent/venv/bin/pip install --no-deps dist/cryptoinv_agent-2.0.0-py3-none-any.whl

# 4. Copy & customize configuration
sudo cp config/agent.yaml.example /etc/cryptoinv-agent/agent.yaml
sudo chmod 0640 /etc/cryptoinv-agent/agent.yaml
sudo chown root:cryptoinv /etc/cryptoinv-agent/agent.yaml

# 5. Verify tools, clock, permissions & config
sudo -u cryptoinv /opt/cryptoinv-agent/venv/bin/cryptoinv doctor --config /etc/cryptoinv-agent/agent.yaml

# 6. Install & start hardened systemd unit
sudo cp deploy/cryptoinv-agent.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now cryptoinv-agent
sudo systemctl status cryptoinv-agent
```

### Docker Quickstart (Connected + Standalone)
```bash
docker compose up -d --build
docker exec sslscan-worker cryptoinv doctor
```

---

## CLI Examples

```bash
# Check installed tools, permissions, UTC clock & config
cryptoinv doctor --config config/agent.yaml.example

# Dry run (plans targets & tool argv without sending probes)
cryptoinv scan --targets config/targets.yaml.example --profile full --dry-run

# Run a scan from targets.yaml
cryptoinv scan --targets config/targets.yaml.example --profile full --config /etc/cryptoinv-agent/agent.yaml

# Inline targets (repeatable --target)
cryptoinv scan --target example.com:443 --target 10.0.0.5:22 --profile tls

# Job management
cryptoinv job status <job_id>
cryptoinv job results <job_id>
cryptoinv job cancel <job_id>

# Start local REST API (+ optional watch folder)
cryptoinv serve --config /etc/cryptoinv-agent/agent.yaml
```

---

## REST API Reference (`/api/v1`) & `curl` Examples

Interactive OpenAPI documentation is automatically served at `GET /docs` and raw OpenAPI JSON at `GET /openapi.json`.

```bash
# Health, version, Prometheus metrics & detected tools
curl -s http://127.0.0.1:8090/healthz
curl -s http://127.0.0.1:8090/version
curl -s http://127.0.0.1:8090/metrics
curl -s -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:8090/api/v1/tools

# Submit a scan job (returns 202 + job_id)
curl -s -X POST http://127.0.0.1:8090/api/v1/jobs \
  -H "Authorization: Bearer <TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "scope": {"client_id": "client-a", "authorisation_ref": "SOW-1234"},
    "targets": ["example.com:443", "10.0.0.5:22"],
    "profile": "full",
    "dry_run": false
  }'

# Check job status, manifest results, CBOM 1.7, or cancel
curl -s -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:8090/api/v1/jobs/<JOB_ID>
curl -s -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:8090/api/v1/jobs/<JOB_ID>/results
curl -s -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:8090/api/v1/jobs/<JOB_ID>/cbom
curl -s -X DELETE -H "Authorization: Bearer <TOKEN>" http://127.0.0.1:8090/api/v1/jobs/<JOB_ID>
```

---

## Further Documentation
- [docs/operator-guide.md](docs/operator-guide.md) — Scope approval, dry run, scanning, reading coverage, and delivery.
- [docs/supported-checks.md](docs/supported-checks.md) — Supported-checks matrix, tested tool versions, and known limitations.
- [docs/adapters.md](docs/adapters.md) — Developer guide to adding new asset types, collectors, parsers, and CBOM mappings.
- [THIRD_PARTY.md](THIRD_PARTY.md) — Upstream tools, pinned versions/checksums, and licences.
