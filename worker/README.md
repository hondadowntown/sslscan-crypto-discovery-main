# Remote Python Worker Agent

Self-contained Python 3 worker (uses only Python standard library + Docker `sslscan-local:2.2.3`).

## Run locally (against Node.js on port 8010)

```powershell
python worker/worker.py --api-url http://127.0.0.1:8010 --token change-me-worker-secret-token
```

## Run against deployed backend

```bash
python worker/worker.py --api-url https://sslbackend.hati.pk --token <WORKER_TOKEN>
```
