# Zeno Quantum Clarity — Enterprise SaaS Platform

Multi-tenant SaaS management platform for cryptographic asset discovery, CycloneDX 1.7 CBOM consolidation, post-quantum readiness assessment, HNDL risk analysis, and PQC migration roadmaps.

## Architecture

- **Frontend (`frontend/`):** Next.js 15, React 19, TypeScript, Tailwind CSS, Lucide
- **Backend (`backend/`):** Python FastAPI, SQLAlchemy 2.0, Alembic, Pydantic v2
- **Database:** PostgreSQL 16 (with SQLite supported for local tests)
- **Contracts (`contracts/v1/`):** Versioned shared schemas and enumerations
- **Mock Scanner (`mock-scanner/`):** Standalone API-only mock scanner (no real network probing)

## Quick Start (Local Development)

```powershell
# 1. Start Backend
cd Zeno-Quantum-Clarity-SaaS\backend
.\.venv\Scripts\uvicorn.exe app.main:app --reload --port 8000

# 2. Run Acceptance Tests
.\.venv\Scripts\python.exe -m pytest -v

# 3. Start Frontend (in another terminal)
cd Zeno-Quantum-Clarity-SaaS\frontend
npm install
npm run dev
```

Default seeded Super Admin: `admin@zeno.local` / `ZenoAdmin!2026`.

## Production Deployment (Docker Compose)

```bash
cp .env.example .env
docker compose up -d --build
```
