# Contract Questions — Zeno Quantum Clarity SaaS <-> cryptoinv-agent

Settled against `Zeno-Quantum-Clarity-SaaS/contracts/v1/contract-manifest.json` (v1.0.0):

1. **Liveness & exclusions:** Submitted via `POST /api/v1/scanner/jobs/{job_id}/assets` and `progress` stage events using `HostReachability` enum (`live`, `not_responding`, `filtered`, `not_discovered`, `excluded`).
2. **Enrollment, token lifetime & lease:** Single-use `enrollment_token` via `POST /api/v1/scanners/register`; lease renewal via `POST /api/v1/scanner/jobs/{job_id}/lease/renew`.
3. **Commands & asset review:** `asset_review_required` state with explicit `approved_asset_ids` / `rejected_asset_ids`; `commands/acknowledge` sent only after child processes halt.
4. **Status vocabulary:** Standardized `ServiceAvailability` and `ClaimType` enums in `contracts/v1/common.schema.json`.
5. **Coverage & tool versions:** Reported in `POST /api/v1/scanner/jobs/{job_id}/complete` and `06-scan-progress.json`.
6. **CBOM upload:** CycloneDX 1.7 JSON via `POST /api/v1/scanner/jobs/{job_id}/cbom`; local `bom-ref` preserved per target.
7. **Evidence limits:** Metadata/sanitized output only; `10 MB` cap; private-key detector aborts and quarantines on hit.
8. **Overlapping private IPs:** SaaS mints deterministic `network_id` and `scope_id`; asset identity is `(organization_id, network_id, target_identifier)`.
9. **Discovery limits:** Bounded IPv4 CIDRs (default max 4096 addresses/scope); IPv6 `/64` enumeration prohibited.
