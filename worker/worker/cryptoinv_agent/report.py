"""Canonical text report generator driven strictly from the JSON bundle (Group B10, B11).

Rule: No number appears in the text report unless read directly from the canonical JSON
bundle (manifest, cbom, coverage, findings, diagnostics, key_length_summary, pqc_summary).
"""

from __future__ import annotations

from typing import Any


def _fmt_key_map(mapping: dict[str, list[int]]) -> str:
    if not mapping:
        return "None observed"
    parts = []
    for alg, sizes in sorted(mapping.items()):
        s = ", ".join(f"{b}-bit" for b in sizes)
        parts.append(f"{alg}: {s}")
    return "; ".join(parts)


def render_text_report(bundle: dict[str, Any]) -> str:
    """Render a deterministic, reconciled plain-text report from a canonical JSON bundle."""
    manifest = bundle["manifest"]
    counts = manifest["counts"]
    timing = manifest["timing"]
    findings = bundle["findings"]
    coverage = bundle["coverage"]
    hosts = bundle["hosts"]
    kls = bundle["key_length_summary"]
    pqc = bundle["pqc_summary"]
    warnings = manifest.get("warnings") or []
    diagnostics = bundle.get("diagnostics") or []

    # Verify B1 invariant: header count == findings list length
    finding_count = len(findings)
    assert finding_count == counts["findings"], "Findings count mismatch between manifest and findings list"

    lines: list[str] = [
        "========================================================================",
        "CRYPTOINV-AGENT — CRYPTOGRAPHIC DISCOVERY REPORT (GENERATED FROM JSON)",
        "========================================================================",
        f"Job ID               : {manifest['job_id']}",
        f"Application          : {manifest.get('application') or 'N/A'}",
        f"Environment          : {manifest.get('environment') or 'N/A'}",
        f"Hosting Type         : {manifest.get('hosting_type') or 'N/A'}",
        f"Scope / Network ID   : {manifest['scope']} (network_id={manifest['network_id']})",
        f"Status               : {manifest['status']}",
        f"Scanner              : {manifest['scanner_id']} (agent {manifest['agent_version']}, CBOM {manifest['cbom_schema_version']}, rules {manifest['rules_version']})",
        f"Report Timestamp UTC : {manifest['timestamp']}",
        f"Created (UTC)        : {timing.get('created_at') or 'N/A'}",
        f"Queued (UTC)         : {timing.get('queued_at') or 'N/A'}",
        f"Started (UTC)        : {timing.get('started_at') or 'N/A'}",
        f"Finished (UTC)       : {timing.get('finished_at') or 'N/A'}",
        f"Execution Duration   : {timing.get('execution_duration_seconds')} s" if timing.get("execution_duration_seconds") is not None else "Execution Duration   : N/A",
        f"Queue Wait Duration  : {timing.get('queue_duration_seconds')} s" if timing.get("queue_duration_seconds") is not None else "Queue Wait Duration  : N/A",
        "",
        "------------------------------------------------------------------------",
        "SUMMARY COUNTS (RECONCILED FROM CANONICAL JSON)",
        "------------------------------------------------------------------------",
        f"Live Hosts           : {counts['live_hosts']} hosts / {counts['total_addresses']} addresses",
        f"TLS / Non-TLS Hosts  : {counts['tls_hosts']} TLS hosts, {counts['non_tls_hosts']} non-TLS hosts",
        f"Endpoints            : {counts['endpoints']} endpoints",
        f"Distinct Certificates: {counts['distinct_certificates']} distinct certificates",
        f"Findings             : {finding_count} findings",
        f"Observations         : {counts['observations']} observations",
        f"Diagnostics          : {counts['diagnostics']} diagnostics",
        f"Warnings             : {counts['warnings']} warnings",
        "",
        "------------------------------------------------------------------------",
        "KEY LENGTH SUMMARY (SEPARATED BY PRIMITIVE CLASS)",
        "------------------------------------------------------------------------",
        f"Public-Key Sizes     : {_fmt_key_map(kls.get('public_keys') or {})}",
        f"Symmetric Key Sizes  : {_fmt_key_map(kls.get('symmetric_keys') or {})}",
        f"Hash Output Sizes    : {_fmt_key_map(kls.get('hash_outputs') or {})}",
        "",
        "------------------------------------------------------------------------",
        "POST-QUANTUM / HYBRID KEY EXCHANGE ASSESSMENT",
        "------------------------------------------------------------------------",
        f"Assessment           : {pqc['statement']}",
        f"Non-TLS Hosts        : {pqc['non_tls_hosts_not_applicable']} hosts (not_applicable)",
        "",
    ]

    if warnings:
        lines.extend([
            "------------------------------------------------------------------------",
            f"WARNINGS ({len(warnings)} warnings)",
            "------------------------------------------------------------------------",
        ])
        for w in warnings:
            lines.append(f"- [{w['code']}] ({w['stage']}) {w['target']}: {w['message']}")
        lines.append("")

    # Findings grouped by category, strictly from canonical findings list
    lines.extend([
        "------------------------------------------------------------------------",
        f"FINDINGS SUMMARY ({finding_count} findings)",
        "------------------------------------------------------------------------",
    ])
    for f in findings:
        lines.append(
            f"- [{f['severity'].upper()}] ({f['category']}) {f['rule_id']} — {f['title']} "
            f"({f['affected_host_count']} hosts, {f['affected_endpoint_count']} endpoints)"
        )
        lines.append(f"  Affected Endpoints : {', '.join(f['affected_endpoints'])}")
    lines.append("")

    # Per-host inventory & port coverage
    cov_by_ip = {c["address"]: c for c in coverage.get("hosts") or []}
    lines.extend([
        "------------------------------------------------------------------------",
        f"DISCOVERED HOSTS & PORT COVERAGE ({len(hosts)} hosts)",
        "------------------------------------------------------------------------",
    ])
    for idx, h in enumerate(hosts, start=1):
        ip = h["address"]
        cov = cov_by_ip.get(ip, {})
        lines.append(
            f"{idx:2d}. {ip} | DNS: {h.get('dns_name') or 'none'} | Cert CN: {h.get('certificate_cn') or 'none'} | "
            f"Category: {h['category']} (confidence={h['category_confidence']:.2f}, rule={h['category_rule']})"
        )
        lines.append(
            f"    Ports Scanned    : {', '.join(str(p) for p in cov.get('ports_scanned') or [])} "
            f"(open: {', '.join(str(p) for p in cov.get('open_ports') or []) or 'none'}; "
            f"closed: {len(cov.get('closed_ports') or [])} ports; probe: {cov.get('probe_method') or 'unknown'})"
        )
        lines.append(f"    TLS Status       : {h['tls_assessment_status']}")
        if h.get("protocols"):
            lines.append(f"    Protocols        : {', '.join(h['protocols'])}")
        lines.append(f"    PQC Status       : {h['pqc_status']}")
        if h.get("cert_issues"):
            lines.append(f"    Cert Issues      : {', '.join(h['cert_issues'])}")
    lines.append("")

    if diagnostics:
        lines.extend([
            "------------------------------------------------------------------------",
            f"DIAGNOSTICS ({len(diagnostics)} diagnostics)",
            "------------------------------------------------------------------------",
        ])
        for diag in diagnostics:
            lines.append(f"- [{diag['severity'].upper()}] {diag['code']} ({diag['target']}): {diag['message']}")
        lines.append("")

    lines.append("========================================================================")
    return "\n".join(lines) + "\n"
