// Preview and save imported results. They go into the same tables as scanner results, marked with
// worker_id "import:<tool>". An asset that already has a result is left alone unless the person asks
// to replace it, and even then a newer result is never overwritten by an older one.
import crypto from 'node:crypto';

export const assetIdFor = (r) => (r.port > 0 ? `${r.host}:${r.port}` : r.host);

async function existingAssets(conn, records) {
  const ids = records.map(assetIdFor);
  const [rows] = await conn.execute(
    `SELECT id, latest_scan_id, last_observed FROM assets WHERE id IN (${ids.map(() => '?').join(',')})`,
    ids,
  );
  return new Map(rows.map((r) => [String(r.id).toLowerCase(), r]));
}

export function previewRow(r, existing) {
  const res = r.result;
  return {
    host: r.host,
    port: r.port,
    observed_at: r.observedAt,
    protocols: (res.protocols || []).filter((p) => p.enabled).map((p) => `${p.type.toUpperCase()} ${p.version}`),
    ciphers: (res.ciphers || []).length,
    certificates: (res.certificates || []).length,
    open_ports: (res.discovered_open_ports || []).length,
    components: r.components || 0,
    exists: Boolean(existing?.latest_scan_id),
  };
}

export async function previewImport(conn, parsed) {
  const have = await existingAssets(conn, parsed.records);
  return {
    format: parsed.format,
    label: parsed.label,
    rows: parsed.records.map((r) => previewRow(r, have.get(assetIdFor(r)))),
  };
}

/** Call inside a transaction. `sync` is syncEnterpriseCatalogAfterScan, `toDate` is toMysqlDate. */
export async function saveImport(conn, parsed, { replaceExisting = false, actor = 'user', sync, toDate }) {
  const have = await existingAssets(conn, parsed.records);
  const out = { imported: 0, skipped_existing: 0, skipped_older: 0 };
  for (const r of parsed.records) {
    const assetId = assetIdFor(r);
    const before = have.get(assetId);
    const completedAt = toDate(r.observedAt || new Date().toISOString());
    if (before?.latest_scan_id) {
      if (!replaceExisting) { out.skipped_existing += 1; continue; }
      if (new Date(before.last_observed) > new Date(r.observedAt || Date.now())) { out.skipped_older += 1; continue; }
    }
    const scanId = `imp-${crypto.randomBytes(8).toString('hex')}`;
    const request = { host: r.host, port: r.port, import: { ...r.result.import, imported_by: actor }, asset_metadata: {} };
    const result = { ...r.result, scan_id: scanId, source_scan_id: scanId };
    await conn.execute(
      `INSERT INTO scans
       (id, host, port, status, discovery_status, assessment_status, worker_id, request_json,
        result_json, raw_xml, message, exit_code, duration_seconds, created_at, started_at, completed_at)
       VALUES (?, ?, ?, 'Completed', 'Completed', 'pending', ?, ?, ?, NULL, ?, 0, NULL, ?, ?, ?)`,
      [scanId, r.host, r.port, `import:${parsed.format}`, JSON.stringify(request), JSON.stringify(result),
        `Imported from ${parsed.label} file "${r.result.import.file_name}". Not scanned by Zeno.`, completedAt, completedAt, completedAt],
    );
    await conn.execute(
      `INSERT INTO assets (id, host, port, first_observed, last_observed, latest_scan_id, latest_json, context_json)
       VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
       ON DUPLICATE KEY UPDATE
         first_observed = LEAST(first_observed, VALUES(first_observed)),
         last_observed = VALUES(last_observed),
         latest_scan_id = VALUES(latest_scan_id),
         latest_json = VALUES(latest_json)`,
      [assetId, r.host, r.port, completedAt, completedAt, scanId, JSON.stringify(result)],
    );
    await sync(conn, { scanId, host: r.host, port: r.port, result, request, completedAt });
    out.imported += 1;
  }
  return out;
}
