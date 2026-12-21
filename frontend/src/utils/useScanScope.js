import { useMemo, useState } from 'react';
import { groupByScanId } from './scanScope.js';

/** A single host record (not a subnet / range record). */
export const isHostRecord = (a) => {
  const host = String(a?.host || '').trim();
  return Boolean(host) && !host.includes('/');
};

/** scan id -> Set of hosts that scan reported (from its services, or the asset's latest scan). */
export function hostsByScan(enterpriseData) {
  const assets = Array.isArray(enterpriseData?.assets) ? enterpriseData.assets : [];
  const assetById = new Map(assets.map((a) => [a.id, a]));
  const m = new Map();
  const add = (id, host) => {
    if (!id || !host) return;
    if (!m.has(id)) m.set(id, new Set());
    m.get(id).add(host);
  };
  for (const s of enterpriseData?.services || []) {
    const a = assetById.get(s.asset_id);
    if (a && isHostRecord(a)) add(s.scan_id, String(a.host).trim());
  }
  for (const a of assets) if (isHostRecord(a)) add(a.latest_scan_id, String(a.host).trim());
  return m;
}

const kpi = (base, value) => ({ ...(base || {}), value });

/**
 * The enterprise data cut down to what one scan found, so a page built for all scans can be built
 * for one. Host KPIs are recounted from the scoped hosts; org-wide aggregates the backend computes
 * (the readiness score) are left as they are and flagged with `scoped_scan`.
 */
export function scopeToScan(enterpriseData, scanId, hosts, scan) {
  if (!enterpriseData || scanId === 'ALL') return enterpriseData;
  const services = (enterpriseData.services || []).filter((s) => s.scan_id === scanId);
  const svcIds = new Set(services.map((s) => s.id));
  const endpoints = new Set(services.map((s) => s.endpoint));
  // One host can have a record per application (e.g. a subnet scan and a single-host scan of the
  // same IP). Keep the record this scan wrote; fall back to any record for the host if it has none.
  const svcAssetIds = new Set(services.map((s) => s.asset_id));
  const ownsRecord = (a) => svcAssetIds.has(a.id) || a.latest_scan_id === scanId;
  const hostRecords = (enterpriseData.assets || []).filter((a) => isHostRecord(a) && hosts.has(String(a.host).trim()));
  const ownedHosts = new Set(hostRecords.filter(ownsRecord).map((a) => String(a.host).trim()));
  const assets = hostRecords
    .filter((a) => ownsRecord(a) || !ownedHosts.has(String(a.host).trim()))
    .map((a) => ({ ...a, latest_scan_id: scanId, last_scan_error: a.latest_scan_id === scanId ? a.last_scan_error : null }));
  const items = (enterpriseData.certificates?.items || []).filter((c) => (c.associated_endpoints || []).some((ep) => endpoints.has(ep)));
  const all = (enterpriseData.algorithm_inventory?.all || []).filter((a) => (a.endpoints || []).some((ep) => endpoints.has(ep)));
  const obs = (enterpriseData.crypto_register?.endpoint_observations || []).filter((o) => svcIds.has(o.service_id));
  const k = enterpriseData.kpis || {};
  return {
    ...enterpriseData,
    scoped_scan: scanId,
    assets,
    services,
    certificates: { ...enterpriseData.certificates, items },
    algorithm_inventory: { ...enterpriseData.algorithm_inventory, all },
    crypto_register: { ...enterpriseData.crypto_register, endpoint_observations: obs },
    kpis: {
      ...k,
      discovered_assets: kpi(k.discovered_assets, assets.length),
      assessed_assets: kpi(k.assessed_assets, assets.filter((a) => a.is_assessed).length),
      hndl_exposed_assets: kpi(k.hndl_exposed_assets, assets.filter((a) => a.hndl_exposed).length),
      expired_certificates: kpi(k.expired_certificates, items.filter((c) => c.validity_status === 'expired').length),
      expiring_certificates: kpi(k.expiring_certificates, items.filter((c) => c.validity_status === 'expiring').length),
    },
    methodology: {
      ...enterpriseData.methodology,
      last_evidence_at: scan?.completed_at || scan?.created_at || enterpriseData.methodology?.last_evidence_at,
    },
  };
}

/**
 * Scan picker state for a page: the scan groups to list, the selected id, and the enterprise data
 * scoped to it. `data` is the untouched enterprise data while "All Scans" is selected.
 */
export function useScanScope(enterpriseData, scans = []) {
  const [scanId, setScanId] = useState('ALL');
  const scansById = useMemo(() => new Map((scans || []).map((s) => [s.id, s])), [scans]);
  const scanHosts = useMemo(() => hostsByScan(enterpriseData), [enterpriseData]);
  const groups = useMemo(
    () =>
      groupByScanId(Array.from(scanHosts.keys()).map((id) => ({ scanId: id })), scansById)
        .filter((g) => g.id !== 'NONE')
        .map((g) => ({ ...g, count: scanHosts.get(g.id).size })),
    [scanHosts, scansById]
  );
  // A scan that disappears (e.g. deleted) falls back to all scans.
  const active = scanId !== 'ALL' && groups.some((g) => g.id === scanId) ? scanId : 'ALL';
  const data = useMemo(
    () => scopeToScan(enterpriseData, active, scanHosts.get(active) || new Set(), scansById.get(active)),
    [enterpriseData, active, scanHosts, scansById]
  );
  return { scanId: active, setScanId, groups, data, scan: active === 'ALL' ? null : scansById.get(active) || null };
}
