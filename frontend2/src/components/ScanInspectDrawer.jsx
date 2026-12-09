import React, { useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import EnterpriseDataTable, { SemanticBadge } from './EnterpriseDataTable.jsx';

function stateBadgeTone(state) {
  if (state === 'executed') return 'info';
  if (state === 'requested') return 'warning';
  return 'unknown'; // unsupported | not_assessed -> gray
}

/**
 * Section 17: 20-Tab Scan Results & Assessment Detail Workspace
 * - Exact 20 tabs with record count + requested/executed/unsupported/not_assessed states
 * - 6-Dimension Filter Bar: application, environment, network, provider, asset, service
 * - Empty tabs are NEVER presented as successful/clean assessments!
 */
export default function ScanInspectDrawer({
  selectedScan,
  onClose,
  deletingId,
  handleDeleteScan,
  apiDownload,
  setMessage,
}) {
  const [workspace, setWorkspace] = useState(null);
  const [loading, setLoading] = useState(true);
  const [activeTabId, setActiveTabId] = useState('overview');

  const [filters, setFilters] = useState({
    application: 'ALL',
    environment: 'ALL',
    network: 'ALL',
    provider: 'ALL',
    asset: 'ALL',
    service: 'ALL',
  });

  useEffect(() => {
    if (!selectedScan?.id) return;
    setLoading(true);
    apiFetch(`/api/scans/${encodeURIComponent(selectedScan.id)}/workspace`)
      .then((ws) => setWorkspace(ws))
      .catch(() => setWorkspace(null))
      .finally(() => setLoading(false));
  }, [selectedScan?.id]);

  const tabs = workspace?.tabs || [];
  const activeTab = tabs.find((t) => t.id === activeTabId) || tabs[0] || null;
  const dims = workspace?.filter_dimensions || {};

  const filteredItems = useMemo(() => {
    if (!activeTab?.items) return [];
    return activeTab.items.filter((item) => {
      if (filters.application !== 'ALL' && item.application && item.application !== filters.application && item.application_name !== filters.application) return false;
      if (filters.environment !== 'ALL' && item.environment && item.environment !== filters.environment) return false;
      if (filters.network !== 'ALL' && item.subnet && item.subnet !== filters.network) return false;
      if (filters.provider !== 'ALL' && item.cloud_provider && item.cloud_provider !== filters.provider) return false;
      if (filters.asset !== 'ALL') {
        const assetMatch = [item.host, item.address, item.asset, item.asset_id, item.asset_name, item.target].filter(Boolean);
        if (assetMatch.length > 0 && !assetMatch.some((v) => String(v).includes(filters.asset))) return false;
      }
      if (filters.service !== 'ALL') {
        const svcMatch = [item.endpoint, item.service_endpoint, item.service].filter(Boolean);
        if (svcMatch.length > 0 && !svcMatch.some((v) => String(v).includes(filters.service))) return false;
      }
      return true;
    });
  }, [activeTab, filters]);

  const autoColumns = useMemo(() => {
    if (!filteredItems.length) return [];
    const sample = filteredItems[0];
    const keys = Object.keys(sample).filter(
      (k) => !['evidence', 'manual_overrides', 'application_associations', 'chain_peers', 'applicable_stages'].includes(k)
    );
    return keys.slice(0, 10).map((k) => ({
      key: k,
      label: k.replace(/_/g, ' '),
      render: (row) => {
        const v = row[k];
        if (v === null || v === undefined || v === '') return '—';
        if (typeof v === 'boolean') return v ? 'Yes' : 'No';
        if (Array.isArray(v)) return v.slice(0, 4).map((x) => (typeof x === 'object' ? JSON.stringify(x) : String(x))).join(', ') || '—';
        if (typeof v === 'object') return <code>{JSON.stringify(v).slice(0, 80)}</code>;
        if (/(status|exposure|classification|priority|state|security)/i.test(k)) {
          return <SemanticBadge status={String(v)}>{String(v)}</SemanticBadge>;
        }
        return String(v);
      },
    }));
  }, [filteredItems]);

  if (!selectedScan) return null;

  return (
    <div className="ent-drawer-backdrop" onClick={onClose}>
      <div
        className="ent-drawer-panel"
        style={{ width: 'min(1260px, 96vw)' }}
        onClick={(e) => e.stopPropagation()}
        role="dialog"
        aria-label="20-Tab Scan Assessment Workspace"
      >
        {/* Header */}
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 12, flexWrap: 'wrap', marginBottom: 14 }}>
          <div>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 4 }}>
              <SemanticBadge status={selectedScan.status.includes('Completed') ? 'info' : 'warning'}>{selectedScan.status}</SemanticBadge>
              <code>Job {selectedScan.id}</code>
              {selectedScan.worker_id && <span style={{ fontSize: 12, color: 'var(--text-muted)' }}>Scanner: {selectedScan.worker_id}</span>}
            </div>
            <h2 style={{ margin: 0 }}>
              Scan Assessment Workspace — {selectedScan.port > 0 ? `${selectedScan.host}:${selectedScan.port}` : selectedScan.host}
            </h2>
          </div>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              type="button"
              className="ent-btn-secondary"
              onClick={() =>
                apiDownload(`/api/scans/${selectedScan.id}/cbom?version=1.7&download=1`, `cbom-${selectedScan.id}-1.7.json`).catch((err) =>
                  setMessage({ type: 'error', text: err.message })
                )
              }
            >
              ↓ CBOM 1.7
            </button>
            <button
              type="button"
              className="ent-btn-secondary"
              disabled={deletingId === selectedScan.id}
              onClick={() => handleDeleteScan(selectedScan.id)}
            >
              {deletingId === selectedScan.id ? 'Deleting…' : 'Delete Job'}
            </button>
            <button type="button" className="ent-btn-primary" onClick={onClose}>
              Close ✕
            </button>
          </div>
        </div>

        {/* 6-Dimension Filter Bar (Application, Environment, Network, Provider, Asset, Service) */}
        <div className="ent-table-card" style={{ padding: '10px 14px', marginBottom: 12 }}>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <strong style={{ fontSize: 12 }}>Filter Workspace:</strong>
            {[
              ['application', 'Application', dims.applications || []],
              ['environment', 'Environment', dims.environments || []],
              ['network', 'Network / Subnet', dims.networks || []],
              ['provider', 'Provider', dims.providers || []],
              ['asset', 'Asset', dims.assets || []],
              ['service', 'Service', dims.services || []],
            ].map(([key, lbl, opts]) => (
              <select
                key={key}
                className="ent-filter-select"
                aria-label={`Filter workspace by ${lbl}`}
                value={filters[key]}
                onChange={(e) => setFilters((prev) => ({ ...prev, [key]: e.target.value }))}
              >
                <option value="ALL">{lbl}: All</option>
                {opts.map((o) => (
                  <option key={o} value={o}>{o}</option>
                ))}
              </select>
            ))}
            {Object.values(filters).some((v) => v !== 'ALL') && (
              <button
                type="button"
                className="ent-btn-ghost"
                onClick={() => setFilters({ application: 'ALL', environment: 'ALL', network: 'ALL', provider: 'ALL', asset: 'ALL', service: 'ALL' })}
              >
                Reset Filters
              </button>
            )}
          </div>
        </div>

        {/* Exact 20 Tabs with Counts & Requested/Executed/Unsupported/Not-Assessed States */}
        <div className="ent-pill-tabs" role="tablist" aria-label="20 Scan Result Domains">
          {tabs.map((t) => (
            <button
              key={t.id}
              type="button"
              role="tab"
              aria-selected={activeTab?.id === t.id}
              className={`ent-pill-tab ${activeTab?.id === t.id ? 'ent-pill-tab-active' : ''}`}
              onClick={() => setActiveTabId(t.id)}
              title={`${t.label} — State: ${t.state} (${t.count} records)`}
            >
              <span>{t.label}</span>{' '}
              <strong>({t.count})</strong>{' '}
              <span style={{ fontSize: 10.5, opacity: 0.85 }}>[{t.state}]</span>
            </button>
          ))}
        </div>

        {loading || !activeTab ? (
          <div className="ent-state-box">Compiling 20-domain scan workspace from received telemetry…</div>
        ) : (
          <div>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
              <div>
                <strong style={{ fontSize: 15 }}>{activeTab.label}</strong>{' '}
                <SemanticBadge status={stateBadgeTone(activeTab.state)}>Domain State: {activeTab.state}</SemanticBadge>
              </div>
              {activeTab.meta && (
                <div style={{ display: 'flex', gap: 6 }}>
                  <SemanticBadge status={activeTab.meta.schema_valid ? 'valid' : 'critical'}>
                    CBOM Schema Valid: {String(activeTab.meta.schema_valid)}
                  </SemanticBadge>
                  <SemanticBadge status="info">Completeness: {activeTab.meta.completeness_pct}%</SemanticBadge>
                </div>
              )}
            </div>

            {filteredItems.length === 0 ? (
              <div className="ent-suppression-banner" role="status">
                <strong>No Validated Records in {activeTab.label} (Domain State: <code>{activeTab.state}</code>)</strong>
                <p style={{ margin: '4px 0 0', fontSize: 13 }}>
                  {activeTab.state_reason ||
                    'Zero records were collected or matched current filters in this domain. Per Zeno assessment governance, an empty domain tab is NEVER treated as a clean or successful security assessment.'}
                </p>
              </div>
            ) : (
              <EnterpriseDataTable
                tableId={`scan-ws-${selectedScan.id}-${activeTab.id}`}
                rows={filteredItems}
                columns={autoColumns}
                defaultPageSize={10}
                exportFilename={`zeno-scan-${selectedScan.id}-${activeTab.id}.csv`}
              />
            )}
          </div>
        )}
      </div>
    </div>
  );
}
