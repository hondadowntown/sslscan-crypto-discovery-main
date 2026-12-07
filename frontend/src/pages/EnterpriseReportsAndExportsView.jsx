import React, { useEffect, useState } from 'react';
import { apiDownload, apiFetch } from '../api.js';
import { SemanticBadge } from '../components/EnterpriseDataTable.jsx';

function KpiCard({ label, value }) {
  return (
    <div className="ent-kpi-card">
      <span className="ent-kpi-label">{label}</span>
      <div className="ent-kpi-value">{value}</div>
    </div>
  );
}

const FORMAT_LABELS = {
  pdf: 'PDF',
  xlsx: 'Excel (.xlsx)',
  csv: 'CSV',
  json: 'JSON',
  cdx17: 'CycloneDX 1.7',
  cdx16: 'CycloneDX 1.6',
};

export default function EnterpriseReportsAndExportsView({ setMessage }) {
  const [catalog, setCatalog] = useState([]);
  const [selectedType, setSelectedType] = useState('executive_readiness');
  const [dateBasis, setDateBasis] = useState('report');
  const [report, setReport] = useState(null);
  const [loadingReport, setLoadingReport] = useState(false);
  const [downloading, setDownloading] = useState('');

  useEffect(() => {
    apiFetch('/api/enterprise/reports/catalog')
      .then((res) => setCatalog(res?.reports || []))
      .catch((err) => setMessage?.({ type: 'error', text: err.message }));
  }, []);

  useEffect(() => {
    let active = true;
    setLoadingReport(true);
    apiFetch(`/api/enterprise/reports/generate?type=${encodeURIComponent(selectedType)}&format=json&date_basis=${dateBasis}`)
      .then((res) => {
        if (active) setReport(res);
      })
      .catch((err) => setMessage?.({ type: 'error', text: err.message }))
      .finally(() => {
        if (active) setLoadingReport(false);
      });
    return () => {
      active = false;
    };
  }, [selectedType, dateBasis]);

  async function handleExport(type, fmt) {
    const key = `${type}:${fmt}`;
    setDownloading(key);
    try {
      const ext = fmt === 'cdx17' || fmt === 'cdx16' ? 'json' : fmt;
      await apiDownload(
        `/api/enterprise/reports/generate?type=${encodeURIComponent(type)}&format=${encodeURIComponent(fmt)}&date_basis=${dateBasis}&download=true`,
        `zeno-${type}-${fmt}.${ext}`
      );
      setMessage?.({ type: 'success', text: `Exported ${type} (${FORMAT_LABELS[fmt] || fmt}).` });
    } catch (err) {
      setMessage?.({ type: 'error', text: err.message });
    } finally {
      setDownloading('');
    }
  }

  const recon = report?.reconciliation_manifest || {};
  const dbCounts = recon.canonical_db_counts || {};
  const selectedMeta = catalog.find((c) => c.id === selectedType);
  const previewColumns = report?.rows?.length ? Object.keys(report.rows[0]) : [];
  const obsCount = (report?.rows || []).filter((r) => String(r.origin_type || '').includes('observation')).length;
  const saasCount = (report?.rows || []).filter((r) => String(r.origin_type || '').includes('saas')).length;

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Enterprise Reports & Reconciled Multi-Format Exports</h1>
          <p>
            18 authoritative reports built from one canonical database. Every export includes scope, methodology,
            date basis, evidence provenance, limitations, recommendations, and cross-layer count reconciliation.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
          <label style={{ fontSize: 12, color: 'var(--text-muted)' }}>Date Basis:</label>
          <select className="ent-input" style={{ width: 'auto' }} value={dateBasis} onChange={(e) => setDateBasis(e.target.value)}>
            <option value="report">Report Date (Current)</option>
            <option value="observation">Historical Observation Date</option>
          </select>
        </div>
      </div>

      {/* 18-Report Catalog Grid */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fill, minmax(270px, 1fr))',
          gap: 12,
          marginBottom: 20,
        }}
      >
        {catalog.map((item) => {
          const isSelected = item.id === selectedType;
          return (
            <div
              key={item.id}
              className="ent-table-card"
              style={{
                cursor: 'pointer',
                border: isSelected ? '2px solid var(--accent-primary)' : undefined,
                padding: 14,
              }}
              onClick={() => setSelectedType(item.id)}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', gap: 6 }}>
                <strong style={{ fontSize: 13 }}>{item.title}</strong>
                <span className="ent-pill" style={{ fontSize: 10 }}>{item.category}</span>
              </div>
              <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4, marginBottom: 10 }}>
                {item.audience}
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }} onClick={(e) => e.stopPropagation()}>
                {(item.formats || []).map((fmt) => (
                  <button
                    key={fmt}
                    type="button"
                    className="ent-btn-secondary"
                    style={{ padding: '3px 8px', fontSize: 11 }}
                    disabled={downloading === `${item.id}:${fmt}`}
                    onClick={() => handleExport(item.id, fmt)}
                  >
                    {downloading === `${item.id}:${fmt}` ? '…' : FORMAT_LABELS[fmt] || fmt.toUpperCase()}
                  </button>
                ))}
              </div>
            </div>
          );
        })}
      </div>

      {/* Live Reconciled Report Preview */}
      <div className="ent-table-card">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 12 }}>
          <div>
            <h2 style={{ margin: 0 }}>{report?.title || selectedMeta?.title || 'Report Preview'}</h2>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>
              Generated: {report?.generated_at_utc || '—'} · Date Basis: <code>{dateBasis}</code> · ID: <code>{report?.report_id || '—'}</code>
            </div>
          </div>
          {selectedMeta && (
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {(selectedMeta.formats || []).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  className={fmt === 'pdf' || fmt === 'xlsx' ? 'ent-btn-primary' : 'ent-btn-secondary'}
                  disabled={downloading === `${selectedMeta.id}:${fmt}`}
                  onClick={() => handleExport(selectedMeta.id, fmt)}
                >
                  Download {FORMAT_LABELS[fmt] || fmt}
                </button>
              ))}
            </div>
          )}
        </div>

        {/* Reconciliation Banner */}
        <div
          style={{
            padding: '10px 14px',
            borderRadius: 8,
            marginBottom: 14,
            background: 'var(--bg-subtle)',
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            flexWrap: 'wrap',
            gap: 10,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <SemanticBadge status={recon.reconciled ? 'ready' : 'warning'}>
              {recon.reconciled ? 'COUNTS RECONCILED' : 'CHECK RECONCILIATION'}
            </SemanticBadge>
            <span style={{ fontSize: 12 }}>
              Single canonical source across Scanner → Database → Dashboard → Table → Report → Export
            </span>
          </div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            Assets: <strong>{dbCounts.assets ?? 0}</strong> · Services: <strong>{dbCounts.services ?? 0}</strong> ·
            Components: <strong>{dbCounts.unique_components ?? 0}</strong> · Certs: <strong>{dbCounts.certificates ?? 0}</strong> ·
            Observations: <strong>{dbCounts.observations ?? 0}</strong>
          </div>
        </div>

        {loadingReport ? (
          <div style={{ padding: 24, color: 'var(--text-muted)' }}>Building canonical report…</div>
        ) : report ? (
          <>
            {/* Provenance Distinction */}
            <div className="ent-kpi-grid" style={{ marginBottom: 14 }}>
              <KpiCard label="Original Collector Observations" value={obsCount} />
              <KpiCard label="SaaS-Derived Findings / Plans" value={saasCount} />
              <KpiCard label="Rows in Report" value={report.rows?.length ?? 0} />
              <KpiCard label="Limitations Disclosed" value={report.limitations?.length ?? 0} />
            </div>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 12, marginBottom: 16 }}>
              <div style={{ padding: 12, borderRadius: 8, background: 'var(--bg-subtle)' }}>
                <strong style={{ fontSize: 12 }}>Scope & Methodology</strong>
                <p style={{ fontSize: 12, margin: '6px 0 4px' }}>
                  Org: <strong>{report.scope?.organization || '—'}</strong> · Apps: {report.scope?.applications_count ?? 0} · Assets: {report.scope?.discovered_assets_count ?? 0}
                </p>
                <p style={{ fontSize: 12, color: 'var(--text-muted)', margin: 0 }}>
                  Scoring: {report.methodology?.scoring_version || '—'} · Ruleset: {report.methodology?.ruleset_version || '—'} · Date Basis: {report.methodology?.certificate_date_basis || dateBasis}
                </p>
              </div>
              <div style={{ padding: 12, borderRadius: 8, background: 'var(--bg-subtle)' }}>
                <strong style={{ fontSize: 12 }}>Limitations & Honest Caveats</strong>
                <ul style={{ fontSize: 12, margin: '6px 0 0', paddingLeft: 18 }}>
                  {(report.limitations || []).map((lim, i) => (
                    <li key={i}>{lim}</li>
                  ))}
                  {(!report.limitations || report.limitations.length === 0) && <li>No active coverage limitations reported.</li>}
                </ul>
              </div>
              <div style={{ padding: 12, borderRadius: 8, background: 'var(--bg-subtle)' }}>
                <strong style={{ fontSize: 12 }}>Prioritized Recommendations</strong>
                <ul style={{ fontSize: 12, margin: '6px 0 0', paddingLeft: 18 }}>
                  {(report.recommendations || []).map((rec, i) => (
                    <li key={i}>{rec}</li>
                  ))}
                </ul>
              </div>
            </div>

            {/* Preview Table */}
            <div style={{ overflowX: 'auto' }}>
              <table className="ent-table">
                <thead>
                  <tr>
                    {previewColumns.map((col) => (
                      <th key={col}>{col.replace(/_/g, ' ')}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {(report.rows || []).slice(0, 25).map((row, idx) => (
                    <tr key={idx}>
                      {previewColumns.map((col) => {
                        const val = row[col];
                        if (col === 'origin_type') {
                          const isDerived = String(val || '').includes('saas');
                          return (
                            <td key={col}>
                              <SemanticBadge status={isDerived ? 'warning' : 'info'}>
                                {isDerived ? 'SaaS-Derived' : 'Collector Observation'}
                              </SemanticBadge>
                            </td>
                          );
                        }
                        return <td key={col}>{typeof val === 'object' && val !== null ? JSON.stringify(val) : String(val ?? '—')}</td>;
                      })}
                    </tr>
                  ))}
                  {(!report.rows || report.rows.length === 0) && (
                    <tr>
                      <td colSpan={previewColumns.length || 1} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: 16 }}>
                        No rows available yet for this report. Complete a scan or assessment to populate evidence.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </>
        ) : null}
      </div>
    </div>
  );
}
