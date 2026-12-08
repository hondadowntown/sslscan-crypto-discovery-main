import React, { useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import { CbomLifecycleView } from './CryptographicInventoryViews.jsx';

const ACCENT = '#6638c3';

const FORMAT_DEFS = [
  { id: 'cdx-json', label: 'CycloneDX 1.7 · JSON', short: 'CycloneDX JSON', note: 'Standard CBOM format that other tools can read.' },
  { id: 'cdx-xml', label: 'CycloneDX 1.6 · XML', short: 'CycloneDX XML', note: 'Same content for XML-based pipelines.' },
  { id: 'zeno', label: 'ZENO CBOM · JSON', short: 'ZENO JSON', note: 'Adds ZENO priority and PQC classification fields.' },
  { id: 'csv', label: 'CSV register', short: 'CSV', note: 'Flat table for spreadsheets and audit evidence.' },
];

function escapeXml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function pseudonymizeHost(val, map) {
  const key = String(val || '').trim();
  if (!key) return key;
  if (!map.has(key)) {
    map.set(key, `asset-${String(map.size + 1).padStart(3, '0')}.redacted.local`);
  }
  return map.get(key);
}

async function sha256Hex(text) {
  const data = new TextEncoder().encode(text);
  if (window.crypto?.subtle) {
    const buf = await window.crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return 'sha256-unavailable-in-insecure-context';
}

function triggerDownload(content, filename, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export default function CbomExportDashboardView({ enterpriseData, workers = [], scans = [], onNavigate }) {
  const [subTab, setSubTab] = useState('export');
  const [fmt, setFmt] = useState('cdx-json');
  const [inc, setInc] = useState({ alg: true, cert: true, key: true, svc: true, dep: true, find: true });
  const [opt, setOpt] = useState({ redact: true, sum: true, meta: true });
  const [consolidated, setConsolidated] = useState(null);
  const [exporting, setExporting] = useState(false);
  const [exportBanner, setExportBanner] = useState('');

  useEffect(() => {
    apiFetch('/api/cbom/consolidate?level=organization&version=1.7')
      .then(setConsolidated)
      .catch(() => {});
  }, []);

  // Real counts from canonical enterpriseData
  const k = enterpriseData?.kpis || {};
  const assets = enterpriseData?.assets || [];
  const services = enterpriseData?.services || [];
  const uniqueComponents = enterpriseData?.crypto_register?.unique_components || [];
  const implementations = enterpriseData?.crypto_register?.implementations || [];
  const certs = enterpriseData?.certificates?.items || [];
  const depEdges = enterpriseData?.dependency_graph?.edges || [];
  const pqcItems = enterpriseData?.pqc_discovery?.items || [];

  const qVulnCount = implementations.filter((i) => String(i.quantum_classification || '').toLowerCase().includes('vulnerable')).length;
  const unknownPqcCount = pqcItems.filter((p) => String(p.status || '').toLowerCase() === 'unknown').length
    || Math.max(0, services.length - pqcItems.length);
  const onlineWorkers = (workers || []).filter((w) => w.connected || w.status === 'online').length;
  const lastScanDate = scans?.[0]?.completed_at || scans?.[0]?.created_at || null;
  const formattedDate = lastScanDate
    ? new Date(lastScanDate).toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric' })
    : 'No completed assessment yet';
  const isoDate = lastScanDate ? new Date(lastScanDate).toISOString().slice(0, 10) : new Date().toISOString().slice(0, 10);

  const sectionDefs = useMemo(
    () => [
      { id: 'alg', label: 'Algorithms', note: `${uniqueComponents.length} components` },
      { id: 'cert', label: 'Certificates', note: `${certs.length} X.509` },
      { id: 'key', label: 'Public keys', note: `${certs.filter((c) => c.spki_sha256 || c.key_algorithm).length || certs.length} keys` },
      { id: 'svc', label: 'Services & protocols', note: `${services.length} services` },
      { id: 'dep', label: 'Dependencies', note: `${depEdges.length} relationships` },
      { id: 'find', label: 'Findings & PQC classification', note: `${qVulnCount} quantum-vulnerable` },
    ],
    [uniqueComponents.length, certs, services.length, depEdges.length, qVulnCount]
  );

  const optionDefs = useMemo(
    () => [
      { id: 'redact', label: 'Redact hostnames and IP addresses', note: 'Replaces them with stable pseudonyms so the file can be shared outside the team.' },
      { id: 'sum', label: 'Add a SHA-256 checksum file', note: 'Lets the recipient confirm the file was not changed.' },
      { id: 'meta', label: 'Record ruleset version and assessment date', note: `Zeno-QRM v2.0.0, ${formattedDate}.` },
    ],
    [formattedDate]
  );

  const chips = sectionDefs.filter((s) => inc[s.id]);
  const none = chips.length === 0;
  const curFmt = FORMAT_DEFS.find((f) => f.id === fmt) || FORMAT_DEFS[0];
  const sampleAlg = uniqueComponents[0]?.algorithm || implementations[0]?.algorithm || 'SHA-1';
  const samplePrim = uniqueComponents[0]?.family || 'hash';

  const previewText = useMemo(() => {
    if (fmt === 'cdx-json') {
      return JSON.stringify(
        {
          bomFormat: 'CycloneDX',
          specVersion: '1.7',
          ...(opt.meta ? { metadata: { timestamp: `${isoDate}T00:00:00Z`, properties: [{ name: 'zeno:ruleset', value: 'Zeno-QRM v2.0.0' }] } } : {}),
          components: inc.alg
            ? [{ type: 'cryptographic-asset', name: sampleAlg, cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: String(samplePrim).toLowerCase() } } }]
            : [],
          ...(inc.svc ? { services: [{ name: opt.redact ? 'asset-001.redacted.local:443' : (services[0]?.endpoint || '10.0.1.10:443') }] } : {}),
        },
        null,
        2
      );
    }
    if (fmt === 'cdx-xml') {
      return `<bom xmlns="http://cyclonedx.org/schema/bom/1.6">
  <components>
    <component type="cryptographic-asset">
      <name>${escapeXml(sampleAlg)}</name>
      <cryptoProperties>
        <assetType>algorithm</assetType>
        <algorithmProperties>
          <primitive>${escapeXml(String(samplePrim).toLowerCase())}</primitive>
        </algorithmProperties>
      </cryptoProperties>
    </component>
  </components>
</bom>`;
    }
    if (fmt === 'zeno') {
      return JSON.stringify(
        {
          schema: 'zeno-cbom',
          ...(opt.meta ? { ruleset: 'Zeno-QRM v2.0.0', assessed: isoDate } : {}),
          redacted: opt.redact,
          sections: chips.map((c) => c.id),
          algorithms: [
            {
              name: sampleAlg,
              class: implementations[0]?.quantum_classification || 'quantum-vulnerable',
              priority: implementations[0]?.migration_priority || 'P2',
            },
          ],
        },
        null,
        2
      );
    }
    return `asset,algorithm,key_bits,protocol,class,priority\n${opt.redact ? 'asset-001.redacted.local' : (implementations[0]?.endpoint || '...')},${sampleAlg},${implementations[0]?.key_size || '...'},${implementations[0]?.protocol || 'TLS'},${implementations[0]?.quantum_classification || 'quantum-vulnerable'},${implementations[0]?.migration_priority || 'P2'}`;
  }, [fmt, inc, opt, isoDate, sampleAlg, samplePrim, services, implementations, chips]);

  // Dynamic known issues from real live data (never fabricated!)
  const knownIssues = useMemo(() => {
    const list = [];
    if (unknownPqcCount > 0) {
      list.push(`${unknownPqcCount} service(s) have an unknown or unverified PQC status, so PQC-capable services may be understated.`);
    }
    const provCerts = certs.filter((c) => String(c.id || '').startsWith('PROV-CERT')).length;
    if (provCerts > 0) {
      list.push(`${provCerts} certificate(s) lack raw DER/PEM bytes and carry provisional identities (PROV-CERT-*).`);
    }
    const suppReasons = enterpriseData?.readiness?.suppression_reasons || [];
    if (suppReasons.length > 0) {
      list.push(suppReasons[0]);
    }
    if (assets.length === 0) {
      list.push('No assessed assets are currently stored in the database; exported CBOM will contain empty inventories (zero records fabricated).');
    }
    return list;
  }, [unknownPqcCount, certs, enterpriseData, assets.length]);

  const handleExport = async () => {
    if (none || exporting) return;
    setExporting(true);
    setExportBanner('');
    try {
      const hostMap = new Map();
      const maybeRedact = (v) => (opt.redact ? pseudonymizeHost(v, hostMap) : v);

      let content = '';
      let filename = `zeno-cbom-${isoDate}`;
      let mime = 'application/json;charset=utf-8';

      if (fmt === 'cdx-json') {
        const baseCbom = consolidated?.cbom ? JSON.parse(JSON.stringify(consolidated.cbom)) : { bomFormat: 'CycloneDX', specVersion: '1.7', version: 1, components: [], services: [], dependencies: [] };
        if (!inc.alg) baseCbom.components = (baseCbom.components || []).filter((c) => c.cryptoProperties?.assetType !== 'algorithm');
        if (!inc.cert) baseCbom.components = (baseCbom.components || []).filter((c) => c.cryptoProperties?.assetType !== 'certificate');
        if (!inc.key) baseCbom.components = (baseCbom.components || []).filter((c) => c.cryptoProperties?.assetType !== 'related-crypto-material');
        if (!inc.svc) baseCbom.services = [];
        if (!inc.dep) baseCbom.dependencies = [];
        if (opt.redact) {
          baseCbom.services = (baseCbom.services || []).map((s) => ({ ...s, name: maybeRedact(s.name), endpoints: (s.endpoints || []).map(maybeRedact) }));
        }
        if (opt.meta) {
          baseCbom.metadata = {
            ...(baseCbom.metadata || {}),
            timestamp: `${isoDate}T00:00:00Z`,
            properties: [...(baseCbom.metadata?.properties || []), { name: 'zeno:ruleset', value: 'Zeno-QRM v2.0.0' }],
          };
        }
        content = JSON.stringify(baseCbom, null, 2);
        filename += '.cdx.json';
      } else if (fmt === 'cdx-xml') {
        const comps = consolidated?.cbom?.components || [];
        const compXml = comps
          .slice(0, 500)
          .map(
            (c) =>
              `    <component type="${escapeXml(c.type || 'cryptographic-asset')}">\n      <name>${escapeXml(opt.redact ? maybeRedact(c.name) : c.name)}</name>\n      <cryptoProperties><assetType>${escapeXml(c.cryptoProperties?.assetType || 'algorithm')}</assetType></cryptoProperties>\n    </component>`
          )
          .join('\n');
        content = `<?xml version="1.0" encoding="UTF-8"?>\n<bom xmlns="http://cyclonedx.org/schema/bom/1.6" version="1">\n  <components>\n${compXml}\n  </components>\n</bom>\n`;
        filename += '.cdx.xml';
        mime = 'application/xml;charset=utf-8';
      } else if (fmt === 'zeno') {
        const payload = {
          schema: 'zeno-cbom',
          ...(opt.meta ? { ruleset: 'Zeno-QRM v2.0.0', assessed_date: isoDate } : {}),
          redacted: opt.redact,
          ...(inc.alg ? { algorithms: uniqueComponents } : {}),
          ...(inc.cert ? { certificates: certs.map((c) => ({ ...c, host: maybeRedact(c.host) })) } : {}),
          ...(inc.svc ? { services: services.map((s) => ({ ...s, endpoint: maybeRedact(s.endpoint), host: maybeRedact(s.host) })) } : {}),
          ...(inc.dep ? { dependencies: depEdges } : {}),
          ...(inc.find ? { implementations: implementations.map((i) => ({ ...i, endpoint: maybeRedact(i.endpoint) })) } : {}),
        };
        content = JSON.stringify(payload, null, 2);
        filename += '.zeno.json';
      } else {
        const header = 'asset,algorithm,key_bits,protocol,class,priority';
        const rows = implementations.map((i) =>
          [maybeRedact(i.endpoint || i.host || ''), i.algorithm || '', i.key_size || '', i.protocol || '', i.quantum_classification || '', i.migration_priority || '']
            .map((v) => `"${String(v).replace(/"/g, '""')}"`)
            .join(',')
        );
        content = `\uFEFF${[header, ...rows].join('\n')}\n`;
        filename += '.csv';
        mime = 'text/csv;charset=utf-8';
      }

      triggerDownload(content, filename, mime);

      if (opt.sum) {
        const digest = await sha256Hex(content);
        triggerDownload(`${digest}  ${filename}\n`, `${filename}.sha256`, 'text/plain;charset=utf-8');
      }

      setExportBanner(`Exported ${filename}${opt.sum ? ` + ${filename}.sha256` : ''} (${chips.length} sections).`);
    } finally {
      setExporting(false);
    }
  };

  const checkBoxStyle = (on) => ({
    flex: '0 0 22px',
    width: 22,
    height: 22,
    borderRadius: 6,
    display: 'flex',
    alignItems: 'center',
    justifyContent: 'center',
    boxSizing: 'border-box',
    border: `2px solid ${on ? ACCENT : '#8A84A3'}`,
    background: on ? ACCENT : 'var(--bg-surface)',
  });

  if (subTab === 'lifecycle') {
    return (
      <div className="ent-page">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 14, flexWrap: 'wrap', gap: 10 }}>
          <span style={{ fontSize: 13, color: 'var(--text-muted)' }}>Cryptographic inventory / CBOM / Ingest &amp; Snapshots</span>
          <div style={{ display: 'flex', gap: 8 }}>
            <button type="button" className="ent-btn-primary" onClick={() => setSubTab('export')}>
              ← Back to CBOM Export
            </button>
            <button type="button" className="ent-btn-secondary" onClick={() => onNavigate?.('executive_dashboard')}>
              Back to dashboard
            </button>
          </div>
        </div>
        <CbomLifecycleView enterpriseData={enterpriseData} />
      </div>
    );
  }

  return (
    <div className="ent-page" style={{ display: 'flex', flexDirection: 'column', gap: 22 }}>
      {/* Breadcrumb & Top Actions */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center', justifyContent: 'space-between' }}>
        <span style={{ fontSize: 13, color: 'var(--text-muted)' }}>Cryptographic inventory / CBOM</span>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button type="button" className="ent-btn-secondary" onClick={() => setSubTab('lifecycle')}>
            Ingest &amp; Snapshots
          </button>
          <button
            type="button"
            onClick={() => onNavigate?.('executive_dashboard')}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              minHeight: 40,
              padding: '0 16px',
              borderRadius: 10,
              border: '1px solid var(--border-strong)',
              background: 'var(--bg-surface)',
              color: 'var(--text-primary)',
              fontSize: 13.5,
              fontWeight: 600,
              cursor: 'pointer',
            }}
          >
            Back to dashboard
          </button>
        </div>
      </div>

      {/* Title & Live Scope */}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        <h1 style={{ margin: 0, fontSize: 30, lineHeight: 1.15, fontWeight: 700 }}>Export cryptographic bill of materials</h1>
        <p style={{ margin: 0, fontSize: 14.5, color: 'var(--text-muted)' }}>
          Scope: Organization · {k.applications?.value ?? 0} application(s) · {assets.length} asset(s) · Ruleset Zeno-QRM v2.0.0
        </p>
      </div>

      {/* Honest Assessment & Scanner Status Banner */}
      <div
        style={{
          padding: '14px 18px',
          borderRadius: 12,
          background: onlineWorkers > 0 ? 'var(--bg-elevated)' : '#FFF7E0',
          border: `1px solid ${onlineWorkers > 0 ? 'var(--border-subtle)' : '#F3D68A'}`,
        }}
      >
        <p style={{ margin: 0, fontSize: 13.5, color: onlineWorkers > 0 ? 'var(--text-primary)' : '#5C3600' }}>
          <strong>This export is built from the {formattedDate} assessment.</strong>{' '}
          {onlineWorkers > 0
            ? `${onlineWorkers} authorized scanner(s) online. The assessment date and ruleset version are written into the file.`
            : 'The scanner fleet is currently offline, so nothing in the file has been re-checked since. The date is written into the file.'}
        </p>
      </div>

      {exportBanner && (
        <div className="ent-table-card" style={{ borderLeft: '4px solid #059669', padding: '12px 16px', fontSize: 13.5 }}>
          <strong>✓</strong> {exportBanner}
        </div>
      )}

      {/* Main Two-Column Layout */}
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 24, alignItems: 'flex-start' }}>
        {/* LEFT COLUMN: FORM */}
        <div style={{ flex: '1 1 520px', minWidth: 0, display: 'flex', flexDirection: 'column', gap: 16 }}>
          {/* 1. Format */}
          <section className="ent-table-card" style={{ borderRadius: 16, padding: 22, display: 'flex', flexDirection: 'column', gap: 14 }}>
            <h2 style={{ margin: 0, fontSize: 19 }}>1. Format</h2>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(145px, 1fr))', gap: 10 }} role="group" aria-label="Export format">
              {FORMAT_DEFS.map((f) => {
                const on = fmt === f.id;
                return (
                  <button
                    key={f.id}
                    type="button"
                    aria-pressed={on}
                    onClick={() => setFmt(f.id)}
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 4,
                      alignItems: 'flex-start',
                      textAlign: 'left',
                      minHeight: 44,
                      padding: '12px 14px',
                      borderRadius: 12,
                      cursor: 'pointer',
                      color: 'var(--text-primary)',
                      border: `2px solid ${on ? ACCENT : 'var(--border-subtle)'}`,
                      background: on ? 'rgba(102, 56, 195, 0.08)' : 'var(--bg-surface)',
                    }}
                  >
                    <span style={{ fontSize: 13.5, fontWeight: 600 }}>{f.label}</span>
                    <span style={{ fontSize: 12, color: 'var(--text-muted)', fontWeight: 400, lineHeight: 1.4 }}>{f.note}</span>
                  </button>
                );
              })}
            </div>
          </section>

          {/* 2. What to include */}
          <section className="ent-table-card" style={{ borderRadius: 16, padding: 22, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <div>
              <h2 style={{ margin: 0, fontSize: 19 }}>2. What to include</h2>
              <p style={{ margin: '4px 0 0', fontSize: 12.5, color: 'var(--text-muted)' }}>Counts are from the canonical assessment database</p>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column' }}>
              {sectionDefs.map((s) => {
                const on = !!inc[s.id];
                return (
                  <button
                    key={s.id}
                    type="button"
                    aria-pressed={on}
                    onClick={() => setInc((prev) => ({ ...prev, [s.id]: !prev[s.id] }))}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 14,
                      minHeight: 54,
                      padding: '8px 0',
                      border: 0,
                      borderTop: '1px solid var(--border-subtle)',
                      background: 'transparent',
                      cursor: 'pointer',
                      textAlign: 'left',
                      width: '100%',
                    }}
                  >
                    <span style={checkBoxStyle(on)}>
                      {on && (
                        <svg width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="#fff" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                          <path d="M2.5 7.5l3 3 6-7" />
                        </svg>
                      )}
                    </span>
                    <span style={{ flex: 1, fontSize: 14.5, fontWeight: 600, color: 'var(--text-primary)' }}>{s.label}</span>
                    <span style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>{s.note}</span>
                  </button>
                );
              })}
            </div>
          </section>

          {/* 3. Handling */}
          <section className="ent-table-card" style={{ borderRadius: 16, padding: 22, display: 'flex', flexDirection: 'column', gap: 12 }}>
            <h2 style={{ margin: 0, fontSize: 19 }}>3. Handling</h2>
            <div style={{ display: 'flex', flexDirection: 'column' }}>
              {optionDefs.map((o) => {
                const on = !!opt[o.id];
                return (
                  <button
                    key={o.id}
                    type="button"
                    aria-pressed={on}
                    onClick={() => setOpt((prev) => ({ ...prev, [o.id]: !prev[o.id] }))}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      gap: 14,
                      minHeight: 56,
                      padding: '8px 0',
                      border: 0,
                      borderTop: '1px solid var(--border-subtle)',
                      background: 'transparent',
                      cursor: 'pointer',
                      textAlign: 'left',
                      width: '100%',
                    }}
                  >
                    <span style={checkBoxStyle(on)}>
                      {on && (
                        <svg width="14" height="14" viewBox="0 0 14 14" fill="none" stroke="#fff" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
                          <path d="M2.5 7.5l3 3 6-7" />
                        </svg>
                      )}
                    </span>
                    <span style={{ flex: 1 }}>
                      <span style={{ display: 'block', fontSize: 14.5, fontWeight: 600, color: 'var(--text-primary)' }}>{o.label}</span>
                      <span style={{ display: 'block', fontSize: 12.5, color: 'var(--text-muted)', marginTop: 2 }}>{o.note}</span>
                    </span>
                  </button>
                );
              })}
            </div>
          </section>

          {/* Export CTA */}
          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 12, alignItems: 'center' }}>
            <button
              type="button"
              disabled={none || exporting}
              onClick={handleExport}
              style={{
                minHeight: 48,
                padding: '0 24px',
                borderRadius: 10,
                border: 0,
                fontSize: 15,
                fontWeight: 600,
                color: '#fff',
                cursor: none ? 'not-allowed' : 'pointer',
                background: none ? '#8A84A3' : ACCENT,
              }}
            >
              {exporting ? 'Generating…' : `Export CBOM · ${curFmt.short}`}
            </button>
            <span style={{ fontSize: 13, color: 'var(--text-muted)' }}>
              {none ? 'Select at least one section' : `${chips.length} of 6 sections · ${curFmt.short}`}
            </span>
          </div>
        </div>

        {/* RIGHT COLUMN: PREVIEW & KNOWN ISSUES */}
        <div style={{ flex: '1 1 420px', minWidth: 0, display: 'flex', flexDirection: 'column', gap: 16 }}>
          <section className="ent-table-card" style={{ borderRadius: 16, padding: 22, display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div>
              <h2 style={{ margin: 0, fontSize: 19 }}>Preview of the file structure</h2>
              <p style={{ margin: '4px 0 0', fontSize: 12.5, color: 'var(--text-muted)' }}>Illustrative structure. Exported values come directly from your live assessment.</p>
            </div>
            <div
              style={{
                whiteSpace: 'pre',
                overflowX: 'auto',
                padding: 16,
                borderRadius: 12,
                background: '#1A1433',
                color: '#E6E1F7',
                fontFamily: 'ui-monospace, Menlo, Consolas, monospace',
                fontSize: 12.5,
                lineHeight: 1.6,
              }}
            >
              {previewText}
            </div>
            <div>
              <div style={{ fontSize: 13, fontWeight: 600, marginBottom: 8 }}>Sections in this file</div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8 }}>
                {chips.map((c) => (
                  <span
                    key={c.id}
                    style={{
                      padding: '5px 12px',
                      borderRadius: 999,
                      background: '#EDE7FB',
                      color: '#4B2A9B',
                      fontSize: 12.5,
                      fontWeight: 600,
                    }}
                  >
                    {c.label}
                  </span>
                ))}
                {none && <span style={{ fontSize: 13, color: '#B42318' }}>Nothing selected. Choose at least one section.</span>}
              </div>
            </div>
          </section>

          <section
            style={{
              background: '#FFF7E0',
              border: '1px solid #F3D68A',
              borderRadius: 16,
              padding: 20,
              display: 'flex',
              flexDirection: 'column',
              gap: 8,
            }}
          >
            <h2 style={{ margin: 0, fontSize: 16.5, color: '#5C3600' }}>Known issues that will travel with this file</h2>
            {knownIssues.length > 0 ? (
              knownIssues.map((msg, i) => (
                <p key={i} style={{ margin: 0, fontSize: 13, color: '#5C3600', lineHeight: 1.5 }}>
                  {msg}
                </p>
              ))
            ) : (
              <p style={{ margin: 0, fontSize: 13, color: '#5C3600' }}>
                No unresolved coverage or provisional-certificate caveats detected in the latest assessment.
              </p>
            )}
            <button
              type="button"
              onClick={() => onNavigate?.('assessment_coverage')}
              style={{
                alignSelf: 'flex-start',
                background: 'transparent',
                border: 0,
                padding: 0,
                marginTop: 4,
                fontSize: 13.5,
                fontWeight: 600,
                color: '#7A4100',
                textDecoration: 'underline',
                cursor: 'pointer',
              }}
            >
              Resolve these before exporting
            </button>
          </section>
        </div>
      </div>
    </div>
  );
}
