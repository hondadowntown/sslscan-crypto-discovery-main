import React, { useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import EnterpriseDataTable, { SemanticBadge } from '../components/EnterpriseDataTable.jsx';

const SEVEN_DISCOVERY_ENGINES = [
  {
    step: '01',
    id: 'infrastructure',
    icon: '🖧',
    title: '01 — Infrastructure Discovery Engine',
    subtitle: 'Physical, virtual, network, cloud and service identification',
    keys: ['infrastructure', 'service_banners', 'subnet', 'host'],
    requiresAuth: false,
  },
  {
    step: '02',
    id: 'network_cryptography',
    icon: '🛡',
    title: '02 — Network Cryptographic Discovery Engine',
    subtitle: 'TLS, SSH, certificates, databases, VPN and enterprise protocols',
    keys: ['tls_handshake', 'x509_certificates', 'ssh', 'network_cryptography'],
    requiresAuth: false,
  },
  {
    step: '03',
    id: 'post_quantum',
    icon: '⚛',
    title: '03 — Post-Quantum Discovery Engine',
    subtitle: 'PQC algorithms, hybrid capabilities and negotiation evidence',
    keys: ['pqc_groups', 'pqc', 'post_quantum'],
    requiresAuth: false,
  },
  {
    step: '04',
    id: 'authenticated',
    icon: '🗄',
    title: '04 — Authenticated Discovery Engine',
    subtitle: 'Host, database, network, storage and backup configurations',
    keys: ['authenticated', 'host_config', 'db_at_rest'],
    requiresAuth: true,
  },
  {
    step: '05',
    id: 'cloud',
    icon: '☁',
    title: '05 — Cloud Cryptographic Discovery Engine',
    subtitle: 'Cloud resources, managed services and encryption configurations',
    keys: ['cloud', 'cloud_api'],
    requiresAuth: true,
  },
  {
    step: '06',
    id: 'software',
    icon: '</>',
    title: '06 — Software Cryptographic Discovery Engine',
    subtitle: 'Source code, libraries, binaries, packages and containers',
    keys: ['software', 'cbom_lens', 'cbom-lens', 'artifacts'],
    requiresAuth: true,
  },
  {
    step: '07',
    id: 'key_management',
    icon: '🔑',
    title: '07 — Key Management Discovery Engine',
    subtitle: 'PKI, certificate authorities, KMS, HSM and key lifecycle metadata',
    keys: ['key_management', 'pki', 'kms', 'hsm'],
    requiresAuth: true,
  },
];

function resolveEngineStepStatus(engine, job) {
  if (!job) return { label: 'Ready', tone: 'neutral' };

  // Prefer authoritative 01 -> 07 pipeline telemetry reported by the Scanner Worker
  const stages = job.engine_pipeline?.stages;
  if (Array.isArray(stages)) {
    const found = stages.find((s) => s.engine_id === engine.id || s.step === engine.step);
    if (found) {
      const fst = String(found.status || '').toLowerCase();
      const limCount = Array.isArray(found.result?.limitations) ? found.result.limitations.length : 0;
      if (fst === 'completed') {
        if (limCount > 0) return { label: `Completed (${limCount} limitation${limCount > 1 ? 's' : ''})`, tone: 'warning' };
        return { label: 'Completed ✓', tone: 'valid' };
      }
      if (fst === 'failed') return { label: 'Failed', tone: 'critical' };
      if (fst === 'skipped_not_authorized') return { label: 'Requires Separate Authorization', tone: 'neutral' };
      if (fst === 'not_requested') return { label: engine.requiresAuth ? 'Requires Separate Authorization' : 'Skipped', tone: 'neutral' };
    }
  }

  const req = (job.requested_engines || []).map((e) => String(e).toLowerCase());
  const auth = (job.authorized_engines || []).map((e) => String(e).toLowerCase());
  const isRequested = !engine.requiresAuth || (engine.keys.some((k) => req.includes(k)) && (auth.length === 0 || auth.includes(engine.id)));
  if (!isRequested) return { label: 'Requires Separate Authorization', tone: 'neutral' };
  const st = String(job.status || '').toLowerCase();
  if (st.includes('completed')) return { label: 'Completed ✓', tone: 'valid' };
  if (st.includes('failed') || st.includes('cancelled')) return { label: 'Stopped', tone: 'critical' };
  if (st.includes('running') || st.includes('progress')) {
    const pct = Number(job.execution_progress_pct || 0);
    const stepNum = Number(engine.step);
    if (pct >= stepNum * 14) return { label: 'Completed ✓', tone: 'valid' };
    if (pct >= (stepNum - 1) * 14) return { label: 'Running ●', tone: 'info' };
    return { label: 'Queued', tone: 'warning' };
  }
  return { label: 'Queued', tone: 'info' };
}

// ============================================================================
// SECTION 16: Scan Jobs Execution Pipeline, Applicable Stages & Acknowledged Control
// ============================================================================
export function ScanJobsEnterpriseView({
  savedScopes = [],
  startingScopes = false,
  onStartScopes,
  onDeleteScope,
  onInspectScan,
  onNavigate,
  refreshTrigger,
}) {
  const [jobs, setJobs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedJobId, setSelectedJobId] = useState('');
  const [controlBusyId, setControlBusyId] = useState('');
  const [selectedScopeIds, setSelectedScopeIds] = useState([]);
  const [errMsg, setErrMsg] = useState('');

  const loadJobs = async () => {
    try {
      const list = await apiFetch('/api/enterprise/scan-jobs');
      setJobs(list);
      if (!selectedJobId && list[0]) setSelectedJobId(list[0].id);
    } catch (err) {
      setErrMsg(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadJobs();
  }, [refreshTrigger]);

  const handleControl = async (jobId, action) => {
    setErrMsg('');
    setControlBusyId(`${jobId}:${action}`);
    try {
      await apiFetch(`/api/scans/${encodeURIComponent(jobId)}/control`, {
        method: 'POST',
        body: JSON.stringify({ action }),
      });
      await loadJobs();
    } catch (err) {
      setErrMsg(err.message);
    } finally {
      setControlBusyId('');
    }
  };

  const activeJob = useMemo(
    () => jobs.find((j) => j.id === selectedJobId) || jobs[0] || null,
    [jobs, selectedJobId]
  );

  const jobColumns = [
    { key: 'id', label: 'Job ID', render: (r) => <code>{r.id}</code> },
    { key: 'application', label: 'App / Environment', render: (r) => <div><strong>{r.application}</strong><div style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>{r.environment} • {r.deployment_model}</div></div> },
    { key: 'host', label: 'Scope Target', render: (r) => <code>{r.port > 0 ? `${r.host}:${r.port}` : r.host}</code> },
    { key: 'active_scanner', label: 'Scanner', render: (r) => r.active_scanner || `Assigned: ${r.assigned_scanner}` },
    { key: 'requested_engines', label: 'Requested Engines', render: (r) => (r.requested_engines || []).join(', ') },
    {
      key: 'started_at',
      label: 'Start / Elapsed',
      render: (r) => (
        <div style={{ fontSize: 12 }}>
          <div>{r.started_at ? new Date(r.started_at).toLocaleTimeString() : 'Queued'}</div>
          <div style={{ color: 'var(--text-muted)' }}>{r.elapsed_seconds != null ? `${r.elapsed_seconds}s elapsed` : '—'}</div>
        </div>
      ),
    },
    { key: 'current_stage', label: 'Current Stage', render: (r) => <SemanticBadge status="info">{r.current_stage}</SemanticBadge> },
    {
      key: 'execution_progress_pct',
      label: 'Execution / Ingestion',
      render: (r) => (
        <div style={{ minWidth: 135, fontSize: 11.5 }}>
          <div>Exec: <strong>{r.execution_progress_pct}%</strong> | Ingest: <strong>{r.ingestion_progress_pct}%</strong></div>
          <div style={{ color: 'var(--text-muted)' }}>
            Assets {r.counters?.assets_done ?? 0}/{r.counters?.assets_total ?? 0} • Coll {r.counters?.collectors_done ?? 0}/{r.counters?.collectors_total ?? 0}
          </div>
        </div>
      ),
    },
    {
      key: 'status',
      label: 'State & Ack',
      render: (r) => (
        <div>
          <SemanticBadge status={r.status.includes('Completed') ? 'valid' : r.status.includes('Requested') || r.status === 'Paused' ? 'warning' : r.status === 'Failed' || r.status === 'Cancelled' ? 'critical' : 'info'}>
            {r.status}
          </SemanticBadge>
          {r.control_action !== 'none' && (
            <div style={{ fontSize: 11, marginTop: 3, color: 'var(--text-muted)' }}>
              {r.control_acknowledged ? '✓ Acknowledged' : '⏳ Awaiting Worker Ack'}
            </div>
          )}
        </div>
      ),
    },
    {
      key: 'actions',
      label: 'Controls & Results',
      sortable: false,
      render: (r) => {
        const terminal = ['Completed', 'Completed with Warnings', 'Failed', 'Cancelled'].includes(r.status);
        const canPause = !terminal && !['Paused', 'Pause Requested', 'Cancel Requested'].includes(r.status);
        const canResume = ['Paused', 'Pause Requested'].includes(r.status);
        const canCancel = !terminal && r.status !== 'Cancel Requested';
        return (
          <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap' }} onClick={(e) => e.stopPropagation()}>
            {canPause && (
              <button type="button" className="ent-btn-secondary" disabled={Boolean(controlBusyId)} onClick={() => handleControl(r.id, 'pause')}>
                Pause
              </button>
            )}
            {canResume && (
              <button type="button" className="ent-btn-secondary" disabled={Boolean(controlBusyId)} onClick={() => handleControl(r.id, 'resume')}>
                Resume
              </button>
            )}
            {canCancel && (
              <button type="button" className="ent-btn-secondary" disabled={Boolean(controlBusyId)} onClick={() => handleControl(r.id, 'cancel')}>
                Cancel
              </button>
            )}
            <button type="button" className="ent-btn-primary" onClick={() => onInspectScan(r.id)}>
              20-Tab Results
            </button>
          </div>
        );
      },
    },
  ];

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Scan Jobs Execution & Ingestion Pipeline</h1>
          <p>
            Displays real worker & SaaS telemetry (never simulated timers), renders <strong>applicable stages only</strong> per job’s requested engines, separates collector execution from SaaS ingestion progress, and enforces acknowledged Pause / Resume / Cancel state transitions.
          </p>
        </div>
        <button type="button" className="ent-btn-primary" onClick={() => onNavigate('create_assessment')}>
          + Create Assessment (9-Step Wizard)
        </button>
      </div>

      {errMsg && <div className="ent-state-box ent-state-error" style={{ marginBottom: 14 }}>{errMsg}</div>}

      {/* Saved Scopes Quick Dispatcher */}
      {savedScopes.length > 0 && (
        <div className="ent-table-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10, marginBottom: 10 }}>
            <div>
              <h3 style={{ margin: 0 }}>Saved Assessment Scopes ({savedScopes.length})</h3>
              <span style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>Select one or more authorized scopes to dispatch new jobs to the independent Scanner Fleet.</span>
            </div>
            <button
              type="button"
              className="ent-btn-primary"
              disabled={selectedScopeIds.length === 0 || startingScopes}
              onClick={async () => {
                await onStartScopes(selectedScopeIds);
                setSelectedScopeIds([]);
                await loadJobs();
              }}
            >
              {startingScopes ? 'Dispatching…' : `Launch Selected Scopes (${selectedScopeIds.length})`}
            </button>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {savedScopes.slice(0, 12).map((sc) => {
              const checked = selectedScopeIds.includes(sc.id);
              return (
                <div key={sc.id} style={{ display: 'inline-flex', alignItems: 'center', gap: 8, padding: '6px 10px', border: '1px solid var(--border-strong)', borderRadius: 8, fontSize: 12.5 }}>
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() =>
                      setSelectedScopeIds((prev) => (prev.includes(sc.id) ? prev.filter((x) => x !== sc.id) : [...prev, sc.id]))
                    }
                  />
                  <span><strong>{sc.application_name}</strong> ({sc.environment}) • {sc.target_count} target(s)</span>
                  <button type="button" className="ent-btn-ghost" onClick={() => onDeleteScope(sc.id)} title="Delete Scope">✕</button>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* Selected Job Applicable-Only Stage Pipeline Inspector */}
      {activeJob && (
        <div className="ent-table-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', flexWrap: 'wrap', gap: 12, marginBottom: 12 }}>
            <div>
              <h3 style={{ margin: 0 }}>
                Applicable Stage Pipeline — Job <code>{activeJob.id}</code> ({activeJob.application} / {activeJob.environment})
              </h3>
              <div style={{ fontSize: 12.5, color: 'var(--text-muted)', marginTop: 3 }}>
                Deployment: <strong>{activeJob.deployment_model}</strong> • Scanner: <strong>{activeJob.active_scanner || activeJob.assigned_scanner}</strong> • Engines: <code>{(activeJob.requested_engines || []).join(', ')}</code> • Showing <strong>{activeJob.applicable_stages.length} applicable stages</strong> (non-applicable stages hidden)
              </div>
            </div>
            <div style={{ display: 'flex', gap: 12, fontSize: 12.5 }}>
              <span>Scopes: <strong>{activeJob.counters.scopes_done}/{activeJob.counters.scopes_total}</strong></span>
              {activeJob.counters.subnets_total > 0 && (
                <span>Subnets: <strong>{activeJob.counters.subnets_done}/{activeJob.counters.subnets_total}</strong></span>
              )}
              <span>Assets: <strong>{activeJob.counters.assets_done}/{activeJob.counters.assets_total}</strong></span>
              <span>Collectors: <strong>{activeJob.counters.collectors_done}/{activeJob.counters.collectors_total}</strong></span>
            </div>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 14, marginBottom: 14 }}>
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
                <strong>Collector Execution Progress (Worker Boundary)</strong>
                <span>{activeJob.execution_progress_pct}%</span>
              </div>
              <div className="ent-bar-track"><div className="ent-bar-fill" style={{ width: `${activeJob.execution_progress_pct}%` }} /></div>
            </div>
            <div>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, marginBottom: 4 }}>
                <strong>SaaS Evidence Ingestion & Quantum Assessment Progress</strong>
                <span>{activeJob.ingestion_progress_pct}%</span>
              </div>
              <div className="ent-bar-track"><div className="ent-bar-fill" style={{ width: `${activeJob.ingestion_progress_pct}%`, background: '#059669' }} /></div>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 16 }}>
            {activeJob.applicable_stages.map((st, idx) => (
              <span
                key={st.id}
                className={`sem-badge ${st.status === 'completed' ? 'sem-green' : st.status === 'in_progress' ? 'sem-blue' : 'sem-gray'}`}
                title={`Phase: ${st.phase} • Status: ${st.status}`}
              >
                {idx + 1}. {st.label} {st.status === 'completed' ? '✓' : st.status === 'in_progress' ? '●' : ''}
              </span>
            ))}
          </div>

          {/* 01 -> 07 Enterprise Cryptographic Discovery Scanner Step-by-Step Architecture */}
          <div style={{ border: '1px solid var(--border-subtle)', borderRadius: 10, overflow: 'hidden' }}>
            <div
              style={{
                background: 'linear-gradient(135deg, #0b2545 0%, #133c6e 100%)',
                color: '#ffffff',
                padding: '14px 18px',
                textAlign: 'center',
              }}
            >
              <div style={{ fontWeight: 800, fontSize: 15, letterSpacing: '0.06em' }}>ZENO QUANTUM CLARITY</div>
              <div style={{ fontSize: 12, opacity: 0.85, marginTop: 2 }}>
                Enterprise Cryptographic Discovery Scanner — Step-by-Step 7-Engine Execution Pipeline
              </div>
            </div>
            <div>
              {SEVEN_DISCOVERY_ENGINES.map((eng, idx) => {
                const badge = resolveEngineStepStatus(eng, activeJob);
                return (
                  <div
                    key={eng.id}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 14,
                      padding: '12px 16px',
                      borderTop: idx > 0 ? '1px solid var(--border-subtle)' : undefined,
                      background: 'var(--bg-surface)',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
                      <div
                        style={{
                          width: 34,
                          height: 34,
                          borderRadius: 8,
                          background: 'var(--bg-subtle)',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'center',
                          fontSize: 15,
                          fontWeight: 700,
                          flexShrink: 0,
                        }}
                      >
                        {eng.icon}
                      </div>
                      <div>
                        <div style={{ fontWeight: 700, fontSize: 13.5 }}>{eng.title}</div>
                        <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 2 }}>{eng.subtitle}</div>
                      </div>
                    </div>
                    <SemanticBadge status={badge.tone}>{badge.label}</SemanticBadge>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      <EnterpriseDataTable
        tableId="enterprise-scan-jobs-ledger"
        title="Scan Jobs Ledger (Click Any Job Row to Inspect Applicable Stage Pipeline)"
        rows={jobs}
        columns={jobColumns}
        loading={loading}
        filters={[{ key: 'status', label: 'Job State' }, { key: 'application', label: 'Application' }, { key: 'environment', label: 'Environment' }]}
        onRowClick={(row) => setSelectedJobId(row.id)}
        exportFilename="zeno-scan-jobs.csv"
      />
    </div>
  );
}

// ============================================================================
// SECTION 23: Compatibility-Aware 10-Domain Scan Comparison (6 Delta States)
// ============================================================================
const TEN_COMPARISON_DOMAINS = [
  ['ALL', 'All 10 Domains'],
  ['assets', '1. Assets'],
  ['services', '2. Services'],
  ['algorithms', '3. Algorithms'],
  ['mechanisms', '4. Mechanisms'],
  ['key_lengths', '5. Key Lengths'],
  ['certificates', '6. Certificates'],
  ['pqc', '7. PQC'],
  ['exposure', '8. Exposure'],
  ['coverage', '9. Coverage'],
  ['warnings', '10. Warnings'],
];

function deltaBadgeStatus(state) {
  if (state === 'confirmed_removed') return 'valid';
  if (state === 'new' || state === 'changed') return 'warning';
  if (state === 'unchanged') return 'info';
  return 'unknown'; // not_rediscovered, not_comparable -> gray!
}

export function EnterpriseScanComparisonView({ scans = [] }) {
  const completed = scans.filter((s) => ['Completed', 'Completed with Warnings'].includes(s.status));
  const [leftId, setLeftId] = useState(completed[1]?.id || completed[0]?.id || '');
  const [rightId, setRightId] = useState(completed[0]?.id || '');
  const [activeDomain, setActiveDomain] = useState('ALL');
  const [payload, setPayload] = useState(null);
  const [err, setErr] = useState('');

  const runCompare = async () => {
    if (!leftId || !rightId) return;
    setErr('');
    try {
      const res = await apiFetch(`/api/scans/compare/${encodeURIComponent(leftId)}/${encodeURIComponent(rightId)}`);
      setPayload(res);
    } catch (e) {
      setErr(e.message);
    }
  };

  const comp = payload?.comparison || null;
  const rows = useMemo(() => {
    if (!comp) return [];
    if (activeDomain === 'ALL') return comp.all_deltas || [];
    return comp.domains?.[activeDomain] || [];
  }, [comp, activeDomain]);

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Compatibility-Aware Scan Comparison (10 Domains & 6 Delta States)</h1>
          <p>
            Evaluates scope, exclusions, scanner version, and collection profile compatibility up front. Strictly distinguishes <code>new</code>, <code>changed</code>, <code>unchanged</code>, <code>not_rediscovered</code>, <code>confirmed_removed</code>, and <code>not_comparable</code>. <strong>Missing observations never establish removal unless the exact endpoint completed a clean comparable probe.</strong>
          </p>
        </div>
      </div>

      <div className="ent-table-card">
        <div style={{ display: 'flex', gap: 10, alignItems: 'flex-end', flexWrap: 'wrap' }}>
          <div className="ent-field" style={{ minWidth: 290 }}>
            <label>Previous / Baseline Scan (Left)</label>
            <select value={leftId} onChange={(e) => setLeftId(e.target.value)}>
              <option value="">Select baseline scan…</option>
              {completed.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id} — {s.host}:{s.port} ({s.asset_metadata?.application_name || 'Target'} • {new Date(s.created_at).toLocaleString()})
                </option>
              ))}
            </select>
          </div>
          <div className="ent-field" style={{ minWidth: 290 }}>
            <label>Current / Target Scan (Right)</label>
            <select value={rightId} onChange={(e) => setRightId(e.target.value)}>
              <option value="">Select target scan…</option>
              {completed.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.id} — {s.host}:{s.port} ({s.asset_metadata?.application_name || 'Target'} • {new Date(s.created_at).toLocaleString()})
                </option>
              ))}
            </select>
          </div>
          <button type="button" className="ent-btn-primary" disabled={!leftId || !rightId} onClick={runCompare}>
            Run 10-Domain Comparison
          </button>
        </div>

        {err && <div className="ent-state-box ent-state-error" style={{ marginTop: 12 }}>{err}</div>}

        {comp && (
          <div style={{ marginTop: 16 }}>
            <div style={{ padding: '10px 14px', borderRadius: 8, background: 'var(--bg-elevated)', border: '1px solid var(--border-strong)', marginBottom: 14, fontSize: 13 }}>
              <strong>Compatibility Verdict:</strong>{' '}
              <SemanticBadge status={comp.compatibility.status === 'compatible' ? 'valid' : comp.compatibility.status === 'partially_comparable' ? 'warning' : 'unknown'}>
                {comp.compatibility.status}
              </SemanticBadge>{' '}
              • Scanner Versions: <code>{comp.compatibility.left_scanner_version}</code> → <code>{comp.compatibility.right_scanner_version}</code> • Overlapping Hosts: <strong>{comp.compatibility.overlapping_hosts_count}</strong>
              {(comp.compatibility.notes || []).length > 0 && (
                <ul style={{ margin: '6px 0 0 18px', padding: 0, fontSize: 12 }}>
                  {comp.compatibility.notes.map((n, idx) => <li key={idx}>{n}</li>)}
                </ul>
              )}
            </div>

            <div className="ent-kpi-grid">
              {[
                ['new', 'New'],
                ['changed', 'Changed'],
                ['unchanged', 'Unchanged'],
                ['not_rediscovered', 'Not Rediscovered (!= Removed)'],
                ['confirmed_removed', 'Confirmed Removed'],
                ['not_comparable', 'Not Comparable'],
              ].map(([k, lbl]) => (
                <div key={k} className="ent-kpi-card">
                  <div className="ent-kpi-label">{lbl}</div>
                  <div className="ent-kpi-val">{comp.state_summary?.[k] ?? 0}</div>
                </div>
              ))}
            </div>

            <div className="ent-pill-tabs">
              {TEN_COMPARISON_DOMAINS.map(([k, lbl]) => {
                const cnt = k === 'ALL' ? (comp.all_deltas || []).length : (comp.domains?.[k] || []).length;
                return (
                  <button
                    key={k}
                    type="button"
                    className={`ent-pill-tab ${activeDomain === k ? 'ent-pill-tab-active' : ''}`}
                    onClick={() => setActiveDomain(k)}
                  >
                    {lbl} ({cnt})
                  </button>
                );
              })}
            </div>

            <EnterpriseDataTable
              tableId="scan-comparison-10domains"
              rows={rows}
              columns={[
                { key: 'domain', label: 'Domain', render: (r) => <strong>{r.domain}</strong> },
                { key: 'item', label: 'Compared Asset / Service / Mechanism', render: (r) => <code>{r.item}</code> },
                { key: 'state', label: '6-State Delta Verdict', render: (r) => <SemanticBadge status={deltaBadgeStatus(r.state)}>{r.state}</SemanticBadge> },
                { key: 'detail', label: 'Evidence & Comparability Rationale' },
              ]}
              filters={[{ key: 'state', label: 'Delta State' }, { key: 'domain', label: 'Domain' }]}
              exportFilename="zeno-scan-comparison.csv"
            />
          </div>
        )}
      </div>
    </div>
  );
}
