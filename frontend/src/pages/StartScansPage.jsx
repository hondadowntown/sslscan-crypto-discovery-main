import React, { useMemo, useState } from 'react';
import { sevBadge } from '../utils/uiHelpers.js';

export default function StartScansPage({
  savedScopes,
  startingScopes,
  onStartScopes,
  onDeleteScope,
  navigate,
}) {
  const [selectedIds, setSelectedIds] = useState([]);
  const [inspectedId, setInspectedId] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState('ALL');

  const filteredScopes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return (savedScopes || []).filter((s) => {
      if (statusFilter !== 'ALL' && String(s.status || '').toUpperCase() !== statusFilter) {
        return false;
      }
      if (!q) return true;
      return [s.application_name, s.id, s.environment, s.deployment_model, s.status]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q));
    });
  }, [savedScopes, searchQuery, statusFilter]);

  const inspectedScope =
    savedScopes.find((s) => s.id === inspectedId) ||
    filteredScopes[0] ||
    savedScopes[0] ||
    null;

  const isScanned = (s) => String(s?.status || '').toLowerCase() === 'started';
  const startableScopes = filteredScopes.filter((s) => !isScanned(s));

  const allSelected =
    startableScopes.length > 0 &&
    startableScopes.every((s) => selectedIds.includes(s.id));

  const toggleAll = () => {
    if (allSelected) {
      setSelectedIds((prev) => prev.filter((id) => !startableScopes.some((s) => s.id === id)));
    } else {
      const merged = new Set([...selectedIds, ...startableScopes.map((s) => s.id)]);
      setSelectedIds(Array.from(merged));
    }
  };

  const toggleOne = (id) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleStartSelected = async () => {
    if (!selectedIds.length) return;
    await onStartScopes(selectedIds);
    setSelectedIds([]);
  };

  const readyCount = savedScopes.filter((s) => s.status === 'Ready').length;
  const startedCount = savedScopes.filter((s) => s.status === 'Started').length;
  const totalTargets = savedScopes.reduce((acc, s) => acc + Number(s.target_count || (s.items || []).length || 0), 0);

  // Build detailed breakdown for the clicked / inspected scope
  const inspectedDetails = useMemo(() => {
    if (!inspectedScope) return null;
    const items = inspectedScope.items || [];
    const first = items[0] || {};
    const subnetItems = items.filter((it) => String(it.ip_address || it.hostname || '').includes('/'));
    const individualItems = items.filter((it) => !String(it.ip_address || it.hostname || '').includes('/'));

    const zoneMap = new Map();
    for (const it of items) {
      const hosting = it.hosting_type || 'On-premises';
      const location = it.location || 'Not specified';
      const key = `${hosting}::${location}`;
      if (!zoneMap.has(key)) {
        zoneMap.set(key, {
          hosting,
          location,
          discoveryMethod: it.discovery_method || '',
          subnets: [],
          assets: [],
        });
      }
      const z = zoneMap.get(key);
      const targetAddr = String(it.ip_address || it.hostname || it.host || '');
      if (targetAddr.includes('/')) {
        z.subnets.push(targetAddr);
      } else {
        z.assets.push(it);
      }
      if (!z.discoveryMethod && it.discovery_method) {
        z.discoveryMethod = it.discovery_method;
      }
    }

    const zones = Array.from(zoneMap.values()).map((z) => {
      let methodLabel = 'Individual Assets';
      if (z.discoveryMethod === 'both' || (z.subnets.length > 0 && z.assets.length > 0)) {
        methodLabel = 'Both (Subnets + Individual Assets)';
      } else if (z.discoveryMethod === 'subnet' || z.subnets.length > 0) {
        methodLabel = 'Subnet Discovery (CIDR)';
      } else if (z.discoveryMethod === 'cbom-lens') {
        methodLabel = 'CBOM-Lens';
      }
      return { ...z, methodLabel };
    });

    return {
      items,
      zones,
      subnetCount: subnetItems.length,
      individualCount: individualItems.length,
      criticality: first.application_criticality || 'Unknown',
      classification: first.data_classification || 'Unknown',
      confPeriod: first.confidentiality_period || 'Unknown',
    };
  }, [inspectedScope]);

  return (
    <div className="eng-shell">
      {/* Executive Hero Banner */}
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              02 DISCOVER · RUN SCAN / LAUNCH DISCOVERY
            </span>
            <h2>Launch Cryptographic Discovery</h2>

          </div>
          <div className="eng-step-ribbon" aria-label="Engagement workflow">
            <div className="eng-step-item done">
              <span className="eng-step-num">✓</span>
              <div>
                <strong>Engagement &amp; Scope</strong>
                <small>Scope saved</small>
              </div>
            </div>
            <span className="eng-step-arrow" aria-hidden="true">&rarr;</span>
            <div className="eng-step-item done">
              <span className="eng-step-num">✓</span>
              <div>
                <strong>Business Priorities</strong>
                <small>Authorized</small>
              </div>
            </div>
            <span className="eng-step-arrow" aria-hidden="true">&rarr;</span>
            <div className="eng-step-item active">
              <span className="eng-step-num">03</span>
              <div>
                <strong>Run Discovery</strong>
                <small>Dispatch jobs</small>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <div className="start-kpi-grid">
        <div className="diw-kpi-tile">
          <span>Saved Scopes</span>
          <strong>{savedScopes.length}</strong>
        </div>
        <div className="diw-kpi-tile">
          <span>Ready to Scan</span>
          <strong>{readyCount}</strong>
        </div>
        <div className="diw-kpi-tile">
          <span>Already Started</span>
          <strong>{startedCount}</strong>
        </div>
        <div className="diw-kpi-tile">
          <span>Total Configured Targets</span>
          <strong>{totalTargets}</strong>
        </div>
      </div>

      {/* Master-Detail Layout */}
      <div className="eng-layout">
        {/* Left: Saved Scopes List */}
        <section className="eng-panel">
          <div className="eng-panel-head">
            <div className="eng-panel-title">
              <span className="eng-badge-num">01</span>
              <div>
                <h3>Saved Engagement Scopes</h3>
                <p>Click a scope row to inspect everything added to it; check boxes to launch multiple scopes at once.</p>
              </div>
            </div>
            <div className="inline">
              <button type="button" className="secondary" onClick={() => navigate('new', 'define-scope')}>
                + New Scope
              </button>
              <button
                type="button"
                className="primary"
                disabled={selectedIds.length === 0 || startingScopes}
                onClick={handleStartSelected}
              >
                {startingScopes ? 'Starting…' : `Start Selected (${selectedIds.length})`}
              </button>
            </div>
          </div>

          <div className="diw-toolbar">
            <input
              type="search"
              className="diw-search"
              placeholder="Search scopes by application, environment, or ID..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
            />
            <div className="pill-group" role="group" aria-label="Filter scopes">
              {[
                { id: 'ALL', label: 'All' },
                { id: 'READY', label: 'Ready' },
                { id: 'SAVED', label: 'Saved' },
                { id: 'STARTED', label: 'Started' },
              ].map((f) => (
                <button
                  key={f.id}
                  type="button"
                  className={`pill-btn ${statusFilter === f.id ? 'active' : ''}`}
                  onClick={() => setStatusFilter(f.id)}
                >
                  {f.label}
                </button>
              ))}
            </div>
          </div>

          {filteredScopes.length === 0 ? (
            <div className="start-empty">
              <h4>No saved scopes match</h4>
              <p className="muted">Create a new engagement scope or clear your search filter.</p>
              <button type="button" className="primary" onClick={() => navigate('new', 'define-scope')}>
                + Create Engagement Scope
              </button>
            </div>
          ) : (
            <>
              <div className="start-select-all">
                <label>
                  <input
                    type="checkbox"
                    checked={allSelected}
                    disabled={startableScopes.length === 0}
                    onChange={toggleAll}
                  />
                  <span>Select all not-yet-scanned ({startableScopes.length})</span>
                </label>
                <span className="muted" style={{ fontSize: 12 }}>
                  Click any card to view full scope info &rarr;
                </span>
              </div>

              <div className="start-scope-list">
                {filteredScopes.map((s) => {
                  const isActive = inspectedScope?.id === s.id;
                  const isChecked = selectedIds.includes(s.id);
                  const previewTargets = (s.items || [])
                    .slice(0, 3)
                    .map((it) => {
                      const h = it.ip_address || it.hostname;
                      return Number(it.port) > 0 ? `${h}:${it.port}` : h;
                    })
                    .join(', ');
                  const extra = (s.items || []).length > 3 ? ` +${s.items.length - 3} more` : '';
                  const first = (s.items || [])[0] || {};

                  return (
                    <div
                      key={s.id}
                      className={`start-scope-card ${isActive ? 'active' : ''}`}
                      onClick={() => setInspectedId(s.id)}
                      role="button"
                      tabIndex={0}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setInspectedId(s.id);
                        }
                      }}
                    >
                      <div className="start-scope-top">
                        <div className="start-scope-left">
                          {!isScanned(s) ? (
                            <input
                              type="checkbox"
                              aria-label={`Select scope ${s.application_name}`}
                              checked={isChecked}
                              onClick={(e) => e.stopPropagation()}
                              onChange={() => toggleOne(s.id)}
                            />
                          ) : (
                            <span style={{ width: 16, display: 'inline-block', textAlign: 'center', color: '#059669', fontWeight: 700 }}>✓</span>
                          )}
                          <div>
                            <div className="start-scope-title">
                              <strong>{s.application_name}</strong>
                              <span className={sevBadge(s.status === 'Started' ? 'Completed' : s.status === 'Ready' ? 'Low' : 'Request Created')}>
                                {isScanned(s) ? 'Scanned' : s.status}
                              </span>
                            </div>
                            <div className="start-scope-meta">
                              <code>{s.id}</code>
                              <span>· {s.environment}</span>
                              <span>· {s.deployment_model}</span>
                              <span>· {s.target_count} target{s.target_count === 1 ? '' : 's'}</span>
                              {first.application_criticality && first.application_criticality !== 'Unknown' && (
                                <span>· {first.application_criticality}</span>
                              )}
                            </div>
                          </div>
                        </div>

                        <div className="inline" onClick={(e) => e.stopPropagation()}>
                          {isScanned(s) ? (
                            <button
                              type="button"
                              className="secondary"
                              style={{ minHeight: 34, padding: '5px 12px', fontSize: 12.5 }}
                              onClick={() => navigate('history', 'disc-history')}
                            >
                              View Results
                            </button>
                          ) : (
                            <button
                              type="button"
                              className="primary"
                              style={{ minHeight: 34, padding: '5px 12px', fontSize: 12.5 }}
                              disabled={startingScopes}
                              onClick={() => onStartScopes([s.id])}
                            >
                              Start Scan
                            </button>
                          )}
                          <button
                            type="button"
                            className="danger-btn"
                            style={{ minHeight: 34, padding: '5px 10px', fontSize: 12.5 }}
                            onClick={() => onDeleteScope(s.id)}
                          >
                            Delete
                          </button>
                        </div>
                      </div>

                      <div className="start-scope-targets">
                        <span>Targets:</span> <code>{previewTargets || 'None'}</code>{extra}
                      </div>
                    </div>
                  );
                })}
              </div>
            </>
          )}
        </section>

        {/* Right: Sticky Clicked Scope Detail Inspector */}
        <aside className="eng-rail">
          {!inspectedScope || !inspectedDetails ? (
            <div className="eng-rail-card">
              <span className="eng-rail-kicker">SCOPE INSPECTOR</span>
              <p className="muted" style={{ margin: 0 }}>
                Select a saved scope on the left to inspect its full details.
              </p>
            </div>
          ) : (
            <div className="eng-rail-card">
              <div className="eng-rail-head">
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                  <span className="eng-rail-kicker">SELECTED SCOPE DETAILS</span>
                  <span className={sevBadge(inspectedScope.status === 'Started' ? 'Completed' : inspectedScope.status === 'Ready' ? 'Low' : 'Request Created')}>
                    {isScanned(inspectedScope) ? 'Scanned' : inspectedScope.status}
                  </span>
                </div>
                <h4>{inspectedScope.application_name}</h4>
                <div className="eng-rail-chips">
                  <span className="eng-chip eng-chip-env">{inspectedScope.environment}</span>
                  <span className="eng-chip eng-chip-model">{inspectedScope.deployment_model}</span>
                  <code style={{ fontSize: 11.5, padding: '3px 7px', background: '#f1f5f9', borderRadius: 6 }}>
                    {inspectedScope.id}
                  </code>
                </div>
              </div>

              {/* Footprint Metrics */}
              <div className="eng-rail-metrics">
                <div className="eng-metric-box">
                  <span>Infra Scopes</span>
                  <strong>{inspectedDetails.zones.length}</strong>
                </div>
                <div className="eng-metric-box">
                  <span>Subnets</span>
                  <strong>{inspectedDetails.subnetCount}</strong>
                </div>
                <div className="eng-metric-box">
                  <span>Assets</span>
                  <strong>{inspectedDetails.individualCount}</strong>
                </div>
              </div>

              {/* 01 Application Information (as entered at scope creation) */}
              <div className="eng-rail-section">
                <span className="eng-rail-subtitle">01 — Application Information</span>
                <div className="bp-kv-list">
                  <div className="bp-kv-row">
                    <span>Application / System</span>
                    <strong>{inspectedScope.application_name}</strong>
                  </div>
                  <div className="bp-kv-row">
                    <span>Environment</span>
                    <strong>{inspectedScope.environment}</strong>
                  </div>
                  <div className="bp-kv-row">
                    <span>Deployment Model</span>
                    <strong>{inspectedScope.deployment_model}</strong>
                  </div>
                  <div className="bp-kv-row">
                    <span>Created</span>
                    <strong>{inspectedScope.created_at ? new Date(inspectedScope.created_at).toLocaleString() : '—'}</strong>
                  </div>
                  {inspectedScope.last_started_at && (
                    <div className="bp-kv-row">
                      <span>Last Started</span>
                      <strong>{new Date(inspectedScope.last_started_at).toLocaleString()}</strong>
                    </div>
                  )}
                </div>
              </div>

              {/* 02 Infrastructure & Scan Scopes (as entered at scope creation) */}
              <div className="eng-rail-section">
                <span className="eng-rail-subtitle">
                  02 — Infrastructure &amp; Scan Scope ({inspectedDetails.zones.length} Scope{inspectedDetails.zones.length === 1 ? '' : 's'})
                </span>
                <div className="start-inspector-zones">
                  {inspectedDetails.zones.map((z, idx) => (
                    <div className="start-inspector-zone" key={`${z.hosting}-${z.location}-${idx}`}>
                      <div className="start-inspector-zone-head">
                        <strong>Scope {String(idx + 1).padStart(2, '0')} · {z.hosting}</strong>
                        <span>{z.location}</span>
                      </div>
                      <div style={{ fontSize: 11.5, color: '#475569', marginBottom: 8 }}>
                        Discovery Method: <strong>{z.methodLabel}</strong>
                      </div>

                      {z.subnets.length > 0 && (
                        <div style={{ marginBottom: z.assets.length > 0 ? 8 : 0 }}>
                          <small style={{ display: 'block', fontSize: 11, fontWeight: 700, color: '#64748b', marginBottom: 4 }}>
                            Target Subnets ({z.subnets.length})
                          </small>
                          <div style={{ display: 'flex', flexWrap: 'wrap', gap: 5 }}>
                            {z.subnets.map((cidr) => (
                              <code key={cidr} style={{ fontSize: 11.5, padding: '2px 7px', background: '#e0f2fe', color: '#0369a1', borderRadius: 6 }}>
                                {cidr}
                              </code>
                            ))}
                          </div>
                        </div>
                      )}

                      {z.assets.length > 0 && (
                        <div>
                          <small style={{ display: 'block', fontSize: 11, fontWeight: 700, color: '#64748b', marginBottom: 4 }}>
                            Individual Assets ({z.assets.length})
                          </small>
                          <ul className="start-inspector-targets">
                            {z.assets.map((it, i) => {
                              const targetAddr = it.ip_address || it.hostname || it.host || '';
                              const portTxt = Number(it.port) > 0 ? `:${it.port}` : '';
                              return (
                                <li key={`${targetAddr}-${i}`}>
                                  <div className="start-target-line">
                                    <code>{targetAddr}{portTxt}</code>
                                    <span className="start-target-type">{it.asset_type || 'Auto-detect'}</span>
                                  </div>
                                  {it.asset_name && (
                                    <small>Name: {it.asset_name}</small>
                                  )}
                                </li>
                              );
                            })}
                          </ul>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* 03 Quantum Risk Context */}
              <div className="eng-rail-section">
                <span className="eng-rail-subtitle">03 — Quantum Risk Context</span>
                <div className="bp-kv-list">
                  <div className="bp-kv-row">
                    <span>Application Criticality</span>
                    <strong>{inspectedDetails.criticality}</strong>
                  </div>
                  <div className="bp-kv-row">
                    <span>Data Classification</span>
                    <strong>{inspectedDetails.classification}</strong>
                  </div>
                  <div className="bp-kv-row">
                    <span>Confidentiality Period</span>
                    <strong>{inspectedDetails.confPeriod}</strong>
                  </div>
                </div>
              </div>

              {isScanned(inspectedScope) ? (
                <>
                  <button
                    type="button"
                    className="eng-submit-btn"
                    onClick={() => navigate('history', 'disc-history')}
                  >
                    <span>Scope Already Scanned · View Results</span>
                    <span aria-hidden="true">&rarr;</span>
                  </button>
                  <p className="muted" style={{ fontSize: 11.5, marginTop: 8, marginBottom: 0 }}>
                    To scan again, Edit this scope in Engagement &amp; Scope or use Re-scan in Scan History.
                  </p>
                </>
              ) : (
                <button
                  type="button"
                  className="eng-submit-btn"
                  disabled={startingScopes}
                  onClick={() => onStartScopes([inspectedScope.id])}
                >
                  <span>{startingScopes ? 'Starting Scan…' : 'Start Scan for This Scope'}</span>
                  {!startingScopes && <span aria-hidden="true">&rarr;</span>}
                </button>
              )}
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
