import React, { useMemo, useState } from 'react';
import { apiFetch, getAdminToken, setAdminToken } from '../api.js';

function cleanVersion(raw) {
  return String(raw || '—')
    .replace(/\u001b\[[0-9;]*m/g, '')
    .replace(/\s+/g, ' ')
    .trim();
}

export default function AdministrationPage({
  username = 'admin',
  workers = [],
  savedScopes = [],
  assets = [],
  scans = [],
  risks = [],
  adminTokenInput,
  setAdminTokenInput,
  setMessage,
  onRefresh,
  handleLogout,
  navigate,
}) {
  const [verifying, setVerifying] = useState(false);
  const [tokenSaved, setTokenSaved] = useState(Boolean(getAdminToken()));

  const onlineWorkers = useMemo(
    () =>
      (workers || []).filter((w) =>
        typeof w.connected === 'boolean'
          ? w.connected
          : String(w.status || '').toLowerCase() === 'online'
      ),
    [workers]
  );

  const handleVerifyToken = async (e) => {
    e.preventDefault();
    const token = String(adminTokenInput || '').trim();
    if (!token) {
      setMessage?.({ type: 'error', text: 'Please enter an Admin Bearer token first.' });
      return;
    }
    setVerifying(true);
    setAdminToken(token);
    try {
      await apiFetch('/api/auth/verify', { method: 'POST', body: '{}' });
      setTokenSaved(true);
      setMessage?.({ type: 'ok', text: 'Admin Bearer token verified and saved.' });
    } catch (err) {
      setTokenSaved(Boolean(getAdminToken()));
      setMessage?.({ type: 'error', text: err.message });
    } finally {
      setVerifying(false);
    }
  };

  const handleClearToken = () => {
    setAdminToken('');
    setAdminTokenInput('');
    setTokenSaved(false);
    setMessage?.({ type: 'ok', text: 'Admin Bearer token cleared from browser session.' });
  };

  return (
    <div className="eng-shell">
      {/* Executive Hero Banner */}
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              SYSTEM · PLATFORM ADMINISTRATION &amp; ACCESS GOVERNANCE
            </span>
            <h2>Platform Administration</h2>
            <p>
              Manage administrator authentication, API Bearer tokens, distributed collector fleet health,
              and CycloneDX 1.7 cryptographic governance standards.
            </p>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill diw-hero-pill-live">Signed in: {username || 'admin'}</span>
              <span className="diw-hero-pill">{onlineWorkers.length}/{workers.length} Collectors Online</span>
              <span className="diw-hero-pill">CBOM 1.7 Validated</span>
            </div>
            <div className="ov-hero-btns">
              {onRefresh && (
                <button type="button" className="diw-hero-cta" onClick={onRefresh}>
                  ↻ Refresh System Status
                </button>
              )}
              {handleLogout && (
                <button type="button" className="ov-hero-btn-ghost" onClick={handleLogout}>
                  Sign Out
                </button>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <section className="ov-kpi-grid" aria-label="Administration metrics">
        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Active Operator</span>
            <span className="ov-kpi-tag">Session</span>
          </div>
          <strong className="ov-kpi-val ov-kpi-val-text">{username || 'admin'}</strong>
          <small className="ov-kpi-sub">Authenticated administrator</small>
        </div>

        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Collectors Online</span>
            <span className="ov-kpi-tag">Fleet</span>
          </div>
          <strong className="ov-kpi-val">{onlineWorkers.length}/{workers.length}</strong>
          <small className="ov-kpi-sub">Connected scanner workers</small>
        </div>

        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Saved Scopes</span>
            <span className="ov-kpi-tag">Define</span>
          </div>
          <strong className="ov-kpi-val">{savedScopes.length}</strong>
          <small className="ov-kpi-sub">{assets.length} observed asset(s)</small>
        </div>

        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Total Scans</span>
            <span className="ov-kpi-tag">History</span>
          </div>
          <strong className="ov-kpi-val">{scans.length}</strong>
          <small className="ov-kpi-sub">{risks.length} risk record(s) stored</small>
        </div>

        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">CBOM Standard</span>
            <span className="ov-kpi-tag">Schema</span>
          </div>
          <strong className="ov-kpi-val ov-kpi-val-text">CycloneDX 1.7</strong>
          <small className="ov-kpi-sub">Offline Draft-07 validated</small>
        </div>
      </section>

      {/* 2-Column Admin Grid */}
      <div className="ov-analytics-grid">
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">01</span>
            <div className="ov-panel-title-wrap">
              <h3>Admin API Bearer Token</h3>
              <p>Authorize privileged actions (risk treatments, overrides, installer downloads) via <code>ADMIN_TOKEN</code>.</p>
            </div>
            <span className={`cbom-assess-pill tone-${tokenSaved ? 'hybrid' : 'conventional'}`}>
              {tokenSaved ? 'Token Active' : 'Not Configured'}
            </span>
          </div>

          <form onSubmit={handleVerifyToken} className="cov-summary-stack">
            <label style={{ display: 'grid', gap: 6, fontSize: 13, fontWeight: 700, color: '#334155' }}>
              Admin Bearer Token
              <input
                type="password"
                placeholder="Paste ADMIN_TOKEN from backend/.env"
                value={adminTokenInput}
                onChange={(e) => setAdminTokenInput(e.target.value)}
                style={{ minHeight: 40, padding: '8px 12px', border: '1px solid #cbd5e1', borderRadius: 9, fontSize: 13 }}
              />
            </label>
            <div className="cbom-actions">
              <button type="submit" className="cbom-act-btn primary" disabled={verifying}>
                {verifying ? 'Verifying...' : 'Verify & Save Token'}
              </button>
              <button type="button" className="cbom-act-btn" onClick={handleClearToken}>
                Clear Token
              </button>
            </div>
          </form>
        </section>

        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">02</span>
            <div className="ov-panel-title-wrap">
              <h3>Platform Configuration &amp; Governance</h3>
              <p>Active cryptographic discovery standards and runtime policy baselines.</p>
            </div>
            <span className="eng-count-pill">v2.1.0</span>
          </div>

          <dl className="cbom-dl">
            <div><dt>CBOM Schema</dt><dd>CycloneDX 1.7 (vendored offline Draft-07 validator)</dd></div>
            <div><dt>Findings Ruleset</dt><dd><code>findings_rules.yaml v1.0.0</code></dd></div>
            <div><dt>PQC Baseline</dt><dd>NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)</dd></div>
            <div><dt>SaaS API Origin</dt><dd><code>{typeof window !== 'undefined' ? `${window.location.origin}/api` : '/api'}</code></dd></div>
          </dl>

          <div className="cbom-detail-actions">
            {navigate && (
              <>
                <button type="button" className="cbom-act-btn primary" onClick={() => navigate('setup')}>
                  Open Collection Setup →
                </button>
                <button type="button" className="cbom-act-btn" onClick={() => navigate('reporting')}>
                  Progress &amp; Reporting →
                </button>
              </>
            )}
          </div>
        </section>
      </div>

      {/* Panel 03: Registered Collector Fleet */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">03</span>
          <div className="ov-panel-title-wrap">
            <h3>Registered Collector Fleet</h3>
            <p>Live heartbeat status and scanner versions for all registered remote workers.</p>
          </div>
          <span className="eng-count-pill">{workers.length} worker(s)</span>
        </div>

        {workers.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No scanner workers registered yet</strong>
            <p>Download and run the pre-configured worker setup script from Collection Setup to connect a collector.</p>
            {navigate && (
              <button type="button" className="button primary" onClick={() => navigate('setup')}>
                Go to Collection Setup
              </button>
            )}
          </div>
        ) : (
          <div className="table cbom-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Worker ID</th>
                  <th>Hostname</th>
                  <th>Status</th>
                  <th>Scanner Version</th>
                  <th>Docker</th>
                  <th>Last Heartbeat</th>
                </tr>
              </thead>
              <tbody>
                {workers.map((w) => {
                  const isOnline =
                    typeof w.connected === 'boolean'
                      ? w.connected
                      : String(w.status || '').toLowerCase() === 'online';
                  return (
                    <tr key={w.id}>
                      <td><code className="hist-id-chip">{w.id}</code></td>
                      <td className="ov-cell-muted">{w.hostname || '—'}</td>
                      <td>
                        <span className={`cbom-assess-pill tone-${isOnline ? 'hybrid' : 'notls'}`}>
                          {isOnline ? 'Online' : 'Offline'}
                        </span>
                      </td>
                      <td className="ov-cell-muted">{cleanVersion(w.scanner_version)}</td>
                      <td>
                        <span className={`cbom-assess-pill tone-${w.docker_available ? 'hybrid' : 'unassessed'}`}>
                          {w.docker_available ? 'Available' : 'N/A'}
                        </span>
                      </td>
                      <td className="ov-cell-muted">
                        {w.seconds_ago != null ? `${w.seconds_ago}s ago` : (w.last_seen || '—')}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
