import React, { useEffect, useMemo, useState } from 'react';
import ScopeSelect from '../components/ScopeSelect.jsx';
import {
  CONFIDENTIALITY_PERIOD_OPTIONS,
  CRITICALITY_OPTIONS,
  DATA_CLASSIFICATION_OPTIONS,
} from '../utils/uiHelpers.js';

function computeHndlUrgency(criticality, classification, period) {
  const critHigh = criticality === 'Critical' || criticality === 'High';
  const classHigh = classification === 'Highly Confidential' || classification === 'Confidential';
  const longPeriod =
    period === 'More than 20 years' ||
    period === '10–20 years' ||
    period === '10-20 years' ||
    period === '5–10 years' ||
    period === '5-10 years';

  if (criticality === 'Critical' && (classHigh || longPeriod)) {
    return {
      level: 'Critical HNDL Priority',
      tone: 'critical',
      note: 'Long-lived sensitive data on a critical system — prioritize PQC hybrid migration immediately.',
    };
  }
  if ((critHigh && classHigh) || (classHigh && longPeriod)) {
    return {
      level: 'High HNDL Priority',
      tone: 'high',
      note: 'Elevated Harvest Now, Decrypt Later exposure; schedule crypto inventory & PQC roadmap.',
    };
  }
  if (critHigh || classHigh || longPeriod) {
    return {
      level: 'Moderate HNDL Priority',
      tone: 'medium',
      note: 'Standard post-quantum transition planning recommended after cryptographic discovery.',
    };
  }
  return {
    level: 'Baseline Assessment',
    tone: 'neutral',
    note: 'Optional context not elevated — worker will still discover all exposed TLS/SSH cryptography.',
  };
}

export default function BusinessPrioritiesPage({
  savedScopes,
  activeScopeId,
  setActiveScopeId,
  onSavePriorities,
  navigate,
}) {
  const [authorized, setAuthorized] = useState(false);
  const [saving, setSaving] = useState(false);
  const [criticality, setCriticality] = useState('Unknown');
  const [dataClassification, setDataClassification] = useState('Unknown');
  const [confidentialityPeriod, setConfidentialityPeriod] = useState('Unknown');

  const selectedScope =
    savedScopes.find((s) => s.id === activeScopeId) ||
    savedScopes[0] ||
    null;

  useEffect(() => {
    const first = selectedScope?.items?.[0] || {};
    setCriticality(first.application_criticality || 'Unknown');
    setDataClassification(first.data_classification || 'Unknown');
    setConfidentialityPeriod(first.confidentiality_period || 'Unknown');
    setAuthorized(false);
  }, [selectedScope?.id]);

  const hndl = useMemo(
    () => computeHndlUrgency(criticality, dataClassification, confidentialityPeriod),
    [criticality, dataClassification, confidentialityPeriod]
  );

  if (!selectedScope) {
    return (
      <div className="eng-shell">
        <section className="eng-hero">
          <div className="eng-hero-grid" aria-hidden="true" />
          <div className="eng-hero-top">
            <div className="eng-hero-copy">
              <span className="eng-kicker">
                <span className="eng-kicker-dot" />
                STAGE 02 · BUSINESS PRIORITIES &amp; RISK CONTEXT
              </span>
              <h2>Business Priorities &amp; Risk Context</h2>
              <p>No saved engagement scope found yet. Create and save an engagement scope first.</p>
            </div>
          </div>
        </section>
        <section className="eng-panel" style={{ textAlign: 'center', padding: '42px 24px' }}>
          <h3 style={{ marginTop: 0 }}>Start by Defining Your Scope</h3>
          <p className="muted" style={{ maxWidth: 460, margin: '0 auto 18px' }}>
            Once you save an application and its authorized infrastructure targets, you can configure
            quantum risk context and authorize scanning here.
          </p>
          <button
            type="button"
            className="eng-submit-btn"
            style={{ width: 'auto', padding: '0 24px' }}
            onClick={() => navigate('new', 'define-scope')}
          >
            Go to Engagement &amp; Scope &rarr;
          </button>
        </section>
      </div>
    );
  }

  const items = selectedScope.items || [];
  const uniqueScopes = new Set(items.map((it) => `${it.hosting_type || ''}|${it.location || ''}`)).size || 1;
  const subnetCount = items.filter((it) => String(it.ip_address || it.hostname || '').includes('/')).length;
  const individualCount = items.length - subnetCount;

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!authorized) return;
    setSaving(true);
    try {
      await onSavePriorities(selectedScope.id, {
        application_criticality: criticality,
        data_classification: dataClassification,
        confidentiality_period: confidentialityPeriod,
        authorized,
      });
    } finally {
      setSaving(false);
    }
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
              STAGE 02 · BUSINESS PRIORITIES &amp; RISK CONTEXT
            </span>
            <h2>Business Priorities &amp; Authorization</h2>
            <p>
              Attach business criticality, data sensitivity, and confidentiality horizon to your
              saved scope, then confirm formal scan authorization.
            </p>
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
            <div className="eng-step-item active">
              <span className="eng-step-num">02</span>
              <div>
                <strong>Business Priorities</strong>
                <small>Risk &amp; sign-off</small>
              </div>
            </div>
            <span className="eng-step-arrow" aria-hidden="true">&rarr;</span>
            <div className="eng-step-item">
              <span className="eng-step-num">03</span>
              <div>
                <strong>Run Discovery</strong>
                <small>Execute &amp; CBOM</small>
              </div>
            </div>
          </div>
        </div>
      </section>

      <form onSubmit={handleSubmit} className="eng-layout">
        {/* Left Main Configuration Column */}
        <div className="eng-main">
          {/* Card 01: Saved Scope Selector */}
          <section className="eng-panel">
            <div className="eng-panel-head">
              <div className="eng-panel-title">
                <span className="eng-badge-num">01</span>
                <div>
                  <h3>Select Saved Engagement Scope</h3>
                  <p>Search by application name, environment, deployment model, or scope ID.</p>
                </div>
              </div>
              <span className="eng-count-pill">{selectedScope.status}</span>
            </div>

            <ScopeSelect
              label="Active Engagement Scope *"
              scopes={savedScopes}
              selectedScope={selectedScope}
              onSelect={(s) => setActiveScopeId(s.id)}
            />

            <div className="bp-meta-strip">
              <div className="bp-meta-item">
                <span>Scope ID</span>
                <code>{selectedScope.id}</code>
              </div>
              <div className="bp-meta-item">
                <span>Environment</span>
                <strong>{selectedScope.environment}</strong>
              </div>
              <div className="bp-meta-item">
                <span>Deployment</span>
                <strong>{selectedScope.deployment_model}</strong>
              </div>
              <div className="bp-meta-item">
                <span>Targets</span>
                <strong>{items.length}</strong>
              </div>
            </div>
          </section>

          {/* Card 02: 03 — Quantum Risk Context (Optional) */}
          <section className="eng-panel">
            <div className="eng-panel-head">
              <div className="eng-panel-title">
                <span className="eng-badge-num">03</span>
                <div>
                  <h3>Quantum Risk Context (Optional)</h3>
                  <p>Used by the scanner &amp; risk engine to prioritize Harvest Now, Decrypt Later (HNDL) exposure.</p>
                </div>
              </div>
              <span className={`bp-hndl-pill bp-tone-${hndl.tone}`}>{hndl.level}</span>
            </div>

            <div className="eng-field" style={{ marginBottom: 16 }}>
              <span className="eng-label">Application Criticality</span>
              <div className="bp-pill-row">
                {CRITICALITY_OPTIONS.map((opt) => {
                  const active = criticality === opt;
                  return (
                    <button
                      key={opt}
                      type="button"
                      className={`bp-choice-pill ${active ? 'active' : ''}`}
                      onClick={() => setCriticality(opt)}
                      aria-pressed={active}
                    >
                      <span className={`bp-dot bp-dot-${opt.toLowerCase().replace(/\s+/g, '-')}`} />
                      {opt}
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="eng-grid-2">
              <label className="eng-field">
                <span className="eng-label">Data Classification</span>
                <select
                  value={dataClassification}
                  onChange={(e) => setDataClassification(e.target.value)}
                >
                  {DATA_CLASSIFICATION_OPTIONS.map((opt) => (
                    <option key={opt} value={opt}>{opt}</option>
                  ))}
                </select>
              </label>

              <label className="eng-field">
                <span className="eng-label">Required Data Confidentiality Period</span>
                <select
                  value={confidentialityPeriod}
                  onChange={(e) => setConfidentialityPeriod(e.target.value)}
                >
                  {CONFIDENTIALITY_PERIOD_OPTIONS.map((opt) => (
                    <option key={opt} value={opt}>{opt}</option>
                  ))}
                </select>
              </label>
            </div>

            <div className={`bp-hndl-banner bp-tone-${hndl.tone}`}>
              <strong>{hndl.level}:</strong> {hndl.note}
            </div>
          </section>

          {/* Card 03: 04 — Assessment Scope Summary & Authorization */}
          <section className="eng-panel">
            <div className="eng-panel-head">
              <div className="eng-panel-title">
                <span className="eng-badge-num">04</span>
                <div>
                  <h3>Assessment Scope Summary &amp; Authorization</h3>
                  <p>Verify the exact footprint before approving this scope for cryptographic discovery.</p>
                </div>
              </div>
              <span className="eng-tag">Sign-off Required</span>
            </div>

            <div className="bp-summary-grid">
              <div className="bp-summary-card">
                <span>Infrastructure scopes</span>
                <strong>{uniqueScopes}</strong>
                <small>Hosting zones</small>
              </div>
              <div className="bp-summary-card">
                <span>Target subnets</span>
                <strong>{subnetCount}</strong>
                <small>Authorized CIDRs</small>
              </div>
              <div className="bp-summary-card">
                <span>Individual assets</span>
                <strong>{individualCount}</strong>
                <small>Explicit endpoints</small>
              </div>
            </div>

            <label className={`bp-auth-box ${authorized ? 'checked' : ''}`}>
              <input
                type="checkbox"
                checked={authorized}
                onChange={(e) => setAuthorized(e.target.checked)}
              />
              <div>
                <strong>I confirm that all specified assets and networks are authorized for scanning.</strong>
                <small>
                  This confirmation is recorded in the immutable audit log before any scan job is queued.
                </small>
              </div>
            </label>
          </section>
        </div>

        {/* Right Sticky Live Risk & Sign-off Rail */}
        <aside className="eng-rail">
          <div className="eng-rail-card">
            <div className="eng-rail-head">
              <span className="eng-rail-kicker">RISK &amp; AUTHORIZATION BRIEF</span>
              <h4>{selectedScope.application_name}</h4>
              <div className="eng-rail-chips">
                <span className="eng-chip eng-chip-env">{selectedScope.environment}</span>
                <span className="eng-chip eng-chip-model">{selectedScope.deployment_model}</span>
              </div>
            </div>

            <div className="eng-rail-section">
              <span className="eng-rail-subtitle">Quantum Risk Context</span>
              <div className="bp-kv-list">
                <div className="bp-kv-row">
                  <span>Criticality</span>
                  <strong>{criticality}</strong>
                </div>
                <div className="bp-kv-row">
                  <span>Classification</span>
                  <strong>{dataClassification}</strong>
                </div>
                <div className="bp-kv-row">
                  <span>Confidentiality</span>
                  <strong>{confidentialityPeriod}</strong>
                </div>
              </div>
            </div>

            <div className="eng-rail-metrics">
              <div className="eng-metric-box">
                <span>Scopes</span>
                <strong>{uniqueScopes}</strong>
              </div>
              <div className="eng-metric-box">
                <span>Subnets</span>
                <strong>{subnetCount}</strong>
              </div>
              <div className="eng-metric-box">
                <span>Assets</span>
                <strong>{individualCount}</strong>
              </div>
            </div>

            <div className="eng-rail-section">
              <span className="eng-rail-subtitle">Sign-Off Checklist</span>
              <ul className="eng-checklist">
                <li className="ok">
                  <span className="eng-check-dot">✓</span>
                  Saved scope selected
                </li>
                <li className={criticality !== 'Unknown' || dataClassification !== 'Unknown' ? 'ok' : ''}>
                  <span className="eng-check-dot">
                    {criticality !== 'Unknown' || dataClassification !== 'Unknown' ? '✓' : '○'}
                  </span>
                  Quantum risk context configured (optional)
                </li>
                <li className={authorized ? 'ok' : ''}>
                  <span className="eng-check-dot">{authorized ? '✓' : '○'}</span>
                  Scan authorization confirmed
                </li>
              </ul>
            </div>

            <button
              type="submit"
              className="eng-submit-btn"
              disabled={!authorized || saving}
              style={!authorized || saving ? { opacity: 0.55, cursor: 'not-allowed', transform: 'none' } : undefined}
            >
              <span>{saving ? 'Saving…' : 'Save'}</span>
              {!saving && <span aria-hidden="true">&rarr;</span>}
            </button>
          </div>
        </aside>
      </form>
    </div>
  );
}
