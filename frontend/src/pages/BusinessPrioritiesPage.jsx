import React, { useEffect, useMemo, useState } from 'react';
import EngagementSteps from '../components/EngagementSteps.jsx';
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

  const steps = (
    <EngagementSteps active={1} navigate={navigate} allowForward />
  );

  if (!selectedScope) {
    return (
      <div className="esx">
        <div className="esx-bar">{steps}</div>
        <section className="esx-card esx-empty">
          <h3>No saved scope yet</h3>
          <p className="esx-muted">Save an application and its targets first, then set its risk context and authorize scanning here.</p>
          <button type="button" className="esx-btn-primary" onClick={() => navigate('new', 'define-scope')}>
            Go to Engagement &amp; Scope →
          </button>
        </section>
      </div>
    );
  }

  const items = selectedScope.items || [];
  const zoneCount = new Set(items.map((it) => `${it.hosting_type || ''}|${it.location || ''}`)).size || 1;
  const isSubnet = (it) => String(it.ip_address || it.hostname || '').includes('/');
  const subnetCount = items.filter(isSubnet).length;
  const hostCount = items.length - subnetCount;
  const contextSet = criticality !== 'Unknown' || dataClassification !== 'Unknown' || confidentialityPeriod !== 'Unknown';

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
    <form onSubmit={handleSubmit} className="esx">
      <div className="esx-bar">
        {steps}
        <div className="esx-bar-right">
          <span className="esx-summary">
            {selectedScope.application_name} · {zoneCount} zone{zoneCount === 1 ? '' : 's'} · {subnetCount} subnet{subnetCount === 1 ? '' : 's'} · {hostCount} host{hostCount === 1 ? '' : 's'}
          </span>
          <button type="submit" className="esx-btn-primary" disabled={!authorized || saving} title={authorized ? '' : 'Confirm scan authorization first'}>
            {saving ? 'Saving…' : 'Save & continue →'}
          </button>
        </div>
      </div>

      <div className="esx-grid esx-grid-bp">
        {/* Column 1: pick a saved scope */}
        <section className="esx-card">
          <header className="esx-head">
            <span className="esx-num">1</span>
            <h3>Saved scope</h3>
            <span className="esx-pill">{savedScopes.length}</span>
          </header>
          <div className="esx-body esx-scroll">
            <ul className="esx-saved esx-pick">
              {savedScopes.map((sc) => {
                const on = sc.id === selectedScope.id;
                return (
                  <li key={sc.id} className={on ? 'is-editing' : ''}>
                    <button type="button" className="esx-pick-btn" onClick={() => setActiveScopeId(sc.id)} aria-pressed={on}>
                      <span className={`esx-radio ${on ? 'is-on' : ''}`} />
                      <span className="esx-saved-main">
                        <strong>{sc.application_name || 'Untitled scope'}</strong>
                        <small>{sc.environment || '—'} · {sc.deployment_model || '—'} · {sc.target_count ?? (sc.items?.length || 0)} target(s)</small>
                      </span>
                      {sc.status && <span className="esx-pill">{sc.status}</span>}
                    </button>
                  </li>
                );
              })}
            </ul>
          </div>
        </section>

        {/* Column 2: risk context */}
        <section className="esx-card">
          <header className="esx-head">
            <span className="esx-num">2</span>
            <h3>Quantum risk context</h3>
            <span className="esx-muted esx-head-note">Optional</span>
          </header>
          <div className="esx-body">
            <p className="esx-note" style={{ marginTop: 0 }}>
              Used to rank Harvest Now, Decrypt Later (HNDL) exposure for this application.
            </p>
            <div className="esx-field">
              <span>Application criticality</span>
              <div className="bp-pill-row">
                {CRITICALITY_OPTIONS.map((opt) => {
                  const active = criticality === opt;
                  return (
                    <button key={opt} type="button" className={`bp-choice-pill ${active ? 'active' : ''}`} onClick={() => setCriticality(opt)} aria-pressed={active}>
                      <span className={`bp-dot bp-dot-${opt.toLowerCase().replace(/\s+/g, '-')}`} />
                      {opt}
                    </button>
                  );
                })}
              </div>
            </div>
            <label className="esx-field">
              <span>Data classification</span>
              <select value={dataClassification} onChange={(e) => setDataClassification(e.target.value)}>
                {DATA_CLASSIFICATION_OPTIONS.map((opt) => <option key={opt} value={opt}>{opt}</option>)}
              </select>
            </label>
            <label className="esx-field">
              <span>How long the data must stay confidential</span>
              <select value={confidentialityPeriod} onChange={(e) => setConfidentialityPeriod(e.target.value)}>
                {CONFIDENTIALITY_PERIOD_OPTIONS.map((opt) => <option key={opt} value={opt}>{opt}</option>)}
              </select>
            </label>
            <div className={`bp-hndl-banner bp-tone-${hndl.tone}`}>
              <strong>{hndl.level}</strong>
              <div>{hndl.note}</div>
            </div>
          </div>
        </section>

        {/* Column 3: targets + authorization */}
        <section className="esx-card">
          <header className="esx-head">
            <span className="esx-num">3</span>
            <h3>Targets &amp; authorization</h3>
            <span className="esx-pill">{items.length}</span>
          </header>
          <div className="esx-bp-stats">
            <div><strong>{zoneCount}</strong><span>Zones</span></div>
            <div><strong>{subnetCount}</strong><span>Subnets</span></div>
            <div><strong>{hostCount}</strong><span>Hosts</span></div>
          </div>
          <div className="esx-body esx-scroll">
            {items.length === 0 ? (
              <p className="esx-muted">This scope has no targets.</p>
            ) : (
              <ul className="esx-targets">
                {items.map((it, i) => (
                  <li key={it.id || i}>
                    <code>{it.ip_address || it.hostname || '—'}</code>
                    <small>{[it.asset_name || it.name, it.hosting_type, it.location].filter(Boolean).join(' · ') || (isSubnet(it) ? 'Subnet' : 'Host')}</small>
                  </li>
                ))}
              </ul>
            )}
          </div>
          <div className="esx-foot">
            <label className={`bp-auth-box esx-auth-box ${authorized ? 'checked' : ''}`}>
              <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
              <div>
                <strong>I confirm these targets are authorized for scanning.</strong>
                <small>Recorded in the audit log before any scan is queued.</small>
              </div>
            </label>
            <ul className="esx-ready">
              <li className="ok">✓ Scope selected</li>
              <li className={contextSet ? 'ok' : ''}>{contextSet ? '✓' : '○'} Risk context set (optional)</li>
              <li className={authorized ? 'ok' : ''}>{authorized ? '✓' : '○'} Scan authorization confirmed</li>
            </ul>
          </div>
        </section>
      </div>
    </form>
  );
}
