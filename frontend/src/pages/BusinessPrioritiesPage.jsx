import React, { useEffect, useState } from 'react';
import ScopeSelect from '../components/ScopeSelect.jsx';
import {
  CONFIDENTIALITY_PERIOD_OPTIONS,
  CRITICALITY_OPTIONS,
  DATA_CLASSIFICATION_OPTIONS,
} from '../utils/uiHelpers.js';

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

  if (!selectedScope) {
    return (
      <section className="scope-card">
        <h2>Business Priorities &amp; Risk Context</h2>
        <p className="muted">No saved engagement scope found yet. Create and save a scope first.</p>
        <button type="button" className="primary" onClick={() => navigate('new', 'define-scope')}>
          Go to Engagement &amp; Scope
        </button>
      </section>
    );
  }

  const items = selectedScope.items || [];
  const uniqueScopes = new Set(items.map((it) => `${it.hosting_type || ''}|${it.location || ''}`)).size || 1;
  const subnetCount = items.filter((it) => String(it.ip_address || it.hostname || '').includes('/')).length;
  const individualCount = items.length - subnetCount;

  const handleSubmit = async (e) => {
    e.preventDefault();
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
    <section className="scope-card">
      <div className="scope-header">
        <div className="scope-title-wrap">
          <div className="scope-icon" aria-hidden="true">&#128737;</div>
          <div>
            <h2 style={{ marginBottom: 2 }}>Business Priorities &amp; Risk Context</h2>
            <p className="muted" style={{ marginBottom: 0 }}>
              Select a saved scope to configure its quantum risk context, review the summary, and authorize scanning.
            </p>
          </div>
        </div>
        <span className="scope-pill">{selectedScope.status}</span>
      </div>

      <ScopeSelect
        label="Select Saved Scope *"
        scopes={savedScopes}
        selectedScope={selectedScope}
        onSelect={(s) => setActiveScopeId(s.id)}
      />

      <form onSubmit={handleSubmit}>
        <div className="scope-section-head" style={{ marginTop: 14 }}>
          <span>03 — Quantum risk context (optional)</span>
        </div>

        <div className="scope-grid-2">
          <label className="scope-field">
            Application Criticality
            <select
              value={criticality}
              onChange={(e) => setCriticality(e.target.value)}
            >
              {CRITICALITY_OPTIONS.map((opt) => <option key={opt} value={opt}>{opt}</option>)}
            </select>
          </label>
          <label className="scope-field">
            Data Classification
            <select
              value={dataClassification}
              onChange={(e) => setDataClassification(e.target.value)}
            >
              {DATA_CLASSIFICATION_OPTIONS.map((opt) => <option key={opt} value={opt}>{opt}</option>)}
            </select>
          </label>
        </div>

        <label className="scope-field">
          Required Data Confidentiality Period
          <select
            value={confidentialityPeriod}
            onChange={(e) => setConfidentialityPeriod(e.target.value)}
          >
            {CONFIDENTIALITY_PERIOD_OPTIONS.map((opt) => <option key={opt} value={opt}>{opt}</option>)}
          </select>
        </label>

        <div className="scope-section-head" style={{ marginTop: 14 }}>
          <span>04 — Assessment scope summary</span>
        </div>

        <div className="cards" style={{ gridTemplateColumns: 'repeat(3, minmax(0, 1fr))', marginBottom: 16 }}>
          <div className="metric">
            <span>Infrastructure scopes</span>
            <strong>{uniqueScopes}</strong>
          </div>
          <div className="metric">
            <span>Target subnets</span>
            <strong>{subnetCount}</strong>
          </div>
          <div className="metric">
            <span>Individual assets</span>
            <strong>{individualCount}</strong>
          </div>
        </div>

        <label style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 18, cursor: 'pointer', fontSize: 14 }}>
          <input
            type="checkbox"
            checked={authorized}
            onChange={(e) => setAuthorized(e.target.checked)}
            style={{ width: 18, height: 18, minHeight: 0 }}
          />
          <span>I confirm that all specified assets and networks are authorized for scanning.</span>
        </label>

        <div className="inline">
          <button type="submit" className="primary" disabled={!authorized || saving}>
            {saving ? 'Saving…' : 'Save'}
          </button>
        </div>
      </form>
    </section>
  );
}
