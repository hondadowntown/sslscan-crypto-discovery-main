import React, { useEffect, useMemo, useState } from 'react';

export default function BusinessPrioritiesPage({
  savedScopes,
  activeScopeId,
  setActiveScopeId,
  onSavePriorities,
  navigate,
}) {
  const [searchText, setSearchText] = useState('');
  const [dropdownOpen, setDropdownOpen] = useState(false);
  const [authorized, setAuthorized] = useState(false);
  const [saving, setSaving] = useState(false);

  const selectedScope =
    savedScopes.find((s) => s.id === activeScopeId) ||
    savedScopes[0] ||
    null;

  const filteredScopes = useMemo(() => {
    const q = searchText.trim().toLowerCase();
    if (!q) return savedScopes;
    return savedScopes.filter((s) =>
      [s.application_name, s.environment, s.deployment_model, s.id, s.status]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q))
    );
  }, [savedScopes, searchText]);

  useEffect(() => {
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
  const firstItem = items[0] || {};
  const uniqueScopes = new Set(items.map((it) => `${it.hosting_type || ''}|${it.location || ''}`)).size || 1;
  const subnetCount = items.filter((it) => String(it.ip_address || it.hostname || '').includes('/')).length;
  const individualCount = items.length - subnetCount;

  const handleSelectScope = (scope) => {
    setActiveScopeId(scope.id);
    setSearchText('');
    setDropdownOpen(false);
    setAuthorized(false);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      await onSavePriorities(selectedScope.id, {
        application_criticality: firstItem.application_criticality || 'Unknown',
        data_classification: firstItem.data_classification || 'Unknown',
        confidentiality_period: firstItem.confidentiality_period || 'Unknown',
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
              Select a saved scope to review its summary and authorize scanning.
            </p>
          </div>
        </div>
        <span className="scope-pill">{selectedScope.status}</span>
      </div>

      <div className="scope-field" style={{ position: 'relative' }}>
        <span>Select Saved Scope (Searchable) *</span>
        <input
          type="text"
          placeholder="Search scope by application name, environment, or ID..."
          value={dropdownOpen ? searchText : `${selectedScope.application_name} (${selectedScope.environment} · ${selectedScope.deployment_model})`}
          onFocus={() => {
            setSearchText('');
            setDropdownOpen(true);
          }}
          onChange={(e) => {
            setSearchText(e.target.value);
            setDropdownOpen(true);
          }}
          onBlur={() => setTimeout(() => setDropdownOpen(false), 180)}
        />
        {dropdownOpen && (
          <div
            style={{
              position: 'absolute',
              top: '100%',
              left: 0,
              right: 0,
              zIndex: 30,
              background: '#fff',
              border: '1px solid #cbd5e1',
              borderRadius: 8,
              boxShadow: '0 8px 20px rgba(15, 23, 42, 0.12)',
              maxHeight: 220,
              overflowY: 'auto',
              marginTop: 4,
            }}
          >
            {filteredScopes.length === 0 ? (
              <div className="muted" style={{ padding: '10px 12px', fontSize: 13 }}>
                No matching scopes found.
              </div>
            ) : (
              filteredScopes.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onMouseDown={() => handleSelectScope(s)}
                  style={{
                    display: 'block',
                    width: '100%',
                    textAlign: 'left',
                    border: 'none',
                    borderBottom: '1px solid #f1f5f9',
                    borderRadius: 0,
                    padding: '9px 12px',
                    background: s.id === selectedScope.id ? '#eff6ff' : '#fff',
                    cursor: 'pointer',
                  }}
                >
                  <strong>{s.application_name}</strong>
                  <small style={{ display: 'block' }} className="muted">
                    <code>{s.id}</code> · {s.environment} · {s.deployment_model} · {s.target_count} target(s) · {s.status}
                  </small>
                </button>
              ))
            )}
          </div>
        )}
      </div>

      <form onSubmit={handleSubmit}>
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
