import React, { useEffect, useMemo, useRef, useState } from 'react';

export default function ScopeSelect({ scopes, selectedScope, onSelect, label = 'Select Scope' }) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState('');
  const wrapRef = useRef(null);

  useEffect(() => {
    const handleOutside = (e) => {
      if (wrapRef.current && !wrapRef.current.contains(e.target)) {
        setOpen(false);
      }
    };
    document.addEventListener('mousedown', handleOutside);
    return () => document.removeEventListener('mousedown', handleOutside);
  }, []);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return scopes;
    return scopes.filter((s) =>
      [s.application_name, s.environment, s.deployment_model, s.id, s.status]
        .filter(Boolean)
        .some((v) => String(v).toLowerCase().includes(q))
    );
  }, [scopes, query]);

  const handleChoose = (scope) => {
    onSelect(scope);
    setOpen(false);
    setQuery('');
  };

  return (
    <div className="scope-select-wrap" ref={wrapRef}>
      <span className="scope-select-label">{label}</span>
      <button
        type="button"
        className={`scope-select-trigger ${open ? 'open' : ''}`}
        onClick={() => {
          setOpen((v) => !v);
          setQuery('');
        }}
        aria-expanded={open}
      >
        <span className="scope-select-value">
          {selectedScope ? (
            <>
              <strong>{selectedScope.application_name}</strong>
              <span className="muted"> ({selectedScope.environment} · {selectedScope.deployment_model})</span>
            </>
          ) : (
            <span className="muted">Choose a scope...</span>
          )}
        </span>
        <span className="scope-select-arrow" aria-hidden="true">{open ? '▲' : '▼'}</span>
      </button>

      {open && (
        <div className="scope-select-menu">
          <div className="scope-select-search">
            <input
              type="search"
              autoFocus
              placeholder="Search by application, environment, or ID..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>
          <div className="scope-select-list">
            {filtered.length === 0 ? (
              <div className="muted" style={{ padding: '12px 14px', fontSize: 13 }}>
                No matching scopes found.
              </div>
            ) : (
              filtered.map((s) => {
                const isSelected = selectedScope && s.id === selectedScope.id;
                return (
                  <button
                    key={s.id}
                    type="button"
                    className={`scope-select-option ${isSelected ? 'active' : ''}`}
                    onClick={() => handleChoose(s)}
                  >
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                      <strong>{isSelected ? '✓ ' : ''}{s.application_name}</strong>
                      <span className="scope-select-meta">{s.status}</span>
                    </div>
                    <small className="muted" style={{ display: 'block', marginTop: 2 }}>
                      <code>{s.id}</code> · {s.environment} · {s.deployment_model} · {s.target_count} target(s)
                    </small>
                  </button>
                );
              })
            )}
          </div>
        </div>
      )}
    </div>
  );
}
