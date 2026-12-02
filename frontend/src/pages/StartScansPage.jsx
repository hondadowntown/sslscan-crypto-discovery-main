import React, { useState } from 'react';
import { sevBadge } from '../utils/uiHelpers.js';

export default function StartScansPage({
  savedScopes,
  startingScopes,
  onStartScopes,
  onDeleteScope,
  navigate,
}) {
  const [selectedIds, setSelectedIds] = useState([]);

  const allSelected = savedScopes.length > 0 && selectedIds.length === savedScopes.length;

  const toggleAll = () => {
    if (allSelected) setSelectedIds([]);
    else setSelectedIds(savedScopes.map((s) => s.id));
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

  return (
    <section className="card">
      <div className="section-head" style={{ marginBottom: 12 }}>
        <div>
          <h2 style={{ marginBottom: 4 }}>Saved Scan Scopes</h2>
          <p className="muted" style={{ marginBottom: 0 }}>
            Select which saved scopes you want to start scanning.
          </p>
        </div>
        <div className="inline">
          <button type="button" className="secondary" onClick={() => navigate('new')}>
            + New Scope
          </button>
          <button
            type="button"
            className="primary"
            disabled={selectedIds.length === 0 || startingScopes}
            onClick={handleStartSelected}
          >
            {startingScopes ? 'Starting…' : `Start Selected Scans (${selectedIds.length})`}
          </button>
        </div>
      </div>

      <div className="table">
        <table>
          <thead>
            <tr>
              <th style={{ width: 36 }}>
                <input
                  type="checkbox"
                  aria-label="Select all saved scopes"
                  checked={allSelected}
                  onChange={toggleAll}
                />
              </th>
              <th>Application / Scope</th>
              <th>Environment</th>
              <th>Deployment</th>
              <th>Targets</th>
              <th>Status</th>
              <th>Created</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {savedScopes.length === 0 ? (
              <tr>
                <td colSpan={8} className="muted" style={{ textAlign: 'center', padding: 20 }}>
                  No saved scopes yet. Go to <strong>New Scan</strong> to save a scope first.
                </td>
              </tr>
            ) : (
              savedScopes.map((s) => {
                const targets = (s.items || [])
                  .slice(0, 3)
                  .map((it) => {
                    const h = it.ip_address || it.hostname;
                    return Number(it.port) > 0 ? `${h}:${it.port}` : h;
                  })
                  .join(', ');
                const extra = (s.items || []).length > 3 ? ` +${s.items.length - 3} more` : '';
                return (
                  <tr key={s.id}>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`Select scope ${s.application_name}`}
                        checked={selectedIds.includes(s.id)}
                        onChange={() => toggleOne(s.id)}
                      />
                    </td>
                    <td>
                      <strong>{s.application_name}</strong>
                      <small style={{ display: 'block' }} className="muted">
                        <code>{s.id}</code> · {targets}{extra}
                      </small>
                    </td>
                    <td>{s.environment}</td>
                    <td>{s.deployment_model}</td>
                    <td>{s.target_count}</td>
                    <td><span className={sevBadge(s.status === 'Started' ? 'Completed' : 'Request Created')}>{s.status}</span></td>
                    <td>{s.created_at ? new Date(s.created_at).toLocaleString() : '-'}</td>
                    <td>
                      <div className="inline">
                        <button
                          type="button"
                          className="primary"
                          disabled={startingScopes}
                          onClick={() => onStartScopes([s.id])}
                        >
                          Start Scan
                        </button>
                        <button
                          type="button"
                          className="danger-btn"
                          onClick={() => onDeleteScope(s.id)}
                        >
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
