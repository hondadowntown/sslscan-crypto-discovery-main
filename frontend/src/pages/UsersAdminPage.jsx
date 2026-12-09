import React, { useEffect, useState } from 'react';
import { apiFetch } from '../api.js';
import { sevBadge } from '../utils/uiHelpers.js';

const ROLES_4 = [
  { id: 'admin', label: 'Admin (Full Platform Control)' },
  { id: 'architect', label: 'Architect (Crypto & Migration Lead)' },
  { id: 'analyst', label: 'Analyst (Security Operations)' },
  { id: 'auditor', label: 'Auditor (Read-Only GRC & Audit)' },
];

export default function UsersAdminPage({ setMessage, navigate }) {
  const [users, setUsers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [form, setForm] = useState({ username: '', password: '', role: 'analyst' });

  const loadUsers = async () => {
    setLoading(true);
    try {
      const list = await apiFetch('/api/enterprise/users');
      setUsers(Array.isArray(list) ? list : []);
    } catch (err) {
      setMessage?.({ type: 'error', text: err.message });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadUsers();
  }, []);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!form.username.trim()) {
      setMessage?.({ type: 'error', text: 'Username is required.' });
      return;
    }
    setSaving(true);
    try {
      await apiFetch('/api/enterprise/users', {
        method: 'POST',
        body: JSON.stringify({
          username: form.username.trim(),
          password: form.password.trim() || 'zeno-enterprise-user',
          role: form.role,
        }),
      });
      setMessage?.({ type: 'ok', text: `User "${form.username.trim()}" saved with role "${form.role}".` });
      setForm({ username: '', password: '', role: 'analyst' });
      await loadUsers();
    } catch (err) {
      setMessage?.({ type: 'error', text: err.message });
    } finally {
      setSaving(false);
    }
  };

  const activeCount = users.filter((u) => u.is_active !== 0 && u.is_active !== false).length;
  const adminCount = users.filter((u) => String(u.role || '').toLowerCase() === 'admin').length;

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              06 ADMINISTRATION · USER MANAGEMENT
            </span>
            <h2>Users &amp; Access Directory</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{users.length} Total Users</span>
              <span className="diw-hero-pill">{activeCount} Active</span>
              <span className="diw-hero-pill">{adminCount} Admins</span>
            </div>
          </div>
        </div>
      </section>

      <div className="ov-analytics-grid">
        {/* Left: Add / Update User Form */}
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">01</span>
            <div className="ov-panel-title-wrap">
              <h3>Add or Update User</h3>
              <p>Create a new platform account or update an existing user&apos;s role assignment.</p>
            </div>
          </div>

          <form onSubmit={handleSubmit} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
            <label className="eng-field">
              <span className="eng-label">Username <em>*</em></span>
              <input
                type="text"
                required
                placeholder="e.g. secops.analyst"
                value={form.username}
                onChange={(e) => setForm({ ...form, username: e.target.value })}
              />
            </label>

            <label className="eng-field">
              <span className="eng-label">Password</span>
              <input
                type="password"
                placeholder="Enter password (min 8 chars recommended)"
                value={form.password}
                onChange={(e) => setForm({ ...form, password: e.target.value })}
              />
            </label>

            <label className="eng-field">
              <span className="eng-label">Assigned Role (4 RBAC Roles) <em>*</em></span>
              <select
                value={form.role}
                onChange={(e) => setForm({ ...form, role: e.target.value })}
              >
                {ROLES_4.map((r) => (
                  <option key={r.id} value={r.id}>{r.label}</option>
                ))}
              </select>
            </label>

            <div style={{ display: 'flex', gap: 8, marginTop: 4 }}>
              <button type="submit" className="button primary" disabled={saving}>
                {saving ? 'Saving…' : 'Save User'}
              </button>
              <button
                type="button"
                className="button"
                onClick={() => navigate?.('roles', 'admin-roles')}
              >
                View Role / Permission Matrix →
              </button>
            </div>
          </form>
        </section>

        {/* Right: Existing Users Table */}
        <section className="eng-panel">
          <div className="eng-panel-head">
            <span className="eng-badge-num">02</span>
            <div className="ov-panel-title-wrap">
              <h3>Registered Users ({users.length})</h3>
              <p>Click Edit on any user to update their assigned RBAC role or reset credentials.</p>
            </div>
            <button type="button" className="button" onClick={loadUsers}>
              ↻ Refresh
            </button>
          </div>

          {loading ? (
            <p className="muted">Loading users…</p>
          ) : users.length === 0 ? (
            <p className="muted">No users found.</p>
          ) : (
            <div className="table">
              <table>
                <thead>
                  <tr>
                    <th>Username</th>
                    <th>Role</th>
                    <th>Status</th>
                    <th>Last Login</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((u) => (
                    <tr key={u.id || u.username}>
                      <td><strong>{u.username}</strong></td>
                      <td>
                        <span className={sevBadge(u.role === 'admin' ? 'Completed' : 'Request Created')}>
                          {u.role}
                        </span>
                      </td>
                      <td>
                        <span className={u.is_active ? 'badge status-completed' : 'badge status-failed'}>
                          {u.is_active ? 'Active' : 'Inactive'}
                        </span>
                      </td>
                      <td className="muted">
                        {u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'Never'}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="button"
                          style={{ padding: '4px 10px', fontSize: 12 }}
                          onClick={() =>
                            setForm({
                              username: u.username,
                              password: '',
                              role: ROLES_4.some((r) => r.id === u.role) ? u.role : 'analyst',
                            })
                          }
                        >
                          Edit
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
