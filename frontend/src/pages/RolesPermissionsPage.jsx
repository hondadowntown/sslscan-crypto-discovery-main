import React, { useEffect, useState } from 'react';
import { apiFetch } from '../api.js';

const FOUR_ROLES = [
  {
    id: 'admin',
    name: 'Admin',
    subtitle: 'Platform Administrator',
    scope: 'Full control across all 01–06 stages, user/role governance, scanner fleet, methodology, and backups.',
    permissions: ['*'],
  },
  {
    id: 'architect',
    name: 'Architect',
    subtitle: 'Security & Crypto Architect',
    scope: 'Manage scopes, run scans, verify assets, CBOM ingest, HNDL & vendor agility, compliance validation, and migration roadmaps.',
    permissions: [
      'read:all',
      'write:assessments',
      'write:scans',
      'write:assets_verify',
      'write:cbom_ingest',
      'write:hndl',
      'write:agility_vendor',
      'write:compliance_validate',
      'write:migration_tasks',
      'write:warnings',
      'export:reports',
    ],
  },
  {
    id: 'analyst',
    name: 'Analyst',
    subtitle: 'Security Operations Analyst',
    scope: 'Create scopes, launch discovery scans, verify assets, triage warnings, update migration tasks, and export reports.',
    permissions: [
      'read:all',
      'write:assessments',
      'write:scans',
      'write:assets_verify',
      'write:warnings',
      'write:migration_tasks',
      'export:reports',
    ],
  },
  {
    id: 'auditor',
    name: 'Auditor',
    subtitle: 'Compliance & GRC Auditor',
    scope: 'Strictly read-only access to cryptographic evidence, regulatory mapping, audit logs, and signed report exports.',
    permissions: ['read:all', 'read:audit', 'export:reports'],
  },
];

const PERMISSION_ROWS = [
  { key: 'read:all', label: 'View Dashboards, Inventory, CBOM & Risk Register' },
  { key: 'write:assessments', label: 'Create & Edit Engagement Scopes' },
  { key: 'write:scans', label: 'Start, Pause, Resume & Cancel Discovery Scans' },
  { key: 'write:assets_verify', label: 'Verify Assets & Update Business Context' },
  { key: 'write:cbom_ingest', label: 'Ingest External CycloneDX 1.7 CBOMs' },
  { key: 'write:hndl', label: 'Edit HNDL Lifetime & Migration Estimates' },
  { key: 'write:agility_vendor', label: 'Manage Crypto Agility & Vendor Readiness' },
  { key: 'write:compliance_validate', label: 'Validate Regulatory Compliance Baselines' },
  { key: 'write:migration_tasks', label: 'Create & Update Migration Roadmap Tasks' },
  { key: 'write:warnings', label: 'Acknowledge & Triage Scan Warnings' },
  { key: 'read:audit', label: 'Inspect Security & Change Audit Logs' },
  { key: 'export:reports', label: 'Export Reports (PDF / XLSX / CSV / CBOM)' },
  { key: 'admin:users_roles', label: 'Manage Users, Roles, Fleet Tokens & Backups' },
];

function roleHasPerm(role, permKey) {
  if (role.permissions.includes('*')) return true;
  return role.permissions.includes(permKey);
}

export default function RolesPermissionsPage({ navigate }) {
  const [users, setUsers] = useState([]);

  useEffect(() => {
    apiFetch('/api/enterprise/users')
      .then((list) => setUsers(Array.isArray(list) ? list : []))
      .catch(() => setUsers([]));
  }, []);

  const countByRole = (roleId) =>
    users.filter((u) => String(u.role || '').toLowerCase() === roleId).length;

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              06 ADMINISTRATION · ROLE-BASED ACCESS CONTROL (RBAC)
            </span>
            <h2>Roles &amp; Permissions Matrix</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">4 Standard Roles</span>
              <span className="diw-hero-pill">{PERMISSION_ROWS.length} Server-Enforced Permissions</span>
            </div>
          </div>
        </div>
      </section>

      {/* 4 Role Summary Cards */}
      <section className="ov-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }}>
        {FOUR_ROLES.map((r) => (
          <div className="ov-kpi-card ov-kpi-blue" key={r.id}>
            <div className="ov-kpi-top">
              <span className="ov-kpi-label">{r.name}</span>
              <span className="ov-kpi-tag">{countByRole(r.id)} user(s)</span>
            </div>
            <strong className="ov-kpi-val ov-kpi-val-text" style={{ fontSize: 16 }}>
              {r.subtitle}
            </strong>
            <small className="ov-kpi-sub">{r.scope}</small>
          </div>
        ))}
      </section>

      {/* Full Permission Matrix Table */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Role / Permission Matrix (4 Roles)</h3>
            <p>All permissions below are enforced server-side via <code>requirePermission()</code> middleware.</p>
          </div>
          <button
            type="button"
            className="button primary"
            onClick={() => navigate?.('users', 'admin-users')}
          >
            Manage Users →
          </button>
        </div>

        <div className="table">
          <table>
            <thead>
              <tr>
                <th>Permission</th>
                <th>Capability</th>
                {FOUR_ROLES.map((r) => (
                  <th key={r.id} style={{ textAlign: 'center' }}>{r.name}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {PERMISSION_ROWS.map((p) => (
                <tr key={p.key}>
                  <td><code className="hist-id-chip">{p.key}</code></td>
                  <td>{p.label}</td>
                  {FOUR_ROLES.map((r) => {
                    const allowed = roleHasPerm(r, p.key);
                    return (
                      <td key={r.id} style={{ textAlign: 'center' }}>
                        <span className={allowed ? 'badge status-completed' : 'badge status-created'}>
                          {allowed ? '✓ Allowed' : '—'}
                        </span>
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
