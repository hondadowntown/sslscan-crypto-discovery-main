import React, { useEffect, useState } from 'react';
import { apiFetch } from '../api.js';
import EnterpriseDataTable, { SemanticBadge } from '../components/EnterpriseDataTable.jsx';
import ScannerSetupPage from './ScannerSetupPage.jsx';

function KpiCard({ label, value }) {
  return (
    <div className="ent-kpi-card">
      <span className="ent-kpi-label">{label}</span>
      <div className="ent-kpi-value">{value}</div>
    </div>
  );
}

function healthBadgeStatus(health) {
  if (health === 'healthy') return 'ready';
  if (health === 'busy') return 'info';
  if (health === 'pending_approval') return 'warning';
  if (health === 'revoked') return 'critical';
  return 'neutral';
}

export default function EnterpriseScannerFleetView({ workers = [], onRefresh, setMessage }) {
  const [tab, setTab] = useState('fleet');
  const [fleetData, setFleetData] = useState({ fleet: [], summary: {} });
  const [loading, setLoading] = useState(true);
  const [busyId, setBusyId] = useState('');
  const [showEnroll, setShowEnroll] = useState(false);
  const [issuedToken, setIssuedToken] = useState(null);
  const [enrollForm, setEnrollForm] = useState({
    worker_id: '',
    location: 'Riyadh DC-1',
    provider: 'On-Premises',
    network_zone: 'corp-lan',
    authorized_scopes: '10.0.0.0/24, 192.168.1.0/24',
    available_engines: 'sslscan, openssl, testssl, pqcscan, cbom-lens',
    max_concurrent_jobs: 2,
    auto_approve: false,
  });

  async function loadFleet() {
    setLoading(true);
    try {
      const data = await apiFetch('/api/enterprise/scanners');
      setFleetData(data || { fleet: [], summary: {} });
    } catch (err) {
      setMessage?.({ type: 'error', text: err.message });
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    loadFleet();
  }, []);

  async function runAction(id, action, label) {
    setBusyId(`${id}:${action}`);
    try {
      const res = await apiFetch(`/api/enterprise/scanners/${encodeURIComponent(id)}/${action}`, { method: 'POST' });
      if (res.new_token) {
        setIssuedToken({ worker_id: id, token: res.new_token, warning: res.warning, title: 'Rotated Scanner Token' });
      }
      setMessage?.({ type: 'success', text: `${label} succeeded for scanner ${id}.` });
      await loadFleet();
      onRefresh?.();
    } catch (err) {
      setMessage?.({ type: 'error', text: err.message });
    } finally {
      setBusyId('');
    }
  }

  async function handleEnroll(e) {
    e.preventDefault();
    setBusyId('enroll');
    try {
      const payload = {
        ...enrollForm,
        authorized_scopes: enrollForm.authorized_scopes.split(',').map((s) => s.trim()).filter(Boolean),
        available_engines: enrollForm.available_engines.split(',').map((s) => s.trim()).filter(Boolean),
        max_concurrent_jobs: Number(enrollForm.max_concurrent_jobs || 2),
      };
      const res = await apiFetch('/api/enterprise/scanners/enroll', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      setIssuedToken({
        worker_id: res.worker_id,
        token: res.enrollment_token,
        warning: res.warning,
        title: `Scanner Enrolled (${res.registration_state})`,
      });
      setShowEnroll(false);
      setMessage?.({ type: 'success', text: `Enrolled scanner ${res.worker_id}.` });
      await loadFleet();
      onRefresh?.();
    } catch (err) {
      setMessage?.({ type: 'error', text: err.message });
    } finally {
      setBusyId('');
    }
  }

  const summary = fleetData.summary || {};
  const rows = fleetData.fleet || [];

  const columns = [
    {
      key: 'id',
      label: 'Scanner Identity',
      render: (r) => (
        <div>
          <div style={{ fontWeight: 700 }}>{r.id}</div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>{r.hostname}</div>
          {r.credential && (
            <div style={{ fontSize: 11, fontFamily: 'monospace', color: 'var(--text-muted)' }}>
              Key: {r.credential.token_prefix}… ({r.credential.status})
            </div>
          )}
        </div>
      ),
    },
    {
      key: 'location',
      label: 'Org / Location / Provider',
      render: (r) => (
        <div>
          <div style={{ fontWeight: 600 }}>{r.location}</div>
          <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
            {r.provider} · Zone: <code>{r.network_zone}</code>
          </div>
          <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>Org: {r.org_id}</div>
        </div>
      ),
    },
    {
      key: 'authorized_scopes',
      label: 'Authorized Scopes',
      render: (r) => (
        <div style={{ maxWidth: 190, fontSize: 12 }}>
          {Array.isArray(r.authorized_scopes) && r.authorized_scopes.length > 0
            ? r.authorized_scopes.map((s) => (
                <span key={s} className="ent-pill" style={{ marginRight: 4, marginBottom: 4, display: 'inline-block' }}>
                  {s}
                </span>
              ))
            : <span style={{ color: 'var(--text-muted)' }}>All tenant scopes</span>}
        </div>
      ),
    },
    {
      key: 'available_engines',
      label: 'Version & Engines',
      render: (r) => (
        <div>
          <div style={{ fontSize: 12, fontWeight: 600 }}>{r.scanner_version}</div>
          <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
            {(r.available_engines || []).join(', ') || 'sslscan'}
          </div>
          <div style={{ fontSize: 11, marginTop: 2 }}>
            API:{' '}
            <SemanticBadge status={r.api_compatibility?.compatible ? 'ready' : 'critical'}>
              {r.api_compatibility?.scanner_version || '2.0.0'}
            </SemanticBadge>
          </div>
        </div>
      ),
    },
    {
      key: 'health',
      label: 'Health & Heartbeat',
      render: (r) => (
        <div>
          <SemanticBadge status={healthBadgeStatus(r.health)}>{r.health}</SemanticBadge>
          <div style={{ fontSize: 11, color: 'var(--text-muted)', marginTop: 4 }}>
            {r.seconds_ago != null ? `${r.seconds_ago}s ago` : 'Never connected'}
          </div>
        </div>
      ),
    },
    {
      key: 'capacity',
      label: 'Capacity / Jobs',
      render: (r) => (
        <div style={{ fontSize: 12 }}>
          <strong>{r.capacity?.active_jobs ?? 0}</strong> / {r.capacity?.max_concurrent_jobs ?? 2} active
          <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
            {r.capacity?.available_slots ?? 0} slots free
          </div>
        </div>
      ),
    },
    {
      key: 'registration_state',
      label: 'Registration',
      render: (r) => (
        <div>
          <SemanticBadge
            status={
              r.registration_state === 'approved'
                ? 'ready'
                : r.registration_state === 'pending_approval'
                  ? 'warning'
                  : 'critical'
            }
          >
            {r.registration_state}
          </SemanticBadge>
          {r.approved_by && <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>By {r.approved_by}</div>}
        </div>
      ),
    },
    {
      key: 'actions',
      label: 'Lifecycle Controls',
      render: (r) => (
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: 6 }}>
          {r.registration_state === 'pending_approval' && (
            <button
              type="button"
              className="ent-btn-primary"
              style={{ padding: '4px 8px', fontSize: 11 }}
              disabled={busyId === `${r.id}:approve`}
              onClick={() => runAction(r.id, 'approve', 'Approval')}
            >
              Approve
            </button>
          )}
          {r.registration_state === 'approved' && (
            <>
              <button
                type="button"
                className="ent-btn-secondary"
                style={{ padding: '4px 8px', fontSize: 11 }}
                disabled={busyId === `${r.id}:rotate-token`}
                onClick={() => runAction(r.id, 'rotate-token', 'Token Rotation')}
              >
                Rotate Key
              </button>
              <button
                type="button"
                className="ent-btn-secondary"
                style={{ padding: '4px 8px', fontSize: 11 }}
                disabled={busyId === `${r.id}:deactivate`}
                onClick={() => runAction(r.id, 'deactivate', 'Deactivation')}
              >
                Deactivate
              </button>
            </>
          )}
          {(r.registration_state === 'deactivated' || r.registration_state === 'revoked') && (
            <button
              type="button"
              className="ent-btn-secondary"
              style={{ padding: '4px 8px', fontSize: 11 }}
              disabled={busyId === `${r.id}:activate`}
              onClick={() => runAction(r.id, 'activate', 'Activation')}
            >
              Re-Activate
            </button>
          )}
          {r.registration_state !== 'revoked' && (
            <button
              type="button"
              className="ent-btn-danger"
              style={{ padding: '4px 8px', fontSize: 11 }}
              disabled={busyId === `${r.id}:revoke`}
              onClick={() => runAction(r.id, 'revoke', 'Revocation')}
            >
              Revoke
            </button>
          )}
        </div>
      ),
    },
  ];

  return (
    <div className="ent-page">
      <div className="ent-page-head">
        <div>
          <h1>Scanner Fleet & Authorized Collector Lifecycle</h1>
          <p>
            Customer-side collectors initiate outbound HTTPS only. Jobs are dispatched exclusively to approved,
            scope-authorized, API-compatible scanners with available capacity.
          </p>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <button
            type="button"
            className={tab === 'fleet' ? 'ent-btn-primary' : 'ent-btn-secondary'}
            onClick={() => setTab('fleet')}
          >
            Fleet Directory ({rows.length})
          </button>
          <button
            type="button"
            className={tab === 'setup' ? 'ent-btn-primary' : 'ent-btn-secondary'}
            onClick={() => setTab('setup')}
          >
            Installer & Setup Scripts
          </button>
          <button type="button" className="ent-btn-primary" onClick={() => setShowEnroll(true)}>
            + Enroll Scanner
          </button>
          <button type="button" className="ent-btn-secondary" onClick={loadFleet}>
            Refresh
          </button>
        </div>
      </div>

      {issuedToken && (
        <div
          className="ent-table-card"
          style={{
            marginBottom: 16,
            borderLeft: '4px solid var(--accent-warning)',
            background: 'var(--bg-elevated)',
          }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <strong>{issuedToken.title} — {issuedToken.worker_id}</strong>
            <button type="button" className="ent-btn-secondary" onClick={() => setIssuedToken(null)}>
              Dismiss
            </button>
          </div>
          <p style={{ fontSize: 12, color: 'var(--text-muted)', margin: '6px 0' }}>{issuedToken.warning}</p>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <code style={{ padding: '6px 10px', background: 'var(--bg-subtle)', borderRadius: 6, wordBreak: 'break-all' }}>
              {issuedToken.token}
            </code>
            <button
              type="button"
              className="ent-btn-secondary"
              onClick={() => {
                navigator.clipboard?.writeText(issuedToken.token);
                setMessage?.({ type: 'success', text: 'Scanner token copied to clipboard.' });
              }}
            >
              Copy Token
            </button>
          </div>
        </div>
      )}

      {tab === 'setup' ? (
        <ScannerSetupPage workers={workers} onRefresh={onRefresh} setMessage={setMessage} />
      ) : (
        <>
          <div className="ent-kpi-grid" style={{ marginBottom: 16 }}>
            <KpiCard label="Total Enrolled Scanners" value={summary.total ?? rows.length} tone="neutral" />
            <KpiCard label="Healthy / Online" value={summary.healthy ?? 0} tone="ready" />
            <KpiCard label="Pending Approval" value={summary.pending_approval ?? 0} tone={summary.pending_approval > 0 ? 'warning' : 'neutral'} />
            <KpiCard label="Active Jobs / Capacity" value={`${summary.active_jobs ?? 0} / ${summary.total_capacity ?? 0}`} tone="info" />
            <KpiCard label="Revoked / Deactivated" value={(summary.revoked ?? 0) + (summary.deactivated ?? 0)} tone={(summary.revoked ?? 0) > 0 ? 'critical' : 'neutral'} />
          </div>

          {showEnroll && (
            <form onSubmit={handleEnroll} className="ent-table-card" style={{ marginBottom: 16 }}>
              <h3 style={{ marginTop: 0 }}>Enroll Authorized Customer Scanner</h3>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12 }}>
                <label>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>Scanner ID (optional)</div>
                  <input
                    className="ent-input"
                    placeholder="e.g. scanner-riyadh-dmz-01"
                    value={enrollForm.worker_id}
                    onChange={(e) => setEnrollForm({ ...enrollForm, worker_id: e.target.value })}
                  />
                </label>
                <label>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>Location</div>
                  <input
                    className="ent-input"
                    value={enrollForm.location}
                    onChange={(e) => setEnrollForm({ ...enrollForm, location: e.target.value })}
                  />
                </label>
                <label>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>Provider / Hosting</div>
                  <input
                    className="ent-input"
                    value={enrollForm.provider}
                    onChange={(e) => setEnrollForm({ ...enrollForm, provider: e.target.value })}
                  />
                </label>
                <label>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>Network Zone</div>
                  <input
                    className="ent-input"
                    value={enrollForm.network_zone}
                    onChange={(e) => setEnrollForm({ ...enrollForm, network_zone: e.target.value })}
                  />
                </label>
                <label>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>Authorized Scopes (CIDR / Hostnames)</div>
                  <input
                    className="ent-input"
                    value={enrollForm.authorized_scopes}
                    onChange={(e) => setEnrollForm({ ...enrollForm, authorized_scopes: e.target.value })}
                  />
                </label>
                <label>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>Available Engines</div>
                  <input
                    className="ent-input"
                    value={enrollForm.available_engines}
                    onChange={(e) => setEnrollForm({ ...enrollForm, available_engines: e.target.value })}
                  />
                </label>
                <label>
                  <div style={{ fontSize: 12, marginBottom: 4 }}>Max Concurrent Jobs</div>
                  <input
                    type="number"
                    min={1}
                    max={20}
                    className="ent-input"
                    value={enrollForm.max_concurrent_jobs}
                    onChange={(e) => setEnrollForm({ ...enrollForm, max_concurrent_jobs: e.target.value })}
                  />
                </label>
                <label style={{ display: 'flex', alignItems: 'center', gap: 8, marginTop: 18 }}>
                  <input
                    type="checkbox"
                    checked={enrollForm.auto_approve}
                    onChange={(e) => setEnrollForm({ ...enrollForm, auto_approve: e.target.checked })}
                  />
                  <span style={{ fontSize: 12 }}>Auto-approve immediately</span>
                </label>
              </div>
              <div style={{ display: 'flex', gap: 8, marginTop: 14 }}>
                <button type="submit" className="ent-btn-primary" disabled={busyId === 'enroll'}>
                  {busyId === 'enroll' ? 'Enrolling…' : 'Generate Enrollment Token'}
                </button>
                <button type="button" className="ent-btn-secondary" onClick={() => setShowEnroll(false)}>
                  Cancel
                </button>
              </div>
            </form>
          )}

          <EnterpriseDataTable
            title="Registered Scanner Fleet"
            rows={rows}
            columns={columns}
            loading={loading}
            searchPlaceholder="Filter scanners by ID, location, provider, zone, or engine..."
            emptyText="No scanners registered yet. Click '+ Enroll Scanner' or use 'Installer & Setup Scripts' to connect a customer collector."
          />
        </>
      )}
    </div>
  );
}
