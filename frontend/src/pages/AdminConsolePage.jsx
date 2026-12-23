import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import { isScannerOnline as isOnline } from '../utils/uiHelpers.js';
import { fmtDate } from '../utils/scopeView.js';
import { getNotifyPrefs, setNotifyPrefs } from '../utils/notifyPrefs.js';

export const ADMIN_SECTIONS = [
  { id: 'admin_org', label: 'Organization', about: 'Who this workspace belongs to and what it holds.' },
  { id: 'users', label: 'Users & Permissions', about: 'People who can sign in, and what each role may do.' },
  { id: 'admin_groups', label: 'Groups & Owners', about: 'The team and people responsible for each application.' },
  { id: 'admin_policies', label: 'Cryptographic Policies', about: 'The rules every scan result is checked against.' },
  { id: 'admin_methodology', label: 'Assessment Methodology', about: 'How readiness is scored, and when a score is shown.' },
  { id: 'admin_risk', label: 'Risk Management Settings', about: 'Values used when risks are rated.' },
  { id: 'admin_remediation', label: 'Remediation Catalogue', about: 'The fix for each finding, and how many are open.' },
  { id: 'admin_compliance', label: 'Compliance Frameworks', about: 'Standards your results are mapped to.' },
  { id: 'admin_integrations', label: 'Integrations', about: 'Ways data gets in and out of this app.' },
  { id: 'admin_sensors', label: 'Sensor Packages', about: 'The scanner package and the tools inside it.' },
  { id: 'admin_notifications', label: 'Notifications', about: 'Pop-up messages shown in this browser.' },
  { id: 'audit_logs', label: 'Audit Logs', about: 'Every change and scan event, newest first.' },
  { id: 'settings', label: 'System Settings', about: 'Appearance and the state of the server.' },
];

const ROLES = [
  { id: 'admin', name: 'Admin', about: 'Everything, including users, scanners and settings.' },
  { id: 'architect', name: 'Architect', about: 'Scopes, scans, CBOM import, compliance and migration plans.' },
  { id: 'analyst', name: 'Analyst', about: 'Scopes, scans, warnings and migration tasks.' },
  { id: 'auditor', name: 'Auditor', about: 'Read only, plus audit logs and report export.' },
  { id: 'executive', name: 'Executive', about: 'Read only, plus report export.' },
];

// Same matrix the server enforces (backend/src/services/securityGuard.js).
const ROLE_PERMS = {
  admin: ['*'],
  architect: ['read:all', 'write:assessments', 'write:scans', 'write:assets_verify', 'write:cbom_ingest', 'write:hndl', 'write:agility_vendor', 'write:compliance_validate', 'write:migration_tasks', 'write:warnings', 'export:reports'],
  analyst: ['read:all', 'write:assessments', 'write:scans', 'write:assets_verify', 'write:warnings', 'write:migration_tasks', 'export:reports'],
  auditor: ['read:all', 'read:audit', 'export:reports'],
  executive: ['read:all', 'export:reports'],
};

const PERMS = [
  ['read:all', 'View dashboards, inventory and risks'],
  ['write:assessments', 'Create and edit scopes'],
  ['write:scans', 'Start and stop scans'],
  ['write:assets_verify', 'Verify assets'],
  ['write:cbom_ingest', 'Import CBOM files'],
  ['write:hndl', 'Edit data lifetime (HNDL)'],
  ['write:compliance_validate', 'Turn compliance frameworks on/off'],
  ['write:migration_tasks', 'Update migration tasks'],
  ['write:warnings', 'Triage scan warnings'],
  ['read:audit', 'Read audit logs'],
  ['export:reports', 'Export reports'],
  ['admin', 'Users, scanners and settings'],
];

const can = (role, perm) => (ROLE_PERMS[role] || []).includes('*') || (ROLE_PERMS[role] || []).includes(perm);

const SEV_ORDER = { Critical: 0, High: 1, Medium: 2, Low: 3, Info: 4 };
const sevClass = (s) => `adx-sev adx-sev-${String(s || 'info').toLowerCase()}`;

const AXIS_LABEL = {
  classical_security: 'Classical security',
  quantum_vulnerability: 'Quantum risk',
  pqc_capability_implementation: 'PQC capability',
  compliance: 'Certificates & compliance',
};

// Fixes for the scanner's own rule ids (the policy rules carry their own).
const SCANNER_FIXES = {
  'TLS-DEPRECATED-PROTOCOL': ['Deprecated TLS/SSL version enabled', 'Turn off SSL 2.0/3.0 and TLS 1.0/1.1. Allow TLS 1.2 and TLS 1.3 only.'],
  'TLS-1.3-MISSING': ['TLS 1.3 not enabled', 'Enable TLS 1.3. It is required for hybrid post-quantum key exchange (ML-KEM).'],
  'TLS-WEAK-CIPHERS': ['Weak cipher suites accepted', 'Remove RC4, DES, 3DES, NULL, EXPORT and anonymous suites. Keep AES-GCM or ChaCha20-Poly1305 with ECDHE.'],
  'TLS-HEARTBLEED': ['Heartbleed (CVE-2014-0160)', 'Patch OpenSSL on the server now, restart the service, then replace the certificate and private key and revoke the old certificate.'],
  'TLS-INSECURE-RENEGOTIATION': ['Insecure TLS renegotiation', 'Update the TLS library or turn off client-initiated renegotiation so only secure renegotiation (RFC 5746) is allowed.'],
  'TLS-COMPRESSION': ['TLS compression enabled (CRIME)', 'Turn off TLS-level compression in the server or TLS library settings.'],
  'CERT-EXPIRED': ['Certificate expired', 'Issue and install a new certificate. Check the clock on the device if the dates look wrong.'],
  'CERT-NOT-YET-VALID': ['Certificate not yet valid', 'Check the device clock, or reissue the certificate with a correct start date.'],
  'CERT-SELF-SIGNED': ['Self-signed certificate', 'Replace with a certificate from your internal or public CA so clients can verify it.'],
  'CERT-WEAK-SIGNATURE': ['Certificate signed with MD5/SHA-1', 'Reissue the certificate signed with SHA-256 or stronger.'],
  'CERT-SHORT-RSA-KEY': ['RSA key under 2048 bits', 'Reissue with RSA 3072-bit or ECDSA P-256 or stronger.'],
  'PQC-NO-HYBRID-KEX': ['No post-quantum key exchange', 'Upgrade to a TLS stack with ML-KEM (e.g. OpenSSL 3.5+) and enable X25519MLKEM768.'],
  'SSH-WEAK-ALGORITHMS': ['Weak SSH algorithms', 'Remove SHA-1 key exchange, ssh-rsa/DSA host keys, CBC/3DES ciphers and MD5 / SHA-1 MACs.'],
  'SSH-NO-PQC-KEX': ['No post-quantum SSH key exchange', 'Upgrade OpenSSH to 9.9+ and enable mlkem768x25519-sha256.'],
  'STARTTLS-NOT-OFFERED': ['STARTTLS not offered', 'Enable STARTTLS on the service, or move clients to the TLS port.'],
  'DNSSEC-UNSIGNED': ['DNS zone not signed', 'Sign the zone with DNSSEC (ECDSA P-256 or Ed25519).'],
  'DNSSEC-NOT-PQC': ['DNSSEC keys are classical', 'Track post-quantum DNSSEC algorithms; plan key rollover when your DNS provider supports them.'],
  'IKE-WEAK-ACCEPTED': ['VPN accepts weak IKE settings', 'Remove DES, 3DES, MD5, SHA-1 and DH groups 1/2/5 from IKE proposals.'],
  'IKEV1-ENABLED': ['VPN answers IKEv1', 'Move peers to IKEv2 and turn IKEv1 off.'],
  'IKE-NO-PQC': ['VPN has no ML-KEM', 'Enable an ML-KEM additional key exchange (RFC 9370) or a post-quantum PPK where the firmware supports it.'],
  'MSSQL-NO-ENCRYPTION': ['SQL Server without encryption', 'Install a certificate and turn on Force Encryption.'],
  'MSSQL-ENCRYPTION-NOT-FORCED': ['SQL Server encryption not forced', 'Turn on Force Encryption so clients cannot connect in clear text.'],
};

function useApi(path) {
  const [state, setState] = useState({ data: null, loading: true, error: '' });
  const load = useCallback(async () => {
    if (!path) return;
    setState((s) => ({ ...s, loading: true, error: '' }));
    try {
      const data = await apiFetch(path);
      setState({ data, loading: false, error: '' });
    } catch (err) {
      setState({ data: null, loading: false, error: err.message });
    }
  }, [path]);
  useEffect(() => { load(); }, [load]);
  return { ...state, reload: load };
}

function downloadCsv(name, header, rows) {
  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const csv = [header.map(esc).join(','), ...rows.map((r) => r.map(esc).join(','))].join('\n');
  const url = URL.createObjectURL(new Blob([csv], { type: 'text/csv' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

const fmtTime = (v) => {
  const d = new Date(v);
  if (!v || Number.isNaN(d.getTime())) return '—';
  return d.toLocaleString('en-GB', { day: '2-digit', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit' });
};
const cleanVer = (v) => String(v || '').replace(/\u001b\[[0-9;]*m/g, '').replace(/#\s*/, '').replace(/,\s*https?:\S+/, '').replace(/\(Library:.*\)/, '').replace(/\s+/g, ' ').trim();

function Loading({ state }) {
  if (state.loading) return <p className="esx-muted adx-pad">Loading…</p>;
  if (state.error) return <p className="esx-muted adx-pad esx-danger">Could not load: {state.error}</p>;
  return null;
}

function Stat({ label, value, sub }) {
  return (
    <div className="adx-stat">
      <strong>{value}</strong>
      <span>{label}</span>
      {sub && <small>{sub}</small>}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 1. Organization                                                    */
/* ------------------------------------------------------------------ */
function OrganizationSection({ ctx }) {
  const orgs = useApi('/api/enterprise/organizations');
  const users = useApi('/api/enterprise/users');
  const org = (orgs.data || [])[0];
  const [form, setForm] = useState(null);
  const [ret, setRet] = useState(null);
  const [saving, setSaving] = useState('');

  useEffect(() => {
    if (org) {
      setForm({ name: org.name || '', industry: org.industry || '', country: org.country || '' });
      setRet({ residency_region: org.residency_region || 'KSA-Riyadh', retention_days: org.retention_days || 365 });
    }
  }, [org]);

  if (!org || !form) return <section className="esx-card esx-grow"><Loading state={orgs} /></section>;

  const hosts = new Set((ctx.assets || []).filter((a) => !String(a.host || '').includes('/')).map((a) => a.host)).size;
  const saveOrg = async () => {
    setSaving('org');
    try {
      await apiFetch(`/api/enterprise/organizations/${org.id}`, { method: 'PUT', body: JSON.stringify(form) });
      ctx.setMessage?.({ type: 'ok', text: 'Organization saved.' });
      orgs.reload();
    } catch (err) {
      ctx.setMessage?.({ type: 'error', text: err.message });
    } finally { setSaving(''); }
  };
  const saveRet = async () => {
    setSaving('ret');
    try {
      await apiFetch('/api/enterprise/residency-retention', {
        method: 'PUT',
        body: JSON.stringify({ ...ret, backup_policy: org.backup_policy_json ? JSON.parse(org.backup_policy_json) : undefined }),
      });
      ctx.setMessage?.({ type: 'ok', text: 'Data location and retention saved.' });
      orgs.reload();
    } catch (err) {
      ctx.setMessage?.({ type: 'error', text: err.message });
    } finally { setSaving(''); }
  };

  return (
    <div className="adx-grid-2">
      <div className="esx-col">
        <section className="esx-card">
          <div className="esx-head"><h3>Organization details</h3><span className="esx-pill">ID {org.id}</span></div>
          <div className="esx-body">
            <label className="esx-field"><span>Name</span><input type="text" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} /></label>
            <div className="adx-row-2">
              <label className="esx-field"><span>Industry</span><input type="text" value={form.industry} onChange={(e) => setForm({ ...form, industry: e.target.value })} /></label>
              <label className="esx-field"><span>Country</span><input type="text" value={form.country} onChange={(e) => setForm({ ...form, country: e.target.value })} /></label>
            </div>
            <p className="esx-muted esx-note">Created {fmtDate(org.created_at)}. The name is used in reports.</p>
          </div>
          <div className="esx-foot adx-foot"><button type="button" className="esx-btn-primary" disabled={saving === 'org' || !form.name.trim()} onClick={saveOrg}>{saving === 'org' ? 'Saving…' : 'Save details'}</button></div>
        </section>
        <section className="esx-card">
          <div className="esx-head"><h3>Data location &amp; retention</h3></div>
          <div className="esx-body">
            <div className="adx-row-2">
              <label className="esx-field"><span>Data location</span>
                <select value={ret.residency_region} onChange={(e) => setRet({ ...ret, residency_region: e.target.value })}>
                  {['KSA-Riyadh', 'UAE-Dubai', 'EU-Frankfurt', 'US-East', 'Customer-On-Premises'].map((r) => <option key={r}>{r}</option>)}
                </select>
              </label>
              <label className="esx-field"><span>Keep scan data (days)</span>
                <input type="text" inputMode="numeric" value={ret.retention_days} onChange={(e) => setRet({ ...ret, retention_days: e.target.value.replace(/\D/g, '') })} />
              </label>
            </div>
            <p className="esx-muted esx-note">Recorded for reports and audits (30–3650 days). Old data is not deleted automatically in this version.</p>
          </div>
          <div className="esx-foot adx-foot"><button type="button" className="esx-btn-ghost" disabled={saving === 'ret'} onClick={saveRet}>{saving === 'ret' ? 'Saving…' : 'Save'}</button></div>
        </section>
      </div>
      <section className="esx-card">
        <div className="esx-head"><h3>What this organization holds</h3></div>
        <div className="adx-stats">
          <Stat label="Applications" value={(ctx.savedScopes || []).length} />
          <Stat label="Hosts found" value={hosts} />
          <Stat label="Scans" value={(ctx.scans || []).length} />
          <Stat label="Scanners" value={(ctx.workers || []).length} sub={`${(ctx.workers || []).filter(isOnline).length} connected`} />
          <Stat label="Users" value={(users.data || []).length} />
        </div>
        <div className="arx-table adx-table">
          <table>
            <thead><tr><th>Application</th><th>Environment</th><th>Targets</th><th>Created</th></tr></thead>
            <tbody>
              {(ctx.savedScopes || []).map((s) => (
                <tr key={s.id}><td><strong>{s.application_name}</strong></td><td>{s.environment || '—'}</td><td>{s.target_count ?? (s.items || []).length}</td><td>{fmtDate(s.created_at)}</td></tr>
              ))}
              {!(ctx.savedScopes || []).length && <tr><td colSpan={4} className="esx-muted">No applications yet. Create one in Engagement &amp; Scope.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 2. Users & Permissions                                             */
/* ------------------------------------------------------------------ */
function UsersSection({ ctx }) {
  const users = useApi('/api/enterprise/users');
  const [form, setForm] = useState({ username: '', password: '', role: 'analyst' });
  const [saving, setSaving] = useState(false);
  const list = users.data || [];
  const counts = ROLES.reduce((m, r) => ({ ...m, [r.id]: list.filter((u) => String(u.role).toLowerCase() === r.id).length }), {});
  const valid = form.username.trim().length >= 3 && form.password.length >= 8;

  const add = async () => {
    setSaving(true);
    try {
      await apiFetch('/api/enterprise/users', { method: 'POST', body: JSON.stringify({ ...form, username: form.username.trim() }) });
      ctx.setMessage?.({ type: 'ok', text: `User ${form.username.trim()} saved as ${form.role}.` });
      setForm({ username: '', password: '', role: 'analyst' });
      users.reload();
    } catch (err) {
      ctx.setMessage?.({ type: 'error', text: err.message });
    } finally { setSaving(false); }
  };

  return (
    <div className="adx-grid-users">
      <div className="esx-col">
        <section className="esx-card esx-grow">
          <div className="esx-head"><h3>Users</h3><span className="esx-pill">{list.length}</span></div>
          <Loading state={users} />
          <div className="arx-table adx-table">
            <table>
              <thead><tr><th>User</th><th>Role</th><th>Status</th><th>Last sign-in</th></tr></thead>
              <tbody>
                {list.map((u) => (
                  <tr key={u.id}>
                    <td><strong>{u.username}</strong><small className="adx-sub">Added {fmtDate(u.created_at)}</small></td>
                    <td><span className="esx-chip">{u.role}</span></td>
                    <td>{u.is_active ? <span className="adx-ok">Active</span> : <span className="esx-muted">Disabled</span>}</td>
                    <td>{u.last_login_at ? fmtTime(u.last_login_at) : 'Never'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
        <section className="esx-card">
          <div className="esx-head"><h3>Add or change a user</h3></div>
          <div className="esx-body">
            <div className="adx-row-3">
              <label className="esx-field"><span>Username</span><input type="text" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} autoComplete="off" /></label>
              <label className="esx-field"><span>Password (8+ characters)</span><input type="password" className="adx-input" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} autoComplete="new-password" /></label>
              <label className="esx-field"><span>Role</span>
                <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>{ROLES.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}</select>
              </label>
            </div>
            <p className="esx-muted esx-note">An existing username keeps its password; only the role changes.</p>
          </div>
          <div className="esx-foot adx-foot"><button type="button" className="esx-btn-primary" disabled={!valid || saving} onClick={add}>{saving ? 'Saving…' : 'Save user'}</button></div>
        </section>
      </div>
      <section className="esx-card">
        <div className="esx-head"><h3>What each role can do</h3><span className="esx-head-note esx-muted">Checked by the server on every request</span></div>
        <div className="arx-table adx-table adx-matrix">
          <table>
            <thead>
              <tr><th>Permission</th>{ROLES.map((r) => <th key={r.id} title={r.about}>{r.name}<small>{counts[r.id] || 0} user{counts[r.id] === 1 ? '' : 's'}</small></th>)}</tr>
            </thead>
            <tbody>
              {PERMS.map(([k, label]) => (
                <tr key={k}><td>{label}</td>{ROLES.map((r) => <td key={r.id}>{can(r.id, k) ? <span className="adx-yes">✓</span> : <span className="adx-no">—</span>}</td>)}</tr>
              ))}
            </tbody>
          </table>
        </div>
        <ul className="adx-roles">{ROLES.map((r) => <li key={r.id}><strong>{r.name}</strong> {r.about}</li>)}</ul>
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 3. Groups & Owners                                                  */
/* ------------------------------------------------------------------ */
function GroupsSection({ ctx }) {
  const orgs = useApi('/api/enterprise/organizations');
  const org = (orgs.data || [])[0];
  const [owners, setOwners] = useState({});
  const [dirty, setDirty] = useState(false);
  const [saving, setSaving] = useState(false);
  const [team, setTeam] = useState('');

  useEffect(() => { if (org) setOwners((org.settings || {}).owners || {}); }, [org]);

  const scopes = ctx.savedScopes || [];
  const teams = useMemo(() => {
    const m = new Map();
    for (const s of scopes) {
      const t = (owners[s.id]?.team || '').trim();
      if (t) m.set(t, (m.get(t) || 0) + 1);
    }
    return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [owners, scopes]);
  const unassigned = scopes.filter((s) => !(owners[s.id]?.team || '').trim()).length;
  const shown = scopes.filter((s) => !team || (team === '__none' ? !(owners[s.id]?.team || '').trim() : (owners[s.id]?.team || '').trim() === team));

  const setField = (id, k, v) => { setOwners((o) => ({ ...o, [id]: { ...(o[id] || {}), [k]: v } })); setDirty(true); };
  const save = async () => {
    setSaving(true);
    try {
      const clean = Object.fromEntries(Object.entries(owners).filter(([id]) => scopes.some((s) => s.id === id)));
      await apiFetch(`/api/enterprise/organizations/${org.id}`, { method: 'PUT', body: JSON.stringify({ settings: { ...(org.settings || {}), owners: clean } }) });
      ctx.setMessage?.({ type: 'ok', text: 'Owners saved.' });
      setDirty(false);
      orgs.reload();
    } catch (err) {
      ctx.setMessage?.({ type: 'error', text: err.message });
    } finally { setSaving(false); }
  };

  if (!org) return <section className="esx-card esx-grow"><Loading state={orgs} /></section>;

  return (
    <div className="adx-grid-side">
      <section className="esx-card">
        <div className="esx-head"><h3>Teams</h3><span className="esx-pill">{teams.length}</span></div>
        <ul className="hsx-apps">
          <li><button type="button" className={`adx-pick ${!team ? 'is-on' : ''}`} onClick={() => setTeam('')}><span>All applications</span><b>{scopes.length}</b></button></li>
          {teams.map(([t, n]) => <li key={t}><button type="button" className={`adx-pick ${team === t ? 'is-on' : ''}`} onClick={() => setTeam(t)}><span>{t}</span><b>{n}</b></button></li>)}
          <li><button type="button" className={`adx-pick ${team === '__none' ? 'is-on' : ''}`} onClick={() => setTeam('__none')}><span>No team yet</span><b>{unassigned}</b></button></li>
        </ul>
        <p className="esx-muted esx-note adx-pad">A team appears here once it is typed for an application.</p>
      </section>
      <section className="esx-card">
        <div className="esx-head">
          <h3>Owners per application</h3>
          <span className="esx-head-note esx-muted">Shown on reports and used to route fixes</span>
          <button type="button" className="esx-btn-primary esx-head-action" disabled={!dirty || saving} onClick={save}>{saving ? 'Saving…' : dirty ? 'Save changes' : 'Saved'}</button>
        </div>
        <div className="arx-table adx-table adx-edit">
          <table>
            <thead><tr><th>Application</th><th>Team / group</th><th>Business owner</th><th>Technical owner</th><th>Contact email</th></tr></thead>
            <tbody>
              {shown.map((s) => {
                const o = owners[s.id] || {};
                return (
                  <tr key={s.id}>
                    <td><strong>{s.application_name}</strong><small className="adx-sub">{s.environment || '—'} · created by {s.created_by || '—'}</small></td>
                    <td><input type="text" value={o.team || ''} placeholder="e.g. Infrastructure" onChange={(e) => setField(s.id, 'team', e.target.value)} /></td>
                    <td><input type="text" value={o.business_owner || ''} placeholder="Name" onChange={(e) => setField(s.id, 'business_owner', e.target.value)} /></td>
                    <td><input type="text" value={o.technical_owner || ''} placeholder="Name" onChange={(e) => setField(s.id, 'technical_owner', e.target.value)} /></td>
                    <td><input type="text" value={o.email || ''} placeholder="team@company.com" onChange={(e) => setField(s.id, 'email', e.target.value)} /></td>
                  </tr>
                );
              })}
              {!shown.length && <tr><td colSpan={5} className="esx-muted">No applications here.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 4. Cryptographic Policies                                           */
/* ------------------------------------------------------------------ */
function PoliciesSection() {
  const rules = useApi('/api/enterprise/rules');
  const risks = useApi('/api/risk/register');
  const list = useMemo(() => [...((rules.data || {}).rules || [])].sort((a, b) => (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9)), [rules.data]);
  const open = useMemo(() => {
    const m = {};
    for (const r of (Array.isArray(risks.data) ? risks.data : [])) if (r.state !== 'Closed' && r.state !== 'Accepted') m[r.rule_id] = (m[r.rule_id] || 0) + 1;
    return m;
  }, [risks.data]);
  const [pick, setPick] = useState('');
  const rule = list.find((r) => r.rule_id === pick) || list[0];

  if (!rule) return <section className="esx-card esx-grow"><Loading state={rules} /></section>;
  const params = Object.entries(rule.parameters || {});

  return (
    <div className="adx-grid-side adx-side-wide">
      <section className="esx-card">
        <div className="esx-head"><h3>Policy rules</h3><span className="esx-pill">v{rules.data.ruleset_version}</span></div>
        <ul className="hsx-apps">
          {list.map((r) => (
            <li key={r.rule_id}>
              <button type="button" className={`adx-pick adx-pick-rule ${rule.rule_id === r.rule_id ? 'is-on' : ''}`} onClick={() => setPick(r.rule_id)}>
                <span><em className={sevClass(r.severity)}>{r.severity}</em> {r.title}</span>
                <b title="Open findings">{open[r.rule_id] || 0}</b>
              </button>
            </li>
          ))}
        </ul>
      </section>
      <section className="esx-card">
        <div className="esx-head">
          <h3>{rule.title}</h3>
          <span className={sevClass(rule.severity)}>{rule.severity}</span>
        </div>
        <div className="esx-body esx-scroll adx-detail">
          <div className="adx-kv">
            <div><span>Rule</span><code>{rule.rule_id}</code></div>
            <div><span>Area</span>{AXIS_LABEL[rule.axis] || rule.axis}</div>
            <div><span>Open findings</span>{open[rule.rule_id] || 0}</div>
            <div><span>Evidence needed</span>{(rule.evidence_required || []).map((e) => e.replace(/_/g, ' ')).join(', ') || '—'}</div>
          </div>
          <h5>Why it matters</h5>
          <p>{rule.rationale}</p>
          {params.length > 0 && (
            <>
              <h5>What the rule checks</h5>
              <ul className="adx-params">
                {params.map(([k, v]) => <li key={k}><span>{k.replace(/_/g, ' ')}</span><b>{Array.isArray(v) ? v.join(', ') : typeof v === 'object' ? JSON.stringify(v) : String(v)}</b></li>)}
              </ul>
            </>
          )}
          <h5>What to change</h5>
          <p>{rule.migration_direction}</p>
          <h5>Sources</h5>
          <ul className="adx-sources">
            {(rule.authoritative_sources || []).map((s, i) => <li key={i}><b>{s.authority} {s.document}</b>{s.title ? ` — ${s.title}` : ''}{s.version ? ` (${s.version})` : ''}{s.section ? `, §${s.section}` : ''}</li>)}
          </ul>
          <p className="esx-muted esx-note">Rules are applied to every scan result. They are part of the server release and cannot be edited here.</p>
        </div>
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 5. Assessment Methodology & 6. Risk settings (share one config)     */
/* ------------------------------------------------------------------ */
function useMethodology(ctx) {
  const meth = useApi('/api/enterprise/methodology');
  const active = (meth.data || []).find((m) => m.is_active) || (meth.data || [])[0];
  const save = async (patch, okText) => {
    const config = { ...(active?.config || {}), ...patch };
    await apiFetch('/api/enterprise/methodology', { method: 'PUT', body: JSON.stringify({ version: active.version, name: active.name, config }) });
    ctx.setMessage?.({ type: 'ok', text: okText });
    meth.reload();
    ctx.onRefresh?.();
  };
  return { meth, active, save };
}

const DIMENSION_TEXT = {
  discovery_coverage: 'How much of the scope was actually scanned.',
  exposure: 'Weak protocols, ciphers and certificates found.',
  pqc_capability_negotiation: 'Whether services accept post-quantum key exchange.',
  hybrid_implementation: 'Use of hybrid (classical + ML-KEM) key exchange.',
  crypto_agility: 'How easily algorithms can be swapped.',
  vendor_readiness: 'Vendor support for post-quantum algorithms.',
  hndl_risk: 'Harvest-now-decrypt-later exposure from data lifetime.',
  migration_execution: 'Progress on planned migration actions.',
  governance_compliance: 'Mapping to the active compliance frameworks.',
};

function MethodologySection({ ctx }) {
  const { meth, active, save } = useMethodology(ctx);
  const [gates, setGates] = useState(null);
  const [saving, setSaving] = useState(false);
  useEffect(() => { if (active) setGates({ ...(active.config.minimum_evidence_gates || {}) }); }, [active]);
  if (!active || !gates) return <section className="esx-card esx-grow"><Loading state={meth} /></section>;
  const cfg = active.config || {};
  const doSave = async () => {
    setSaving(true);
    try {
      await save({ minimum_evidence_gates: { ...gates, min_assessed_assets: Number(gates.min_assessed_assets) || 1, min_discovery_coverage_pct: Math.min(100, Number(gates.min_discovery_coverage_pct) || 0) } }, 'Methodology saved. Scores are recalculated.');
    } catch (err) { ctx.setMessage?.({ type: 'error', text: err.message }); } finally { setSaving(false); }
  };
  const toggle = (k) => setGates((g) => ({ ...g, [k]: !g[k] }));

  return (
    <div className="adx-grid-2">
      <section className="esx-card">
        <div className="esx-head"><h3>{active.name}</h3><span className="esx-pill">{active.version}</span></div>
        <div className="esx-body esx-scroll">
          <p className="esx-muted">Readiness is built from these {(cfg.dimensions || []).length} areas:</p>
          <ol className="adx-dims">
            {(cfg.dimensions || []).map((d) => <li key={d}><b>{d.replace(/_/g, ' ').replace(/\bpqc\b/, 'PQC').replace(/\bhndl\b/, 'HNDL')}</b><span>{DIMENSION_TEXT[d] || ''}</span></li>)}
          </ol>
          <button type="button" className="arx-link" onClick={() => ctx.navigate?.('methodology', 'help-method')}>Full methodology in Help &amp; Support →</button>
        </div>
      </section>
      <div className="esx-col">
        <section className="esx-card">
          <div className="esx-head"><h3>When a score is shown</h3></div>
          <div className="esx-body">
            <p className="esx-muted esx-note">If a rule below is not met, dashboards show “not enough evidence” instead of a score.</p>
            <div className="adx-row-2">
              <label className="esx-field"><span>Minimum assessed hosts</span><input type="text" inputMode="numeric" value={gates.min_assessed_assets ?? ''} onChange={(e) => setGates({ ...gates, min_assessed_assets: e.target.value.replace(/\D/g, '') })} /></label>
              <label className="esx-field"><span>Minimum scan coverage (%)</span><input type="text" inputMode="numeric" value={gates.min_discovery_coverage_pct ?? ''} onChange={(e) => setGates({ ...gates, min_discovery_coverage_pct: e.target.value.replace(/\D/g, '') })} /></label>
            </div>
            <label className="esx-check"><input type="checkbox" checked={Boolean(gates.require_pqc_probe_for_readiness_score)} onChange={() => toggle('require_pqc_probe_for_readiness_score')} /> Needs at least one post-quantum check</label>
            <label className="esx-check"><input type="checkbox" checked={Boolean(gates.require_confidentiality_lifetime_for_hndl_score)} onChange={() => toggle('require_confidentiality_lifetime_for_hndl_score')} /> HNDL score needs a data lifetime in Business Priorities</label>
          </div>
          <div className="esx-foot adx-foot"><button type="button" className="esx-btn-primary" disabled={saving} onClick={doSave}>{saving ? 'Saving…' : 'Save'}</button></div>
        </section>
        <section className="esx-card esx-grow">
          <div className="esx-head"><h3>Versions</h3></div>
          <div className="arx-table adx-table adx-wrap">
            <table>
              <thead><tr><th>Version</th><th>Name</th><th>Since</th><th>State</th></tr></thead>
              <tbody>{(meth.data || []).map((m) => <tr key={m.version}><td><code>{m.version}</code></td><td>{m.name}</td><td>{fmtDate(m.created_at)}</td><td>{m.is_active ? <span className="adx-ok">Active</span> : 'Old'}</td></tr>)}</tbody>
            </table>
          </div>
        </section>
      </div>
    </div>
  );
}

function RiskSettingsSection({ ctx }) {
  const { meth, active, save } = useMethodology(ctx);
  const rules = useApi('/api/enterprise/rules');
  const [v, setV] = useState(null);
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    if (active) setV({ urgent: active.config.expiring_windows_days?.urgent ?? 30, horizon: active.config.quantum_horizon_years_default ?? 10 });
  }, [active]);
  if (!active || !v) return <section className="esx-card esx-grow"><Loading state={meth} /></section>;
  const sevCount = ((rules.data || {}).rules || []).reduce((m, r) => ({ ...m, [r.severity]: (m[r.severity] || 0) + 1 }), {});
  const doSave = async () => {
    setSaving(true);
    try {
      await save({
        expiring_windows_days: { ...(active.config.expiring_windows_days || {}), urgent: Math.max(1, Number(v.urgent) || 30) },
        quantum_horizon_years_default: Math.max(1, Math.min(40, Number(v.horizon) || 10)),
      }, 'Risk settings saved. Dashboards are recalculated.');
    } catch (err) { ctx.setMessage?.({ type: 'error', text: err.message }); } finally { setSaving(false); }
  };

  return (
    <div className="adx-grid-2">
      <section className="esx-card">
        <div className="esx-head"><h3>Rating values</h3></div>
        <div className="esx-body">
          <label className="esx-field"><span>Certificate “expiring soon” (days)</span>
            <input type="text" inputMode="numeric" value={v.urgent} onChange={(e) => setV({ ...v, urgent: e.target.value.replace(/\D/g, '') })} />
          </label>
          <p className="esx-muted esx-note">Certificates that end within this many days are counted as Expiring soon on dashboards and in the Certificate Inventory.</p>
          <label className="esx-field"><span>Quantum threat horizon (years)</span>
            <input type="text" inputMode="numeric" value={v.horizon} onChange={(e) => setV({ ...v, horizon: e.target.value.replace(/\D/g, '') })} />
          </label>
          <p className="esx-muted esx-note">Expected years until a quantum computer can break RSA/ECC. Data that must stay secret longer than this (plus migration time) is marked as HNDL exposed. Default 10.</p>
        </div>
        <div className="esx-foot adx-foot"><button type="button" className="esx-btn-primary" disabled={saving} onClick={doSave}>{saving ? 'Saving…' : 'Save'}</button></div>
      </section>
      <section className="esx-card">
        <div className="esx-head"><h3>How risks are rated</h3></div>
        <div className="esx-body esx-scroll">
          <ul className="adx-scale">
            {['Critical', 'High', 'Medium', 'Low'].map((s) => (
              <li key={s}><span className={sevClass(s)}>{s}</span><span>{{
                Critical: 'Broken today: fix now (e.g. DES, MD5 signature, expired certificate).',
                High: 'Weak or deprecated: plan the fix soon (e.g. TLS 1.0/1.1, 3DES, classical key exchange).',
                Medium: 'Needs attention in the migration plan (e.g. classical signatures).',
                Low: 'Small margin issue (e.g. 128-bit symmetric keys against Grover).',
              }[s]}</span><b>{sevCount[s] || 0} rule{sevCount[s] === 1 ? '' : 's'}</b></li>
            ))}
          </ul>
          <p className="esx-muted esx-note">Each finding keeps the severity from its rule. A person can change it on the Quantum Risk Register; the original stays recorded.</p>
          <button type="button" className="arx-link" onClick={() => ctx.navigate?.('register', 'diag-risk')}>Open Quantum Risk Register →</button>
        </div>
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 7. Remediation Catalogue                                            */
/* ------------------------------------------------------------------ */
function RemediationSection() {
  const rules = useApi('/api/enterprise/rules');
  const risks = useApi('/api/risk/register');
  const [q, setQ] = useState('');
  const [onlyOpen, setOnlyOpen] = useState(true);

  const rows = useMemo(() => {
    const riskList = Array.isArray(risks.data) ? risks.data : [];
    const m = new Map();
    for (const r of ((rules.data || {}).rules || [])) m.set(r.rule_id, { id: r.rule_id, title: r.title, severity: r.severity, fix: r.migration_direction, open: 0, hosts: new Set() });
    for (const [id, [title, fix]] of Object.entries(SCANNER_FIXES)) if (!m.has(id)) m.set(id, { id, title, severity: '', fix, open: 0, hosts: new Set() });
    for (const r of riskList) {
      if (!m.has(r.rule_id)) m.set(r.rule_id, { id: r.rule_id, title: r.payload?.title || r.rule_id, severity: '', fix: r.payload?.migration_direction || '', open: 0, hosts: new Set() });
      const row = m.get(r.rule_id);
      if (r.state !== 'Closed' && r.state !== 'Accepted') { row.open += 1; row.hosts.add(r.asset_id); }
      if (!row.severity) row.severity = r.effective_severity || r.automated_severity;
    }
    return [...m.values()].sort((a, b) => b.open - a.open || (SEV_ORDER[a.severity] ?? 9) - (SEV_ORDER[b.severity] ?? 9));
  }, [rules.data, risks.data]);

  const shown = rows.filter((r) => (!onlyOpen || r.open > 0) && (!q || `${r.id} ${r.title} ${r.fix}`.toLowerCase().includes(q.toLowerCase())));
  const totalOpen = rows.reduce((n, r) => n + r.open, 0);

  return (
    <section className="esx-card esx-grow">
      <div className="esx-head">
        <h3>Fixes by finding</h3>
        <span className="esx-pill">{totalOpen} open findings</span>
        <div className="esx-head-action adx-tools">
          <div className="esx-seg">
            <button type="button" className={onlyOpen ? 'is-on' : ''} onClick={() => setOnlyOpen(true)}>Found in scans</button>
            <button type="button" className={!onlyOpen ? 'is-on' : ''} onClick={() => setOnlyOpen(false)}>All ({rows.length})</button>
          </div>
          <input type="text" className="adx-search" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} />
          <button type="button" className="esx-btn-ghost" onClick={() => downloadCsv('remediation-catalogue.csv', ['Rule', 'Finding', 'Severity', 'Open', 'Fix'], shown.map((r) => [r.id, r.title, r.severity, r.open, r.fix]))}>CSV</button>
        </div>
      </div>
      <Loading state={risks.loading ? risks : rules} />
      <div className="arx-table adx-table adx-wrap">
        <table>
          <thead><tr><th>Finding</th><th>Severity</th><th>Open</th><th>What to change</th></tr></thead>
          <tbody>
            {shown.map((r) => (
              <tr key={r.id}>
                <td><strong>{r.title}</strong><small className="adx-sub"><code>{r.id}</code></small></td>
                <td>{r.severity ? <span className={sevClass(r.severity)}>{r.severity}</span> : '—'}</td>
                <td>{r.open}</td>
                <td>{r.fix || '—'}</td>
              </tr>
            ))}
            {!shown.length && <tr><td colSpan={4} className="esx-muted">Nothing matches.</td></tr>}
          </tbody>
        </table>
      </div>
    </section>
  );
}

/* ------------------------------------------------------------------ */
/* 8. Compliance Frameworks                                            */
/* ------------------------------------------------------------------ */
function ComplianceSection({ ctx }) {
  const comp = useApi('/api/enterprise/compliance');
  const [pick, setPick] = useState('');
  const [confirm, setConfirm] = useState(false);
  const [saving, setSaving] = useState(false);
  const baselines = (comp.data || {}).baselines || [];
  const b = baselines.find((x) => x.id === pick) || baselines[0];
  useEffect(() => setConfirm(false), [b?.id]);
  if (!b) return <section className="esx-card esx-grow"><Loading state={comp} /></section>;

  const controls = Array.isArray(b.controls) ? b.controls : (() => { try { return JSON.parse(b.controls_json || '[]'); } catch { return []; } })();
  const evals = ((comp.data || {}).evaluations || []).filter((e) => e.baseline_id === b.id);
  const evalFor = (cid) => evals.find((e) => e.control === cid);

  const setActive = async (on) => {
    setSaving(true);
    try {
      await apiFetch(`/api/enterprise/baselines/${encodeURIComponent(b.id)}/validate-activate`, { method: 'POST', body: JSON.stringify({ is_active: on, applicability_confirmed: on ? confirm : Boolean(b.is_validated) }) });
      ctx.setMessage?.({ type: 'ok', text: `${b.name} ${on ? 'turned on' : 'turned off'}.` });
      comp.reload();
      ctx.onRefresh?.();
    } catch (err) { ctx.setMessage?.({ type: 'error', text: err.message }); } finally { setSaving(false); }
  };

  return (
    <div className="adx-grid-side adx-side-wide">
      <section className="esx-card">
        <div className="esx-head"><h3>Frameworks</h3><span className="esx-pill">{baselines.filter((x) => x.is_active).length} on</span></div>
        <ul className="hsx-apps">
          {baselines.map((x) => (
            <li key={x.id}>
              <button type="button" className={`adx-pick adx-pick-rule ${b.id === x.id ? 'is-on' : ''}`} onClick={() => setPick(x.id)}>
                <span><em className={`adx-state ${x.is_active ? 'is-on' : ''}`}>{x.is_active ? 'On' : 'Off'}</em> {x.name}<small className="adx-sub">{x.authority}</small></span>
              </button>
            </li>
          ))}
        </ul>
      </section>
      <section className="esx-card">
        <div className="esx-head">
          <h3>{b.name}</h3>
          <span className={`adx-state ${b.is_active ? 'is-on' : ''}`}>{b.is_active ? 'On' : 'Off'}</span>
        </div>
        <div className="esx-body adx-detail">
          <div className="adx-kv">
            <div><span>Authority</span>{b.authority}</div>
            <div><span>Document</span>{b.framework_code}</div>
            <div><span>Version</span>{b.version}</div>
            <div><span>Applies to</span>{b.jurisdiction}</div>
          </div>
          <p className="esx-muted esx-note">{b.applicability_notes}</p>
        </div>
        <div className="arx-table adx-table adx-wrap">
          <table>
            <thead><tr><th>Control</th><th>Requirement</th><th>Result from scans</th></tr></thead>
            <tbody>
              {controls.map((c) => {
                const e = evalFor(c.control_id);
                return (
                  <tr key={c.control_id}>
                    <td><code>{c.control_id}</code></td>
                    <td>{c.requirement}</td>
                    <td>{!b.is_active ? <span className="esx-muted">Turn on to check</span>
                      : !e ? <span className="esx-muted">Needs manual check</span>
                      : e.affected_assets_count > 0 ? <span className="adx-bad">{e.affected_assets_count} host{e.affected_assets_count === 1 ? '' : 's'} fail</span>
                      : <span className="adx-ok">No failures</span>}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        <div className="esx-foot adx-foot adx-foot-split">
          {b.is_active ? (
            <>
              <span className="esx-muted esx-note">Turned on by {b.validated_by || '—'} · {fmtDate(b.validated_at)}</span>
              <button type="button" className="esx-btn-ghost" disabled={saving} onClick={() => setActive(false)}>Turn off</button>
            </>
          ) : (
            <>
              <label className="esx-check"><input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} /> I checked these requirements and they apply to our organization</label>
              <button type="button" className="esx-btn-primary" disabled={!confirm || saving} onClick={() => setActive(true)}>Turn on</button>
            </>
          )}
        </div>
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 9. Integrations                                                     */
/* ------------------------------------------------------------------ */
function IntegrationsSection({ ctx }) {
  const setup = useApi('/api/workers/setup-info');
  const base = setup.data?.saas_api_url || `${window.location.origin}/api`;
  const online = (ctx.workers || []).filter(isOnline).length;
  const done = (ctx.scans || []).filter((s) => /^Completed|Partially/.test(s.status || '')).length;
  const items = [
    { name: 'Scanners', dir: 'In', state: online ? `${online} connected` : 'None connected', on: online > 0, how: 'Scanners call this server over HTTPS with a scanner token and send results back.', go: ['setup', 'disc-setup', 'Collection Setup'] },
    { name: 'CBOM import (CycloneDX 1.6 / 1.7)', dir: 'In', state: 'Available', on: true, how: 'Upload a CBOM made by another tool. Its algorithms, certificates and keys are added to the inventory.', api: 'POST /api/cbom/ingest', go: ['start', 'disc-run', 'Run Scan / Import'] },
    { name: 'CBOM export per scan', dir: 'Out', state: `${done} scans ready`, on: done > 0, how: 'Download a CycloneDX 1.6 or 1.7 CBOM for any finished scan from Scan History → Inspect → CBOM.', api: 'GET /api/scans/{id}/cbom', go: ['history', 'disc-history', 'Scan History'] },
    { name: 'Reports', dir: 'Out', state: 'Available', on: true, how: 'Executive and inventory reports from Progress & Reporting.', api: 'GET /api/reports/export', go: ['reporting', 'drv-prog', 'Progress & Reporting'] },
    { name: 'REST API', dir: 'In / Out', state: 'Available', on: true, how: 'Every screen uses this API. Send the admin token as “Authorization: Bearer …”.', api: base },
  ];
  return (
    <div className="adx-grid-2 adx-grid-integ">
      <section className="esx-card esx-grow">
        <div className="esx-head"><h3>Connections</h3></div>
        <ul className="adx-integ">
          {items.map((it) => (
            <li key={it.name}>
              <div className="adx-integ-top">
                <strong>{it.name}</strong>
                <span className="esx-chip">{it.dir}</span>
                <span className={`adx-state ${it.on ? 'is-on' : ''}`}>{it.state}</span>
              </div>
              <p>{it.how}</p>
              <div className="adx-integ-foot">
                {it.api && <code>{it.api}</code>}
                {it.go && <button type="button" className="arx-link" onClick={() => ctx.navigate?.(it.go[0], it.go[1])}>{it.go[2]} →</button>}
              </div>
            </li>
          ))}
        </ul>
      </section>
      <section className="esx-card">
        <div className="esx-head"><h3>Not available yet</h3></div>
        <div className="esx-body">
          <p className="esx-muted">These are not built in this version, so nothing is sent to them:</p>
          <ul className="adx-plain">
            <li>SIEM (Splunk, Sentinel, QRadar)</li>
            <li>Ticketing (Jira, ServiceNow)</li>
            <li>Email, Slack or Teams alerts</li>
            <li>Cloud key stores (AWS KMS, Azure Key Vault)</li>
            <li>Certificate managers (Venafi, AppViewX)</li>
          </ul>
          <p className="esx-muted esx-note">Until then, use the CSV / CBOM exports or the REST API to move data into these tools.</p>
        </div>
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 10. Sensor Packages                                                 */
/* ------------------------------------------------------------------ */
const TOOL_TEXT = {
  sslscan: 'TLS versions and cipher suites',
  openssl: 'TLS handshakes and ML-KEM groups',
  pqcscan: 'Post-quantum key exchange checks',
  'ssh-audit': 'SSH algorithms',
  'testssl.sh': 'Extra TLS checks',
  nmap: 'Port discovery (not in this image)',
  'cbom-lens': 'Source / file CBOM (not in this image)',
};

function SensorsSection({ ctx }) {
  const setup = useApi('/api/workers/setup-info');
  const s = setup.data || {};
  const workers = ctx.workers || [];
  const toolNames = [...new Set(workers.flatMap((w) => Object.keys(w.metadata?.tools || {})))].sort();
  return (
    <div className="adx-grid-2">
      <div className="esx-col">
        <section className="esx-card">
          <div className="esx-head"><h3>Packages</h3><span className={`adx-state ${s.bundle_ready ? 'is-on' : ''}`}>{s.bundle_ready ? 'Ready' : 'Missing'}</span></div>
          <Loading state={setup} />
          <div className="arx-table adx-table adx-wrap">
            <table>
              <thead><tr><th>Package</th><th>For</th><th>Contents</th></tr></thead>
              <tbody>
                <tr><td><strong>Windows setup</strong><small className="adx-sub">.bat file</small></td><td>Windows 10/11 + Docker Desktop</td><td>Downloads the scanner, writes its settings, builds and starts it</td></tr>
                <tr><td><strong>Linux setup</strong><small className="adx-sub">.sh file</small></td><td>Linux + Docker Engine</td><td>Same steps as Windows</td></tr>
                <tr><td><strong>Scanner bundle</strong><small className="adx-sub">tar.gz</small></td><td>Fetched by the setup file</td><td>{s.bundle_files || 0} source files, Dockerfile, scan tools</td></tr>
              </tbody>
            </table>
          </div>
          <div className="esx-body">
            <div className="adx-kv">
              <div><span>Scanner token</span>{s.token_configured ? <span className="adx-ok">Set on server</span> : <span className="adx-bad">Not set</span>}</div>
              <div><span>Checks for work every</span>{s.poll_interval || 60} seconds</div>
              <div><span>Default folder (Windows)</span><code>{s.default_windows_dir || '—'}</code></div>
              <div><span>Default folder (Linux)</span><code>{s.default_linux_dir || '—'}</code></div>
            </div>
          </div>
          <div className="esx-foot adx-foot"><button type="button" className="esx-btn-primary" onClick={() => ctx.navigate?.('setup', 'disc-setup')}>Download on Collection Setup →</button></div>
        </section>
      </div>
      <section className="esx-card">
        <div className="esx-head"><h3>Tools in installed scanners</h3><span className="esx-pill">{workers.length} scanner{workers.length === 1 ? '' : 's'}</span></div>
        <div className="arx-table adx-table adx-wrap">
          <table>
            <thead><tr><th>Tool</th><th>Used for</th>{workers.map((w) => <th key={w.id}>{w.id}</th>)}</tr></thead>
            <tbody>
              {toolNames.map((t) => (
                <tr key={t}>
                  <td><strong>{t}</strong></td>
                  <td>{TOOL_TEXT[t] || '—'}</td>
                  {workers.map((w) => {
                    const tool = (w.metadata?.tools || {})[t];
                    return <td key={w.id}>{tool?.available ? <span className="adx-ok">{cleanVer(tool.version).replace(new RegExp(`^${t}\\s*`, 'i'), '') || 'Installed'}</span> : <span className="esx-muted">Not installed</span>}</td>;
                  })}
                </tr>
              ))}
              {!workers.length && <tr><td colSpan={2} className="esx-muted">No scanner has connected yet.</td></tr>}
            </tbody>
          </table>
        </div>
        <p className="esx-muted esx-note adx-pad">Versions are reported by each scanner when it signs in.</p>
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 11. Notifications                                                   */
/* ------------------------------------------------------------------ */
const NOTIFY_ROWS = [
  ['scan_completed', 'Scan finished', 'When a scan completes, with or without warnings.'],
  ['scan_failed', 'Scan failed or cancelled', 'When a scan stops without results.'],
  ['scanner_offline', 'Scanner disconnected', 'When a scanner has not signed in for 5 minutes.'],
  ['scanner_online', 'Scanner connected', 'When a scanner signs in again.'],
];
const EVENT_ACTIONS = ['scan_completed', 'scan_failed', 'job_failed', 'scan_cancelled'];

function NotificationsSection({ ctx }) {
  const [prefs, setPrefs] = useState(getNotifyPrefs);
  const audit = useApi('/api/audit?limit=200');
  const flip = (k) => {
    const next = { ...prefs, [k]: !prefs[k] };
    setPrefs(next);
    setNotifyPrefs(next);
    ctx.setMessage?.({ type: 'ok', text: 'Notification setting saved.' });
  };
  const events = (Array.isArray(audit.data) ? audit.data : []).filter((a) => EVENT_ACTIONS.includes(a.action)).slice(0, 40);
  return (
    <div className="adx-grid-2">
      <section className="esx-card">
        <div className="esx-head"><h3>Show a pop-up when…</h3></div>
        <ul className="adx-toggles">
          {NOTIFY_ROWS.map(([k, label, about]) => (
            <li key={k}>
              <div><strong>{label}</strong><span>{about}</span></div>
              <button type="button" role="switch" aria-checked={prefs[k]} className={`adx-switch ${prefs[k] ? 'is-on' : ''}`} onClick={() => flip(k)}><i /></button>
            </li>
          ))}
        </ul>
        <p className="esx-muted esx-note adx-pad">Saved in this browser, and shown while the app is open. Email, Slack and Teams delivery are not available in this version.</p>
      </section>
      <section className="esx-card">
        <div className="esx-head"><h3>Recent scan events</h3><span className="esx-pill">{events.length}</span></div>
        <Loading state={audit} />
        <div className="arx-table adx-table adx-wrap">
          <table>
            <thead><tr><th>Time</th><th>Event</th><th>Details</th></tr></thead>
            <tbody>
              {events.map((a) => <tr key={a.id}><td className="adx-nowrap">{fmtTime(a.created_at)}</td><td className="adx-nowrap">{a.action.replace(/_/g, ' ')}</td><td>{a.details}</td></tr>)}
              {!audit.loading && !events.length && <tr><td colSpan={3} className="esx-muted">No scan events yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* 12. Audit Logs                                                      */
/* ------------------------------------------------------------------ */
const ACTION_GROUPS = [
  ['scan', 'Scans', /^(scan_|job_|request_)/],
  ['scope', 'Scopes', /^scope_/],
  ['scanner', 'Scanners', /^(worker_|scanner_)/],
  ['admin', 'Settings & users', /^(user_|organization_|methodology_|baseline_|residency_|backup_)/],
];

function AuditSection() {
  const audit = useApi('/api/audit?limit=1000');
  const [group, setGroup] = useState('');
  const [actor, setActor] = useState('');
  const [q, setQ] = useState('');
  const all = Array.isArray(audit.data) ? audit.data : [];
  const groupOf = (a) => (ACTION_GROUPS.find(([, , re]) => re.test(a.action)) || ['other'])[0];
  const actors = [...new Set(all.map((a) => a.actor))].sort();
  const rows = all.filter((a) => (!group || groupOf(a) === group) && (!actor || a.actor === actor)
    && (!q || `${a.action} ${a.subject} ${a.details} ${a.actor}`.toLowerCase().includes(q.toLowerCase())));
  const countG = (g) => all.filter((a) => groupOf(a) === g).length;
  const detailText = (d) => (typeof d === 'string' ? d : JSON.stringify(d));

  return (
    <>
      <div className="esx-bar">
        <div className="hsx-filters">
          <button type="button" className={`hsx-filter ${!group ? 'is-on' : ''}`} onClick={() => setGroup('')}>All <b>{all.length}</b></button>
          {ACTION_GROUPS.map(([g, label]) => <button key={g} type="button" className={`hsx-filter ${group === g ? 'is-on' : ''}`} onClick={() => setGroup(g)}>{label} <b>{countG(g)}</b></button>)}
          {countG('other') > 0 && <button type="button" className={`hsx-filter ${group === 'other' ? 'is-on' : ''}`} onClick={() => setGroup('other')}>Other <b>{countG('other')}</b></button>}
        </div>
        <div className="esx-bar-right">
          <select className="adx-select" value={actor} onChange={(e) => setActor(e.target.value)}>
            <option value="">All actors</option>
            {actors.map((x) => <option key={x}>{x}</option>)}
          </select>
          <input type="text" className="adx-search" placeholder="Search" value={q} onChange={(e) => setQ(e.target.value)} />
          <button type="button" className="esx-btn-ghost" onClick={() => downloadCsv('audit-log.csv', ['Time', 'Actor', 'Action', 'Subject', 'Details'], rows.map((a) => [a.created_at, a.actor, a.action, a.subject, detailText(a.details)]))}>CSV</button>
          <button type="button" className="esx-btn-ghost" onClick={audit.reload}>↻</button>
        </div>
      </div>
      <section className="esx-card esx-grow">
        <Loading state={audit} />
        <div className="arx-table adx-table adx-wrap">
          <table>
            <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Subject</th><th>Details</th></tr></thead>
            <tbody>
              {rows.map((a) => (
                <tr key={a.id}>
                  <td className="adx-nowrap">{fmtTime(a.created_at)}</td>
                  <td className="adx-nowrap">{a.actor}</td>
                  <td className="adx-nowrap"><span className="esx-chip">{a.action.replace(/_/g, ' ')}</span></td>
                  <td><code>{a.subject}</code></td>
                  <td>{detailText(a.details)}</td>
                </tr>
              ))}
              {!audit.loading && !rows.length && <tr><td colSpan={5} className="esx-muted">No entries match.</td></tr>}
            </tbody>
          </table>
        </div>
        <p className="esx-muted esx-note adx-pad">Showing the latest {all.length} entries. Entries cannot be edited or deleted.</p>
      </section>
    </>
  );
}

/* ------------------------------------------------------------------ */
/* 13. System Settings                                                 */
/* ------------------------------------------------------------------ */
function SystemSection({ ctx }) {
  const health = useApi('/api/health');
  const setup = useApi('/api/workers/setup-info');
  const gov = useApi('/api/enterprise/governance-security');
  const h = health.data || {};
  const migrations = (gov.data || {}).schema_migrations || [];
  return (
    <div className="adx-grid-2">
      <div className="esx-col">
        <section className="esx-card">
          <div className="esx-head"><h3>Appearance</h3></div>
          <div className="esx-body">
            <div className="esx-seg adx-seg-wide">
              <button type="button" className={ctx.theme !== 'dark' ? 'is-on' : ''} onClick={() => ctx.setTheme?.('light')}>Light</button>
              <button type="button" className={ctx.theme === 'dark' ? 'is-on' : ''} onClick={() => ctx.setTheme?.('dark')}>Dark</button>
            </div>
            <p className="esx-muted esx-note">Saved in this browser.</p>
          </div>
        </section>
        <section className="esx-card esx-grow">
          <div className="esx-head"><h3>Server</h3><button type="button" className="esx-btn-ghost esx-head-action" onClick={() => { health.reload(); setup.reload(); }}>↻ Check</button></div>
          <div className="esx-body">
            <div className="adx-kv adx-kv-1">
              <div><span>API</span>{health.error ? <span className="adx-bad">Not reachable</span> : h.status === 'ok' ? <span className="adx-ok">Running</span> : '…'}</div>
              <div><span>Database</span>{h.status === 'ok' ? <span className="adx-ok">Connected ({h.database})</span> : health.error ? <span className="adx-bad">{health.error}</span> : '…'}</div>
              <div><span>Scanners connected</span>{h.workers_online ?? '…'}</div>
              <div><span>Server time</span>{h.time ? fmtTime(h.time) : '…'}</div>
              <div><span>Server address</span><code>{setup.data?.saas_api_url || '—'}</code></div>
              <div><span>Scanner token</span>{setup.data ? (setup.data.token_configured ? <span className="adx-ok">Set</span> : <span className="adx-bad">Not set — scanners cannot connect</span>) : '…'}</div>
              <div><span>Scanner package</span>{setup.data ? (setup.data.bundle_ready ? <span className="adx-ok">Ready ({setup.data.bundle_files} files)</span> : <span className="adx-bad">Missing</span>) : '…'}</div>
              <div><span>Signed in as</span>{ctx.username || 'admin'}</div>
            </div>
          </div>
        </section>
      </div>
      <section className="esx-card">
        <div className="esx-head"><h3>Database updates applied</h3><span className="esx-pill">{migrations.length}</span></div>
        <Loading state={gov} />
        <div className="arx-table adx-table adx-wrap">
          <table>
            <thead><tr><th>Version</th><th>What changed</th><th>Applied</th></tr></thead>
            <tbody>{migrations.map((m) => <tr key={m.version}><td><code>{m.version}</code></td><td>{m.description}</td><td className="adx-nowrap">{fmtDate(m.applied_at)}</td></tr>)}</tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

const RENDER = {
  admin_org: OrganizationSection,
  users: UsersSection,
  admin_groups: GroupsSection,
  admin_policies: PoliciesSection,
  admin_methodology: MethodologySection,
  admin_risk: RiskSettingsSection,
  admin_remediation: RemediationSection,
  admin_compliance: ComplianceSection,
  admin_integrations: IntegrationsSection,
  admin_sensors: SensorsSection,
  admin_notifications: NotificationsSection,
  audit_logs: AuditSection,
  settings: SystemSection,
};

export default function AdminConsolePage({ section, ...ctx }) {
  const meta = ADMIN_SECTIONS.find((s) => s.id === section) || ADMIN_SECTIONS[0];
  const Body = RENDER[meta.id];
  return (
    <div className="esx adx">
      <Body key={meta.id} ctx={ctx} />
    </div>
  );
}
