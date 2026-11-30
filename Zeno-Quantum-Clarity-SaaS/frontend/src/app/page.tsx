'use client';

import React, { useEffect, useState } from 'react';
import { Shield, Menu, LogOut, Download } from 'lucide-react';

const API_BASE = process.env.NEXT_PUBLIC_API_BASE_URL || 'http://127.0.0.1:8000/api/v1';

const NAV_ITEMS = [
  'Executive Dashboard',
  'Organizations',
  'Applications',
  'Application Environments',
  'Infrastructure Inventory',
  'Scan Management',
  'Scanning Engines',
  'Scan Results',
  'Cryptographic Asset Register',
  'Certificate Inventory',
  'Quantum Readiness Assessment',
  'HNDL Risk Assessment',
  'Crypto-Agility Assessment',
  'Vendor PQC Readiness',
  'Compliance Assessment',
  'PQC Migration Roadmap',
  'Reports and Exports',
  'Notifications',
  'Audit Logs',
  'Administration',
  'API and Integrations',
  'Subscription and Usage',
];

export default function HomePage() {
  const [token, setToken] = useState<string>('');
  const [email, setEmail] = useState('admin@zeno.local');
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [activeNav, setActiveNav] = useState('Executive Dashboard');
  const [collapsed, setCollapsed] = useState(false);
  const [kpis, setKpis] = useState<Record<string, number>>({});
  const [cryptoAssets, setCryptoAssets] = useState<Array<Record<string, unknown>>>([]);
  const [roadmap, setRoadmap] = useState<Array<Record<string, unknown>>>([]);

  async function api(path: string, opts: RequestInit = {}) {
    const res = await fetch(`${API_BASE}${path}`, {
      ...opts,
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(opts.headers || {}),
      },
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.detail || 'Request failed');
    return data;
  }

  async function loadDashboard() {
    if (!token) return;
    try {
      const [d, c, m] = await Promise.all([
        api('/dashboard/executive'),
        api('/cryptographic-assets'),
        api('/migration-roadmap'),
      ]);
      setKpis(d);
      setCryptoAssets(c);
      setRoadmap(m);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : 'Failed to load');
    }
  }

  useEffect(() => {
    loadDashboard();
  }, [token]);

  async function handleLogin(e: React.FormEvent) {
    e.preventDefault();
    setError('');
    try {
      const res = await api('/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email, password }),
      });
      setToken(res.access_token);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Login failed');
    }
  }

  if (!token) {
    return (
      <div style={{ minHeight: '100vh', display: 'grid', placeItems: 'center', background: '#0e1d31', padding: 20 }}>
        <form onSubmit={handleLogin} style={{ width: 380, background: '#fff', borderRadius: 12, padding: 28 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 14 }}>
            <Shield size={28} color="#0d9488" />
            <div>
              <h1 style={{ margin: 0, fontSize: 19 }}>Zeno Quantum Clarity</h1>
              <small style={{ color: '#475569' }}>Enterprise SaaS Management</small>
            </div>
          </div>
          {error && <p style={{ color: '#b91c1c', fontSize: 13 }}>{error}</p>}
          <label style={{ display: 'block', marginBottom: 10, fontSize: 13 }}>
            Email
            <input value={email} onChange={(e) => setEmail(e.target.value)} style={{ width: '100%', padding: 8, border: '1px solid #cbd5e1', borderRadius: 6 }} />
          </label>
          <label style={{ display: 'block', marginBottom: 14, fontSize: 13 }}>
            Password
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} style={{ width: '100%', padding: 8, border: '1px solid #cbd5e1', borderRadius: 6 }} />
          </label>
          <button type="submit" style={{ width: '100%', padding: 10, background: '#0e1d31', color: '#fff', border: 0, borderRadius: 6, fontWeight: 600, cursor: 'pointer' }}>
            Sign in
          </button>
        </form>
      </div>
    );
  }

  return (
    <div style={{ display: 'grid', gridTemplateColumns: `${collapsed ? '64px' : '250px'} 1fr`, minHeight: '100vh' }}>
      <aside style={{ background: '#0e1d31', color: '#cfdeef', padding: 14, overflowY: 'auto' }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 16 }}>
          {!collapsed && <strong style={{ color: '#fff' }}>Zeno Quantum Clarity</strong>}
          <button onClick={() => setCollapsed(!collapsed)} style={{ background: 'transparent', border: 0, color: '#fff', cursor: 'pointer' }}>
            <Menu size={18} />
          </button>
        </div>
        {!collapsed && NAV_ITEMS.map((item) => (
          <button
            key={item}
            onClick={() => setActiveNav(item)}
            style={{
              display: 'block',
              width: '100%',
              textAlign: 'left',
              padding: '7px 10px',
              marginBottom: 2,
              borderRadius: 6,
              border: 0,
              background: activeNav === item ? '#1e3a5f' : 'transparent',
              color: activeNav === item ? '#fff' : '#cbd5e1',
              cursor: 'pointer',
              fontSize: 13,
            }}
          >
            {item}
          </button>
        ))}
      </aside>

      <main style={{ padding: 24 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 18 }}>
          <h1 style={{ margin: 0, fontSize: 24 }}>{activeNav}</h1>
          <div style={{ display: 'flex', gap: 8 }}>
            <a href={`${API_BASE}/reports/cbom.csv`} style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '7px 12px', background: '#fff', border: '1px solid #cbd5e1', borderRadius: 6, textDecoration: 'none', color: '#0e1d31', fontSize: 13 }}>
              <Download size={15} /> Export CBOM CSV
            </a>
            <button onClick={() => setToken('')} style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '7px 12px', background: '#fff', border: '1px solid #cbd5e1', borderRadius: 6, cursor: 'pointer' }}>
              <LogOut size={15} /> Sign out
            </button>
          </div>
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(170px, 1fr))', gap: 12, marginBottom: 18 }}>
          {[
            ['Applications', kpis.applications ?? 0],
            ['Infrastructure Assets', kpis.infrastructure_assets ?? 0],
            ['Scanners Online', kpis.scanners_online ?? 0],
            ['Crypto Implementations', kpis.crypto_implementations ?? 0],
            ['Quantum Vulnerable', kpis.quantum_vulnerable ?? 0],
            ['PQC / Hybrid', kpis.pqc_or_hybrid ?? 0],
            ['Open Migration Tasks', kpis.open_migration_tasks ?? 0],
          ].map(([label, val]) => (
            <div key={String(label)} style={{ background: '#fff', border: '1px solid #d6dfe9', borderRadius: 8, padding: 14 }}>
              <div style={{ fontSize: 12, color: '#475569' }}>{label}</div>
              <div style={{ fontSize: 24, fontWeight: 700 }}>{val}</div>
            </div>
          ))}
        </div>

        <div style={{ background: '#fff', border: '1px solid #d6dfe9', borderRadius: 8, padding: 16, marginBottom: 16 }}>
          <h2 style={{ marginTop: 0, fontSize: 16 }}>Cryptographic Asset Register &amp; Quantum Classification</h2>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
            <thead>
              <tr style={{ textAlign: 'left', borderBottom: '1px solid #e2e8f0' }}>
                <th style={{ padding: 8 }}>Endpoint</th>
                <th style={{ padding: 8 }}>Algorithm</th>
                <th style={{ padding: 8 }}>Claim Type</th>
                <th style={{ padding: 8 }}>Quantum Classification</th>
              </tr>
            </thead>
            <tbody>
              {cryptoAssets.map((c) => (
                <tr key={String(c.id)} style={{ borderBottom: '1px solid #f1f5f9' }}>
                  <td style={{ padding: 8 }}>{String(c.endpoint)}:{String(c.port)}</td>
                  <td style={{ padding: 8 }}><code>{String(c.algorithm)}</code></td>
                  <td style={{ padding: 8 }}>{String(c.claim_type)}</td>
                  <td style={{ padding: 8 }}>{String(c.quantum_classification)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div style={{ background: '#fff', border: '1px solid #d6dfe9', borderRadius: 8, padding: 16 }}>
          <h2 style={{ marginTop: 0, fontSize: 16 }}>PQC Migration Roadmap</h2>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 13 }}>
            <thead>
              <tr style={{ textAlign: 'left', borderBottom: '1px solid #e2e8f0' }}>
                <th style={{ padding: 8 }}>Priority</th>
                <th style={{ padding: 8 }}>Current Algorithm</th>
                <th style={{ padding: 8 }}>Target Mechanism</th>
                <th style={{ padding: 8 }}>Status</th>
              </tr>
            </thead>
            <tbody>
              {roadmap.map((t) => (
                <tr key={String(t.id)} style={{ borderBottom: '1px solid #f1f5f9' }}>
                  <td style={{ padding: 8 }}>{String(t.priority)}</td>
                  <td style={{ padding: 8 }}>{String(t.current_algorithm)}</td>
                  <td style={{ padding: 8 }}>{String(t.target_mechanism)}</td>
                  <td style={{ padding: 8 }}>{String(t.status)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </main>
    </div>
  );
}
