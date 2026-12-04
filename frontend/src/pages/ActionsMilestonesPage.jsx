import React, { useMemo, useState } from 'react';
import { sevBadge } from '../utils/uiHelpers.js';
import TablePagination, { usePagination } from '../components/TablePagination.jsx';

function parseTokens(str) {
  if (!str || str === 'N/A' || str === 'None' || str === 'Disabled') return [];
  return Array.from(
    new Set(
      String(str)
        .split(',')
        .map((s) => s.trim())
        .filter((s) => s && s !== 'N/A' && s !== 'None' && s !== 'Disabled')
    )
  );
}

function isExpiredOrEpoch(dateStr) {
  if (!dateStr || dateStr === 'N/A' || dateStr === '-') return false;
  const ts = Date.parse(dateStr);
  return Number.isFinite(ts) && ts < Date.now();
}

function extractFlatHosts(assets) {
  const map = new Map();
  for (const a of assets || []) {
    const latest = a.latest || null;
    const sub = latest?.discovered_hosts || [];
    const items = sub.length > 0
      ? sub.map((h) => ({
          ip: h.host || h.ip || a.id,
          openPorts: (h.open_ports || []).map((p) => Number(typeof p === 'object' ? p.port : p)),
          cs: h.crypto_summary || {},
          certs: (h.certificates || []).filter((c) => c.type !== 'short'),
          hybridGroups: h.hybrid_groups || [],
        }))
      : [
          {
            ip: a.id,
            openPorts: latest?.discovered_open_ports || (a.port > 0 ? [a.port] : []),
            cs: latest?.crypto_summary || {},
            certs: (latest?.certificates || []).filter((c) => c.type !== 'short'),
            hybridGroups: latest?.hybrid_groups || [],
          },
        ];

    for (const it of items) {
      const protos = [...parseTokens(it.cs.ssl_version), ...parseTokens(it.cs.tls_version)];
      const hasTls = protos.length > 0 || it.certs.length > 0;
      const existing = map.get(it.ip);
      if (!existing || (hasTls && !existing.hasTls)) {
        map.set(it.ip, { ...it, protos, hasTls });
      }
    }
  }
  return Array.from(map.values()).sort((a, b) => a.ip.localeCompare(b.ip));
}

function stateBucket(state) {
  const s = String(state || 'Open').toLowerCase();
  if (s.includes('resolv') || s.includes('mitigat') || s.includes('closed')) return 'resolved';
  if (s.includes('progress') || s.includes('remediat')) return 'progress';
  return 'open';
}

export default function ActionsMilestonesPage({ assets = [], risks = [], scans = [], updateTreatment, navigate }) {
  const [stateFilter, setStateFilter] = useState('ALL');
  const [search, setSearch] = useState('');

  const hosts = useMemo(() => extractFlatHosts(assets), [assets]);
  const tlsHosts = useMemo(() => hosts.filter((h) => h.hasTls), [hosts]);
  const completedScans = useMemo(
    () => (scans || []).filter((s) => /completed/i.test(String(s.status || ''))).length,
    [scans]
  );

  const milestones = useMemo(() => {
    const total = Math.max(1, hosts.length);
    const totalTls = Math.max(1, tlsHosts.length);

    const brokenCipherHosts = hosts
      .filter((h) => /ssl|rc4|des|3des|md5/i.test(`${h.cs.weak_algorithms_detected || ''} ${h.cs.ssl_version || ''} ${h.cs.certificate_signature_algorithm || ''}`))
      .map((h) => h.ip);

    const weakPkiHosts = hosts
      .filter((h) => String(h.cs.certificate_key_length || '').includes('1024') || isExpiredOrEpoch(h.cs.certificate_expiry_date))
      .map((h) => h.ip);

    const oldTlsHosts = hosts
      .filter((h) => h.protos.some((p) => /1\.0|1\.1/i.test(p)))
      .map((h) => h.ip);

    const plainHttpHosts = hosts
      .filter((h) => !h.hasTls && h.openPorts.some((p) => [80, 8080].includes(p)))
      .map((h) => h.ip);

    const nonPqcHosts = tlsHosts
      .filter((h) => (h.hybridGroups || []).length === 0)
      .map((h) => h.ip);

    const pctClean = (rem, denom) => Math.max(0, Math.min(100, Math.round(((denom - rem) / Math.max(1, denom)) * 100)));

    return [
      {
        id: 'MS-01',
        window: 'Completed',
        owner: 'Security Engineering',
        title: 'Discovery & CycloneDX 1.7 CBOM Baseline',
        status: completedScans > 0 ? 'Complete' : 'Pending',
        tone: completedScans > 0 ? 'blue' : 'high',
        pct: completedScans > 0 ? 100 : 0,
        remainingHosts: [],
        note: `${completedScans} completed scan(s) · ${hosts.length} hosts inventoried`,
      },
      {
        id: 'MS-02',
        window: 'Day 15 · Wave 1',
        owner: 'NetOps / AppSec',
        title: 'Eliminate SSL 3.0, RC4, DES, 3DES & MD5',
        status: hosts.length === 0 ? 'Pending' : brokenCipherHosts.length === 0 ? 'Complete' : 'At Risk',
        tone: brokenCipherHosts.length === 0 ? 'blue' : 'critical',
        pct: hosts.length === 0 ? 0 : pctClean(brokenCipherHosts.length, total),
        remainingHosts: brokenCipherHosts,
        note: brokenCipherHosts.length ? `${brokenCipherHosts.length} host(s) still exposing broken crypto` : 'All hosts clean of SSLv3/RC4/DES/MD5',
      },
      {
        id: 'MS-03',
        window: 'Day 30 · Wave 1',
        owner: 'PKI & Infrastructure',
        title: 'Replace 1024-bit RSA & Expired / Epoch Certs',
        status: tlsHosts.length === 0 ? 'Pending' : weakPkiHosts.length === 0 ? 'Complete' : 'At Risk',
        tone: weakPkiHosts.length === 0 ? 'blue' : 'critical',
        pct: tlsHosts.length === 0 ? 0 : pctClean(weakPkiHosts.length, totalTls),
        remainingHosts: weakPkiHosts,
        note: weakPkiHosts.length ? `${weakPkiHosts.length} host(s) require re-keying / clock sync` : 'All TLS certs >= 2048-bit & valid',
      },
      {
        id: 'MS-04',
        window: 'Day 60 · Wave 2',
        owner: 'Network Engineering',
        title: 'Retire TLS 1.0 & TLS 1.1 Across Fleet',
        status: tlsHosts.length === 0 ? 'Pending' : oldTlsHosts.length === 0 ? 'Complete' : 'In Progress',
        tone: oldTlsHosts.length === 0 ? 'blue' : 'high',
        pct: tlsHosts.length === 0 ? 0 : pctClean(oldTlsHosts.length, totalTls),
        remainingHosts: oldTlsHosts,
        note: oldTlsHosts.length ? `${oldTlsHosts.length} host(s) still accepting TLS 1.0/1.1` : 'TLS 1.2+ enforced across fleet',
      },
      {
        id: 'MS-05',
        window: 'Day 90 · Wave 2',
        owner: 'Platform / DevOps',
        title: 'Encrypt or Retire Plaintext HTTP Services',
        status: hosts.length === 0 ? 'Pending' : plainHttpHosts.length === 0 ? 'Complete' : 'In Progress',
        tone: plainHttpHosts.length === 0 ? 'blue' : 'high',
        pct: hosts.length === 0 ? 0 : pctClean(plainHttpHosts.length, total),
        remainingHosts: plainHttpHosts,
        note: plainHttpHosts.length ? `${plainHttpHosts.length} host(s) with no_tls_observed on HTTP ports` : 'Zero plaintext-only HTTP hosts',
      },
      {
        id: 'MS-06',
        window: 'Month 6–9 · Wave 3',
        owner: 'Cloud & Gateway Team',
        title: 'Enable Hybrid ML-KEM (FIPS 203) on TLS 1.3',
        status: tlsHosts.length === 0 ? 'Pending' : nonPqcHosts.length === 0 ? 'Complete' : 'Planned',
        tone: 'quantum',
        pct: tlsHosts.length === 0 ? 0 : pctClean(nonPqcHosts.length, totalTls),
        remainingHosts: nonPqcHosts,
        note: nonPqcHosts.length ? `${nonPqcHosts.length} TLS host(s) awaiting hybrid X25519MLKEM768` : 'Hybrid ML-KEM verified across TLS hosts',
      },
    ];
  }, [hosts, tlsHosts, completedScans]);

  const actions = useMemo(
    () =>
      (risks || []).map((r) => ({
        ...r,
        bucket: stateBucket(r.state),
        effSev: r.effective_severity || r.automated_severity || 'Unknown',
        owner: r.treatment?.owner || 'Unassigned',
        targetDate: r.treatment?.target_date || '—',
        updatedAt: r.treatment?.updated_at || r.last_seen || '—',
      })),
    [risks]
  );

  const openCount = actions.filter((a) => a.bucket === 'open').length;
  const progressCount = actions.filter((a) => a.bucket === 'progress').length;
  const resolvedCount = actions.filter((a) => a.bucket === 'resolved').length;
  const closurePct = actions.length > 0 ? Math.round((resolvedCount / actions.length) * 100) : 0;
  const msComplete = milestones.filter((m) => m.status === 'Complete').length;

  const filteredActions = useMemo(() => {
    const q = search.trim().toLowerCase();
    return actions.filter((a) => {
      if (stateFilter !== 'ALL' && a.bucket !== stateFilter) return false;
      if (q) {
        const hay = [a.asset_id, a.rule_id, a.component, a.owner, a.effSev, a.state].join(' ').toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [actions, stateFilter, search]);

  const actionsPaged = usePagination(filteredActions, 10);

  const exportCsv = () => {
    const header = ['Action ID', 'Asset', 'Rule', 'Component', 'Severity', 'State', 'Owner', 'Target Date'];
    const lines = [
      header.join(','),
      ...filteredActions.map((a) =>
        [a.id, a.asset_id, a.rule_id, a.component, a.effSev, a.state || 'Open', a.owner, a.targetDate]
          .map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`)
          .join(',')
      ),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = 'zeno-actions-milestones.csv';
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="eng-shell">
      {/* Executive Hero Banner */}
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              05 DRIVE · EXECUTION TRACKING, ACTIONS &amp; MILESTONES
            </span>
            <h2>Actions &amp; Milestones</h2>
            <p>
              Live evidence-backed remediation milestones and operational action queue tracking closure
              across classical TLS hardening, PKI modernization, and PQC rollout.
            </p>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{msComplete}/{milestones.length} Milestones Complete</span>
              <span className="diw-hero-pill cbom-pill-warn">{openCount} Open Actions</span>
              <span className="diw-hero-pill diw-hero-pill-live">{closurePct}% Closed</span>
            </div>
            <div className="ov-hero-btns">
              {navigate && (
                <button type="button" className="diw-hero-cta" onClick={() => navigate('start')}>
                  Trigger Re-Scan →
                </button>
              )}
              <button type="button" className="ov-hero-btn-ghost" onClick={exportCsv}>
                Export Actions CSV
              </button>
            </div>
          </div>
        </div>
      </section>

      {/* Executive KPI Strip */}
      <section className="ov-kpi-grid" aria-label="Actions and milestones summary">
        <div className="ov-kpi-card ov-kpi-blue">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Milestones</span>
            <span className="ov-kpi-tag">Program</span>
          </div>
          <strong className="ov-kpi-val">{msComplete}/{milestones.length}</strong>
          <small className="ov-kpi-sub">Evidence-verified milestones</small>
        </div>

        <div className="ov-kpi-card ov-kpi-critical">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Open Actions</span>
            <span className="ov-kpi-tag">Backlog</span>
          </div>
          <strong className="ov-kpi-val">{openCount}</strong>
          <small className="ov-kpi-sub">Awaiting engineering start</small>
        </div>

        <div className="ov-kpi-card ov-kpi-high">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">In Progress</span>
            <span className="ov-kpi-tag">Active</span>
          </div>
          <strong className="ov-kpi-val">{progressCount}</strong>
          <small className="ov-kpi-sub">Currently under remediation</small>
        </div>

        <div className="ov-kpi-card cbom-kpi-emerald">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Resolved</span>
            <span className="ov-kpi-tag">Closed</span>
          </div>
          <strong className="ov-kpi-val">{resolvedCount}</strong>
          <small className="ov-kpi-sub">Completed remediation items</small>
        </div>

        <div className="ov-kpi-card ov-kpi-quantum">
          <div className="ov-kpi-top">
            <span className="ov-kpi-label">Closure Rate</span>
            <span className="ov-kpi-tag">Drive</span>
          </div>
          <strong className="ov-kpi-val">{closurePct}%</strong>
          <small className="ov-kpi-sub">Overall risk treatment progress</small>
        </div>
      </section>

      {/* Panel 01: Live Evidence-Backed Milestones */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Program Milestones</h3>
            <p>Completion percentages automatically recalculate from your latest verified scan telemetry.</p>
          </div>
          <span className="eng-count-pill">{milestones.length} milestones</span>
        </div>

        <div className="road-waves-grid">
          {milestones.map((m) => {
            const pillTone =
              m.status === 'Complete'
                ? 'hybrid'
                : m.status === 'At Risk'
                  ? 'notls'
                  : 'conventional';
            return (
              <article key={m.id} className={`road-wave-card tone-${m.tone}`}>
                <div className="road-wave-top">
                  <span className="road-wave-badge">{m.id}</span>
                  <span className={`cbom-assess-pill tone-${pillTone}`}>{m.status}</span>
                </div>
                <h4>{m.title}</h4>
                <div className="road-wave-std">{m.window} · Owner: {m.owner}</div>
                <p className="road-wave-summary">{m.note}</p>

                <div className="inv-algo-top" style={{ marginTop: 4 }}>
                  <span className="road-hosts-lbl">Completion</span>
                  <span className="inv-algo-count"><strong>{m.pct}%</strong></span>
                </div>
                <div className="ov-bar-track">
                  <div
                    className={`ov-bar-fill ${m.tone === 'critical' ? 'inv-bar-weak' : m.tone === 'quantum' ? 'ov-bar-fill-quantum' : 'ov-bar-fill-classical'}`}
                    style={{ width: `${Math.max(3, m.pct)}%` }}
                  />
                </div>

                {m.remainingHosts.length > 0 && (
                  <div className="road-wave-foot">
                    <span className="road-hosts-lbl">Remaining Hosts ({m.remainingHosts.length})</span>
                    <div className="cbom-ports-row">
                      {m.remainingHosts.slice(0, 6).map((ip) => (
                        <code key={ip} className="hist-id-chip">{ip}</code>
                      ))}
                      {m.remainingHosts.length > 6 && (
                        <span className="cbom-more-tag">+{m.remainingHosts.length - 6} more</span>
                      )}
                    </div>
                  </div>
                )}
              </article>
            );
          })}
        </div>
      </section>

      {/* Panel 02: Operational Action Queue */}
      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">02</span>
          <div className="ov-panel-title-wrap">
            <h3>Remediation Action Queue</h3>
            <p>Manage treatment state for every discovered risk finding across your scoped assets.</p>
          </div>
          <span className="eng-count-pill">{filteredActions.length} of {actions.length} actions</span>
        </div>

        <div className="cov-filter-row">
          <div className="cbom-cat-tabs">
            {[
              { id: 'ALL', label: `All (${actions.length})` },
              { id: 'open', label: `Open (${openCount})` },
              { id: 'progress', label: `In Progress (${progressCount})` },
              { id: 'resolved', label: `Resolved (${resolvedCount})` },
            ].map((t) => (
              <button
                key={t.id}
                type="button"
                className={`cbom-cat-tab ${stateFilter === t.id ? 'active' : ''}`}
                onClick={() => setStateFilter(t.id)}
              >
                {t.label}
              </button>
            ))}
          </div>
          <input
            type="search"
            className="diw-search cbom-search"
            placeholder="Search asset, rule, component, owner..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>

        {filteredActions.length === 0 ? (
          <div className="ov-empty-state">
            <strong>No action items match your filter</strong>
            <p>All findings in this filter bucket are clear, or run a new scan to refresh findings.</p>
          </div>
        ) : (
          <>
          <div className="table cbom-table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Asset &amp; Rule</th>
                  <th>Component</th>
                  <th>Severity</th>
                  <th>Owner &amp; Target</th>
                  <th>State</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {actionsPaged.pageItems.map((a) => (
                  <tr key={a.id}>
                    <td>
                      <div className="cbom-asset-cell">
                        <strong className="ov-cell-strong">{a.asset_id}</strong>
                        <code className="hist-id-chip">{a.rule_id}</code>
                      </div>
                    </td>
                    <td className="ov-cell-muted">{a.component}</td>
                    <td><span className={sevBadge(a.effSev)}>{a.effSev}</span></td>
                    <td>
                      <div className="cbom-asset-cell">
                        <span className="ov-cell-muted">{a.owner}</span>
                        <small className="cbom-algo-sub">Due: {a.targetDate}</small>
                      </div>
                    </td>
                    <td>
                      <span className={`rr-state-pill state-${a.bucket}`}>
                        {a.state || 'Open'}
                      </span>
                    </td>
                    <td>
                      <div className="cbom-actions">
                        {a.bucket === 'open' && (
                          <button
                            type="button"
                            className="cbom-act-btn"
                            onClick={() => updateTreatment(a.id, 'In Progress')}
                          >
                            Start
                          </button>
                        )}
                        {a.bucket !== 'resolved' ? (
                          <button
                            type="button"
                            className="cbom-act-btn primary"
                            onClick={() => updateTreatment(a.id, 'Resolved')}
                          >
                            Resolve
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="cbom-act-btn"
                            onClick={() => updateTreatment(a.id, 'Open')}
                          >
                            Reopen
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <TablePagination
            page={actionsPaged.page}
            totalPages={actionsPaged.totalPages}
            total={actionsPaged.total}
            pageSize={actionsPaged.pageSize}
            onPageChange={actionsPaged.setPage}
            onPageSizeChange={actionsPaged.setPageSize}
          />
          </>
        )}
      </section>
    </div>
  );
}
