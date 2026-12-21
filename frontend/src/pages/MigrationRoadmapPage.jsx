import React, { useMemo, useState } from 'react';
import ScanPicker from '../components/ScanPicker.jsx';
import { groupByScanId, scanTarget, shortWhen } from '../utils/scanScope.js';
import { evaluate } from '../utils/targetRequirements.js';
import { WAVES, plan } from '../utils/migrationWaves.js';

export default function MigrationRoadmapPage({ enterpriseData, scans = [], inspectScan }) {
  const [scanFilter, setScanFilter] = useState('ALL');
  const [openTask, setOpenTask] = useState(null);

  const scansById = useMemo(() => new Map(scans.map((s) => [s.id, s])), [scans]);
  const services = enterpriseData?.services || [];
  const certs = enterpriseData?.certificates?.items || [];
  const keyReuse = enterpriseData?.certificates?.spki_key_reuse || [];

  const perScan = useMemo(() => {
    const by = new Map();
    for (const s of services) {
      if (!(s.port > 0)) continue;
      const id = s.scan_id || 'NONE';
      if (!by.has(id)) by.set(id, []);
      by.get(id).push(s);
    }
    return groupByScanId([...by.keys()].map((id) => ({ scanId: id })), scansById).map((g) => {
      const p = plan(evaluate(by.get(g.id), certs, keyReuse));
      return { ...g, count: p.endpoints, plan: p };
    });
  }, [services, certs, keyReuse, scansById]);

  const all = useMemo(() => plan(evaluate(services, certs, keyReuse)), [services, certs, keyReuse]);
  const selected = scanFilter === 'ALL' ? null : perScan.find((g) => g.id === scanFilter) || null;
  const { waves, endpoints } = selected ? selected.plan : all;
  const openTasks = waves.reduce((n, w) => n + w.open, 0);

  const pickScan = (id) => {
    setScanFilter(id);
    setOpenTask(null);
    window.scrollTo({ top: 0, behavior: 'smooth' });
  };

  const exportCsv = () => {
    const header = ['Scan', 'Wave', 'Horizon', 'Task', 'What to change', 'Endpoints', 'Checked', 'Endpoint list'];
    const rows = waves.flatMap((w) =>
      w.tasks.map((t) => [selected ? selected.id : 'All scans', w.num, w.horizon, t.title, t.action, t.endpoints.length, t.checked, t.endpoints.join(' ')])
    );
    const lines = [header, ...rows].map((r) => r.map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`).join(','));
    const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'zeno-migration-roadmap.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  const ScanLink = ({ g }) =>
    g.scan ? (
      <button type="button" className="cbom-scan-link" onClick={() => inspectScan?.(g.id)}>{g.id}</button>
    ) : (
      <span className="cbom-scan-id-gone" title="This scan was deleted">{g.id}</span>
    );

  const KPI_TONE = { critical: 'ov-kpi-critical', high: 'ov-kpi-high', quantum: 'ov-kpi-quantum', blue: 'ov-kpi-blue' };

  return (
    <div className="eng-shell">
      <section className="eng-hero">
        <div className="eng-hero-grid" aria-hidden="true" />
        <div className="eng-hero-top">
          <div className="eng-hero-copy">
            <span className="eng-kicker">
              <span className="eng-kicker-dot" />
              04 DESIGN · MIGRATION ROADMAP
            </span>
            <h2>Migration Roadmap</h2>
          </div>
          <div className="diw-hero-actions">
            <div className="diw-hero-meta">
              <span className="diw-hero-pill">{openTasks} Open Tasks</span>
              <span className="diw-hero-pill">{endpoints} Endpoints Checked</span>
            </div>
            <div className="ov-hero-btns">
              <button type="button" className="diw-hero-cta" onClick={exportCsv}>Export CSV</button>
            </div>
          </div>
        </div>
      </section>

      <ScanPicker groups={perScan} value={scanFilter} onChange={pickScan} unit="endpoint" inspectScan={inspectScan} />

      <section className="ov-kpi-grid" style={{ gridTemplateColumns: 'repeat(4, minmax(0, 1fr))' }} aria-label="Endpoints per wave">
        {waves.map((w) => (
          <div key={w.id} className={`ov-kpi-card ${w.endpoints ? KPI_TONE[w.tone] : 'cbom-kpi-emerald'}`}>
            <div className="ov-kpi-top">
              <span className="ov-kpi-label">{w.num} · {w.horizon}</span>
              <span className="ov-kpi-tag">{w.open ? `${w.open} of ${w.tasks.length} tasks` : 'Done'}</span>
            </div>
            <strong className="ov-kpi-val">{w.endpoints}</strong>
            <small className="ov-kpi-sub">Endpoints to fix · {w.title}</small>
          </div>
        ))}
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">01</span>
          <div className="ov-panel-title-wrap">
            <h3>Migration waves{selected ? ` · ${selected.id}` : ''}</h3>
            <p>Each task is a requirement the scanned endpoints fail. Click a task to see its endpoints.</p>
          </div>
          <span className="eng-count-pill">{openTasks} open tasks</span>
        </div>

        <div className="road-waves-grid">
          {waves.map((w) => (
            <article key={w.id} className={`road-wave-card tone-${w.tone}`}>
              <div className="road-wave-top">
                <span className="road-wave-badge">{w.num}</span>
                <span className="road-wave-horizon">{w.horizon}</span>
              </div>
              <h4>{w.title}</h4>
              <div className="road-wave-std">{w.standard}</div>

              <ul className="road-tasks">
                {w.tasks.map((t) => {
                  const key = `${w.id}:${t.id}`;
                  const isOpen = openTask === key;
                  const n = t.endpoints.length;
                  return (
                    <li key={t.id} className={n ? 'road-task-open' : 'road-task-done'}>
                      <button
                        type="button"
                        className="road-task-btn"
                        disabled={!n}
                        aria-expanded={isOpen}
                        onClick={() => setOpenTask(isOpen ? null : key)}
                      >
                        <span className="road-task-mark">{n ? '!' : '✓'}</span>
                        <span className="road-task-title">{t.title}</span>
                        {t.checked ? (
                          n ? <span className="cbom-weak-badge">{n} of {t.checked} {isOpen ? '▴' : '▾'}</span> : <span className="cbom-clean-tag">Done</span>
                        ) : (
                          <span className="muted">Nothing to check</span>
                        )}
                      </button>
                      {isOpen && (
                        <div className="road-task-detail">
                          <p>{t.action}</p>
                          <div className="cbom-ports-row">
                            {t.endpoints.map((ep) => <code key={ep} className="hist-id-chip">{ep}</code>)}
                          </div>
                        </div>
                      )}
                    </li>
                  );
                })}
              </ul>
            </article>
          ))}
        </div>
      </section>

      <section className="eng-panel">
        <div className="eng-panel-head">
          <span className="eng-badge-num">02</span>
          <div className="ov-panel-title-wrap">
            <h3>Results by scan</h3>
            <p>Endpoints with work in each wave, per scan. ✓ means the wave has nothing to do there.</p>
          </div>
          <span className="eng-count-pill">{perScan.length} scans</span>
        </div>
        <div className="table cbom-table-wrap">
          <table className="tr-matrix">
            <thead>
              <tr>
                <th>Scan</th>
                <th>Endpoints</th>
                {WAVES.map((w) => <th key={w.id} title={w.title}>{w.num}<br />{w.title}</th>)}
                <th />
              </tr>
            </thead>
            <tbody>
              {perScan.map((g) => {
                const active = g.id === scanFilter;
                return (
                  <tr key={g.id} className={active ? 'qr-res-active' : undefined}>
                    <td>
                      <div className="cbom-scan-cell">
                        <ScanLink g={g} />
                        <small>{g.scan ? `${scanTarget(g.scan)} · ${shortWhen(g.scan.completed_at || g.scan.created_at)}` : 'Deleted; results kept'}</small>
                      </div>
                    </td>
                    <td className="tr-cell tr-na">{g.plan.endpoints}</td>
                    {g.plan.waves.map((w) => {
                      const tone = !w.tasks.some((t) => t.checked) ? 'na' : w.endpoints ? (w.id === 'w1' || w.id === 'w2' ? 'bad' : 'warn') : 'ok';
                      return (
                        <td key={w.id} className={`tr-cell tr-${tone}`} title={`${w.title}: ${w.endpoints} endpoints, ${w.open} open tasks`}>
                          {tone === 'na' ? '—' : tone === 'ok' ? '✓' : w.endpoints}
                        </td>
                      );
                    })}
                    <td>
                      <button type="button" className="cbom-act-btn" onClick={() => pickScan(active ? 'ALL' : g.id)}>
                        {active ? 'Show all' : 'Show'}
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
