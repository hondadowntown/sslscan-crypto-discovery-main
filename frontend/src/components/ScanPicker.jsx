import React from 'react';
import { scanOptionLabel, scanTarget, shortWhen } from '../utils/scanScope.js';

const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

function statusTone(status) {
  const s = String(status || '').toLowerCase();
  if (s === 'completed') return 'ok';
  if (s.startsWith('completed')) return 'warn';
  if (/fail|error|cancel/.test(s)) return 'bad';
  return 'run';
}

/**
 * The scan selector every inventory page shows above its cards: pick one scan and the page shows
 * only what that scan found. `groups` come from groupByScanId(); `unit` names what `count` counts.
 */
export default function ScanPicker({ groups, value, onChange, unit = 'result', inspectScan, children }) {
  const selected = value === 'ALL' ? null : groups.find((g) => g.id === value) || null;
  const live = groups.filter((g) => g.scan).length;
  const gone = groups.filter((g) => !g.scan && g.id !== 'NONE').length;
  const scan = selected?.scan;

  return (
    <section className="scan-picker" aria-label="Scan filter">
      <div className="scan-picker-field">
        <span className="scan-picker-label">Scan</span>
        <select className="scan-picker-select" value={value} onChange={(e) => onChange(e.target.value)} aria-label="Filter by scan">
          <option value="ALL">All Scans</option>
          {groups.map((g) => (
            <option key={g.id} value={g.id}>
              {scanOptionLabel(g)} ({plural(g.count, unit)})
            </option>
          ))}
        </select>
      </div>

      <div className="scan-picker-meta">
        {!selected && (
          <>
            <span className="scan-chip">{plural(live, 'scan')}</span>
            {gone > 0 && <span className="scan-chip scan-chip-muted">{gone} deleted, results kept</span>}
            <span className="scan-picker-hint">Pick a scan to see only what it found.</span>
          </>
        )}
        {scan && (
          <>
            <code className="scan-chip scan-chip-target">{scanTarget(scan)}</code>
            <span className={`scan-chip scan-chip-${statusTone(scan.status)}`}>{String(scan.status || '').replace(/_/g, ' ')}</span>
            {shortWhen(scan.completed_at || scan.created_at) && (
              <span className="scan-chip scan-chip-muted">{shortWhen(scan.completed_at || scan.created_at)} UTC</span>
            )}
            <span className="scan-chip">{plural(selected.count, unit)}</span>
          </>
        )}
        {selected && !scan && (
          <span className="scan-chip scan-chip-warn">
            {selected.id === 'NONE' ? 'Not linked to a scan' : 'This scan was deleted; its results are still shown'}
          </span>
        )}
      </div>

      <div className="scan-picker-actions">
        {children}
        {selected && (
          <button type="button" className="scan-picker-btn" onClick={() => onChange('ALL')}>
            Show all
          </button>
        )}
        {scan && inspectScan && (
          <button type="button" className="scan-picker-btn scan-picker-btn-primary" onClick={() => inspectScan(selected.id)}>
            Open scan ↗
          </button>
        )}
      </div>
    </section>
  );
}
