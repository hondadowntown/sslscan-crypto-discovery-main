import React, { useState } from 'react';
import { formatEvidenceUtc, sevBadge } from '../utils/uiHelpers.js';
import { FINDING_CLASSES } from '../utils/riskRegisterView.js';
import { StatePill } from './TreatmentDialog.jsx';

// Grouped findings (prompt 12): one row per rule, application and asset type. Expanding a group lists
// every finding in it, each with its own id, evidence, state, treatment action and details, so no
// finding is hidden or merged. Groups come from riskRegisterView.groupFindings().
const fmt = (v) => formatEvidenceUtc(v) || v || '—';
const PAGE = 25;

export default function FindingGroups({ groups, picked, togglePick, actionCell, onDetails }) {
  const [open, setOpen] = useState(() => new Set());
  const [shown, setShown] = useState(PAGE);
  const toggle = (k) => setOpen((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n; });
  const allOpen = groups.length > 0 && groups.slice(0, shown).every((g) => open.has(g.key));

  if (!groups.length) return <p className="cbx-hint fgx-empty">No finding matches these filters.</p>;
  return (
    <div className="fgx">
      <div className="fgx-tools">
        <button type="button" className="esx-btn-ghost" onClick={() => setOpen(allOpen ? new Set() : new Set(groups.slice(0, shown).map((g) => g.key)))}>
          {allOpen ? 'Collapse all' : 'Expand all'}
        </button>
      </div>
      <ul className="fgx-list">
        {groups.slice(0, shown).map((g, i) => {
          const id = `fgx-g-${i}`;
          const isOpen = open.has(g.key);
          return (
            <li key={g.key} className={`fgx-group fgx-${g.cls}`}>
              <div className="fgx-head">
                <button type="button" className="fgx-toggle" aria-expanded={isOpen} aria-controls={id} onClick={() => toggle(g.key)}>
                  <span className="fgx-caret" aria-hidden="true">{isOpen ? '▾' : '▸'}</span>
                  <span className={sevBadge(g.severity)}>{g.severity}</span>
                  <span className="fgx-title">
                    <strong>{g.title}{g.titles.length > 1 ? ` (+${g.titles.length - 1} other ${g.titles.length === 2 ? 'title' : 'titles'})` : ''}</strong>
                    <small><code>{g.rule_id}</code> · {g.criterion}</small>
                  </span>
                </button>
                <span className={`fgx-class fgx-class-${g.cls}`}>{FINDING_CLASSES[g.cls].label}</span>
                <dl className="fgx-facts">
                  <div><dt>Application</dt><dd>{g.application}</dd></div>
                  <div><dt>Asset type</dt><dd>{g.asset_type}</dd></div>
                  <div><dt>Findings</dt><dd>{g.count}</dd></div>
                  <div><dt>Assets</dt><dd>{g.assets.length}</dd></div>
                  <div><dt>Open</dt><dd>{g.open}</dd></div>
                  <div><dt>Last seen</dt><dd>{fmt(g.last_seen)}</dd></div>
                </dl>
              </div>
              {isOpen && (
                <div id={id} className="fgx-body" role="region" aria-label={`${g.count} findings: ${g.title}, ${g.application}, ${g.asset_type}`}>
                  <table className="fgx-table">
                    <thead><tr>
                      <th scope="col"><span className="arx-sr">Select</span></th><th scope="col">Severity</th><th scope="col">Affected entity</th><th scope="col">Evidence</th><th scope="col">State</th><th scope="col">Change state</th><th scope="col"><span className="arx-sr">Details</span></th>
                    </tr></thead>
                    <tbody>
                      {g.findings.map((r) => (
                        <tr key={r.id}>
                          <td><input type="checkbox" className="rsc-pick" checked={picked.has(r.id)} onChange={() => togglePick(r.id)} aria-label={`Select ${r.title} on ${r.asset_id} for a risk scenario`} /></td>
                          <td><span className={sevBadge(r.severity)}>{r.severity}</span></td>
                          <td><strong>{r.asset_id}</strong><small className="rgx-sub">{r.component}</small><small className="rgx-sub"><code>{r.id}</code>{r.scenario_count ? ` · in ${r.scenario_ids}` : ''}</small></td>
                          <td><span className={r.seen === false ? 'rrx-unseen' : ''}>{r.observed}</span><small className="rgx-sub">Last seen {fmt(r.last_seen)}</small></td>
                          <td><StatePill r={r} /></td>
                          <td>{actionCell(r)}</td>
                          <td><button type="button" className="esx-btn-ghost" aria-haspopup="dialog" onClick={() => onDetails(r)}>Details<span className="arx-sr"> for {r.title} on {r.asset_id}</span></button></td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </li>
          );
        })}
      </ul>
      {groups.length > shown && (
        <p className="fgx-more"><button type="button" className="esx-btn-ghost" onClick={() => setShown((n) => n + PAGE)}>Show {Math.min(PAGE, groups.length - shown)} more groups</button> <span className="cbx-hint">{shown} of {groups.length} groups shown</span></p>
      )}
    </div>
  );
}
