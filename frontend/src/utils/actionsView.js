import { BACKLOG_FILTERS, WAVE_IDS, verificationOf, waveById } from './roadmapView.js';

// PAGE-023 Actions & Milestones: pure view logic (no JSX, so node tests can load it).
// An action is a risk-register row (GET /api/risk/register): risks and actions share one lifecycle,
// the treatment state (Open -> In Progress -> Resolved), changed through POST /api/risk/treatment.
// Completed = treatment state Resolved (a person's record). Verified = Resolved and the latest scan of
// the asset no longer finds it (scan evidence). A milestone is one migration wave (roadmapView rule);
// its counts are exactly its actions.

export const MILESTONE_STATES = {
  verified: { label: 'Complete, verified', tone: 'pass', note: 'Every action is resolved and the latest scan no longer finds any of them.' },
  treated: { label: 'Resolved, awaiting verification', tone: 'part', note: 'Every action is resolved, but the latest scan still finds some, or has no result for them.' },
  in_progress: { label: 'In progress', tone: 'part', note: 'Some actions are started or resolved; others are still open.' },
  not_started: { label: 'Not started', tone: 'fail', note: 'No action in this wave has been started.' },
  none: { label: 'No actions', tone: 'none', note: 'No risk falls in this wave.' },
};

export function milestoneState(m) {
  if (!m.total) return 'none';
  if (m.verified === m.total) return 'verified';
  if (m.resolved === m.total) return 'treated';
  if (m.resolved + m.progress > 0) return 'in_progress';
  return 'not_started';
}

// rows: roadmapView.backlogRows() rows. One milestone per wave; the not-placed bucket only when used.
export function milestones(rows) {
  return WAVE_IDS.filter((id) => id !== 'unassigned' || rows.some((r) => r.wave === 'unassigned')).map((id, i) => {
    const w = waveById(id);
    const own = rows.filter((r) => r.wave === id);
    const n = (fn) => own.filter(fn).length;
    const m = {
      id, order: id === 'unassigned' ? null : i + 1, name: w.name, short: w.short, criteria: w.criteria,
      total: own.length,
      open: n((r) => r.state_key === 'open'),
      progress: n((r) => r.state_key === 'progress'),
      resolved: n((r) => r.state_key === 'resolved'),
      other: n((r) => r.state_key === 'other'),
      verified: n((r) => verificationOf(r).key === 'verified'),
      stillSeen: n((r) => verificationOf(r).key === 'still'),
      critical: n((r) => r.severity === 'Critical' && r.state_key !== 'resolved'),
      unowned: n((r) => !r.owner && r.state_key !== 'resolved'),
      owners: [...new Set(own.map((r) => r.owner).filter(Boolean))].sort(),
    };
    return { ...m, state: milestoneState(m) };
  });
}

// Priority order of the queue: severity, then still seen in the latest scan, then most recently seen
// (riskRegisterView.sortRisks), then wave. The basis is stated on the page.
export const PRIORITY_BASIS = 'Most severe first, then risks the latest scan still finds, then the most recently seen.';

// Filters stay in App state, so leaving the page (to a scan, say) and coming back keeps them.
export const ACTIONS_UI_DEFAULT = { ...BACKLOG_FILTERS };

export const ACTION_EXPORT_COLUMNS = [
  { key: 'id', label: 'Action ID' }, { key: 'asset_id', label: 'Asset' }, { key: 'rule_id', label: 'Rule' }, { key: 'component', label: 'Component' },
  { key: 'severity', label: 'Severity' }, { key: 'state', label: 'State' }, { key: 'owner', label: 'Owner' }, { key: 'target_date', label: 'Target Date' },
  { key: 'title', label: 'Title' }, { key: 'wave_name', label: 'Wave' }, { key: 'verification', label: 'Verification', exportValue: (r) => verificationOf(r).label },
  { key: 'observed', label: 'Latest Scan' }, { key: 'last_seen', label: 'Last Seen' }, { key: 'updated_by', label: 'Last Changed By' }, { key: 'updated_at', label: 'Last Changed' },
];
