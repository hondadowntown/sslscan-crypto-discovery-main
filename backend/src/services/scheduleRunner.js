// Runs saved scan schedules. A schedule repeats one run from Scan History (its scan ids) daily,
// weekly or monthly, through the same queueRunAgain path as "Scan again".
import pool, { recordAudit, toMysqlDate } from '../db.js';
import { ACTIVE_SCAN_STATUSES, queueRunAgain } from './scanQueue.js';

export const SCHEDULE_FREQUENCIES = ['daily', 'weekly', 'monthly'];
const TICK_MS = 60 * 1000;

function addInterval(date, frequency) {
  const d = new Date(date);
  if (frequency === 'monthly') {
    const day = d.getUTCDate();
    d.setUTCDate(1);
    d.setUTCMonth(d.getUTCMonth() + 1);
    const lastDay = new Date(Date.UTC(d.getUTCFullYear(), d.getUTCMonth() + 1, 0)).getUTCDate();
    d.setUTCDate(Math.min(day, lastDay));
  } else {
    d.setUTCDate(d.getUTCDate() + (frequency === 'weekly' ? 7 : 1));
  }
  return d;
}

// The next run strictly after `now`, keeping the time of day of the planned run.
// A server that was off for a while skips the missed runs instead of starting them all at once.
export function nextRunAfter(planned, frequency, now = new Date()) {
  let d = addInterval(planned, frequency);
  while (d <= now) d = addInterval(d, frequency);
  return d;
}

export function parseIdList(v) {
  try {
    const arr = typeof v === 'string' ? JSON.parse(v) : v;
    return Array.isArray(arr) ? arr.map(String).filter(Boolean) : [];
  } catch {
    return [];
  }
}

async function runOne(s, now) {
  const next = nextRunAfter(s.next_run_at, s.frequency, now);
  // Claim it: only the process whose UPDATE matches the old next_run_at starts the run.
  const [claim] = await pool.execute(
    'UPDATE scheduled_reassessments SET next_run_at = ?, last_run_at = ? WHERE id = ? AND is_active = TRUE AND next_run_at = ?',
    [toMysqlDate(next), toMysqlDate(now), s.id, toMysqlDate(s.next_run_at)]
  );
  if (claim.affectedRows !== 1) return { id: s.id, skipped: 'claimed elsewhere' };

  const lastIds = parseIdList(s.last_run_scan_ids_json);
  if (lastIds.length) {
    const [busy] = await pool.query(
      `SELECT COUNT(*) AS n FROM scans WHERE id IN (${lastIds.map(() => '?').join(',')}) AND status IN (${ACTIVE_SCAN_STATUSES.map(() => '?').join(',')})`,
      [...lastIds, ...ACTIVE_SCAN_STATUSES]
    );
    if (Number(busy[0].n) > 0) {
      const msg = `Skipped: the previous scheduled run is still running (${busy[0].n} target(s)).`;
      await pool.execute('UPDATE scheduled_reassessments SET last_error = ? WHERE id = ?', [msg, s.id]);
      await recordAudit('scheduler', 'schedule_skipped', s.id, msg);
      return { id: s.id, skipped: msg };
    }
  }

  try {
    const result = await queueRunAgain(parseIdList(s.source_scan_ids_json), {
      scannerId: s.assigned_scanner_id,
      actor: 'scheduler',
      extraGroup: { kind: 'schedule', schedule_id: s.id },
    });
    await pool.execute(
      'UPDATE scheduled_reassessments SET last_run_group = ?, last_run_scan_ids_json = ?, last_error = NULL WHERE id = ?',
      [result.run_group.id, JSON.stringify(result.queued.map((q) => q.id)), s.id]
    );
    await recordAudit('scheduler', 'schedule_ran', s.id, `Queued ${result.queued.length} target(s) as run ${result.run_group.id}`);
    return { id: s.id, run_group: result.run_group.id, queued: result.queued.length };
  } catch (err) {
    const msg = String(err.message || err).slice(0, 500);
    console.error(`[scheduler] ${s.id} failed:`, err);
    await pool.execute('UPDATE scheduled_reassessments SET last_error = ? WHERE id = ?', [msg, s.id]);
    await recordAudit('scheduler', 'schedule_failed', s.id, msg);
    return { id: s.id, error: msg };
  }
}

export async function runDueSchedules(now = new Date()) {
  const [due] = await pool.query(
    `SELECT * FROM scheduled_reassessments
     WHERE is_active = TRUE AND frequency IS NOT NULL AND next_run_at IS NOT NULL AND next_run_at <= ?
     ORDER BY next_run_at LIMIT 20`,
    [toMysqlDate(now)]
  );
  const out = [];
  for (const s of due) out.push(await runOne(s, now));
  return out;
}

let timer = null;
export function startScheduleRunner() {
  if (timer || process.env.SCHEDULER_DISABLED === 'true') return;
  let running = false;
  timer = setInterval(async () => {
    if (running) return;
    running = true;
    try {
      await runDueSchedules();
    } catch (err) {
      console.error('[scheduler] tick failed:', err.message);
    } finally {
      running = false;
    }
  }, TICK_MS);
  timer.unref?.();
}
