// Scan statuses as the server writes them. Keep in step with ACTIVE_SCAN_STATUSES in
// backend/src/services/scanQueue.js.
export const ACTIVE_SCAN_STATUSES = [
  'Request Created',
  'Request Sent',
  'Queued',
  'Running',
  'Assessing',
  'Pause Requested',
  'Paused',
  'Resume Requested',
  'Cancel Requested',
];
export const DONE_SCAN_STATUSES = ['Completed', 'Completed with Warnings'];
export const STOPPED_SCAN_STATUSES = ['Cancelled'];

export const isActiveScan = (s) => ACTIVE_SCAN_STATUSES.includes(s?.status);
export const isStopping = (s) => s?.status === 'Cancel Requested';

// ACTIVE | COMPLETED | FAILED | STOPPED | OTHER
export function scanStatusGroup(s) {
  if (isActiveScan(s)) return 'ACTIVE';
  if (DONE_SCAN_STATUSES.includes(s?.status)) return 'COMPLETED';
  if (s?.status === 'Failed') return 'FAILED';
  if (STOPPED_SCAN_STATUSES.includes(s?.status)) return 'STOPPED';
  return 'OTHER';
}

// What the user sees for each status ("Cancelled" is shown as "Stopped").
export const scanStatusLabel = (status) => (status === 'Cancelled' ? 'Stopped' : status === 'Cancel Requested' ? 'Stopping' : status);
