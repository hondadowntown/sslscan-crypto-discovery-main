// In-app notification preferences (kept in this browser).
const KEY = 'zeno_notify_prefs';

export const NOTIFY_DEFAULTS = {
  scan_completed: true,
  scan_failed: true,
  scanner_offline: true,
  scanner_online: false,
};

export function getNotifyPrefs() {
  try {
    const raw = JSON.parse(localStorage.getItem(KEY) || '{}');
    return { ...NOTIFY_DEFAULTS, ...(raw && typeof raw === 'object' ? raw : {}) };
  } catch {
    return { ...NOTIFY_DEFAULTS };
  }
}

export function setNotifyPrefs(prefs) {
  try {
    localStorage.setItem(KEY, JSON.stringify({ ...NOTIFY_DEFAULTS, ...prefs }));
  } catch {
    /* storage unavailable */
  }
}

// True when this browser holds saved choices (false means the defaults are in use).
export function hasStoredPrefs() {
  try {
    return localStorage.getItem(KEY) !== null;
  } catch {
    return false;
  }
}
