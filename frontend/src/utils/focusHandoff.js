// Contextual navigation (prompt 18): one page asks the next to open a record (a risk scenario, a
// finding, a criterion, a host). The request is kept in sessionStorage for one minute and read once by
// the page it names; nothing is copied, only the id of the source record.
const KEY = 'zeno_focus';
const MAX_AGE_MS = 60_000;
const store = () => (typeof sessionStorage === 'undefined' ? null : sessionStorage);

export function handOff(target, value, storage = store(), now = Date.now()) {
  try { storage?.setItem(KEY, JSON.stringify({ target, value: String(value), at: now })); } catch { /* storage unavailable */ }
}

/** The value handed to `target`, once; null when none, for another target, or too old. */
export function takeFocus(target, storage = store(), now = Date.now()) {
  try {
    const raw = storage?.getItem(KEY);
    if (!raw) return null;
    const x = JSON.parse(raw);
    if (!x || now - Number(x.at) > MAX_AGE_MS) { storage.removeItem(KEY); return null; }
    if (x.target !== target) return null;
    storage.removeItem(KEY);
    return x.value || null;
  } catch { return null; }
}
