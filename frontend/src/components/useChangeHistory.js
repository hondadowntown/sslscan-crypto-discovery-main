import { useEffect, useState } from 'react';
import { apiFetch } from '../api.js';

// Prompt 21: the change history of named records, read (GET only) from the append-only audit log
// with GET /api/audit?subject=… . Nothing is written. `subjects` is a list of record ids.
export default function useChangeHistory(subjects, enabled = true) {
  const key = (subjects || []).slice(0, 200).join(',');
  const [h, setH] = useState({ state: 'idle', entries: [] });
  useEffect(() => {
    if (!enabled || !key) { setH({ state: 'idle', entries: [] }); return undefined; }
    let live = true;
    setH({ state: 'loading', entries: [] });
    apiFetch(`/api/audit?limit=200&subject=${encodeURIComponent(key)}`)
      .then((d) => { if (live) setH({ state: 'ok', entries: Array.isArray(d) ? d : [] }); })
      .catch(() => { if (live) setH({ state: 'error', entries: [] }); });
    return () => { live = false; };
  }, [key, enabled]);
  return h;
}
