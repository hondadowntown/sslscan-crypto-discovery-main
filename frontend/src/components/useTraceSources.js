import { useEffect, useState } from 'react';
import { apiFetch } from '../api.js';

// Reads (GET only) the sources a migration activity is traced to: the risk scenarios and the
// versioned rules catalogue (compatibility requirements). Nothing is written or copied.
export default function useTraceSources() {
  const [src, setSrc] = useState({ state: 'loading', scenarios: [], scenariosOk: false, catalogue: null });
  useEffect(() => {
    let live = true;
    Promise.allSettled([apiFetch('/api/risk/scenarios'), apiFetch('/api/enterprise/rules')]).then(([a, b]) => {
      if (!live) return;
      const sOk = a.status === 'fulfilled';
      const cOk = b.status === 'fulfilled';
      setSrc({
        state: sOk && cOk ? 'ok' : sOk || cOk ? 'partial' : 'error',
        scenarios: sOk && Array.isArray(a.value) ? a.value : [],
        scenariosOk: sOk,
        catalogue: cOk ? new Map((b.value?.rules || []).map((r) => [r.rule_id, r])) : null,
      });
    });
    return () => { live = false; };
  }, []);
  return src;
}
