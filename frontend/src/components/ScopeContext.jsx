import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';
import { apiFetch } from '../api.js';
import {
  EVENT_NAME, STORAGE_KEY, URL_PARAM, contextFromSearch, contextQuery, interimWorkspace, normalizeContext, resolveContext,
} from '../utils/scopeContext.js';

// Prompt 22: the shared Engagement, Workspace and Focus Area context. One provider at the top of the
// app; DISCOVER, DIAGNOSE, DESIGN and DRIVE pages show it in the header and in record drawers.
// DEFINE supplies it with ?zeno_ctx=<JSON> or window.dispatchEvent(new CustomEvent('zeno:scope-context',
// { detail })); it is kept for this browser tab (sessionStorage), so it survives navigation and reloads.
// Reads only: the organization list (GET) stands in for the workspace until DEFINE supplies one.

const Ctx = createContext(null);

const readStored = () => {
  try { return normalizeContext(JSON.parse(window.sessionStorage.getItem(STORAGE_KEY) || 'null')); } catch { return null; }
};
const store = (c) => {
  try {
    if (c) window.sessionStorage.setItem(STORAGE_KEY, JSON.stringify(c));
    else window.sessionStorage.removeItem(STORAGE_KEY);
  } catch { /* storage off: the context still holds for this visit */ }
};

export function ScopeContextProvider({ active = false, children }) {
  const [supplied, setSupplied] = useState(() => (typeof window === 'undefined' ? null : contextFromSearch(window.location.search) || readStored()));
  const [orgs, setOrgs] = useState(null);

  useEffect(() => { store(supplied); }, [supplied]);
  useEffect(() => {
    const on = (e) => setSupplied(normalizeContext(e.detail));
    window.addEventListener(EVENT_NAME, on);
    return () => window.removeEventListener(EVENT_NAME, on);
  }, []);
  useEffect(() => {
    let live = true;
    apiFetch('/api/enterprise/organizations').then((d) => { if (live) setOrgs(Array.isArray(d) ? d : []); }).catch(() => { if (live) setOrgs([]); });
    return () => { live = false; };
  }, []);

  const value = useMemo(() => {
    const clear = () => {
      setSupplied(null);
      // Drop the URL parameter too, or the next reload would bring the context back.
      const u = new URL(window.location.href);
      if (u.searchParams.has(URL_PARAM)) { u.searchParams.delete(URL_PARAM); window.history.replaceState(null, '', u.toString()); }
    };
    return { ...resolveContext(supplied, { workspace: interimWorkspace(orgs) }), active, clear, query: contextQuery(supplied) };
  }, [supplied, orgs, active]);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useScopeContext() {
  return useContext(Ctx);
}

/** The active context. `compact` is the one-line form used in record drawers. */
export function ScopeContextBar({ compact = false }) {
  const c = useScopeContext();
  if (!c || !c.active) return null;
  if (compact) {
    return <p className="scx-line" aria-label="Active context">{c.levels.map((l, i) => <span key={l.key}>{i ? ' · ' : ''}{l.label}: <strong>{l.value ? l.value.label : 'Not set'}</strong></span>)}</p>;
  }
  return (
    <section className="scx-bar" aria-label="Active context">
      <dl className="scx-levels">
        {c.levels.map((l) => (
          <div key={l.key} className={`scx-level scx-${l.source}`} title={l.note}>
            <dt>{l.label}</dt>
            <dd>{l.value ? l.value.label : <span className="scx-unset">Not set</span>}</dd>
          </div>
        ))}
      </dl>
      <details className="scx-more">
        <summary>About this context</summary>
        <ul>
          {c.levels.map((l) => <li key={l.key}><strong>{l.label}:</strong> {l.note}</li>)}
          {c.focusNote && <li>{c.focusNote}</li>}
          <li>It is kept while you move between DISCOVER, DIAGNOSE, DESIGN and DRIVE, open records and start the next step. The ZAI DEFINE module will supply it; this page does not create or manage engagements, workspaces or focus areas.</li>
        </ul>
        {c.supplied && <button type="button" className="esx-btn-ghost" onClick={c.clear}>Clear the supplied context</button>}
      </details>
    </section>
  );
}
