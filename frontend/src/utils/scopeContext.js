// Prompt 22: a shared Engagement, Workspace and Focus Area context for DISCOVER, DIAGNOSE, DESIGN and
// DRIVE. The authoritative context will come from the ZAI DEFINE module; this file only reads what it
// supplies (a URL parameter or an in-page event) and keeps it for the browser tab. Nothing here
// creates, stores on the server or manages engagements, workspaces or focus areas: there is no
// hierarchy of its own. Until DEFINE supplies a workspace, the organization record stands in for it;
// engagement and focus area stay "Not set". Pure logic only (no React).

export const CONTEXT_LEVELS = [
  { key: 'engagement', label: 'Engagement' },
  { key: 'workspace', label: 'Workspace' },
  { key: 'focus', label: 'Focus area' },
];
export const STORAGE_KEY = 'zeno_scope_context';
export const URL_PARAM = 'zeno_ctx';
export const EVENT_NAME = 'zeno:scope-context';
// Modules that show and carry the context (by the navigation group of the page).
export const CONTEXT_MODULES = /^0[2-5] /;

const MAX_LABEL = 120;
const MAX_ID = 128;
const clean = (v, max) => String(v ?? '').replace(/\s+/g, ' ').trim().slice(0, max);

/** One level from a string or an object; null when it carries no label. */
function level(v) {
  if (v === null || v === undefined || v === '') return null;
  if (typeof v === 'string' || typeof v === 'number') {
    const label = clean(v, MAX_LABEL);
    return label ? { id: '', label } : null;
  }
  if (typeof v !== 'object') return null;
  const label = clean(v.label ?? v.name ?? v.title, MAX_LABEL);
  if (!label) return null;
  return { id: clean(v.id, MAX_ID), label };
}

/**
 * The context as DEFINE supplies it. Accepted shapes, so DEFINE is free in its field names:
 * { engagement, workspace, focus } or { engagement, workspace, focus_area | focusArea }, each a string
 * or { id, label | name | title }. Unknown fields are ignored. Returns null when nothing usable.
 */
export function normalizeContext(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const out = {
    engagement: level(raw.engagement),
    workspace: level(raw.workspace),
    focus: level(raw.focus ?? raw.focus_area ?? raw.focusArea),
  };
  return out.engagement || out.workspace || out.focus ? out : null;
}

/** The context in a URL query string (?zeno_ctx=<JSON>), or null. */
export function contextFromSearch(search) {
  try {
    const v = new URLSearchParams(String(search || '')).get(URL_PARAM);
    return v ? normalizeContext(JSON.parse(v)) : null;
  } catch {
    return null;
  }
}

/** The query string that carries a context to another screen or application. */
export function contextQuery(ctx) {
  const c = normalizeContext(ctx);
  if (!c) return '';
  const slim = Object.fromEntries(CONTEXT_LEVELS.filter((l) => c[l.key]).map((l) => [l.key, c[l.key].id ? c[l.key] : c[l.key].label]));
  return `${URL_PARAM}=${encodeURIComponent(JSON.stringify(slim))}`;
}

/** Interim workspace from the organization records: only when there is exactly one. */
export function interimWorkspace(orgs) {
  const list = Array.isArray(orgs) ? orgs : [];
  if (list.length !== 1) return null;
  return level({ id: list[0].id, label: list[0].name });
}

/**
 * What every page shows: each level with its value and where it came from.
 * @param supplied context from DEFINE (normalizeContext) or null
 * @param interim  { workspace } stand-ins from existing records
 */
export function resolveContext(supplied, interim = {}) {
  const s = supplied || {};
  const levels = CONTEXT_LEVELS.map((l) => {
    if (s[l.key]) return { ...l, value: s[l.key], source: 'define', note: 'Supplied by DEFINE.' };
    if (interim[l.key]) return { ...l, value: interim[l.key], source: 'interim', note: 'From Organization settings, until DEFINE supplies the workspace.' };
    return { ...l, value: null, source: 'none', note: l.key === 'focus' ? 'No focus area: pages show every asset in the workspace.' : 'Not set: DEFINE will supply it.' };
  });
  const focus = levels.find((l) => l.key === 'focus');
  return {
    levels,
    supplied: Boolean(supplied),
    // Pages do not narrow their data by a focus area yet; the bar says so rather than implying it.
    focusApplied: false,
    focusNote: focus.value ? 'Pages do not narrow their data to this focus area yet; they show every asset in the workspace.' : '',
    text: levels.map((l) => `${l.label}: ${l.value ? l.value.label : 'Not set'}`).join(' · '),
  };
}

/** Whether a page (by its navigation group) shows and carries the context. */
export const isContextPage = (tab) => CONTEXT_MODULES.test(String(tab?.group || ''));
