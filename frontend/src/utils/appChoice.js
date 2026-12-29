// Prompt 25: after sign-in the person chooses an application. The main app is this one
// (https://zeno.vestoncore.com/); the second app is only linked (https://zeno.vestoncore.com/app/), it is not part
// of this code. The choice lasts for the browser tab (sessionStorage) and is cleared at sign-out.
const env = (typeof import.meta !== 'undefined' && import.meta.env) || {};

export const APP_CHOICE_KEY = 'zeno_app_choice';
export const SECOND_APP_URL = String(env.VITE_SECOND_APP_URL || '/app/');

export const APPS = [
  {
    id: 'main',
    name: 'ZENO Quantum Clarity',
    about: 'Discover, diagnose, design and drive the post-quantum migration: scans, findings, risks, roadmap and validation.',
    url: '/',
  },
  {
    id: 'second',
    name: String(env.VITE_SECOND_APP_NAME || 'Zeno SpectroPay'),
    about: 'Opens the second application in this browser tab.',
    url: SECOND_APP_URL,
  },
];

/** Where a link goes, shown on the card (host and path, no protocol). */
export function displayUrl(url, origin = (typeof window !== 'undefined' ? window.location.origin : 'https://zeno.vestoncore.com')) {
  try { const u = new URL(url, origin); return `${u.host}${u.pathname}`; } catch { return String(url); }
}

// Signed out (prompt 27): the bare site root (no route in the path) shows the landing page;
// /login and any app route (a deep link) show the sign-in form.
export function isLandingPath(path) {
  return ['', '/', '/home', '/index.html'].includes(String(path || '').trim());
}

export function readChoice() {
  try { return typeof sessionStorage !== 'undefined' ? sessionStorage.getItem(APP_CHOICE_KEY) : null; } catch { return null; }
}
export function saveChoice(id) {
  try { sessionStorage.setItem(APP_CHOICE_KEY, id); } catch { /* private mode: the choice lasts until reload */ }
}
export function clearChoice() {
  try { sessionStorage.removeItem(APP_CHOICE_KEY); } catch { /* ignore */ }
}
