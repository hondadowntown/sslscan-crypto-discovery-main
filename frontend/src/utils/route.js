// Clean URL routing (no "#"): /overview, /history/scan/<id>, /login. A change of route is announced
// with a popstate event, so Back/Forward and in-app navigation are heard the same way.
// Old "#/..." links and bookmarks are rewritten to the path form.

const OUTSIDE = ['app', 'zeno', 'api']; // other sites and the API on the same host: normal page loads

export const routePath = () => window.location.pathname;

export function goTo(path, { replace = false } = {}) {
  if (window.location.pathname === path && !window.location.hash) return;
  window.history[replace ? 'replaceState' : 'pushState'](null, '', `${path}${window.location.search}`);
  window.dispatchEvent(new PopStateEvent('popstate'));
}

/** "#/history/scan/7" → "/history/scan/7"; anything else (an in-page anchor) → ''. */
export const legacyPath = (hash) => (String(hash || '').startsWith('#/') ? String(hash).slice(1) : '');

/** Is this a plain left click on a link to a page of this app? */
export function isAppLink(href, event = {}, attrs = {}) {
  if (event.defaultPrevented || event.button > 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return false;
  if (attrs.target || attrs.download) return false;
  const h = String(href || '');
  if (!h.startsWith('/') || h.startsWith('//')) return false;
  const path = h.split(/[?#]/)[0];
  return !OUTSIDE.includes(path.split('/')[1]) && !/\.[a-z0-9]+$/i.test(path);
}

export function installRouter() {
  const upgrade = () => {
    const path = legacyPath(window.location.hash);
    if (!path) return false;
    window.history.replaceState(null, '', `${path}${window.location.search}`);
    return true;
  };
  upgrade();
  window.addEventListener('hashchange', () => { if (upgrade()) window.dispatchEvent(new PopStateEvent('popstate')); });
  document.addEventListener('click', (event) => {
    const link = event.target.closest?.('a[href]');
    if (!link) return;
    const href = link.getAttribute('href');
    if (!isAppLink(href, event, { target: link.getAttribute('target'), download: link.hasAttribute('download') })) return;
    event.preventDefault();
    goTo(href);
  });
}
