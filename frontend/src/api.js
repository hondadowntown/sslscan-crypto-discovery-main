const TOKEN_KEY = 'sslscan_admin_token';
const API_BASE = (import.meta.env.VITE_API_BASE_URL || 'https://vestoncore.com/zeno/api').replace(/\/+$/, '');

let autoSessionPromise = null;

export function apiUrl(path) {
  const clean = path.startsWith('/api/')
    ? path.slice(4)
    : path === '/api'
      ? ''
      : path;
  return `${API_BASE}${clean.startsWith('/') ? clean : `/${clean}`}`;
}

export function getAdminToken() {
  return localStorage.getItem(TOKEN_KEY) || '';
}

export function setAdminToken(token) {
  if (token) localStorage.setItem(TOKEN_KEY, token);
  else localStorage.removeItem(TOKEN_KEY);
  if (typeof window !== 'undefined') {
    window.dispatchEvent(new CustomEvent('zeno:token-updated', { detail: { token: token || '' } }));
  }
}

export async function ensureAutoSession(forceRefresh = false) {
  const existing = getAdminToken();
  if (existing && !forceRefresh) return existing;
  if (autoSessionPromise) return autoSessionPromise;

  autoSessionPromise = (async () => {
    try {
      // 1. Try passwordless auto-session endpoint first
      const autoRes = await fetch(apiUrl('/api/auth/auto-session'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{}',
      });
      if (autoRes.ok) {
        const data = await autoRes.json().catch(() => ({}));
        if (data?.token) {
          setAdminToken(data.token);
          return data.token;
        }
      }

      // 2. Fallback to default admin login if remote server hasn't deployed /auth/auto-session yet
      const fallbackUser = import.meta.env.VITE_AUTO_USERNAME || 'admin';
      const fallbackPassword = import.meta.env.VITE_AUTO_PASSWORD || 'admin123';
      const loginRes = await fetch(apiUrl('/api/auth/login'), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username: fallbackUser, password: fallbackPassword }),
      });
      if (loginRes.ok) {
        const data = await loginRes.json().catch(() => ({}));
        if (data?.token) {
          setAdminToken(data.token);
          return data.token;
        }
      }
      return '';
    } catch {
      return '';
    } finally {
      autoSessionPromise = null;
    }
  })();

  return autoSessionPromise;
}

export async function apiFetch(path, options = {}, _retried = false) {
  const isAuthPath = path.includes('/auth/login') || path.includes('/auth/auto-session');
  let token = getAdminToken();
  if (!token && !isAuthPath) {
    token = await ensureAutoSession(false);
  }

  const headers = { ...(options.headers || {}) };
  if (token) headers.Authorization = `Bearer ${token}`;
  if (options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(apiUrl(path), { ...options, headers });
  if (res.status === 401 && !isAuthPath && !_retried) {
    const fresh = await ensureAutoSession(true);
    if (fresh) {
      return apiFetch(path, options, true);
    }
  }

  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

export async function apiDownload(path, filename, _retried = false) {
  let token = getAdminToken();
  if (!token) {
    token = await ensureAutoSession(false);
  }
  const headers = {};
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(apiUrl(path), { headers });
  if (res.status === 401 && !_retried) {
    const fresh = await ensureAutoSession(true);
    if (fresh) {
      return apiDownload(path, filename, true);
    }
    throw new Error('Authentication required.');
  }
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    throw new Error(data.error || `Download failed (${res.status})`);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}
