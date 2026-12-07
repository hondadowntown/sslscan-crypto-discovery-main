const API_BASE = (import.meta.env.VITE_API_BASE_URL || 'https://vestoncore.com/zeno2/api').replace(/\/+$/, '');
const TOKEN_KEY = `sslscan_admin_token::${API_BASE}`;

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
}

let autoSessionPromise = null;
export async function ensureAutoSession() {
  const existing = getAdminToken();
  if (existing) return existing;
  if (autoSessionPromise) return autoSessionPromise;
  autoSessionPromise = fetch(apiUrl('/api/auth/auto-session'), { method: 'POST' })
    .then((r) => r.json().catch(() => ({})))
    .then((d) => {
      if (d?.token) {
        setAdminToken(d.token);
        return d.token;
      }
      return '';
    })
    .catch(() => '')
    .finally(() => {
      autoSessionPromise = null;
    });
  return autoSessionPromise;
}

export async function apiFetch(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  let token = getAdminToken();
  if (!token && !path.includes('/auth/')) {
    token = await ensureAutoSession();
  }
  if (token) headers.Authorization = `Bearer ${token}`;
  if (options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  let res = await fetch(apiUrl(path), { ...options, headers });
  if (res.status === 401 && !path.includes('/auth/')) {
    setAdminToken('');
    const fresh = await ensureAutoSession();
    if (fresh) {
      headers.Authorization = `Bearer ${fresh}`;
      res = await fetch(apiUrl(path), { ...options, headers });
    }
  }
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !path.includes('/auth/login')) {
    setAdminToken('');
    window.dispatchEvent(new Event('zeno:unauthorized'));
  }
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

export async function apiDownload(path, filename) {
  const headers = {};
  const token = getAdminToken();
  if (token) headers.Authorization = `Bearer ${token}`;

  const res = await fetch(apiUrl(path), { headers });
  if (res.status === 401) {
    setAdminToken('');
    window.dispatchEvent(new Event('zeno:unauthorized'));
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
