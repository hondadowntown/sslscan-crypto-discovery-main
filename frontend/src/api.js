const TOKEN_KEY = 'sslscan_admin_token';
const API_BASE = (import.meta.env.VITE_API_BASE_URL || 'https://vestoncore.com/zeno/api').replace(/\/+$/, '');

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

export async function apiFetch(path, options = {}) {
  const headers = { ...(options.headers || {}) };
  const token = getAdminToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (options.body && !headers['Content-Type']) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(apiUrl(path), { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && !path.includes('/auth/login')) {
    setAdminToken('');
    window.dispatchEvent(new Event('zeno:unauthorized'));
  }
  if (!res.ok) {
    // The status lets callers tell an answering server with a failing part (e.g. 503) from one that is unreachable.
    const err = new Error(data.error || `Request failed (${res.status})`);
    err.status = res.status;
    throw err;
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
