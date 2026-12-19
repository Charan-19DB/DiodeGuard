const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000';

export function getToken() {
  return localStorage.getItem('dg_token');
}

export function setToken(token) {
  localStorage.setItem('dg_token', token);
}

export function clearAuth() {
  localStorage.removeItem('dg_token');
  localStorage.removeItem('dg_user');
}

export function getStoredUser() {
  try {
    const raw = localStorage.getItem('dg_user');
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function setStoredUser(user) {
  localStorage.setItem('dg_user', JSON.stringify(user));
}

async function request(path, options = {}) {
  const token = getToken();
  const headers = {
    'Content-Type': 'application/json',
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...(options.headers || {}),
  };

  let res;
  try {
    res = await fetch(`${API_URL}${path}`, { ...options, headers });
  } catch {
    throw new Error(`Unable to reach DiodeGuard backend at ${API_URL}. Ensure the backend is awake and CORS_ORIGINS allows this domain.`);
  }

  if (res.status === 401) {
    clearAuth();
    if (window.location.pathname !== '/login') {
      window.location.href = '/login';
    }
    const errData = await res.json().catch(() => ({}));
    throw new Error(errData.detail || 'Session expired. Please sign in again.');
  }

  if (!res.ok) {
    const errData = await res.json().catch(() => ({}));
    throw new Error(errData.detail || `Request failed (${res.status})`);
  }

  return res.json();
}

export function formatLocalTime(ts, withSeconds = true) {
  if (!ts) return '—';
  let normalized = String(ts);
  if (!/[zZ]$|[+-]\d{2}:\d{2}$/.test(normalized)) {
    normalized += 'Z';
  }
  const d = new Date(normalized);
  if (Number.isNaN(d.getTime())) return String(ts);
  return d.toLocaleTimeString([], {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    ...(withSeconds ? { second: '2-digit' } : {}),
  });
}

export const api = {
  login: (username, password) =>
    request('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username, password }),
    }),
  me: () => request('/auth/me'),
  getSummary: () => request('/stats/summary'),
  getTimeseries: (minutes = 15) => request(`/stats/timeseries?minutes=${minutes}`),
  getFlows: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '' && v !== 'all') {
        qs.set(k, String(v));
      }
    });
    return request(`/flows?${qs.toString()}`);
  },
  getAlerts: (params = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== null && v !== '' && v !== 'all') {
        qs.set(k, String(v));
      }
    });
    return request(`/alerts?${qs.toString()}`);
  },
  updateAlertStatus: (id, status) =>
    request(`/alerts/${id}`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  getModels: () => request('/models'),
  simulateAttack: (type) =>
    request(`/simulate/attack?type=${encodeURIComponent(type)}`, {
      method: 'POST',
    }),
};
