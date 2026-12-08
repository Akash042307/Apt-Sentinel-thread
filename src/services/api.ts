import axios from 'axios';
import {
  API_BASE_URL,
  clearJwtToken,
  getJwtToken,
  JWT_STORAGE_KEY,
  refreshAuthSessionOnce,
  setJwtToken,
} from '../lib/http.ts';
import type { SocUser } from '../types/soc.ts';

export { JWT_STORAGE_KEY };

export function getStoredToken(): string | null {
  return getJwtToken();
}

export function setStoredToken(token: string): void {
  setJwtToken(token);
}

export function clearStoredToken(): void {
  clearJwtToken();
}

export const api = axios.create({
  baseURL: API_BASE_URL,
  timeout: 75000,
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json',
    'X-Requested-With': 'XMLHttpRequest',
  },
});

api.interceptors.request.use((config) => {
  const token = getStoredToken();
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  return config;
});

api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const reqConfig = error?.config as (Record<string, unknown> & { url?: string; _retriedAuth?: boolean; headers?: Record<string, string> }) | undefined;
    const reqUrl = String(reqConfig?.url || '').toLowerCase();
    if (error?.response?.status === 401) {
      clearStoredToken();
      if (reqConfig && !reqConfig._retriedAuth && !reqUrl.includes('/api/auth/')) {
        reqConfig._retriedAuth = true;
        const refreshed = await refreshAuthSessionOnce();
        if (refreshed) {
          const freshToken = getStoredToken();
          if (freshToken) {
            reqConfig.headers = { ...(reqConfig.headers || {}), Authorization: `Bearer ${freshToken}` };
          }
          return api(reqConfig);
        }
      }
    }
    const errData = error?.response?.data;
    const msg =
      errData?.error?.message ||
      errData?.detail ||
      errData?.error ||
      (error?.code === 'ECONNABORTED' ? 'Request timed out waiting for backend.' : undefined) ||
      (error?.response?.status >= 502 ? 'Backend unavailable or unreachable.' : undefined) ||
      error.message ||
      'API request failed';
    return Promise.reject(new Error(typeof msg === 'string' ? msg : 'API request failed'));
  },
);

export interface SystemMetricsSnapshot {
  hostname: string;
  ipAddress: string;
  osFamily: string;
  osVersion: string;
  cpuPercent: number;
  ramPercent: number;
  ramUsedMb: number;
  ramTotalMb: number;
  diskPercent: number;
  diskUsedGb: number;
  diskTotalGb: number;
  uptimeSeconds: number;
  uptimeHours: number;
  processCount: number;
  connectionCount: number;
  recordedAt: string;
}

export interface SystemMetricsHistoryPoint {
  id: number;
  cpuPercent: number;
  ramPercent: number;
  diskPercent: number;
  processCount: number;
  connectionCount: number;
  recordedAt: string;
}

export async function loginWithPassword(email: string, password: string): Promise<{ access_token: string; user: SocUser }> {
  const { data } = await api.post('/api/auth/login', { email, password });
  setStoredToken(data.access_token);
  return data;
}

export async function registerAccount(payload: {
  username: string;
  email: string;
  full_name: string;
  password: string;
}): Promise<{ access_token: string; user: SocUser }> {
  const { data } = await api.post('/api/auth/register', payload);
  setStoredToken(data.access_token);
  return data;
}

export async function exchangeFirebaseToken(
  idToken: string,
  options?: { display_name?: string; phone_number?: string },
): Promise<{ access_token: string; user: SocUser }> {
  const { data } = await api.post(
    '/api/auth/firebase',
    {
      id_token: idToken,
      display_name: options?.display_name,
      phone_number: options?.phone_number,
    },
    { timeout: 75000 },
  );
  setStoredToken(data.access_token);
  return data;
}

export async function fetchCurrentUser(): Promise<SocUser> {
  const { data } = await api.get('/api/auth/me');
  return data;
}

export async function logoutSession(): Promise<void> {
  try {
    await api.post('/api/auth/logout');
  } finally {
    clearStoredToken();
  }
}

export async function fetchSystemInfo() {
  const { data } = await api.get('/api/system/info');
  return data;
}

export async function fetchSystemMetrics(persist = true): Promise<{
  deviceId: string;
  current: SystemMetricsSnapshot;
  history: SystemMetricsHistoryPoint[];
}> {
  const { data } = await api.get(`/api/system/metrics?persist=${persist ? 'true' : 'false'}&history_limit=24`);
  return data;
}

export async function fetchSystemProcesses(limit = 50) {
  const { data } = await api.get(`/api/system/processes?limit=${limit}`);
  return data;
}

export async function fetchBackendReports() {
  const { data } = await api.get('/api/reports');
  return data.reports || [];
}

export async function generateBackendReport(
  cadence: 'Daily' | 'Weekly' | 'Monthly' | 'Ad-Hoc',
  reportType?: string,
) {
  const { data } = await api.post('/api/reports/generate', {
    cadence,
    ...(reportType ? { report_type: reportType } : {}),
  });
  return data.report;
}

export async function fetchSuricataAlerts() {
  const { data } = await api.get('/api/suricata/alerts?limit=60');
  return data.alerts || [];
}

export async function fetchZeekConnections() {
  const { data } = await api.get('/api/zeek/connections?limit=60');
  return data.connections || [];
}
