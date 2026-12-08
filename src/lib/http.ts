/**
 * Reusable safe HTTP + JSON response handler for APT Sentinel.
 * Prevents "Unexpected end of JSON input" on empty, 204, proxy 502/504, or non-JSON responses.
 */

export const API_BASE_URL: string = (import.meta.env.VITE_API_BASE_URL || '').replace(/\/+$/, '');
export const JWT_STORAGE_KEY = 'apt_sentinel_jwt';

export function getBackendOrigin(): string {
  if (API_BASE_URL) return API_BASE_URL;
  if (typeof window !== 'undefined') return window.location.origin;
  return 'http://127.0.0.1:8000';
}

export function getWsBaseUrl(): string {
  const wsEnv = (import.meta.env.VITE_WS_BASE_URL || '').replace(/\/+$/, '');
  if (wsEnv) return wsEnv;
  if (API_BASE_URL) return API_BASE_URL.replace(/^http/i, 'ws');
  if (typeof window !== 'undefined') {
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${window.location.host}`;
  }
  return 'ws://127.0.0.1:8000';
}

export function buildApiUrl(path: string): string {
  if (/^https?:\/\//i.test(path)) return path;
  const normalized = path.startsWith('/') ? path : `/${path}`;
  return `${API_BASE_URL}${normalized}`;
}

export function getJwtToken(): string | null {
  if (typeof window === 'undefined') return null;
  return window.localStorage.getItem(JWT_STORAGE_KEY);
}

export function setJwtToken(token: string): void {
  if (typeof window !== 'undefined') {
    window.localStorage.setItem(JWT_STORAGE_KEY, token);
  }
}

export function clearJwtToken(): void {
  if (typeof window !== 'undefined') {
    window.localStorage.removeItem(JWT_STORAGE_KEY);
  }
}

let unauthorizedRefresher: (() => Promise<boolean>) | null = null;
let refreshInFlight: Promise<boolean> | null = null;

export function registerUnauthorizedRefresher(fn: (() => Promise<boolean>) | null): void {
  unauthorizedRefresher = fn;
}

export async function refreshAuthSessionOnce(): Promise<boolean> {
  if (!unauthorizedRefresher) return false;
  if (!refreshInFlight) {
    refreshInFlight = unauthorizedRefresher()
      .catch(() => false)
      .finally(() => {
        refreshInFlight = null;
      });
  }
  return refreshInFlight;
}

function shouldAttemptAuthRefresh(path: string): boolean {
  const clean = path.toLowerCase();
  if (clean.includes('/api/auth/')) return false;
  if (clean.includes('/api/health')) return false;
  if (clean.includes('/api/endpoints/pairing/')) return false;
  if (clean.includes('/api/endpoints/enroll')) return false;
  return Boolean(unauthorizedRefresher);
}

export interface ApiErrorShape {
  code?: string;
  message?: string;
}

export class ApiRequestError extends Error {
  status: number;
  code: string;

  constructor(message: string, status = 0, code = 'API_ERROR') {
    super(message);
    this.name = 'ApiRequestError';
    this.status = status;
    this.code = code;
  }
}

export async function parseApiResponse<T = unknown>(response: Response): Promise<T> {
  if (response.status === 204) {
    if (!response.ok) {
      throw new ApiRequestError('No content returned with error status.', response.status, 'NO_CONTENT');
    }
    return null as T;
  }

  const contentType = (response.headers.get('content-type') || '').toLowerCase();
  const rawText = await response.text();

  let parsed: Record<string, unknown> | null = null;
  if (rawText.trim().length > 0 && (contentType.includes('application/json') || rawText.trim().startsWith('{') || rawText.trim().startsWith('['))) {
    try {
      parsed = JSON.parse(rawText) as Record<string, unknown>;
    } catch {
      parsed = null;
    }
  }

  if (!response.ok) {
    if (response.status === 401) {
      clearJwtToken();
    }
    const errObj = parsed?.error as ApiErrorShape | undefined;
    const msg =
      errObj?.message ||
      (typeof parsed?.detail === 'string' ? parsed.detail : undefined) ||
      (typeof parsed?.error === 'string' ? parsed.error : undefined) ||
      (typeof parsed?.message === 'string' ? parsed.message : undefined) ||
      (rawText.trim() && !rawText.trim().startsWith('<') ? rawText.trim().slice(0, 220) : undefined) ||
      (response.status === 502 || response.status === 503 || response.status === 504
        ? 'Backend unavailable or unreachable.'
        : `Request failed with HTTP ${response.status}.`);

    const code = errObj?.code || `HTTP_${response.status}`;
    throw new ApiRequestError(msg, response.status, code);
  }

  if (parsed !== null) {
    return parsed as T;
  }

  if (!rawText.trim()) {
    throw new ApiRequestError('Backend returned an empty response body.', response.status || 502, 'EMPTY_RESPONSE');
  }

  throw new ApiRequestError(
    `Expected JSON response from backend (received ${contentType || 'unknown content-type'}).`,
    response.status,
    'INVALID_JSON_RESPONSE',
  );
}

export async function safeFetchJson<T = unknown>(
  path: string,
  init: RequestInit & { timeoutMs?: number } = {},
): Promise<T> {
  const { timeoutMs = 75000, ...fetchInit } = init;

  const executeOnce = async (): Promise<Response> => {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), timeoutMs);
    const headers = new Headers(fetchInit.headers);
    if (typeof fetchInit.body === 'string' && !headers.has('Content-Type')) {
      headers.set('Content-Type', 'application/json');
    }
    if (!headers.has('X-Requested-With')) {
      headers.set('X-Requested-With', 'XMLHttpRequest');
    }
    const token = getJwtToken();
    if (token && !headers.has('Authorization')) {
      headers.set('Authorization', `Bearer ${token}`);
    }
    try {
      return await fetch(buildApiUrl(path), {
        ...fetchInit,
        credentials: 'include',
        headers,
        signal: fetchInit.signal || controller.signal,
      });
    } finally {
      window.clearTimeout(timer);
    }
  };

  try {
    if (!getJwtToken() && shouldAttemptAuthRefresh(path)) {
      await refreshAuthSessionOnce();
    }
    let response = await executeOnce();
    if (response.status === 401 && shouldAttemptAuthRefresh(path)) {
      clearJwtToken();
      const refreshed = await refreshAuthSessionOnce();
      if (refreshed) {
        response = await executeOnce();
      }
    }
    return await parseApiResponse<T>(response);
  } catch (err) {
    if (err instanceof ApiRequestError) throw err;
    if (err instanceof DOMException && err.name === 'AbortError') {
      throw new ApiRequestError('Request timed out waiting for backend.', 408, 'TIMEOUT');
    }
    throw new ApiRequestError('Backend unavailable. Verify FastAPI server is running.', 0, 'NETWORK_ERROR');
  }
}
