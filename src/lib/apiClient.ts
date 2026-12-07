import { buildApiUrl, clearJwtToken, getJwtToken } from './http.ts';

export { parseApiResponse, safeFetchJson, ApiRequestError, API_BASE_URL } from './http.ts';

export function clearApiTokens(): void {
  clearJwtToken();
}

export function apiFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const headers = new Headers(init.headers);
  if (typeof init.body === 'string' && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (!headers.has('X-Requested-With')) {
    headers.set('X-Requested-With', 'XMLHttpRequest');
  }
  const token = getJwtToken();
  if (token && !headers.has('Authorization')) {
    headers.set('Authorization', `Bearer ${token}`);
  }
  const target = typeof input === 'string' ? buildApiUrl(input) : input;
  return fetch(target, {
    ...init,
    credentials: 'include',
    headers,
  });
}
