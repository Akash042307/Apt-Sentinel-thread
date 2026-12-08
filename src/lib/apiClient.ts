import { buildApiUrl, clearJwtToken, getJwtToken, refreshAuthSessionOnce } from './http.ts';

export {
  parseApiResponse,
  safeFetchJson,
  ApiRequestError,
  API_BASE_URL,
  registerUnauthorizedRefresher,
} from './http.ts';

export function clearApiTokens(): void {
  clearJwtToken();
}

export async function apiFetch(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
  const pathStr = typeof input === 'string' ? input : input.toString();
  const isAuthPath = pathStr.toLowerCase().includes('/api/auth/') || pathStr.toLowerCase().includes('/api/health');

  const doFetch = (): Promise<Response> => {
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
  };

  if (!getJwtToken() && !isAuthPath) {
    await refreshAuthSessionOnce();
  }
  let response = await doFetch();
  if (response.status === 401 && !isAuthPath) {
    clearJwtToken();
    const refreshed = await refreshAuthSessionOnce();
    if (refreshed) {
      response = await doFetch();
    }
  }
  return response;
}
