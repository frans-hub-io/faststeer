import { ApiError, apiErrorFrom, apiFetch, loginUrl } from '@franshub/ui-shell';

export { ApiError };

export const API = '/api/v1';

const retryAfter = new WeakMap<object, number>();

export function retryAfterMs(err: unknown): number | undefined {
  return typeof err === 'object' && err !== null ? retryAfter.get(err) : undefined;
}

export type Query = Record<string, string | number | boolean | null | undefined>;

export function withQuery(path: string, query?: Query): string {
  if (!query) return path;
  const params = new URLSearchParams();
  for (const [k, v] of Object.entries(query)) {
    if (v === undefined || v === null || v === '' || v === false) continue;
    params.set(k, String(v));
  }
  const s = params.toString();
  return s ? `${path}?${s}` : path;
}

export async function request<T>(path: string, init?: RequestInit & { json?: unknown }): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set('Accept', 'application/json');
  let body = init?.body;
  if (init?.json !== undefined) {
    headers.set('Content-Type', 'application/json');
    body = JSON.stringify(init.json);
  }
  const res = await apiFetch(path, { ...init, headers, body });
  if (res.status === 401) {
    const { pathname, search } = window.location;
    window.location.assign(loginUrl(`${pathname}${search}`));
    throw new ApiError(401, { code: 'unauthorized', message: 'Authentication required' });
  }
  if (!res.ok) {
    const err = await apiErrorFrom(res);
    const header = res.headers.get('Retry-After');
    if (header !== null && /^\d{1,4}$/.test(header.trim())) retryAfter.set(err, Number(header) * 1000);
    throw err;
  }
  if (res.status === 204) return undefined as T;
  const text = await res.text();
  return (text ? JSON.parse(text) : undefined) as T;
}

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.message;
  if (e instanceof Error) return e.message;
  return String(e);
}
