import { delay, http, HttpResponse } from 'msw';
import type { CreateToken, SessionList } from '../api/types';
import { eventsFor, infoFor, initialSessions, initialTeams, initialTokens, meFor, newToken, TOKEN_OPTIONS, type MockRole } from './fixtures';

const API = '/api/v1';
export const MOCK_ROLE_KEY = 'faststeer-mock-role';

let roleOverride: MockRole | null = null;
let latency = 0;

export const state = {
  sessions: initialSessions(),
  teams: initialTeams(),
  tokens: initialTokens(),
  endCalls: [] as string[],
};

export function setMockRole(role: MockRole | null): void {
  roleOverride = role;
}

export function setMockLatency(ms: number): void {
  latency = ms;
}

export function resetMockState(): void {
  state.sessions = initialSessions();
  state.teams = initialTeams();
  state.tokens = initialTokens();
  state.endCalls = [];
  roleOverride = null;
  latency = 0;
}

function currentRole(): MockRole {
  if (roleOverride) return roleOverride;
  try {
    if (typeof window !== 'undefined' && window.localStorage.getItem(MOCK_ROLE_KEY) === 'viewer') return 'viewer';
  } catch {
    return 'admin';
  }
  return 'admin';
}

function error(status: number, code: string, message: string) {
  return HttpResponse.json({ code, message }, { status });
}

export const handlers = [
  http.all(`${API}/*`, async () => {
    if (latency) await delay(latency);
    return undefined;
  }),

  http.get(`${API}/me`, () => HttpResponse.json(meFor(currentRole()))),
  http.post('/auth/logout', () => HttpResponse.json({ loggedOut: true })),
  http.get(`${API}/info`, () => HttpResponse.json(infoFor(currentRole()))),
  http.get(`${API}/teams`, () => HttpResponse.json({ items: state.teams })),

  http.get(`${API}/sessions`, ({ request }) => {
    const q = new URL(request.url).searchParams;
    const ended = q.get('ended') === 'true';
    let items = state.sessions.filter((s) => ended || s.state !== 'ended');
    const team = q.get('team');
    const st = q.get('state');
    const kind = q.get('kind');
    if (team) items = items.filter((s) => s.team === team);
    if (st) items = items.filter((s) => s.state === st);
    if (kind) items = items.filter((s) => s.kind === kind);
    const ref = q.get('ref');
    if (ref) items = items.filter((s) => s.ref === ref);
    if (q.get('owner') === 'me') items = items.filter((s) => s.owner.name === meFor(currentRole()).name);
    const limit = Number(q.get('limit') ?? '50');
    const after = q.get('after');
    if (after) {
      const i = items.findIndex((s) => s.id === after);
      items = i >= 0 ? items.slice(i + 1) : [];
    }
    const page = items.slice(0, limit);
    const body: SessionList = { items: page, next: items.length > limit ? (page[page.length - 1]?.id ?? null) : null };
    return HttpResponse.json(body);
  }),

  http.get(`${API}/sessions/:id`, ({ params }) => {
    const s = state.sessions.find((x) => x.id === params.id);
    return s ? HttpResponse.json(s) : error(404, 'not_found', 'session not found');
  }),

  http.delete(`${API}/sessions/:id`, ({ params, request }) => {
    if (!request.headers.get('X-FransHub-Request')) return error(403, 'forbidden', 'missing X-FransHub-Request');
    const s = state.sessions.find((x) => x.id === params.id);
    if (!s) return error(404, 'not_found', 'session not found');
    if (s.state === 'ended') return new HttpResponse(null, { status: 204 });
    state.endCalls.push(s.id);
    s.state = 'ending';
    return new HttpResponse(null, { status: 202 });
  }),

  http.get(`${API}/sessions/:id/events`, ({ params }) => {
    if (!state.sessions.some((x) => x.id === params.id)) return error(404, 'not_found', 'session not found');
    return HttpResponse.json({ items: eventsFor(String(params.id)) });
  }),

  http.get(`${API}/tokens/options`, () => HttpResponse.json(TOKEN_OPTIONS)),
  http.get(`${API}/tokens`, () => HttpResponse.json({ tokens: state.tokens })),
  http.post(`${API}/tokens`, async ({ request }) => {
    if (!request.headers.get('X-FransHub-Request')) return error(403, 'forbidden', 'missing X-FransHub-Request');
    const body = (await request.json()) as CreateToken;
    if (state.tokens.some((t) => t.name === body.name && t.status === 'active')) return error(409, 'conflict', `an active token named ${body.name} already exists`);
    const info = newToken(body, meFor(currentRole()).name);
    state.tokens.unshift(info);
    return HttpResponse.json({ ...info, token: `fst_${'a1b2c3d4'.repeat(5)}example` }, { status: 201 });
  }),
  http.delete(`${API}/tokens/:id`, ({ params }) => {
    const t = state.tokens.find((x) => x.id === params.id);
    if (!t) return error(404, 'not_found', 'token not found');
    t.status = 'revoked';
    t.revokedAt = new Date().toISOString();
    return new HttpResponse(null, { status: 204 });
  }),
];
