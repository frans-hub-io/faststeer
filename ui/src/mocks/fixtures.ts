import type { AuditEvent, CreateToken, GrantableRole, Info, SessionView, TeamInfo, TokenInfo, TokenOptions } from '../api/types';

export type MockRole = 'admin' | 'viewer';

const NOW = Date.now();
const MIN = 60_000;
const iso = (ms: number): string => new Date(ms).toISOString();

export const ME_NAME = 'alex@example.com';

export function meFor(role: MockRole) {
  if (role === 'viewer') {
    return {
      name: 'viewer@example.com',
      kind: 'user',
      authMethod: 'session',
      roles: ['viewer'],
      groups: ['qa'],
      permissions: { global: [], scopes: { web: ['sessions:read', 'tokens:read'] }, allScopes: [] },
    };
  }
  return {
    name: ME_NAME,
    kind: 'user',
    authMethod: 'session',
    roles: ['admin'],
    groups: ['platform'],
    permissions: { global: ['*'], scopes: {}, allScopes: [] },
  };
}

const IMAGE = 'mcr.microsoft.com/playwright:v1.65.1-noble@sha256:3f9c1d0a5b7e2c4d6f8a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e';

function session(id: string, over: Partial<SessionView>): SessionView {
  return {
    id,
    kind: 'playwright',
    browser: 'chromium',
    team: 'web',
    owner: { name: ME_NAME, kind: 'user' },
    state: 'ready',
    version: '1.65',
    image: IMAGE,
    client: 'Playwright/1.65.1 (x64; linux) node/22.12',
    ref: null,
    labels: {},
    createdAt: iso(NOW - 12 * MIN),
    readyAt: iso(NOW - 12 * MIN + 5000),
    endedAt: null,
    ttl: { idleSeconds: 300, maxSeconds: 3600 },
    expiresAt: iso(NOW + 48 * MIN),
    attached: 1,
    idleSince: null,
    endReason: null,
    endMessage: null,
    liveView: true,
    links: { self: `https://faststeer.example.com/sessions/${id}` },
    ...over,
  };
}

export const SESSION_READY = 'k3vq7m2h5xw4n6p8r2t5y7z3ab';
export const SESSION_FIREFOX = 'f7ire2fox4n6p8r2t5y7z3abcd';
export const SESSION_ENDED = 'e2nd3dses4n6p8r2t5y7z3abcd';
export const SESSION_OTHER = 'o4th3rsess6p8r2t5y7z3abcde';
export const SESSION_STARTING = 's5tart1ng76p8r2t5y7z3abcde';

export function initialSessions(): SessionView[] {
  return [
    session(SESSION_READY, { ref: 'ci-4821-w3', labels: { pipeline: 'nightly' } }),
    session(SESSION_FIREFOX, { browser: 'firefox', liveView: false, ref: 'ci-4821-w4', createdAt: iso(NOW - 9 * MIN), owner: { name: 'ci-bot', kind: 'apiToken' } }),
    session('c6dp3s2ess6p8r2t5y7z3abcde', {
      kind: 'cdp',
      version: '159',
      image: 'registry.example.com/faststeer/chromium@sha256:aa11bb22cc33dd44ee55ff6600112233445566778899aabbccddeeff00112233',
      team: 'agents',
      owner: { name: 'agent-runner', kind: 'token' },
      createdAt: iso(NOW - 4 * MIN),
      ref: 'agent-run-77',
      ttl: { idleSeconds: 120, maxSeconds: 900 },
      client: null,
    }),
    session(SESSION_STARTING, { state: 'starting', readyAt: null, attached: 0, createdAt: iso(NOW - 20_000), team: 'agents', liveView: true }),
    session(SESSION_OTHER, { owner: { name: 'sam@example.com', kind: 'user' }, createdAt: iso(NOW - 30 * MIN), team: 'web' }),
    session(SESSION_ENDED, {
      state: 'ended',
      endedAt: iso(NOW - 2 * MIN),
      endReason: 'idle_timeout',
      endMessage: 'no control connection for 300 s',
      createdAt: iso(NOW - 50 * MIN),
      attached: 0,
      ref: 'ci-4790-w1',
    }),
  ];
}

export function initialTeams(): TeamInfo[] {
  const ttl = { idleDefaultSeconds: 300, idleMaxSeconds: 900, maxDefaultSeconds: 3600, maxMaxSeconds: 7200 };
  return [
    {
      name: 'web',
      active: 17,
      starting: 1,
      limit: 20,
      queued: 2,
      maxSessionsPerUser: 10,
      queue: { maxLength: 50, maxWaitSeconds: 120 },
      kinds: ['playwright', 'cdp'],
      browsers: ['chromium', 'firefox', 'webkit'],
      ttl,
      egress: { internet: true, allow: [{ cidr: '198.51.100.0/24', ports: [443] }] },
    },
    {
      name: 'agents',
      active: 3,
      starting: 1,
      limit: 20,
      queued: 0,
      maxSessionsPerUser: 5,
      queue: { maxLength: 20, maxWaitSeconds: 60 },
      kinds: ['cdp'],
      browsers: ['chromium'],
      ttl: { idleDefaultSeconds: 120, idleMaxSeconds: 300, maxDefaultSeconds: 900, maxMaxSeconds: 1800 },
      egress: { internet: false, allow: [{ fqdn: 'app.example.com', ports: [443] }, { namespace: 'staging', ports: [8080] }] },
    },
  ];
}

export const INFO: Info = {
  version: '0.1.2',
  playwright: {
    supported: ['1.63', '1.64', '1.65'],
    browsers: { '1.63': ['chromium', 'firefox', 'webkit'], '1.64': ['chromium', 'firefox', 'webkit'], '1.65': ['chromium', 'firefox', 'webkit'] },
  },
  cdp: { browser: 'chromium', version: '159' },
  liveView: { cdp: true, playwright: true },
  egress: { status: 'enforced', checkedAt: iso(NOW - 3 * MIN), reachable: [] },
  prepull: [
    { key: 'playwright-1.65', ready: true, nodesReady: 3, nodesDesired: 3 },
    { key: 'playwright-1.64', ready: false, nodesReady: 1, nodesDesired: 3 },
    { key: 'cdp-chromium', ready: true, nodesReady: 3, nodesDesired: 3 },
  ],
  limits: { createsPerSecond: 5, createsBurst: 20, tokenFailuresPerMinute: 10, listMax: 100, startupTimeoutSeconds: 120 },
  auth: { oidc: true, managedTokens: true, auditQuery: false },
};

export function infoFor(role: MockRole): Info {
  if (role === 'admin') return INFO;
  return { version: INFO.version, playwright: INFO.playwright, cdp: INFO.cdp, liveView: INFO.liveView, auth: INFO.auth };
}

export function eventsFor(id: string): AuditEvent[] {
  return [
    { id: 3, at: iso(NOW - 11 * MIN), principal: ME_NAME, principalKind: 'user', roles: 'admin', scope: 'web', action: 'session.attach', detail: { client: 'Playwright/1.65.1' } },
    { id: 2, at: iso(NOW - 12 * MIN + 5000), principal: 'faststeer', roles: '', scope: 'web', action: 'session.ready', detail: { id } },
    { id: 1, at: iso(NOW - 12 * MIN), principal: ME_NAME, principalKind: 'user', roles: 'admin', scope: 'web', action: 'session.create', detail: { kind: 'playwright', browser: 'chromium' } },
  ];
}

const ROLES: GrantableRole[] = [
  { name: 'viewer', builtin: true, description: 'Read sessions', permissions: ['sessions:read'], global: true, scopes: ['web', 'agents'], allScopes: true },
  { name: 'user', builtin: true, description: 'Create sessions and tokens', permissions: ['sessions:read', 'sessions:create', 'tokens:read', 'tokens:write'], global: true, scopes: ['web', 'agents'], allScopes: true },
  { name: 'lead', builtin: true, description: 'User plus end and watch', permissions: ['sessions:read', 'sessions:create', 'sessions:end', 'sessions:watch', 'audit:read'], global: true, scopes: ['web', 'agents'], allScopes: true },
];

export const TOKEN_OPTIONS: TokenOptions = { maxDays: 365, defaultDays: 90, scopes: ['web', 'agents'], roles: ROLES };

export function initialTokens(): TokenInfo[] {
  return [
    { id: '0198aaaa-0000-7000-8000-000000000001', name: 'ci-web', role: 'user', scopes: ['web'], global: false, description: 'CI pipeline of the web team', createdBy: ME_NAME, createdAt: iso(NOW - 40 * 86_400_000), expiresAt: iso(NOW + 50 * 86_400_000), lastUsedAt: iso(NOW - 2 * MIN), revokedAt: null, status: 'active' },
    { id: '0198aaaa-0000-7000-8000-000000000002', name: 'agent-runner', role: 'user', scopes: ['agents'], global: false, createdBy: ME_NAME, createdAt: iso(NOW - 20 * 86_400_000), expiresAt: iso(NOW + 70 * 86_400_000), lastUsedAt: null, revokedAt: null, status: 'active' },
    { id: '0198aaaa-0000-7000-8000-000000000003', name: 'old-ci', role: 'viewer', scopes: ['web'], global: false, createdBy: ME_NAME, createdAt: iso(NOW - 200 * 86_400_000), expiresAt: iso(NOW - 10 * 86_400_000), lastUsedAt: iso(NOW - 12 * 86_400_000), revokedAt: null, status: 'expired' },
  ];
}

export function newToken(body: CreateToken, createdBy: string): TokenInfo {
  const now = Date.now();
  return {
    id: crypto.randomUUID(),
    name: body.name,
    role: body.role,
    scopes: body.global ? [] : (body.scopes ?? []),
    global: !!body.global,
    ...(body.description ? { description: body.description } : {}),
    createdBy,
    createdAt: new Date(now).toISOString(),
    expiresAt: new Date(now + (body.expiresInDays ?? TOKEN_OPTIONS.defaultDays) * 86_400_000).toISOString(),
    lastUsedAt: null,
    revokedAt: null,
    status: 'active',
  };
}
