export type IsoDateTime = string;

export type SessionKind = 'playwright' | 'cdp';
export type SessionState = 'queued' | 'starting' | 'ready' | 'ending' | 'ended';

export const SESSION_STATES: SessionState[] = ['queued', 'starting', 'ready', 'ending', 'ended'];
export const SESSION_KINDS: SessionKind[] = ['playwright', 'cdp'];

export interface Owner {
  name: string;
  kind: string;
}

export interface SessionTtl {
  idleSeconds?: number | null;
  maxSeconds?: number | null;
}

export interface SessionView {
  id: string;
  kind: SessionKind;
  browser: string;
  team: string;
  owner: Owner;
  state: SessionState;
  version: string;
  image: string;
  client?: string | null;
  ref?: string | null;
  labels: Record<string, string>;
  createdAt: IsoDateTime;
  readyAt?: IsoDateTime | null;
  endedAt?: IsoDateTime | null;
  ttl: SessionTtl;
  expiresAt: IsoDateTime;
  attached: number;
  idleSince?: IsoDateTime | null;
  endReason?: string | null;
  endMessage?: string | null;
  liveView: boolean;
  links: { self: string };
}

export interface SessionList {
  items: SessionView[];
  next?: string | null;
}

export interface AuditEvent {
  id: number;
  at: IsoDateTime;
  principal: string;
  principalKind?: string;
  roles?: string;
  scope?: string;
  action: string;
  detail?: unknown;
}

export interface EventList {
  items: AuditEvent[];
}

export interface EgressRule {
  cidr?: string | null;
  fqdn?: string | null;
  namespace?: string | null;
  podSelector?: Record<string, string> | null;
  ports: number[];
}

export interface TeamInfo {
  name: string;
  active: number;
  starting: number;
  limit: number;
  queued: number;
  maxSessionsPerUser: number;
  queue: { maxLength: number; maxWaitSeconds: number };
  kinds: string[];
  browsers: string[];
  ttl: { idleDefaultSeconds: number; idleMaxSeconds: number; maxDefaultSeconds: number; maxMaxSeconds: number };
  egress: { internet: boolean; allow: EgressRule[] };
}

export interface TeamList {
  items: TeamInfo[];
}

export interface PrepullInfo {
  key: string;
  ready: boolean;
  nodesReady: number;
  nodesDesired: number;
}

export interface Info {
  version: string;
  playwright: { supported: string[]; browsers: Record<string, string[]> };
  cdp: { browser: string; version: string };
  liveView: { cdp: boolean; playwright: boolean };
  egress?: { status: string; checkedAt?: IsoDateTime | null; reachable?: string[] | null } | null;
  prepull?: PrepullInfo[] | null;
  limits?: {
    createsPerSecond: number;
    createsBurst: number;
    tokenFailuresPerMinute: number;
    listMax: number;
    startupTimeoutSeconds: number;
  } | null;
  auth: { oidc: boolean; managedTokens: boolean; auditQuery: boolean };
}

export type TokenStatus = 'active' | 'expired' | 'revoked';

export interface TokenInfo {
  id: string;
  name: string;
  role: string;
  scopes: string[];
  global: boolean;
  description?: string;
  createdBy: string;
  createdAt: IsoDateTime;
  expiresAt: IsoDateTime;
  lastUsedAt: IsoDateTime | null;
  revokedAt: IsoDateTime | null;
  status: TokenStatus;
  parentId?: string;
}

export interface CreatedToken extends TokenInfo {
  token: string;
}

export interface TokenList {
  tokens: TokenInfo[];
}

export interface CreateToken {
  name: string;
  role: string;
  scopes?: string[];
  global?: boolean;
  expiresInDays?: number;
  description?: string;
}

export interface GrantableRole {
  name: string;
  builtin: boolean;
  description?: string;
  permissions: string[];
  global: boolean;
  scopes: string[];
  allScopes: boolean;
}

export interface TokenOptions {
  maxDays: number;
  defaultDays: number;
  scopes: string[];
  roles: GrantableRole[];
}

export interface LiveTarget {
  id: string;
  url?: string;
  title?: string;
  type?: string;
}

export type LiveMessage =
  | { type: 'targets'; items: LiveTarget[] }
  | { type: 'frame'; target: string; width: number; height: number; at?: string | number }
  | { type: 'ended'; reason?: string };
