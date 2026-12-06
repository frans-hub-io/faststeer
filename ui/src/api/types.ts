import type { components } from './schema.gen';

type S = components['schemas'];

export type IsoDateTime = string;

export type SessionKind = 'playwright' | 'cdp';
export type SessionState = 'queued' | 'starting' | 'ready' | 'ending' | 'ended';

export const SESSION_STATES: SessionState[] = ['queued', 'starting', 'ready', 'ending', 'ended'];
export const SESSION_KINDS: SessionKind[] = ['playwright', 'cdp'];

export type SessionView = Omit<S['SessionView'], 'kind' | 'state'> & { kind: SessionKind; state: SessionState };
export type SessionList = Omit<S['SessionList'], 'items'> & { items: SessionView[] };
export type Owner = S['Owner'];
export type AuditEvent = Omit<S['AuditEvent'], 'detail'> & { detail?: unknown };
export type EventList = Omit<S['SessionEventList'], 'items'> & { items: AuditEvent[] };
export type EgressRule = S['EgressRule'];
export type TeamInfo = S['TeamInfo'];
export type TeamList = S['TeamList'];
export type PrepullInfo = S['PrepullInfo'];
export type Info = S['Info'];
export type LiveTarget = S['LiveViewTarget'];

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

export type LiveMessage =
  | { type: 'targets'; items: LiveTarget[] }
  | { type: 'frame'; target: string; width: number; height: number; at?: string }
  | { type: 'ended'; reason?: string }
  | { type: 'error'; code: string; message: string };
