import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { API, request, withQuery } from './client';
import type { CreatedToken, CreateToken, EventList, Info, SessionList, SessionState, SessionKind, SessionView, TeamInfo, TeamList, TokenInfo, TokenList, TokenOptions } from './types';

export const REFRESH_MS = 5000;

export const qk = {
  info: () => ['info'] as const,
  teams: () => ['teams'] as const,
  sessions: (f: SessionFilters) => ['sessions', f] as const,
  session: (id: string) => ['session', id] as const,
  events: (id: string) => ['events', id] as const,
  tokens: () => ['tokens'] as const,
  tokenOptions: () => ['tokenOptions'] as const,
};

export interface SessionFilters {
  team?: string;
  state?: SessionState;
  kind?: SessionKind;
  mine: boolean;
  ended: boolean;
  ref?: string;
}

export function useInfo() {
  return useQuery({ queryKey: qk.info(), queryFn: () => request<Info>(`${API}/info`), staleTime: 30_000 });
}

export function useTeams(refetchInterval?: number) {
  return useQuery({
    queryKey: qk.teams(),
    queryFn: () => request<TeamList>(`${API}/teams`).then((r): TeamInfo[] => r.items),
    ...(refetchInterval ? { refetchInterval } : {}),
  });
}

export function useSessions(filters: SessionFilters) {
  const withEnded = filters.ended || filters.state === 'ended';
  return useInfiniteQuery({
    queryKey: qk.sessions(filters),
    initialPageParam: undefined as string | undefined,
    queryFn: ({ pageParam }) =>
      request<SessionList>(
        withQuery(`${API}/sessions`, {
          team: filters.team,
          state: filters.state,
          kind: filters.kind,
          ref: filters.ref,
          owner: filters.mine ? 'me' : undefined,
          ended: withEnded ? 'true' : undefined,
          limit: 50,
          after: pageParam,
        }),
      ),
    getNextPageParam: (last) => last.next ?? undefined,
    refetchInterval: REFRESH_MS,
  });
}

export function useSession(id: string) {
  return useQuery({
    queryKey: qk.session(id),
    queryFn: () => request<SessionView>(`${API}/sessions/${encodeURIComponent(id)}`),
    refetchInterval: (q) => (q.state.data?.state === 'ended' ? false : REFRESH_MS),
  });
}

export function useSessionEvents(id: string, live: boolean) {
  return useQuery({
    queryKey: qk.events(id),
    queryFn: () => request<EventList>(`${API}/sessions/${encodeURIComponent(id)}/events`).then((r) => [...r.items].sort((a, b) => b.id - a.id)),
    refetchInterval: live ? REFRESH_MS : false,
  });
}

export function useEndSession(id: string) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => request<unknown>(`${API}/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: async () => {
      await qc.invalidateQueries({ queryKey: qk.session(id) });
      await qc.invalidateQueries({ queryKey: ['sessions'] });
    },
  });
}

export function useTokens() {
  return useQuery({ queryKey: qk.tokens(), queryFn: () => request<TokenList>(`${API}/tokens`).then((r): TokenInfo[] => r.tokens) });
}

export function useTokenOptions() {
  return useQuery({ queryKey: qk.tokenOptions(), queryFn: () => request<TokenOptions>(`${API}/tokens/options`) });
}

export function useCreateToken() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: CreateToken) => request<CreatedToken>(`${API}/tokens`, { method: 'POST', json: body }),
    onSuccess: () => qc.invalidateQueries({ queryKey: qk.tokens() }),
  });
}

export function useRevokeToken() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => request<unknown>(`${API}/tokens/${encodeURIComponent(id)}`, { method: 'DELETE' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: qk.tokens() }),
  });
}
