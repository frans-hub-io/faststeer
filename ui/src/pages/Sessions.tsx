import { Anchor, Badge, Button, Card, Group, Select, Stack, Switch, Table, Text } from '@mantine/core';
import { EmptyState } from '@franshub/ui-shell';
import { IconBrowser, IconX } from '@tabler/icons-react';
import { Link, useSearchParams } from 'react-router';
import { useSessions, useTeams, type SessionFilters } from '../api/hooks';
import { SESSION_KINDS, SESSION_STATES, type SessionKind, type SessionState } from '../api/types';
import { PageHeader } from '../components/PageHeader';
import { QueryState } from '../components/QueryState';
import { StateBadge } from '../components/SessionBadges';
import { formatRelative } from '../lib/format';

function parseState(v: string | null): SessionState | undefined {
  return SESSION_STATES.find((s) => s === v);
}

function parseKind(v: string | null): SessionKind | undefined {
  return SESSION_KINDS.find((k) => k === v);
}

export default function SessionsPage() {
  const [params, setParams] = useSearchParams();
  const team = params.get('team') ?? undefined;
  const state = parseState(params.get('state'));
  const kind = parseKind(params.get('kind'));
  const mine = params.get('owner') === 'me';
  const ref = params.get('ref') ?? undefined;
  const ended = params.get('ended') === 'true' || !!ref;
  const filters: SessionFilters = { ...(team ? { team } : {}), ...(state ? { state } : {}), ...(kind ? { kind } : {}), mine, ended };
  const teams = useTeams();
  const sessions = useSessions(filters);

  const set = (key: string, value: string | null) => {
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (value) next.set(key, value);
        else next.delete(key);
        return next;
      },
      { replace: true },
    );
  };

  const all = sessions.data?.pages.flatMap((p) => p.items) ?? [];
  const items = ref ? all.filter((s) => s.ref === ref) : all;

  return (
    <>
      <PageHeader title="Sessions" subtitle="Browser sessions of your teams. The list refreshes every 5 seconds." />
      <Group mb="sm" gap="sm" align="flex-end" wrap="wrap">
        <Select aria-label="Team" placeholder="All teams" data={(teams.data ?? []).map((t) => t.name)} value={team ?? null} onChange={(v) => set('team', v)} clearable w={180} data-testid="filter-team" />
        <Select aria-label="State" placeholder="Any state" data={SESSION_STATES} value={state ?? null} onChange={(v) => set('state', v)} clearable w={150} data-testid="filter-state" />
        <Select aria-label="Kind" placeholder="Any kind" data={SESSION_KINDS} value={kind ?? null} onChange={(v) => set('kind', v)} clearable w={150} data-testid="filter-kind" />
        <Switch label="My sessions" checked={mine} onChange={(e) => set('owner', e.currentTarget.checked ? 'me' : null)} data-testid="filter-mine" />
        <Switch label="Show ended" checked={ended} disabled={!!ref} onChange={(e) => set('ended', e.currentTarget.checked ? 'true' : null)} data-testid="filter-ended" />
        {ref && (
          <Badge size="lg" variant="light" rightSection={<IconX size={12} />} style={{ textTransform: 'none', cursor: 'pointer' }} onClick={() => set('ref', null)} role="button" tabIndex={0} onKeyDown={(e) => e.key === 'Enter' && set('ref', null)} aria-label={`ref: ${ref}, click to clear`} data-testid="ref-chip">
            ref: {ref}
          </Badge>
        )}
      </Group>
      <QueryState query={sessions}>
        {() =>
          items.length === 0 ? (
            <EmptyState icon={<IconBrowser size={26} />} title="No sessions" description={ref ? `No sessions with ref ${ref} in your teams.` : 'No sessions match these filters. Sessions appear here when a client connects.'} />
          ) : (
            <Stack gap="xs">
              <Card withBorder radius="md" padding={0}>
                <div className="fs-table-wrap">
                  <Table verticalSpacing="sm" fz="sm" miw={900} data-testid="sessions-table">
                    <Table.Thead>
                      <Table.Tr>
                        <Table.Th>Session</Table.Th>
                        <Table.Th>State</Table.Th>
                        <Table.Th>Team</Table.Th>
                        <Table.Th>Owner</Table.Th>
                        <Table.Th>Browser</Table.Th>
                        <Table.Th>Ref</Table.Th>
                        <Table.Th>Created</Table.Th>
                      </Table.Tr>
                    </Table.Thead>
                    <Table.Tbody>
                      {items.map((s) => (
                        <Table.Tr key={s.id} data-testid="session-row" data-id={s.id}>
                          <Table.Td>
                            <Anchor component={Link} to={`/sessions/${s.id}`} ff="monospace" size="sm">
                              {s.id.slice(0, 12)}
                            </Anchor>
                            <Text size="xs" c="dimmed">
                              {s.kind}
                            </Text>
                          </Table.Td>
                          <Table.Td>
                            <StateBadge state={s.state} />
                          </Table.Td>
                          <Table.Td>{s.team}</Table.Td>
                          <Table.Td>{s.owner.name}</Table.Td>
                          <Table.Td>
                            {s.browser} {s.version}
                          </Table.Td>
                          <Table.Td>{s.ref ?? '—'}</Table.Td>
                          <Table.Td title={s.createdAt}>{formatRelative(s.createdAt)}</Table.Td>
                        </Table.Tr>
                      ))}
                    </Table.Tbody>
                  </Table>
                </div>
              </Card>
              {sessions.hasNextPage && (
                <Group justify="center">
                  <Button variant="default" size="xs" loading={sessions.isFetchingNextPage} onClick={() => void sessions.fetchNextPage()} data-testid="load-more">
                    Load more
                  </Button>
                </Group>
              )}
            </Stack>
          )
        }
      </QueryState>
    </>
  );
}
