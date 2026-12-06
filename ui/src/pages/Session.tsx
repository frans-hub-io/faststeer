import { Alert, Badge, Button, Card, Code, Group, Modal, SimpleGrid, Stack, Table, Text } from '@mantine/core';
import { EmptyState, useCan, useMe } from '@franshub/ui-shell';
import { notifications } from '@mantine/notifications';
import { useState, type ReactNode } from 'react';
import { useParams } from 'react-router';
import { errorMessage } from '../api/client';
import { useEndSession, useSession, useSessionEvents } from '../api/hooks';
import type { AuditEvent, SessionView } from '../api/types';
import { LivePanel } from '../components/LivePanel';
import { PageHeader } from '../components/PageHeader';
import { QueryState } from '../components/QueryState';
import { StateBadge } from '../components/SessionBadges';
import { formatDateTime, formatRelative, seconds } from '../lib/format';

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <Stack gap={0}>
      <Text size="xs" c="dimmed">
        {label}
      </Text>
      <Text size="sm" component="div" style={{ wordBreak: 'break-word' }}>
        {children}
      </Text>
    </Stack>
  );
}

function detailText(e: AuditEvent): string {
  if (e.detail === undefined || e.detail === null) return '';
  const s = typeof e.detail === 'string' ? e.detail : JSON.stringify(e.detail);
  return s.length > 200 ? `${s.slice(0, 199)}…` : s;
}

function Details({ s }: { s: SessionView }) {
  return (
    <Card withBorder radius="md" padding="md" data-testid="session-details">
      <SimpleGrid cols={{ base: 1, sm: 2, lg: 3 }} spacing="md">
        <Field label="Team">{s.team}</Field>
        <Field label="Owner">
          {s.owner.name} <Text span size="xs" c="dimmed">({s.owner.kind})</Text>
        </Field>
        <Field label="Kind">{s.kind}</Field>
        <Field label="Browser">
          {s.browser} {s.version}
        </Field>
        <Field label="Client">{s.client ?? '—'}</Field>
        <Field label="Ref">{s.ref ?? '—'}</Field>
        <Field label="Image">
          <Code style={{ wordBreak: 'break-all' }}>{s.image}</Code>
        </Field>
        <Field label="Attached connections">{s.attached}</Field>
        <Field label="Created">{formatDateTime(s.createdAt)}</Field>
        <Field label="Ready">{formatDateTime(s.readyAt)}</Field>
        <Field label="Ended">{formatDateTime(s.endedAt)}</Field>
        <Field label="Expires">{formatDateTime(s.expiresAt)}</Field>
        <Field label="Idle TTL">{seconds(s.ttl.idleSeconds)}</Field>
        <Field label="Max TTL">{seconds(s.ttl.maxSeconds)}</Field>
        <Field label="Idle since">{s.idleSince ? formatRelative(s.idleSince) : '—'}</Field>
        {Object.keys(s.labels).length > 0 && (
          <Field label="Labels">
            <Group gap={4}>
              {Object.entries(s.labels).map(([k, v]) => (
                <Badge key={k} variant="outline" size="sm" style={{ textTransform: 'none' }}>
                  {k}={v}
                </Badge>
              ))}
            </Group>
          </Field>
        )}
      </SimpleGrid>
    </Card>
  );
}

function Events({ id, live }: { id: string; live: boolean }) {
  const events = useSessionEvents(id, live);
  return (
    <Card withBorder radius="md" padding="md" data-testid="session-events">
      <Text fw={600} mb="xs">
        Recent events
      </Text>
      <QueryState query={events}>
        {() =>
          (events.data ?? []).length === 0 ? (
            <EmptyState title="No events" description="This replica has seen no events of the session yet." />
          ) : (
            <div className="fs-table-wrap">
              <Table verticalSpacing="xs" fz="sm" miw={560}>
                <Table.Thead>
                  <Table.Tr>
                    <Table.Th>Time</Table.Th>
                    <Table.Th>Event</Table.Th>
                    <Table.Th>By</Table.Th>
                    <Table.Th>Detail</Table.Th>
                  </Table.Tr>
                </Table.Thead>
                <Table.Tbody>
                  {(events.data ?? []).map((e) => (
                    <Table.Tr key={e.id} data-testid="event-row">
                      <Table.Td title={e.at} style={{ whiteSpace: 'nowrap' }}>{formatDateTime(e.at)}</Table.Td>
                      <Table.Td>
                        <Code>{e.action}</Code>
                      </Table.Td>
                      <Table.Td>{e.principal}</Table.Td>
                      <Table.Td c="dimmed">{detailText(e)}</Table.Td>
                    </Table.Tr>
                  ))}
                </Table.Tbody>
              </Table>
            </div>
          )
        }
      </QueryState>
    </Card>
  );
}

function EndButton({ s }: { s: SessionView }) {
  const [open, setOpen] = useState(false);
  const end = useEndSession(s.id);
  return (
    <>
      <Button color="red" variant="light" onClick={() => setOpen(true)} data-testid="end-session">
        End session
      </Button>
      <Modal opened={open} onClose={() => setOpen(false)} title="End the session?">
        <Stack gap="sm">
          <Text size="sm">The browser pod is deleted and every connection to it is closed. This cannot be undone.</Text>
          <Group justify="flex-end" gap="xs">
            <Button variant="default" onClick={() => setOpen(false)}>
              Cancel
            </Button>
            <Button
              color="red"
              loading={end.isPending}
              data-testid="confirm-end"
              onClick={() =>
                end.mutate(undefined, {
                  onSuccess: () => {
                    notifications.show({ color: 'green', message: 'The session is ending' });
                    setOpen(false);
                  },
                  onError: (e) => notifications.show({ color: 'red', title: 'Not ended', message: errorMessage(e) }),
                })
              }
            >
              End session
            </Button>
          </Group>
        </Stack>
      </Modal>
    </>
  );
}

function SessionBody({ s }: { s: SessionView }) {
  const { me } = useMe();
  const mine = me?.name === s.owner.name && me.kind === s.owner.kind;
  const mayEnd = useCan('sessions:end', s.team) || mine;
  const mayWatch = useCan('sessions:watch', s.team) || mine;
  const active = s.state !== 'ended';
  return (
    <>
      <PageHeader
        crumbs={[{ label: 'Sessions', to: '/sessions' }, { label: s.id.slice(0, 12) }]}
        title={<span style={{ fontFamily: 'monospace' }}>{s.id}</span>}
        badges={<StateBadge state={s.state} />}
        actions={active && mayEnd && s.state !== 'ending' && <EndButton s={s} />}
      />
      <Stack gap="md">
        {s.state === 'ended' && (
          <Alert color="gray" variant="light" title={`Ended: ${s.endReason ?? 'unknown'}`} data-testid="end-info">
            {s.endMessage ?? 'The session is over.'}
          </Alert>
        )}
        <Details s={s} />
        <LivePanel session={s} mayWatch={mayWatch} />
        <Events id={s.id} live={active} />
      </Stack>
    </>
  );
}

export default function SessionPage() {
  const { id = '' } = useParams();
  const session = useSession(id);
  return (
    <QueryState query={session} notFound="Session not found">
      {() => (session.data ? <SessionBody s={session.data} /> : null)}
    </QueryState>
  );
}
