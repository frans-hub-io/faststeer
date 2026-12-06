import { Badge, Card, Group, Progress, SimpleGrid, Stack, Text } from '@mantine/core';
import { EmptyState } from '@franshub/ui-shell';
import { IconUsers } from '@tabler/icons-react';
import { useTeams } from '../api/hooks';
import type { EgressRule, TeamInfo } from '../api/types';
import { PageHeader } from '../components/PageHeader';
import { QueryState } from '../components/QueryState';
import { seconds } from '../lib/format';


function rule(r: EgressRule): string {
  const dest = r.cidr ?? r.fqdn ?? (r.namespace ? `namespace ${r.namespace}` : 'selected pods');
  return r.ports.length ? `${dest}: ${r.ports.join(', ')}` : dest;
}

function Team({ t }: { t: TeamInfo }) {
  const used = t.active + t.starting;
  const pct = t.limit > 0 ? Math.min(100, Math.round((used / t.limit) * 100)) : 0;
  const color = pct >= 90 ? 'red' : pct >= 70 ? 'yellow' : 'teal';
  return (
    <Card withBorder radius="md" padding="md" data-testid="team-card" data-team={t.name}>
      <Stack gap="xs">
        <Group justify="space-between">
          <Text fw={600} size="lg">
            {t.name}
          </Text>
          <Group gap={4}>
            {t.kinds.map((k) => (
              <Badge key={k} variant="light" size="sm" style={{ textTransform: 'none' }}>
                {k}
              </Badge>
            ))}
          </Group>
        </Group>
        <div>
          <Group justify="space-between" mb={4}>
            <Text size="sm">Sessions</Text>
            <Text size="sm" data-testid="team-usage">
              {used} of {t.limit}
            </Text>
          </Group>
          <Progress value={pct} color={color} aria-label={`${t.name} usage`} />
          <Text size="xs" c="dimmed" mt={4}>
            {t.active} active, {t.starting} starting, {t.queued} queued
          </Text>
        </div>
        <Text size="sm">Browsers: {t.browsers.join(', ') || '—'}</Text>
        <Text size="sm">
          Idle TTL {seconds(t.ttl.idleDefaultSeconds)} (up to {seconds(t.ttl.idleMaxSeconds)}), max TTL {seconds(t.ttl.maxDefaultSeconds)} (up to {seconds(t.ttl.maxMaxSeconds)})
        </Text>
        <Text size="sm">Up to {t.maxSessionsPerUser} sessions per user; queue of {t.queue.maxLength}, wait up to {seconds(t.queue.maxWaitSeconds)}</Text>
        <div data-testid="team-egress">
          <Group gap="xs">
            <Text size="sm">Egress</Text>
            <Badge size="sm" variant="light" color={t.egress.internet ? 'yellow' : 'teal'} style={{ textTransform: 'none' }}>
              {t.egress.internet ? 'public internet allowed' : 'no public internet'}
            </Badge>
          </Group>
          {t.egress.allow.length > 0 && (
            <Text size="xs" c="dimmed" mt={4}>
              Also allowed: {t.egress.allow.map(rule).join('; ')}
            </Text>
          )}
        </div>
      </Stack>
    </Card>
  );
}

export default function TeamsPage() {
  const teams = useTeams(5000);
  return (
    <>
      <PageHeader title="Teams" subtitle="Session usage against the limits, and what each team may reach." />
      <QueryState query={teams}>
        {() =>
          (teams.data ?? []).length === 0 ? (
            <EmptyState icon={<IconUsers size={26} />} title="No teams" description="You cannot read any team." />
          ) : (
            <SimpleGrid cols={{ base: 1, md: 2, xl: 3 }} spacing="md">
              {(teams.data ?? []).map((t) => (
                <Team key={t.name} t={t} />
              ))}
            </SimpleGrid>
          )
        }
      </QueryState>
    </>
  );
}
