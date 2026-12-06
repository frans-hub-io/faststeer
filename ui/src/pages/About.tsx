import { Anchor, Badge, Card, Group, Stack, Table, Text } from '@mantine/core';
import { useInfo } from '../api/hooks';
import type { Info } from '../api/types';
import { PageHeader } from '../components/PageHeader';
import { QueryState } from '../components/QueryState';
import { formatDateTime } from '../lib/format';
import { DOCS_URL } from '../lib/links';


const EGRESS_COLOR: Record<string, string> = { enforced: 'green', notEnforced: 'red', unknown: 'gray', skipped: 'gray' };

function Hidden() {
  return (
    <Text size="sm" c="dimmed">
      Shown to holders of the settings:read permission.
    </Text>
  );
}

function Body({ info }: { info: Info }) {
  return (
    <Stack gap="md">
      <Card withBorder radius="md" padding="md" data-testid="about-versions">
        <Text fw={600} mb="xs">
          Versions
        </Text>
        <Text size="sm">FastSteer {info.version}</Text>
        <Text size="sm">
          CDP sessions: {info.cdp.browser} {info.cdp.version}
        </Text>
        <Table mt="sm" fz="sm" verticalSpacing="xs">
          <Table.Thead>
            <Table.Tr>
              <Table.Th>Playwright</Table.Th>
              <Table.Th>Browsers</Table.Th>
            </Table.Tr>
          </Table.Thead>
          <Table.Tbody>
            {info.playwright.supported.map((m) => (
              <Table.Tr key={m} data-testid="pw-row">
                <Table.Td>{m}</Table.Td>
                <Table.Td>{(info.playwright.browsers[m] ?? []).join(', ')}</Table.Td>
              </Table.Tr>
            ))}
          </Table.Tbody>
        </Table>
        <Group mt="sm" gap="xs" data-testid="about-liveview">
          <Text size="sm">Live view:</Text>
          <Badge variant="light" color={info.liveView.cdp ? 'green' : 'gray'} style={{ textTransform: 'none' }}>
            CDP {info.liveView.cdp ? 'on' : 'off'}
          </Badge>
          <Badge variant="light" color={info.liveView.playwright ? 'green' : 'gray'} style={{ textTransform: 'none' }}>
            Playwright {info.liveView.playwright ? 'on' : 'off'}
          </Badge>
        </Group>
      </Card>
      <Card withBorder radius="md" padding="md" data-testid="about-egress">
        <Text fw={600} mb="xs">
          Egress policy
        </Text>
        {info.egress ? (
          <Group gap="xs">
            <Badge variant="light" color={EGRESS_COLOR[info.egress.status] ?? 'gray'} style={{ textTransform: 'none' }}>
              {info.egress.status}
            </Badge>
            {info.egress.checkedAt && (
              <Text size="sm" c="dimmed">
                checked {formatDateTime(info.egress.checkedAt)}
              </Text>
            )}
          </Group>
        ) : (
          <Hidden />
        )}
      </Card>
      <Card withBorder radius="md" padding="md" data-testid="about-prepull">
        <Text fw={600} mb="xs">
          Image pre-pull
        </Text>
        {info.prepull ? (
          info.prepull.length === 0 ? (
            <Text size="sm" c="dimmed">
              No pre-pull is configured.
            </Text>
          ) : (
            <Table fz="sm" verticalSpacing="xs">
              <Table.Thead>
                <Table.Tr>
                  <Table.Th>Image</Table.Th>
                  <Table.Th>Nodes</Table.Th>
                  <Table.Th>State</Table.Th>
                </Table.Tr>
              </Table.Thead>
              <Table.Tbody>
                {info.prepull.map((p) => (
                  <Table.Tr key={p.key} data-testid="prepull-row">
                    <Table.Td>{p.key}</Table.Td>
                    <Table.Td>
                      {p.nodesReady} of {p.nodesDesired}
                    </Table.Td>
                    <Table.Td>
                      <Badge variant="light" color={p.ready ? 'green' : 'yellow'} style={{ textTransform: 'none' }}>
                        {p.ready ? 'ready' : 'pulling'}
                      </Badge>
                    </Table.Td>
                  </Table.Tr>
                ))}
              </Table.Tbody>
            </Table>
          )
        ) : (
          <Hidden />
        )}
      </Card>
      <Card withBorder radius="md" padding="md">
        <Text fw={600} mb="xs">
          Sign-in
        </Text>
        <Text size="sm">
          OIDC {info.auth.oidc ? 'on' : 'off'}, managed tokens {info.auth.managedTokens ? 'on' : 'off'}, audit query {info.auth.auditQuery ? 'on' : 'off'}
        </Text>
      </Card>
      <Text size="sm">
        <Anchor href={DOCS_URL} target="_blank" rel="noopener noreferrer" data-testid="docs-link">
          FastSteer documentation (opens in a new tab)
        </Anchor>
      </Text>
    </Stack>
  );
}

export default function AboutPage() {
  const info = useInfo();
  return (
    <>
      <PageHeader title="About" subtitle="Versions, pre-pull and egress status of this installation." />
      <QueryState query={info}>{() => (info.data ? <Body info={info.data} /> : null)}</QueryState>
    </>
  );
}
