import { ThemeToggle } from '@franshub/ui-shell';
import { Anchor, Card, Code, Group, List, Stack, Text, Title } from '@mantine/core';
import { DOCS_URL } from '../lib/links';

const VALUES = `oidc:
  enabled: true
  issuer: https://idp.example.com
  clientId: faststeer
  existingSecret: faststeer-oidc`;

function DocLink({ path, children }: { path: string; children: string }) {
  return (
    <Anchor href={`${DOCS_URL}${path}`} target="_blank" rel="noopener noreferrer" underline="always">
      {children}
    </Anchor>
  );
}

export default function SsoNotConfiguredPage() {
  return (
    <main className="fs-standalone" data-testid="sso-not-configured">
      <Stack gap="lg" className="fs-standalone-body">
        <Group justify="space-between" wrap="nowrap">
          <Group gap="sm" wrap="nowrap">
            <img src="/favicon.svg" alt="" width={28} height={28} />
            <Text fw={700} size="lg">
              FastSteer
            </Text>
          </Group>
          <ThemeToggle />
        </Group>
        <Card withBorder radius="md" padding="lg">
          <Stack gap="md">
            <Title order={1} size="h2">
              Sign-in is not configured
            </Title>
            <Text>
              The web interface and the live view need people to sign in with single sign-on (OIDC), and this FastSteer
              has no identity provider set up.
            </Text>
            <Text>
              Everything else works with API tokens: Playwright and CDP sessions, the REST API and the MCP server for
              GitHub Copilot, Cursor or any MCP client.
            </Text>
            <Text fw={600}>To turn sign-in on</Text>
            <List type="ordered" spacing="xs">
              <List.Item>
                Register FastSteer as a client at your identity provider, with the redirect URL <Code>/auth/callback</Code> on this
                address.
              </List.Item>
              <List.Item>
                Store the client secret in a Secret in the broker&apos;s namespace, under the key <Code>client-secret</Code>.
              </List.Item>
              <List.Item>
                Set the <Code>oidc</Code> values of the Helm chart and upgrade the release:
              </List.Item>
            </List>
            <Code block className="fs-code">
              {VALUES}
            </Code>
            <Text size="sm" c="dimmed">
              If you do not run this FastSteer, ask the people who do. Details: <DocLink path="teams/#sign-in-and-tokens">Sign-in and tokens</DocLink>
              {' and '}
              <DocLink path="live-view/">Live view</DocLink>.
            </Text>
          </Stack>
        </Card>
      </Stack>
    </main>
  );
}
