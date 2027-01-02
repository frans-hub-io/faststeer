import { ThemeToggle } from '@franshub/ui-shell';
import { Button, Card, Group, Stack, Text, Title } from '@mantine/core';

const REASONS: Record<string, string> = {
  invalid_state: 'The sign-in took too long or was started in another browser.',
  idp_error: 'The identity provider did not complete the sign-in.',
  unavailable: 'FastSteer could not finish the sign-in just now.',
  no_access: 'Your account has no access to FastSteer. Ask the people who run it.',
  identity_conflict: 'Your account cannot sign in to FastSteer. Ask the people who run it.',
};

/** What `/auth/callback` reports in `?loginError=`, instead of starting the next sign-in at once. */
export default function SignInFailedPage({ code }: { code: string }) {
  const reason = Object.hasOwn(REASONS, code) ? REASONS[code] : 'The sign-in did not work.';
  return (
    <main className="fs-standalone" data-testid="sign-in-failed">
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
          <Stack gap="md" align="flex-start">
            <Title order={1} size="h2">
              You are not signed in
            </Title>
            <Text>{reason}</Text>
            <Button component="a" href="/">
              Try again
            </Button>
          </Stack>
        </Card>
      </Stack>
    </main>
  );
}
