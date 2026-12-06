import { Alert, Badge, Button, Card, Group, Select, Stack, Text } from '@mantine/core';
import { IconEyeOff, IconPlugConnectedX } from '@tabler/icons-react';
import { useRef } from 'react';
import type { SessionView } from '../api/types';
import { liveViewBlocker, useLiveView, type LiveStatus } from '../lib/liveView';

const STATUS_LABEL: Record<LiveStatus, string> = {
  connecting: 'Connecting',
  live: 'Live',
  reconnecting: 'Reconnecting',
  ended: 'Ended',
  unavailable: 'Unavailable',
  limit: 'Viewer limit',
};

const STATUS_COLOR: Record<LiveStatus, string> = {
  connecting: 'gray',
  live: 'green',
  reconnecting: 'yellow',
  ended: 'gray',
  unavailable: 'red',
  limit: 'orange',
};

function targetLabel(t: { id: string; title?: string; url?: string }): string {
  const name = t.title?.trim() || t.url?.trim() || t.id;
  return name.length > 80 ? `${name.slice(0, 79)}…` : name;
}

function Unavailable({ detail }: { detail?: string | null }) {
  return (
    <Alert color="gray" variant="light" icon={<IconEyeOff size={18} />} title="Live view is not available for this session" data-testid="live-unavailable">
      {detail ?? 'The server did not provide a live view of this session.'}
    </Alert>
  );
}

function Viewer({ session }: { session: SessionView }) {
  const canvas = useRef<HTMLCanvasElement | null>(null);
  const live = useLiveView(session.id, true, canvas);
  const refused = live.status === 'unavailable';
  const limited = live.status === 'limit';
  const ended = live.status === 'ended';
  const shown = live.current ?? live.targets[0]?.id ?? null;

  return (
    <Stack gap="sm">
      <Group justify="space-between" gap="sm" wrap="wrap">
        <Group gap="xs">
          <Badge variant="light" color={STATUS_COLOR[live.status]} data-testid="live-status">
            {STATUS_LABEL[live.status]}
          </Badge>
          <Text size="xs" c="dimmed">
            Read-only view of the browser; input is not forwarded.
          </Text>
        </Group>
        <Select
          aria-label="Target"
          placeholder="Target"
          w={{ base: '100%', sm: 360 }}
          allowDeselect={false}
          disabled={live.targets.length === 0 || live.status !== 'live'}
          data={live.targets.map((t) => ({ value: t.id, label: targetLabel(t) }))}
          value={shown}
          onChange={(v) => v && live.select(v)}
          data-testid="live-target"
        />
      </Group>
      {refused && <Unavailable detail={live.errorMessage ? `The server said: ${live.errorMessage}.` : "The server refused the live connection for this session (it may not support it, or you may not be allowed to watch)."} />}
      {limited && (
        <Alert color="orange" variant="light" icon={<IconPlugConnectedX size={18} />} title="Too many viewers" data-testid="live-limit">
          This session already has the maximum number of viewers. Try again in a moment.
          <Group mt="xs">
            <Button size="xs" variant="light" onClick={live.retry}>
              Try again
            </Button>
          </Group>
        </Alert>
      )}
      {ended && (
        <Alert color="gray" variant="light" title="The session ended" data-testid="live-ended">
          {live.endedReason ? `Reason: ${live.endedReason}` : 'The server closed the live view.'}
        </Alert>
      )}
      {!refused && !limited && (
        <div className="fs-live-frame" data-empty={live.hasFrame ? undefined : 'true'}>
          <canvas ref={canvas} className="fs-live-canvas" role="img" aria-label="Live view of the browser page" data-testid="live-canvas" width={1280} height={720} />
          {!live.hasFrame && !ended && (
            <Text size="sm" c="dimmed" className="fs-live-wait">
              Waiting for the first frame…
            </Text>
          )}
        </div>
      )}
    </Stack>
  );
}

export function LivePanel({ session, mayWatch }: { session: SessionView; mayWatch: boolean }) {
  const blocker = liveViewBlocker(session, mayWatch);
  return (
    <Card withBorder radius="md" padding="md" data-testid="live-panel">
      <Text fw={600} mb="xs">
        Live view
      </Text>
      {blocker ? <Unavailable detail={blocker} /> : <Viewer session={session} />}
    </Card>
  );
}
