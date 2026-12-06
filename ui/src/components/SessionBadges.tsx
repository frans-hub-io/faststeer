import { Badge } from '@mantine/core';
import type { SessionState } from '../api/types';

const COLOR: Record<SessionState, string> = { queued: 'gray', starting: 'yellow', ready: 'green', ending: 'orange', ended: 'dark' };

export function StateBadge({ state }: { state: SessionState }) {
  return (
    <Badge size="sm" variant="light" color={COLOR[state]} style={{ textTransform: 'none' }} data-testid="state-badge">
      {state}
    </Badge>
  );
}
