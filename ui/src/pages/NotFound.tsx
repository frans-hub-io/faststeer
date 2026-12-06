import { EmptyState } from '@franshub/ui-shell';
import { Button } from '@mantine/core';
import { Link } from 'react-router';

export default function NotFoundPage() {
  return (
    <EmptyState
      title="Page not found"
      description="This page does not exist."
      action={
        <Button component={Link} to="/sessions" variant="light">
          Go to sessions
        </Button>
      }
    />
  );
}
