import { FransHubProvider } from '@franshub/ui-shell';
import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { SignInUnavailable } from '../App';
import { server } from '../mocks/node';

describe('sign-in not configured', () => {
  it('explains that OIDC is off and how to turn it on, without asking who is signed in', async () => {
    const seen: string[] = [];
    server.events.on('request:start', ({ request }) => seen.push(new URL(request.url).pathname));
    render(
      <FransHubProvider env="test">
        <SignInUnavailable />
      </FransHubProvider>,
    );
    expect(await screen.findByRole('heading', { name: 'Sign-in is not configured' })).toBeInTheDocument();
    const page = screen.getByTestId('sso-not-configured');
    expect(page).toHaveTextContent('oidc:');
    expect(page).toHaveTextContent('existingSecret: faststeer-oidc');
    expect(page).toHaveTextContent('client-secret');
    const docs = screen.getByRole('link', { name: 'Sign-in and tokens' });
    expect(docs).toHaveAttribute('href', 'https://faststeer.franshub.io/teams/#sign-in-and-tokens');
    expect(docs).toHaveAttribute('target', '_blank');
    expect(page).not.toHaveTextContent('sso_disabled');
    expect(seen).not.toContain('/api/v1/me');
  });
});
