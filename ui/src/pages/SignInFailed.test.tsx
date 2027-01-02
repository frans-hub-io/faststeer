import { render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import { App } from '../App';
import { server } from '../mocks/node';

describe('a sign-in that failed', () => {
  afterEach(() => window.history.replaceState(null, '', '/'));

  it.each([
    ['no_access', /no access/],
    ['identity_conflict', /cannot sign in/],
    ['invalid_state', /took too long/],
    ['constructor', /did not work/],
  ])('explains %s and waits for the person', async (code, text) => {
    const seen: string[] = [];
    server.events.on('request:start', ({ request }) => seen.push(new URL(request.url).pathname));
    window.history.replaceState(null, '', `/?loginError=${code}`);
    render(<App />);
    expect(await screen.findByRole('heading', { name: 'You are not signed in' })).toBeInTheDocument();
    expect(screen.getByTestId('sign-in-failed')).toHaveTextContent(text);
    expect(screen.getByRole('link', { name: 'Try again' })).toHaveAttribute('href', '/');
    expect(seen).not.toContain('/api/v1/me');
  });
});
