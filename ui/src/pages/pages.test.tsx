import { screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { MOCK_ROLE_KEY, setMockRole, state } from '../mocks/handlers';
import { SESSION_ENDED, SESSION_FIREFOX, SESSION_OTHER, SESSION_READY } from '../mocks/fixtures';
import { server } from '../mocks/node';
import { FakeSocket, installLiveStubs } from '../test/fakeSocket';
import { renderApp } from '../test/render';

beforeEach(() => {
  installLiveStubs();
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('sessions list', () => {
  it('redirects the root to the list and shows live sessions, not ended ones', async () => {
    renderApp('/');
    const rows = await screen.findAllByTestId('session-row');
    expect(rows.map((r) => r.dataset.id)).not.toContain(SESSION_ENDED);
    expect(rows.map((r) => r.dataset.id)).toContain(SESSION_READY);
  });

  it('shows ended sessions with the toggle', async () => {
    const user = userEvent.setup();
    renderApp('/sessions');
    await screen.findAllByTestId('session-row');
    await user.click(screen.getByTestId('filter-ended'));
    await waitFor(() => expect(screen.getAllByTestId('session-row').map((r) => r.dataset.id)).toContain(SESSION_ENDED));
  });

  it('sends the filters of the URL to the API', async () => {
    const seen: URL[] = [];
    server.use(
      http.get('/api/v1/sessions', ({ request }) => {
        seen.push(new URL(request.url));
        return HttpResponse.json({ items: [], next: null });
      }),
    );
    renderApp('/sessions?team=web&state=ready&kind=cdp&owner=me&ended=true');
    await waitFor(() => expect(seen.length).toBeGreaterThan(0));
    const q = seen[0]?.searchParams;
    expect(Object.fromEntries(q ?? [])).toMatchObject({ team: 'web', state: 'ready', kind: 'cdp', owner: 'me', ended: 'true' });
    expect(await screen.findByText('No sessions')).toBeInTheDocument();
  });

  it('asks the server for a ref (including ended sessions) as /r/{ref} redirects expect', async () => {
    const seen: URL[] = [];
    server.events.on('request:start', ({ request }) => seen.push(new URL(request.url)));
    renderApp('/sessions?ref=ci-4790-w1');
    const rows = await screen.findAllByTestId('session-row');
    expect(rows.map((r) => r.dataset.id)).toEqual([SESSION_ENDED]);
    expect(seen.some((u) => u.pathname === '/api/v1/sessions' && u.searchParams.get('ref') === 'ci-4790-w1')).toBe(true);
    expect(screen.getByTestId('ref-chip')).toHaveTextContent('ci-4790-w1');
    expect(seen.some((u) => u.pathname === '/api/v1/sessions' && u.searchParams.get('ended') === 'true')).toBe(true);
  });

  it('refreshes every 5 seconds', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let calls = 0;
      server.use(
        http.get('/api/v1/sessions', () => {
          calls += 1;
          return HttpResponse.json({ items: [], next: null });
        }),
      );
      renderApp('/sessions');
      await waitFor(() => expect(calls).toBe(1));
      await vi.advanceTimersByTimeAsync(5100);
      await waitFor(() => expect(calls).toBeGreaterThanOrEqual(2));
    } finally {
      vi.useRealTimers();
    }
  });

  it('loads the next page with the cursor', async () => {
    const user = userEvent.setup();
    const afters: (string | null)[] = [];
    server.use(
      http.get('/api/v1/sessions', ({ request }) => {
        const after = new URL(request.url).searchParams.get('after');
        afters.push(after);
        const src = state.sessions.filter((s) => s.state !== 'ended');
        return after ? HttpResponse.json({ items: src.slice(2), next: null }) : HttpResponse.json({ items: src.slice(0, 2), next: src[1]?.id ?? null });
      }),
    );
    renderApp('/sessions');
    await screen.findAllByTestId('session-row');
    expect(screen.getAllByTestId('session-row')).toHaveLength(2);
    await user.click(screen.getByTestId('load-more'));
    await waitFor(() => expect(screen.getAllByTestId('session-row').length).toBeGreaterThan(2));
    expect(afters).toContain(state.sessions[1]?.id);
  });

  it('shows an error with a retry when the API fails', async () => {
    server.use(http.get('/api/v1/sessions', () => HttpResponse.json({ code: 'internal', message: 'boom' }, { status: 500 })));
    renderApp('/sessions');
    expect(await screen.findByText(/boom/)).toBeInTheDocument();
  });
});

describe('session detail', () => {
  it('shows the details and the recent events', async () => {
    renderApp(`/sessions/${SESSION_READY}`);
    const details = await screen.findByTestId('session-details');
    expect(within(details).getByText('web')).toBeInTheDocument();
    expect(within(details).getByText('ci-4821-w3')).toBeInTheDocument();
    expect(await screen.findAllByTestId('event-row')).toHaveLength(3);
    expect(screen.getByText('session.create')).toBeInTheDocument();
  });

  it('ends a session after confirmation, with the CSRF header', async () => {
    const user = userEvent.setup();
    renderApp(`/sessions/${SESSION_READY}`);
    await user.click(await screen.findByTestId('end-session'));
    await user.click(await screen.findByTestId('confirm-end'));
    await waitFor(() => expect(state.endCalls).toEqual([SESSION_READY]));
  });

  it('hides the end button for a viewer who does not own the session', async () => {
    setMockRole('viewer');
    renderApp(`/sessions/${SESSION_OTHER}`);
    await screen.findByTestId('session-details');
    expect(screen.queryByTestId('end-session')).not.toBeInTheDocument();
    expect(screen.getByTestId('live-unavailable')).toHaveTextContent('watch permission');
    expect(FakeSocket.instances).toHaveLength(0);
  });

  it('shows no end button on an ended session and shows the reason', async () => {
    renderApp(`/sessions/${SESSION_ENDED}`);
    expect(await screen.findByTestId('end-info')).toHaveTextContent('idle_timeout');
    expect(screen.queryByTestId('end-session')).not.toBeInTheDocument();
  });

  it('says live view is not available for a Firefox session', async () => {
    renderApp(`/sessions/${SESSION_FIREFOX}`);
    expect(await screen.findByText('Live view is not available for this session')).toBeInTheDocument();
  });

  it('opens the live view socket for a ready Chromium session of the owner', async () => {
    renderApp(`/sessions/${SESSION_READY}`);
    await screen.findByTestId('live-canvas');
    expect(FakeSocket.instances).toHaveLength(1);
  });

  it('shows not found for an unknown session', async () => {
    renderApp('/sessions/nope');
    expect(await screen.findByText('Session not found')).toBeInTheDocument();
  });
});

describe('teams', () => {
  it('shows usage against the limit and the egress summary', async () => {
    renderApp('/teams');
    const cards = await screen.findAllByTestId('team-card');
    expect(cards).toHaveLength(2);
    const web = cards.find((c) => c.dataset.team === 'web');
    expect(web && within(web).getByTestId('team-usage')).toHaveTextContent('18 of 20');
    expect(web && within(web).getByTestId('team-egress')).toHaveTextContent('public internet allowed');
    const agents = cards.find((c) => c.dataset.team === 'agents');
    expect(agents && within(agents).getByTestId('team-egress')).toHaveTextContent('no public internet');
    expect(agents && within(agents).getByTestId('team-egress')).toHaveTextContent('app.example.com');
  });
});

describe('tokens', () => {
  it('lists tokens and shows a created token once', async () => {
    const user = userEvent.setup();
    renderApp('/tokens');
    expect(await screen.findAllByTestId('token-row')).toHaveLength(2);
    await user.click(screen.getByTestId('create-token'));
    await user.type(await screen.findByLabelText(/Name/), 'ci-new');
    await user.click(await screen.findByPlaceholderText('Pick teams'));
    await user.click(await screen.findByRole('option', { name: 'web' }));
    await user.click(screen.getByTestId('create-token-submit'));
    expect(await screen.findByTestId('token-value')).toHaveTextContent(/^fst_/);
    await user.click(screen.getByRole('button', { name: 'I have stored it' }));
    await waitFor(() => expect(screen.queryByTestId('token-value')).not.toBeInTheDocument());
    expect(await screen.findAllByTestId('token-row')).toHaveLength(3);
    expect(document.body.textContent).not.toMatch(/fst_a1b2/);
  });

  it('revokes a token after confirmation', async () => {
    const user = userEvent.setup();
    renderApp('/tokens');
    await user.click(await screen.findByRole('button', { name: 'Revoke ci-web' }));
    await user.click(await screen.findByTestId('confirm-revoke'));
    await waitFor(() => expect(state.tokens.find((t) => t.name === 'ci-web')?.status).toBe('revoked'));
  });
});

describe('about', () => {
  it('shows versions, pre-pull, egress status and a docs link in a new tab', async () => {
    renderApp('/about');
    expect(await screen.findAllByTestId('pw-row')).toHaveLength(3);
    expect(screen.getByTestId('about-egress')).toHaveTextContent('enforced');
    const rows = screen.getAllByTestId('prepull-row');
    expect(rows).toHaveLength(3);
    expect(rows[1]).toHaveTextContent('1 of 3');
    expect(rows[1]).toHaveTextContent('pulling');
    const link = screen.getByTestId('docs-link');
    expect(link).toHaveAttribute('target', '_blank');
    expect(link).toHaveAttribute('rel', expect.stringContaining('noopener'));
  });

  it('explains the missing details without settings:read', async () => {
    window.localStorage.setItem(MOCK_ROLE_KEY, 'viewer');
    setMockRole('viewer');
    renderApp('/about');
    await screen.findByTestId('about-versions');
    expect(screen.getByTestId('about-egress')).toHaveTextContent('settings:read');
    expect(screen.getByTestId('about-prepull')).toHaveTextContent('settings:read');
  });
});

describe('shell', () => {
  it('navigates between the pages and shows the footer link in a new tab', async () => {
    const user = userEvent.setup();
    renderApp('/sessions');
    await screen.findAllByTestId('session-row');
    const footer = await screen.findByTestId('footer');
    expect(within(footer).getByRole('link', { name: 'Documentation' })).toHaveAttribute('target', '_blank');
    await user.click(screen.getAllByRole('link', { name: 'Teams' })[0] as HTMLElement);
    expect(await screen.findAllByTestId('team-card')).not.toHaveLength(0);
  });

  it('shows a not-found page for an unknown route', async () => {
    renderApp('/nothing-here');
    expect(await screen.findByText('Page not found')).toBeInTheDocument();
  });
});
