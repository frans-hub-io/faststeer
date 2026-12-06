import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { initialSessions, SESSION_ENDED, SESSION_FIREFOX, SESSION_READY } from '../mocks/fixtures';
import { FakeSocket, installLiveStubs, type CanvasStub } from '../test/fakeSocket';
import { Providers } from '../test/render';
import { MAX_FAILURES } from '../lib/liveView';
import { LivePanel } from './LivePanel';

function session(id: string) {
  const s = initialSessions().find((x) => x.id === id);
  if (!s) throw new Error('fixture');
  return s;
}

function panel(id = SESSION_READY, mayWatch = true) {
  return render(
    <Providers>
      <LivePanel session={session(id)} mayWatch={mayWatch} />
    </Providers>,
  );
}

function socket(): FakeSocket {
  const s = FakeSocket.instances.at(-1);
  if (!s) throw new Error('no socket');
  return s;
}

let stub: CanvasStub;

function run(fn: () => void): void {
  act(fn);
}

beforeEach(() => {
  stub = installLiveStubs();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe('LivePanel', () => {
  it('connects to the screencast socket and draws binary frames', async () => {
    panel();
    const ws = socket();
    expect(ws.url).toMatch(new RegExp(`^wss?://.+/api/v1/sessions/${SESSION_READY}/screencast$`));
    expect(ws.binaryType).toBe('arraybuffer');
    run(() => ws.open());
    run(() => {
      ws.text({ type: 'targets', items: [{ id: 't1', title: 'Home', url: 'https://example.com' }] });
      ws.text({ type: 'frame', target: 't1', width: 640, height: 360, at: 1 });
      ws.binary();
    });
    await waitFor(() => expect(stub.drawImage).toHaveBeenCalledTimes(1));
    expect(stub.closed).toBe(1);
    expect(screen.getByTestId('live-canvas')).toHaveAttribute('width', '640');
    expect(screen.getByTestId('live-status')).toHaveTextContent('Live');
  });

  it('ignores a binary frame without a preceding frame message', async () => {
    panel();
    const ws = socket();
    run(() => ws.open());
    run(() => ws.binary());
    await new Promise((r) => setTimeout(r, 20));
    expect(stub.drawImage).not.toHaveBeenCalled();
  });

  it('sends only a select message when the target is picked', async () => {
    const user = userEvent.setup();
    panel();
    const ws = socket();
    run(() => ws.open());
    run(() => {
      ws.text({ type: 'targets', items: [{ id: 't1', title: 'Home' }, { id: 't2', title: 'Checkout' }] });
      ws.text({ type: 'frame', target: 't1', width: 100, height: 100 });
      ws.binary();
    });
    await waitFor(() => expect(screen.getByTestId('live-target')).toBeEnabled());
    await user.click(screen.getByTestId('live-target'));
    await user.click(await screen.findByRole('option', { name: 'Checkout' }));
    expect(ws.sent.map((m) => JSON.parse(m) as unknown)).toEqual([{ type: 'select', target: 't2' }]);
  });

  it('forwards no pointer or keyboard input', async () => {
    const user = userEvent.setup();
    panel();
    const ws = socket();
    run(() => ws.open());
    const canvas = screen.getByTestId('live-canvas');
    await user.click(canvas);
    await user.keyboard('abc');
    await user.pointer({ target: canvas, keys: '[MouseLeft]' });
    expect(ws.sent).toEqual([]);
  });

  it('shows the end reason and does not reconnect', () => {
    vi.useFakeTimers();
    panel();
    const ws = socket();
    run(() => ws.open());
    run(() => ws.text({ type: 'ended', reason: 'idle_timeout' }));
    expect(screen.getByTestId('live-ended')).toHaveTextContent('idle_timeout');
    run(() => ws.drop(1000));
    run(() => vi.advanceTimersByTime(60_000));
    expect(FakeSocket.instances).toHaveLength(1);
  });

  it('reconnects with a growing delay after a drop', () => {
    vi.useFakeTimers();
    panel();
    run(() => socket().open());
    run(() => socket().drop());
    expect(screen.getByTestId('live-status')).toHaveTextContent('Reconnecting');
    expect(FakeSocket.instances).toHaveLength(1);
    run(() => vi.advanceTimersByTime(999));
    expect(FakeSocket.instances).toHaveLength(1);
    run(() => vi.advanceTimersByTime(1));
    expect(FakeSocket.instances).toHaveLength(2);
    run(() => socket().drop());
    run(() => vi.advanceTimersByTime(1999));
    expect(FakeSocket.instances).toHaveLength(2);
    run(() => vi.advanceTimersByTime(1));
    expect(FakeSocket.instances).toHaveLength(3);
  });

  it('says live view is not available when the server keeps refusing the upgrade', () => {
    vi.useFakeTimers();
    panel();
    for (let i = 0; i < MAX_FAILURES; i++) {
      run(() => socket().drop());
      run(() => vi.advanceTimersByTime(20_000));
    }
    expect(screen.getByText('Live view is not available for this session')).toBeInTheDocument();
    expect(screen.queryByTestId('live-canvas')).not.toBeInTheDocument();
  });

  it('shows the viewer limit message on a 429-style close and offers a retry', async () => {
    const user = userEvent.setup();
    panel();
    run(() => socket().drop(4429));
    expect(screen.getByTestId('live-limit')).toHaveTextContent('maximum number of viewers');
    await user.click(screen.getByRole('button', { name: 'Try again' }));
    expect(FakeSocket.instances).toHaveLength(2);
  });

  it('shows the server message and stops on an error message followed by close 4409', () => {
    vi.useFakeTimers();
    panel();
    run(() => socket().open());
    run(() => socket().text({ type: 'error', code: 'bad_request', message: 'live view not available for this session' }));
    run(() => socket().drop(4409));
    expect(screen.getByTestId('live-unavailable')).toHaveTextContent('live view not available for this session');
    run(() => vi.advanceTimersByTime(60_000));
    expect(FakeSocket.instances).toHaveLength(1);
  });

  it.each([4403, 4404, 4409, 1008, 1009])('stops at once on close code %i', (code) => {
    vi.useFakeTimers();
    panel();
    run(() => socket().open());
    run(() => socket().drop(code));
    expect(screen.getByText('Live view is not available for this session')).toBeInTheDocument();
    run(() => vi.advanceTimersByTime(60_000));
    expect(FakeSocket.instances).toHaveLength(1);
  });

  it('reconnects after 1011 (browser unreachable)', () => {
    vi.useFakeTimers();
    panel();
    run(() => socket().open());
    run(() => socket().text({ type: 'error', code: 'upstream_unavailable', message: 'browser not reachable' }));
    run(() => socket().drop(1011));
    run(() => vi.advanceTimersByTime(1000));
    expect(FakeSocket.instances).toHaveLength(2);
  });

  it('shows the viewer limit for an error message with code rate_limited', () => {
    panel();
    run(() => socket().open());
    run(() => socket().text({ type: 'error', code: 'rate_limited', message: 'too many viewers' }));
    expect(screen.getByTestId('live-limit')).toBeInTheDocument();
  });

  it('shows the viewer limit message when the server says so before closing', () => {
    panel();
    run(() => socket().open());
    run(() => socket().text({ type: 'ended', reason: 'viewer_limit' }));
    expect(screen.getByTestId('live-limit')).toBeInTheDocument();
  });

  it('does not open a socket for Firefox sessions', () => {
    panel(SESSION_FIREFOX);
    expect(screen.getByTestId('live-unavailable')).toHaveTextContent('Chromium');
    expect(screen.getByText('Live view is not available for this session')).toBeInTheDocument();
    expect(FakeSocket.instances).toHaveLength(0);
  });

  it('does not open a socket for ended sessions or without the watch permission', () => {
    panel(SESSION_ENDED);
    expect(FakeSocket.instances).toHaveLength(0);
    panel(SESSION_READY, false);
    expect(FakeSocket.instances).toHaveLength(0);
    expect(screen.getAllByTestId('live-unavailable')).toHaveLength(2);
  });

  it('closes the socket on unmount', () => {
    const view = panel();
    const ws = socket();
    view.unmount();
    expect(ws.closedByClient).toBe(true);
  });
});
