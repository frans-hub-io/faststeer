import { describe, expect, it } from 'vitest';
import { backoffMs, MAX_TARGETS, parseLiveMessage, screencastUrl } from './liveView';

describe('screencastUrl', () => {
  it('uses wss on https and ws on http', () => {
    expect(screencastUrl('abc', { protocol: 'https:', host: 'steer.example.com' })).toBe('wss://steer.example.com/api/v1/sessions/abc/screencast');
    expect(screencastUrl('abc', { protocol: 'http:', host: '127.0.0.1:8080' })).toBe('ws://127.0.0.1:8080/api/v1/sessions/abc/screencast');
  });

  it('encodes the id', () => {
    expect(screencastUrl('a/b', { protocol: 'https:', host: 'h' })).toBe('wss://h/api/v1/sessions/a%2Fb/screencast');
  });
});

describe('backoffMs', () => {
  it('grows and is capped', () => {
    expect([1, 2, 3, 4].map(backoffMs)).toEqual([1000, 2000, 4000, 8000]);
    expect(backoffMs(20)).toBe(15_000);
  });
});

describe('parseLiveMessage', () => {
  it('parses targets, frame and ended', () => {
    expect(parseLiveMessage('{"type":"targets","items":[{"id":"t1","url":"https://example.com","title":"Home","type":"page"}]}')).toEqual({ type: 'targets', items: [{ id: 't1', url: 'https://example.com', title: 'Home', type: 'page' }] });
    expect(parseLiveMessage('{"type":"frame","target":"t1","width":800,"height":600,"at":"2026-12-04T10:00:00.123Z"}')).toEqual({ type: 'frame', target: 't1', width: 800, height: 600, at: '2026-12-04T10:00:00.123Z' });
    expect(parseLiveMessage('{"type":"ended","reason":"idle_timeout"}')).toEqual({ type: 'ended', reason: 'idle_timeout' });
  });

  it('parses an error message and fills target defaults', () => {
    expect(parseLiveMessage('{"type":"error","code":"forbidden","message":"no"}')).toEqual({ type: 'error', code: 'forbidden', message: 'no' });
    expect(parseLiveMessage('{"type":"targets","items":[{"id":"t"}]}')).toEqual({ type: 'targets', items: [{ id: 't', url: '', title: '', type: 'page' }] });
  });

  it('drops malformed and oversized input', () => {
    expect(parseLiveMessage('not json')).toBeNull();
    expect(parseLiveMessage('{"type":"other"}')).toBeNull();
    expect(parseLiveMessage('{"type":"frame","target":"t","width":0,"height":10}')).toBeNull();
    expect(parseLiveMessage('{"type":"frame","target":"t","width":100000,"height":10}')).toBeNull();
    expect(parseLiveMessage('{"type":"frame","target":"t","width":"9","height":10}')).toBeNull();
  });

  it('caps the target list and skips items without an id', () => {
    const items = Array.from({ length: MAX_TARGETS + 20 }, (_, i) => ({ id: `t${String(i)}` }));
    const parsed = parseLiveMessage(JSON.stringify({ type: 'targets', items: [{ title: 'x' }, ...items] }));
    expect(parsed?.type === 'targets' && parsed.items.length).toBeLessThanOrEqual(MAX_TARGETS);
  });
});
