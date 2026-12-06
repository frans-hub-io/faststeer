import { useCallback, useEffect, useRef, useState, type RefObject } from 'react';
import type { LiveMessage, LiveTarget, SessionView } from '../api/types';

export type LiveStatus = 'connecting' | 'live' | 'reconnecting' | 'ended' | 'unavailable' | 'limit';

export const MAX_FRAME_BYTES = 4 * 1024 * 1024;
export const MAX_FRAME_SIDE = 8192;
export const MAX_TARGETS = 100;
export const MAX_FAILURES = 5;
const CLOSE_VIEWER_LIMIT = new Set([1013, 4429]);
const CLOSE_REFUSED = new Set([1008, 4401, 4403, 4404]);

export function screencastUrl(id: string, loc: Pick<Location, 'protocol' | 'host'> = window.location): string {
  const scheme = loc.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${scheme}//${loc.host}/api/v1/sessions/${encodeURIComponent(id)}/screencast`;
}

export function backoffMs(failures: number): number {
  return Math.min(15_000, 1000 * 2 ** Math.max(0, failures - 1));
}

function text(v: unknown, max: number): string | undefined {
  return typeof v === 'string' ? v.slice(0, max) : undefined;
}

export function parseLiveMessage(raw: string): LiveMessage | null {
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch {
    return null;
  }
  if (typeof v !== 'object' || v === null) return null;
  const o = v as Record<string, unknown>;
  if (o.type === 'targets' && Array.isArray(o.items)) {
    const items: LiveTarget[] = [];
    for (const it of o.items.slice(0, MAX_TARGETS) as unknown[]) {
      if (typeof it !== 'object' || it === null) continue;
      const t = it as Record<string, unknown>;
      const id = text(t.id, 128);
      if (!id) continue;
      const target: LiveTarget = { id };
      const url = text(t.url, 512);
      const title = text(t.title, 256);
      const type = text(t.type, 32);
      if (url !== undefined) target.url = url;
      if (title !== undefined) target.title = title;
      if (type !== undefined) target.type = type;
      items.push(target);
    }
    return { type: 'targets', items };
  }
  if (o.type === 'frame') {
    const target = text(o.target, 128);
    const { width, height } = o;
    if (!target || typeof width !== 'number' || typeof height !== 'number') return null;
    if (!(width > 0 && width <= MAX_FRAME_SIDE && height > 0 && height <= MAX_FRAME_SIDE)) return null;
    return { type: 'frame', target, width: Math.round(width), height: Math.round(height) };
  }
  if (o.type === 'ended') {
    const reason = text(o.reason, 128);
    return reason === undefined ? { type: 'ended' } : { type: 'ended', reason };
  }
  return null;
}

export interface LiveView {
  status: LiveStatus;
  targets: LiveTarget[];
  current: string | null;
  endedReason: string | null;
  hasFrame: boolean;
  select: (target: string) => void;
  retry: () => void;
}

interface Meta {
  target: string;
  width: number;
  height: number;
}

export function useLiveView(sessionId: string, enabled: boolean, canvasRef: RefObject<HTMLCanvasElement | null>): LiveView {
  const [status, setStatus] = useState<LiveStatus>('connecting');
  const [targets, setTargets] = useState<LiveTarget[]>([]);
  const [current, setCurrent] = useState<string | null>(null);
  const [endedReason, setEndedReason] = useState<string | null>(null);
  const [hasFrame, setHasFrame] = useState(false);
  const [epoch, setEpoch] = useState(0);
  const socket = useRef<WebSocket | null>(null);

  useEffect(() => {
    if (!enabled) return;
    let disposed = false;
    let finished = false;
    let failures = 0;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let meta: Meta | null = null;
    let drawn = 0;
    let issued = 0;
    let frames = 0;

    const connect = () => {
      if (disposed) return;
      setStatus(failures === 0 ? 'connecting' : 'reconnecting');
      let opened = false;
      const ws = new WebSocket(screencastUrl(sessionId));
      ws.binaryType = 'arraybuffer';
      socket.current = ws;
      meta = null;

      ws.onopen = () => {
        opened = true;
        setStatus('live');
      };

      ws.onmessage = (ev: MessageEvent<unknown>) => {
        if (typeof ev.data === 'string') {
          const msg = parseLiveMessage(ev.data);
          if (!msg) return;
          if (msg.type === 'targets') setTargets(msg.items);
          else if (msg.type === 'frame') meta = { target: msg.target, width: msg.width, height: msg.height };
          else {
            finished = true;
            setEndedReason(msg.reason ?? null);
            setStatus(msg.reason === 'viewer_limit' ? 'limit' : 'ended');
          }
          return;
        }
        if (!(ev.data instanceof ArrayBuffer) || !meta || ev.data.byteLength === 0 || ev.data.byteLength > MAX_FRAME_BYTES) {
          meta = null;
          return;
        }
        const frame = meta;
        meta = null;
        const seq = ++issued;
        void createImageBitmap(new Blob([ev.data], { type: 'image/jpeg' })).then(
          (bitmap) => {
            const canvas = canvasRef.current;
            const ctx = canvas?.getContext('2d');
            if (disposed || !canvas || !ctx || seq < drawn) {
              bitmap.close();
              return;
            }
            drawn = seq;
            if (canvas.width !== frame.width) canvas.width = frame.width;
            if (canvas.height !== frame.height) canvas.height = frame.height;
            ctx.drawImage(bitmap, 0, 0, frame.width, frame.height);
            bitmap.close();
            frames += 1;
            canvas.dataset.frames = String(frames);
            failures = 0;
            setCurrent(frame.target);
            setHasFrame(true);
          },
          () => undefined,
        );
      };

      ws.onclose = (ev: CloseEvent) => {
        if (socket.current === ws) socket.current = null;
        if (disposed || finished) return;
        if (CLOSE_VIEWER_LIMIT.has(ev.code)) {
          finished = true;
          setStatus('limit');
          return;
        }
        if (CLOSE_REFUSED.has(ev.code)) {
          finished = true;
          setStatus('unavailable');
          return;
        }
        failures += 1;
        if (!opened && failures >= MAX_FAILURES) {
          finished = true;
          setStatus('unavailable');
          return;
        }
        if (failures >= MAX_FAILURES * 2) {
          finished = true;
          setStatus('unavailable');
          return;
        }
        setStatus('reconnecting');
        timer = setTimeout(connect, backoffMs(failures));
      };
    };

    setTargets([]);
    setCurrent(null);
    setHasFrame(false);
    setEndedReason(null);
    connect();

    return () => {
      disposed = true;
      if (timer) clearTimeout(timer);
      const ws = socket.current;
      socket.current = null;
      if (ws) {
        ws.onclose = null;
        ws.onmessage = null;
        ws.close();
      }
    };
  }, [sessionId, enabled, canvasRef, epoch]);

  const select = useCallback((target: string) => {
    const ws = socket.current;
    if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: 'select', target }));
  }, []);

  const retry = useCallback(() => setEpoch((e) => e + 1), []);

  return { status, targets, current, endedReason, hasFrame, select, retry };
}

export function liveViewBlocker(s: SessionView, mayWatch: boolean): string | null {
  if (!s.liveView || s.browser !== 'chromium') return 'Live view is available for Chromium sessions only.';
  if (!mayWatch) return 'You may watch only your own sessions, or those of teams where you hold the watch permission.';
  if (s.state === 'ended' || s.state === 'ending') return 'The session has ended, so there is nothing to watch.';
  if (s.state !== 'ready') return 'Live view starts when the session is ready.';
  return null;
}
