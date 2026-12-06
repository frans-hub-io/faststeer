import { vi } from 'vitest';

export class FakeSocket {
  static instances: FakeSocket[] = [];
  static readonly OPEN = 1;
  static readonly CLOSED = 3;
  readonly OPEN = 1;
  readyState = 0;
  binaryType = 'blob';
  sent: string[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onclose: ((ev: { code: number }) => void) | null = null;
  closedByClient = false;

  constructor(readonly url: string) {
    FakeSocket.instances.push(this);
  }

  send(data: string): void {
    this.sent.push(data);
  }

  close(): void {
    this.closedByClient = true;
    this.readyState = 3;
  }

  open(): void {
    this.readyState = 1;
    this.onopen?.();
  }

  text(msg: unknown): void {
    this.onmessage?.({ data: JSON.stringify(msg) });
  }

  binary(bytes = 8): void {
    this.onmessage?.({ data: new ArrayBuffer(bytes) });
  }

  drop(code = 1006): void {
    this.readyState = 3;
    this.onclose?.({ code });
  }
}

export interface CanvasStub {
  drawImage: ReturnType<typeof vi.fn>;
  closed: number;
}

export function installLiveStubs(): CanvasStub {
  FakeSocket.instances = [];
  const stub: CanvasStub = { drawImage: vi.fn(), closed: 0 };
  vi.stubGlobal('WebSocket', FakeSocket);
  vi.stubGlobal(
    'createImageBitmap',
    vi.fn(() => Promise.resolve({ close: () => (stub.closed += 1) })),
  );
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockImplementation((() => ({ drawImage: stub.drawImage })) as never);
  return stub;
}
