const JPEG = Buffer.from([0xff, 0xd8]);

export const ANIMATION = `(() => {
  document.body.innerHTML = '<div id="fs-box" style="width:320px;height:200px;background:red"></div>';
  let i = 0;
  setInterval(() => { document.getElementById('fs-box').style.background = (i++ % 2) ? 'red' : 'blue'; }, 100);
  return 'ok';
})()`;

export class Screencast {
  constructor(ws, WebSocket) {
    this.ws = ws;
    this.open = () => ws.readyState === WebSocket.OPEN;
    this.texts = [];
    this.frames = [];
    this.lastHeader = undefined;
    this.closed = new Promise((resolve) => ws.once('close', (code) => resolve(code)));
    ws.on('message', (data, isBinary) => {
      if (isBinary) {
        this.frames.push({ header: this.lastHeader, jpeg: Buffer.from(data) });
        return;
      }
      let msg;
      try {
        msg = JSON.parse(data.toString());
      } catch {
        msg = { type: 'unparsable', raw: data.toString().slice(0, 80) };
      }
      this.texts.push(msg);
      if (msg.type === 'frame') this.lastHeader = msg;
      if (msg.type === 'targets' && !this.selected) {
        const page = (msg.items ?? []).find((t) => t.type === 'page');
        if (page) {
          this.selected = page.id;
          this.send({ type: 'select', target: page.id });
        }
      }
    });
  }

  static connect(WebSocket, base, sessionId, headers) {
    const url = `${base.replace(/^http/, 'ws')}/api/v1/sessions/${sessionId}/screencast`;
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url, { headers, handshakeTimeout: 30000, maxPayload: 16 * 1024 * 1024 });
      ws.once('open', () => resolve(new Screencast(ws, WebSocket)));
      ws.once('unexpected-response', (_req, res) => reject(new Error(`upgrade answered ${res.statusCode}`)));
      ws.once('error', reject);
    });
  }

  send(value) {
    this.ws.send(typeof value === 'string' ? value : JSON.stringify(value));
  }

  async firstFrame(timeoutMs = 30000) {
    const until = Date.now() + timeoutMs;
    while (Date.now() < until) {
      const frame = this.frames.find((f) => f.jpeg.length > 2 && f.jpeg.subarray(0, 2).equals(JPEG));
      if (frame) return frame;
      if (!this.open()) break;
      await new Promise((r) => setTimeout(r, 200));
    }
    const seen = this.texts.map((t) => t.type).join(', ') || 'nothing';
    throw new Error(`no JPEG frame within ${timeoutMs} ms (text messages: ${seen}, binary: ${this.frames.length})`);
  }

  async closeCode(timeoutMs = 10000) {
    return Promise.race([this.closed, new Promise((r) => setTimeout(() => r('open'), timeoutMs))]);
  }

  close() {
    this.ws.close();
  }
}
