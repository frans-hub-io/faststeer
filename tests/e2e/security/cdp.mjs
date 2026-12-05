import WebSocket from 'ws';

export class Cdp {
  constructor(ws) {
    this.ws = ws;
    this.next = 1;
    this.pending = new Map();
    this.events = [];
    ws.on('message', (data) => {
      const msg = JSON.parse(data.toString());
      if (msg.id !== undefined && this.pending.has(msg.id)) {
        this.pending.get(msg.id)(msg);
        this.pending.delete(msg.id);
      } else {
        this.events.push(msg);
      }
    });
    ws.on('close', (code) => {
      this.closedWith = code;
      for (const resolve of this.pending.values()) resolve({ error: { message: `socket closed ${code}` } });
      this.pending.clear();
    });
  }

  static connect(url, headers = {}) {
    return new Promise((resolve, reject) => {
      const ws = new WebSocket(url, { headers, handshakeTimeout: 30000, maxPayload: 256 * 1024 * 1024 });
      ws.once('open', () => resolve(new Cdp(ws)));
      ws.once('unexpected-response', (_req, res) => reject(new Error(`upgrade answered ${res.statusCode}`)));
      ws.once('error', reject);
    });
  }

  send(method, params = {}, sessionId, timeout = 30000) {
    const id = this.next++;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`${method} timed out`));
      }, timeout);
      this.pending.set(id, (msg) => {
        clearTimeout(timer);
        resolve(msg);
      });
      this.ws.send(JSON.stringify(payload));
    });
  }

  async openPage() {
    const created = await this.send('Target.createTarget', { url: 'about:blank' });
    if (created.error) throw new Error(`createTarget: ${created.error.message}`);
    const targetId = created.result.targetId;
    const attached = await this.send('Target.attachToTarget', { targetId, flatten: true });
    if (attached.error) throw new Error(`attachToTarget: ${attached.error.message}`);
    return { targetId, sessionId: attached.result.sessionId };
  }

  close() {
    this.ws.close();
  }
}
