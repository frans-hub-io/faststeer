import { readFileSync, realpathSync } from 'node:fs';
import http from 'node:http';
import { pathToFileURL } from 'node:url';

// A stand-in for FastProof's `POST /api/v1/projects/{key}/signals`: it validates requests the
// way FastProof does (shape, unknown fields, per-item refusals) and records them for the e2e.
export const GRID_KINDS = ['session_crashed', 'browser_oom', 'startup_timeout', 'node_lost', 'evicted'];
const KINDS = {
  grid: GRID_KINDS,
  ci: ['runner_oom', 'pod_evicted', 'job_cancelled'],
  k8s: ['pod_evicted', 'oom_killed', 'node_not_ready'],
};
const ITEM_KEYS = new Set(['launchId', 'traceId', 'resultClientId', 'source', 'kind', 'at', 'detail']);
const MAX_BODY = 1024 * 1024;
const MAX_ITEMS = 1000;
const MAX_DETAIL = 4096;
const MAX_AGE_MS = 7 * 24 * 3600 * 1000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const RFC3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

class BadRequest extends Error {}

function itemShape(item, i) {
  if (!item || typeof item !== 'object' || Array.isArray(item)) throw new BadRequest(`items[${i}] must be an object`);
  for (const k of Object.keys(item)) {
    if (!ITEM_KEYS.has(k)) throw new BadRequest(`items[${i}]: unknown field \`${k}\``);
  }
  if (!Object.hasOwn(KINDS, item.source)) throw new BadRequest(`items[${i}].source must be grid, ci or k8s`);
  if (typeof item.kind !== 'string') throw new BadRequest(`items[${i}].kind must be a string`);
  if (typeof item.at !== 'string' || !RFC3339.test(item.at) || Number.isNaN(Date.parse(item.at))) {
    throw new BadRequest(`items[${i}].at must be an RFC 3339 time`);
  }
  for (const k of ['traceId', 'resultClientId']) {
    if (item[k] !== undefined && item[k] !== null && typeof item[k] !== 'string') throw new BadRequest(`items[${i}].${k} must be a string`);
  }
  if (item.launchId !== undefined && item.launchId !== null && (typeof item.launchId !== 'string' || !UUID.test(item.launchId))) {
    throw new BadRequest(`items[${i}].launchId must be a UUID`);
  }
  if (item.detail !== undefined && item.detail !== null && (typeof item.detail !== 'object' || Array.isArray(item.detail))) {
    throw new BadRequest(`items[${i}].detail must be an object`);
  }
}

function traceIdOk(v) {
  const t = v.trim().toLowerCase();
  return t.length === 32 && /^[0-9a-f]+$/.test(t) && /[^0]/.test(t);
}

function refusal(item, now) {
  if (!KINDS[item.source].includes(item.kind)) return 'unknown_kind';
  const at = Date.parse(item.at);
  if (now - at > MAX_AGE_MS || at - now > 300 * 1000) return 'too_old';
  const trace = item.traceId ?? null;
  const client = item.resultClientId ?? null;
  const launch = item.launchId ?? null;
  if (trace !== null && client === null) {
    if (!traceIdOk(trace)) return 'bad_address';
  } else if (trace === null && client !== null && launch !== null) {
    if (client === '' || client.trim() !== client || /[\u0000-\u001f\u007f]/.test(client)) return 'bad_address';
  } else {
    return 'bad_address';
  }
  if (item.detail) {
    const flat = Object.values(item.detail).every((v) => ['string', 'number', 'boolean'].includes(typeof v));
    if (!flat || Buffer.byteLength(JSON.stringify(item.detail)) > MAX_DETAIL) return 'detail_too_large';
  }
  return undefined;
}

function duplicateKey(project, item) {
  const address = item.traceId != null
    ? `t:${String(item.traceId).trim().toLowerCase()}`
    : `c:${item.launchId}:${item.resultClientId}`;
  return JSON.stringify([project, item.source, item.kind, Date.parse(item.at), address]);
}

export function validatePush(text, now = Date.now(), seen = null, project = '') {
  let body;
  try {
    body = JSON.parse(text);
  } catch {
    throw new BadRequest('the body is not JSON');
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new BadRequest('the body must be an object');
  for (const k of Object.keys(body)) {
    if (k !== 'items') throw new BadRequest(`unknown field \`${k}\``);
  }
  if (!Array.isArray(body.items) || body.items.length === 0 || body.items.length > MAX_ITEMS) {
    throw new BadRequest(`items must hold 1 to ${MAX_ITEMS} signals`);
  }
  body.items.forEach(itemShape);
  const rejected = [];
  body.items.forEach((item, index) => {
    let code = refusal(item, now);
    if (!code && seen) {
      const key = duplicateKey(project, item);
      if (seen.has(key)) code = 'duplicate';
      else seen.add(key);
    }
    if (code) rejected.push({ index, code });
  });
  return { items: body.items, rejected };
}

function send(res, status, value) {
  const text = JSON.stringify(value);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(text) });
  res.end(text);
}

export function createFixture({ token }) {
  if (!token) throw new Error('the fixture needs a token');
  const requests = [];
  const seen = new Set();
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, 'http://fixture');
    if (req.method === 'GET' && url.pathname === '/healthz') return send(res, 200, { ok: true });
    if (url.pathname === '/_fixture/requests') {
      if (req.method === 'GET') return send(res, 200, { items: requests });
      if (req.method === 'DELETE') {
        requests.length = 0;
        seen.clear();
        return send(res, 200, { items: [] });
      }
    }
    const m = /^\/api\/v1\/projects\/([^/]+)\/signals$/.exec(url.pathname);
    if (!m) return send(res, 404, { code: 'not_found', message: 'not found' });
    if (req.method !== 'POST') return send(res, 405, { code: 'method_not_allowed', message: 'use POST' });
    const chunks = [];
    let size = 0;
    let tooLarge = false;
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) tooLarge = true;
      else chunks.push(c);
    });
    req.on('end', () => {
      const text = Buffer.concat(chunks).toString('utf8');
      const record = {
        project: decodeURIComponent(m[1]),
        receivedAt: new Date().toISOString(),
        authorized: req.headers.authorization === `Bearer ${token}`,
        contentType: req.headers['content-type'] ?? '',
        body: text,
      };
      requests.push(record);
      const answer = (status, value) => {
        record.status = status;
        record.answer = value;
        send(res, status, value);
      };
      if (!record.authorized) return answer(401, { code: 'unauthorized', message: 'missing or invalid token' });
      if (tooLarge) return answer(413, { code: 'payload_too_large', message: 'the body exceeds 1 MiB' });
      if (!/^application\/json\b/.test(record.contentType)) return answer(415, { code: 'unsupported_media_type', message: 'send application/json' });
      try {
        const { items, rejected } = validatePush(text, Date.now(), seen, record.project);
        record.items = items;
        const accepted = items.length - rejected.length;
        return answer(200, { accepted, matched: 0, pending: accepted, rejected });
      } catch (err) {
        if (err instanceof BadRequest) return answer(400, { code: 'bad_request', message: err.message });
        throw err;
      }
    });
  });
  return server;
}

if (process.argv[1] && import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href) {
  const tokenFile = process.env.FIXTURE_TOKEN_FILE;
  const token = tokenFile ? readFileSync(tokenFile, 'utf8').trim() : process.env.FIXTURE_TOKEN;
  const port = Number(process.env.PORT ?? '8080');
  const server = createFixture({ token });
  server.listen(port, '0.0.0.0', () => console.log(`fastproof fixture listening on ${port}`));
  for (const signal of ['SIGTERM', 'SIGINT']) process.on(signal, () => process.exit(0));
}
