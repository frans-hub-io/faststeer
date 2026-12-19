import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StreamableHTTPClientTransport } from '@modelcontextprotocol/sdk/client/streamableHttp.js';
import { chromium } from 'playwright-core';
import { assert, baseUrl, env, finish, sessionPods, step, waitPodGone } from '../common/lib.mjs';

const TOOLS = ['create_session', 'end_session', 'get_session', 'list_browsers', 'list_sessions'];

async function connect(token = env.token) {
  const transport = new StreamableHTTPClientTransport(new URL('/mcp', baseUrl), {
    requestInit: { headers: token ? { Authorization: `Bearer ${token}` } : {} },
  });
  const client = new Client({ name: 'faststeer-e2e-mcp', version: '0.1.0' });
  await client.connect(transport);
  return client;
}

async function call(client, name, args = {}) {
  const result = await client.callTool({ name, arguments: args }, undefined, { timeout: 150000 });
  assert(!result.isError, `${name} answered an error result`);
  assert(result.structuredContent && typeof result.structuredContent === 'object', `${name} has no structured content`);
  return result.structuredContent;
}

async function refusal(client, name, args) {
  try {
    await client.callTool({ name, arguments: args });
  } catch (err) {
    return err?.data?.code ?? 'no code';
  }
  return 'accepted';
}

const client = await connect();
let session;

await step('FS-MCP1 /mcp without credentials is refused', async () => {
  let refused = false;
  try {
    const anonymous = await connect('');
    await anonymous.close();
  } catch {
    refused = true;
  }
  assert(refused, 'an MCP client connected without a token');
});

await step('FS-MCP2 tools/list names the five tools with input schemas', async () => {
  const { tools } = await client.listTools();
  const names = tools.map((tool) => tool.name).sort();
  assert(JSON.stringify(names) === JSON.stringify(TOOLS), `tools: ${names.join(', ')}`);
  for (const tool of tools) {
    assert(tool.inputSchema?.type === 'object', `${tool.name} has no object input schema`);
    assert(typeof tool.description === 'string' && tool.description.length > 10, `${tool.name} has no description`);
  }
});

await step('FS-MCP3 list_browsers names the Playwright versions, the CDP browser and the team', async () => {
  const browsers = await call(client, 'list_browsers');
  assert(Array.isArray(browsers.playwright) && browsers.playwright.length > 0, 'no Playwright versions');
  assert(browsers.cdp?.browser === 'chromium', `cdp browser: ${JSON.stringify(browsers.cdp)}`);
  assert(browsers.teams.includes(env.team), `teams: ${browsers.teams.join(', ')}`);
});

await step('FS-MCP4 create_session starts a ready CDP session', async () => {
  session = await call(client, 'create_session', { team: env.team, ttlSeconds: 600, ref: 'e2e-faststeer-mcp' });
  assert(typeof session.sessionId === 'string', 'no sessionId');
  assert(/^wss?:\/\//.test(session.cdpWebSocketUrl), 'cdpWebSocketUrl is not a WebSocket URL');
  assert(session.cdpWebSocketUrl.includes(`/cdp/${session.sessionId}/`), 'cdpWebSocketUrl names another session');
  assert(typeof session.expiresAt === 'string', 'no expiresAt');
  assert(sessionPods(`faststeer.franshub.io/session-id=${session.sessionId}`).length === 1, 'no session pod');
});

await step('FS-MCP5 a CDP client drives the browser through cdpWebSocketUrl', async () => {
  const browser = await chromium.connectOverCDP(session.cdpWebSocketUrl, { timeout: 60000 });
  try {
    const context = browser.contexts()[0] ?? (await browser.newContext());
    const page = await context.newPage();
    await page.setContent('<h1 id="greeting">from MCP</h1>');
    assert((await page.textContent('#greeting')) === 'from MCP', 'unexpected text');
    await page.close();
  } finally {
    await browser.close();
  }
});

await step('FS-MCP6 get_session and list_sessions return the session', async () => {
  const got = await call(client, 'get_session', { sessionId: session.sessionId });
  assert(got.id === session.sessionId, `get_session returned ${got.id}`);
  assert(got.ref === 'e2e-faststeer-mcp', `ref: ${got.ref}`);
  const list = await call(client, 'list_sessions', { mine: true, limit: 50 });
  assert(list.items.some((item) => item.id === session.sessionId), 'list_sessions lacks the session');
});

await step('FS-MCP7 refused calls carry the API error code', async () => {
  assert((await refusal(client, 'list_sessions', { limit: 51 })) === 'bad_request', 'limit 51 was not bad_request');
  assert((await refusal(client, 'get_session', { sessionId: session.sessionId, extra: 1 })) === 'bad_request', 'an unknown argument was accepted');
});

await step('FS-MCP8 end_session ends the session and its pod goes away', async () => {
  const ended = await call(client, 'end_session', { sessionId: session.sessionId });
  assert(ended.ended === true, `end_session answered ${JSON.stringify(ended)}`);
  assert(await waitPodGone(session.sessionId, 30), 'the pod is still there after 30 s');
});

await client.close();
finish();
