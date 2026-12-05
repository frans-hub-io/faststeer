import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';
import { assert, createCdpSession, endSession, env, finish, step, waitPodGone } from '../common/lib.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const bin = path.join(here, 'node_modules', '.bin', 'playwright-mcp');
const session = await createCdpSession({ ref: 'e2e-playwright-mcp' });

function textOf(result) {
  return (result.content ?? []).map((part) => part.text ?? '').join('\n');
}

async function withClient(endpoint, fn) {
  const transport = new StdioClientTransport({
    command: bin,
    args: ['--cdp-endpoint', endpoint, '--isolated'],
    env: { ...process.env, PLAYWRIGHT_MCP_TELEMETRY: '0' },
    stderr: 'inherit',
  });
  const client = new Client({ name: 'faststeer-e2e', version: '0.1.0' });
  await client.connect(transport);
  try {
    await fn(client);
  } finally {
    await client.close();
  }
}

await step('playwright-mcp --cdp-endpoint attaches through the path token and navigates', async () => {
  await withClient(session.urls.cdpHttp, async (client) => {
    const tools = (await client.listTools()).tools.map((tool) => tool.name);
    assert(tools.includes('browser_navigate'), `tools: ${tools.slice(0, 8).join(', ')}`);
    const nav = await client.callTool({ name: 'browser_navigate', arguments: { url: env.publicUrl } });
    assert(!nav.isError, `navigate failed: ${textOf(nav).slice(0, 200)}`);
    const snapshot = await client.callTool({ name: 'browser_snapshot', arguments: {} });
    assert(/example domain/i.test(textOf(snapshot)), 'the snapshot lacks the page heading');
  });
});

await step('playwright-mcp is refused a file: URL by the broker', async () => {
  await withClient(session.urls.cdpHttp, async (client) => {
    const nav = await client.callTool({ name: 'browser_navigate', arguments: { url: 'file:///etc/passwd' } });
    const snapshot = nav.isError ? '' : textOf(await client.callTool({ name: 'browser_snapshot', arguments: {} }));
    assert(nav.isError || !/root:/.test(snapshot), 'the file was shown');
  });
});

await step('the session ends on DELETE and its pod is gone', async () => {
  const status = await endSession(session.id);
  assert([202, 204].includes(status), `DELETE answered ${status}`);
  assert(await waitPodGone(session.id, 30), 'the pod is still there after 30 s');
});

finish();
