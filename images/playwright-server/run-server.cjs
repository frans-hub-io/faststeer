'use strict';
const net = require('node:net');
const path = require('node:path');

// Chrome binds DevTools to loopback only; the broker reaches it through this forwarder on a
// port Chrome refuses to load from pages (both ports are on its restricted-port list).
const FORWARD_PORT = 6665;
const DEVTOOLS_PORT = 6000;

function startDevtoolsForward({
  listenHost = '0.0.0.0',
  listenPort = FORWARD_PORT,
  targetHost = '127.0.0.1',
  targetPort = DEVTOOLS_PORT,
} = {}) {
  const server = net.createServer((client) => {
    const upstream = net.connect({ host: targetHost, port: targetPort });
    const destroyBoth = () => {
      client.destroy();
      upstream.destroy();
    };
    client.on('error', destroyBoth);
    upstream.on('error', destroyBoth);
    client.on('close', destroyBoth);
    upstream.on('close', destroyBoth);
    client.unref();
    upstream.unref();
    client.pipe(upstream);
    upstream.pipe(client);
  });
  server.on('error', (err) => {
    process.stderr.write(`faststeer: DevTools forwarder on ${listenHost}:${listenPort}: ${err.message}\n`);
  });
  server.listen(listenPort, listenHost);
  server.unref();
  return server;
}

function main() {
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => process.exit(0));
  }
  if (process.env.FASTSTEER_DEVTOOLS_FORWARD === '1') {
    startDevtoolsForward();
  }
  const cli = require.resolve(path.join(__dirname, '..', 'node_modules', 'playwright-core', 'cli.js'));
  process.argv.splice(1, 1, cli);
  require(cli);
}

if (require.main === module) {
  main();
}

module.exports = { startDevtoolsForward, FORWARD_PORT, DEVTOOLS_PORT };
