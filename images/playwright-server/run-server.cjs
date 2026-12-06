'use strict';
const { spawn } = require('node:child_process');
const path = require('node:path');

const FORWARD_LISTEN = '0.0.0.0:6665';
const DEVTOOLS_TARGET = '127.0.0.1:6000';

function forwarderArgs() {
  return ['devtools-forward', '--listen', FORWARD_LISTEN, '--to', DEVTOOLS_TARGET];
}

function startDevtoolsForward(env = process.env) {
  const binary = env.FASTSTEER_DEVTOOLS_FORWARDER;
  if (!binary) {
    process.stderr.write('faststeer: FASTSTEER_DEVTOOLS_FORWARDER is not set: no DevTools forwarder\n');
    return undefined;
  }
  const child = spawn(binary, forwarderArgs(), { env, stdio: ['ignore', 'inherit', 'inherit'] });
  child.on('error', (err) => {
    process.stderr.write(`faststeer: starting the DevTools forwarder: ${err.message}\n`);
  });
  child.on('exit', (code, signal) => {
    if (!child.stopping) {
      process.stderr.write(`faststeer: the DevTools forwarder exited (${signal || code})\n`);
    }
  });
  return child;
}

function stopDevtoolsForward(child) {
  if (child && child.exitCode === null && child.signalCode === null) {
    child.stopping = true;
    child.kill('SIGTERM');
  }
}

function main() {
  let forwarder;
  process.on('exit', () => stopDevtoolsForward(forwarder));
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => process.exit(0));
  }
  if (process.env.FASTSTEER_DEVTOOLS_FORWARD === '1') {
    forwarder = startDevtoolsForward();
  }
  const cli = require.resolve(path.join(__dirname, '..', 'node_modules', 'playwright-core', 'cli.js'));
  process.argv.splice(1, 1, cli);
  require(cli);
}

if (require.main === module) {
  main();
}

module.exports = { forwarderArgs, FORWARD_LISTEN, DEVTOOLS_TARGET };
