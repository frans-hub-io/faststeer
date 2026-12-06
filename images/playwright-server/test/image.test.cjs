'use strict';
const assert = require('node:assert/strict');
const { spawn, execFileSync } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const here = path.resolve(__dirname, '..');
const script = path.join(here, 'make-browsers-path.sh');
const runServer = path.join(here, 'run-server.cjs');
const { startDevtoolsForward, FORWARD_PORT, DEVTOOLS_PORT } = require(runServer);

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'fs-image-'));
}

function writeExe(file, body) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, body, { mode: 0o755 });
}

function fakeBrowsers(root) {
  const echo = '#!/bin/sh\nprintf "%s\\n" "$@"\n';
  writeExe(path.join(root, 'chromium-1200/chrome-linux64/chrome'), echo);
  fs.writeFileSync(path.join(root, 'chromium-1200/chrome-linux64/resources.pak'), 'pak');
  fs.writeFileSync(path.join(root, 'chromium-1200/INSTALLATION_COMPLETE'), '');
  writeExe(path.join(root, 'chromium_headless_shell-1200/chrome-headless-shell-linux64/chrome-headless-shell'), echo);
  writeExe(path.join(root, 'chromium_headless_shell-1100/chrome-linux/headless_shell'), echo);
  writeExe(path.join(root, 'firefox-1500/firefox/firefox'), echo);
  writeExe(path.join(root, 'webkit-2200/pw_run.sh'), echo);
  fs.mkdirSync(path.join(root, 'ffmpeg-1011'), { recursive: true });
}

function mirror() {
  const src = path.join(tmp(), 'ms-playwright');
  const dst = path.join(tmp(), 'browsers');
  fakeBrowsers(src);
  execFileSync('sh', [script, src, dst], { env: { PATH: process.env.PATH, FASTSTEER_CDP_PORT: '9222' } });
  return { src, dst };
}

test('Chromium executables become wrappers that add only the loopback DevTools port 6000', () => {
  const { src, dst } = mirror();
  for (const rel of [
    'chromium-1200/chrome-linux64/chrome',
    'chromium_headless_shell-1200/chrome-headless-shell-linux64/chrome-headless-shell',
    'chromium_headless_shell-1100/chrome-linux/headless_shell',
  ]) {
    const wrapper = path.join(dst, rel);
    const st = fs.lstatSync(wrapper);
    assert.ok(st.isFile() && !st.isSymbolicLink(), `${rel} is not a regular file`);
    assert.equal(st.mode & 0o777, 0o755);
    const text = fs.readFileSync(wrapper, 'utf8');
    assert.equal(text, `#!/bin/sh\nexec "${path.join(src, rel)}" "$@" --remote-debugging-port=6000\n`);
    assert.doesNotMatch(text, /remote-debugging-address|remote-allow-origins|9222/);
    const out = execFileSync(wrapper, ['--headless', 'a b']).toString().trim().split('\n');
    assert.deepEqual(out, ['--headless', 'a b', '--remote-debugging-port=6000']);
  }
});

test('everything else is linked unchanged', () => {
  const { src, dst } = mirror();
  const pak = path.join(dst, 'chromium-1200/chrome-linux64/resources.pak');
  assert.ok(fs.lstatSync(pak).isSymbolicLink());
  assert.equal(fs.readlinkSync(pak), path.join(src, 'chromium-1200/chrome-linux64/resources.pak'));
  assert.ok(fs.lstatSync(path.join(dst, 'chromium-1200/INSTALLATION_COMPLETE')).isSymbolicLink());
  for (const name of ['firefox-1500', 'webkit-2200', 'ffmpeg-1011']) {
    const link = path.join(dst, name);
    assert.ok(fs.lstatSync(link).isSymbolicLink(), `${name} is not a link`);
    assert.equal(fs.readlinkSync(link), path.join(src, name));
  }
});

test('a missing source directory fails', () => {
  assert.throws(() => execFileSync('sh', [script, path.join(tmp(), 'missing'), path.join(tmp(), 'out')], { stdio: 'pipe' }));
});

test('the fixed ports match the session pod contract', () => {
  assert.equal(FORWARD_PORT, 6665);
  assert.equal(DEVTOOLS_PORT, 6000);
});

function listen(server, port = 0, host = '127.0.0.1') {
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, host, () => resolve(server.address().port));
  });
}

function connect(port) {
  return new Promise((resolve, reject) => {
    const s = net.connect({ host: '127.0.0.1', port }, () => resolve(s));
    s.once('error', reject);
  });
}

function closed(socket) {
  return new Promise((resolve) => {
    if (socket.destroyed) resolve();
    socket.once('close', resolve);
  });
}

async function forwarder(targetPort) {
  const server = startDevtoolsForward({ listenHost: '127.0.0.1', listenPort: 0, targetPort });
  await new Promise((resolve) => server.once('listening', resolve));
  return server;
}

test('the forwarder relays bytes both ways', async () => {
  const echo = net.createServer((s) => s.pipe(s));
  const target = await listen(echo);
  const fwd = await forwarder(target);
  const c = await connect(fwd.address().port);
  const got = new Promise((resolve) => c.once('data', (d) => resolve(d.toString())));
  c.write('GET /json/version HTTP/1.1\r\n\r\n');
  assert.equal(await got, 'GET /json/version HTTP/1.1\r\n\r\n');
  c.destroy();
  fwd.close();
  echo.close();
});

test('a refused upstream closes the client side', async () => {
  const probe = net.createServer();
  const dead = await listen(probe);
  probe.close();
  const fwd = await forwarder(dead);
  const c = await connect(fwd.address().port);
  c.on('error', () => {});
  await closed(c);
  fwd.close();
});

test('an upstream that drops the connection closes the client side', async () => {
  const sockets = [];
  const target = net.createServer((s) => sockets.push(s));
  const port = await listen(target);
  const fwd = await forwarder(port);
  const c = await connect(fwd.address().port);
  c.on('error', () => {});
  for (let i = 0; i < 50 && sockets.length === 0; i++) await new Promise((r) => setTimeout(r, 20));
  sockets[0].destroy();
  await closed(c);
  fwd.close();
  target.close();
});

test('a client that resets closes the upstream side', async () => {
  const sockets = [];
  const target = net.createServer((s) => {
    s.on('error', () => {});
    sockets.push(s);
  });
  const port = await listen(target);
  const fwd = await forwarder(port);
  const c = await connect(fwd.address().port);
  for (let i = 0; i < 50 && sockets.length === 0; i++) await new Promise((r) => setTimeout(r, 20));
  c.resetAndDestroy();
  await closed(sockets[0]);
  fwd.close();
  target.close();
});

function fakeInstall() {
  const root = tmp();
  fs.mkdirSync(path.join(root, 'bin'));
  fs.copyFileSync(runServer, path.join(root, 'bin', 'run-server.cjs'));
  const cli = path.join(root, 'node_modules', 'playwright-core', 'cli.js');
  fs.mkdirSync(path.dirname(cli), { recursive: true });
  fs.writeFileSync(cli, "'use strict';\nsetInterval(() => {}, 1000);\nprocess.stdout.write('cli ' + process.argv.slice(2).join(' ') + '\\n');\n");
  return path.join(root, 'bin', 'run-server.cjs');
}

function start(file, env) {
  const child = spawn(process.execPath, [file, 'run-server', '--port', '3000'], {
    env: { PATH: process.env.PATH, ...env },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let out = '';
  child.stdout.on('data', (d) => (out += d));
  child.stderr.on('data', (d) => (out += d));
  const ready = new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`no output: ${out}`)), 10000);
    child.stdout.on('data', () => {
      if (out.includes('cli ')) {
        clearTimeout(t);
        resolve();
      }
    });
  });
  const exited = new Promise((resolve) => child.once('exit', (code, signal) => resolve({ code, signal })));
  return { child, ready, exited, output: () => out };
}

async function portFree(port) {
  const s = net.createServer();
  try {
    await listen(s, port, '0.0.0.0');
    s.close();
    return true;
  } catch {
    return false;
  }
}

test('the launcher passes the arguments to the Playwright CLI and exits on SIGTERM', async () => {
  const run = start(fakeInstall(), {});
  await run.ready;
  assert.match(run.output(), /cli run-server --port 3000/);
  run.child.kill('SIGTERM');
  const { code } = await run.exited;
  assert.equal(code, 0);
});

test('without FASTSTEER_DEVTOOLS_FORWARD nothing listens on 6665', async (t) => {
  if (!(await portFree(FORWARD_PORT))) return t.skip('port 6665 is in use on this machine');
  const run = start(fakeInstall(), {});
  await run.ready;
  await assert.rejects(connect(FORWARD_PORT));
  run.child.kill('SIGTERM');
  await run.exited;
});

test('with FASTSTEER_DEVTOOLS_FORWARD=1 the launcher forwards 6665 to 127.0.0.1:6000 and still exits on SIGTERM', async (t) => {
  if (!(await portFree(FORWARD_PORT)) || !(await portFree(DEVTOOLS_PORT))) {
    return t.skip('port 6665 or 6000 is in use on this machine');
  }
  const held = [];
  const devtools = net.createServer((s) => {
    held.push(s);
    s.on('error', () => {});
    s.write('devtools');
  });
  await listen(devtools, DEVTOOLS_PORT, '127.0.0.1');
  const run = start(fakeInstall(), { FASTSTEER_DEVTOOLS_FORWARD: '1' });
  await run.ready;
  let c;
  for (let i = 0; i < 50 && !c; i++) {
    c = await connect(FORWARD_PORT).catch(() => undefined);
    if (!c) await new Promise((r) => setTimeout(r, 50));
  }
  assert.ok(c, 'nothing listens on 6665');
  c.on('error', () => {});
  const got = await new Promise((resolve) => c.once('data', (d) => resolve(d.toString())));
  assert.equal(got, 'devtools');
  run.child.kill('SIGTERM');
  const { code } = await run.exited;
  assert.equal(code, 0);
  await closed(c);
  for (const s of held) s.destroy();
  devtools.close();
});
