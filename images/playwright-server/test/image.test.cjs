'use strict';
const assert = require('node:assert/strict');
const { spawn, spawnSync, execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const here = path.resolve(__dirname, '..');
const script = path.join(here, 'make-browsers-path.sh');
const runServer = path.join(here, 'run-server.cjs');
const { forwarderArgs } = require(runServer);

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
  execFileSync('sh', [script, src, dst], { env: { PATH: process.env.PATH } });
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
    assert.equal(text, `#!/bin/sh\nexec '${path.join(src, rel)}' "$@" --remote-debugging-port=6000\n`);
    assert.doesNotMatch(text, /remote-debugging-address|remote-allow-origins/);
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

test('a Chromium path with characters outside [A-Za-z0-9._/-] is refused, not written into a wrapper', () => {
  for (const bad of ['a"b', 'a$(touch x)b', 'a`id`b', "a'b", 'a b']) {
    const src = path.join(tmp(), 'ms-playwright');
    const dst = path.join(tmp(), 'browsers');
    writeExe(path.join(src, 'chromium-1200', bad, 'chrome'), '#!/bin/sh\n');
    const r = spawnSync('sh', [script, src, dst], { env: { PATH: process.env.PATH }, encoding: 'utf8' });
    assert.notEqual(r.status, 0, bad);
    assert.match(r.stderr, /refusing a path outside/);
    assert.ok(!fs.existsSync(path.join(dst, 'chromium-1200', bad, 'chrome')), bad);
  }
});

test('a missing source directory fails', () => {
  assert.throws(() => execFileSync('sh', [script, path.join(tmp(), 'missing'), path.join(tmp(), 'out')], { stdio: 'pipe' }));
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

function fakeForwarder() {
  const dir = tmp();
  const bin = path.join(dir, 'faststeer');
  writeExe(
    bin,
    [
      '#!/bin/sh',
      'out=$(dirname "$0")',
      'printf "%s\\n" "$@" > "$out/args"',
      'printf "%s %s" "$FASTSTEER_DEVTOOLS_PUBKEY" "$FASTSTEER_POD_UID" > "$out/auth"',
      "trap 'echo term > \"$out/term\"; exit 0' TERM",
      'echo $$ > "$out/pid"',
      'while :; do sleep 0.05; done',
      '',
    ].join('\n'),
  );
  return { bin, dir };
}

async function waitFor(file) {
  for (let i = 0; i < 200; i++) {
    if (fs.existsSync(file)) return true;
    await new Promise((r) => setTimeout(r, 25));
  }
  return false;
}

test('the launcher passes the arguments to the Playwright CLI and exits on SIGTERM', async () => {
  const run = start(fakeInstall(), {});
  await run.ready;
  assert.match(run.output(), /cli run-server --port 3000/);
  run.child.kill('SIGTERM');
  const { code } = await run.exited;
  assert.equal(code, 0);
});

test('the launcher has no DevTools forwarder of its own', () => {
  assert.doesNotMatch(fs.readFileSync(runServer, 'utf8'), /node:net|createServer|\.listen\(/);
  assert.deepEqual(forwarderArgs(), ['devtools-forward', '--listen', '0.0.0.0:6665', '--to', '127.0.0.1:6000']);
});

test('without FASTSTEER_DEVTOOLS_FORWARD the forwarder binary is not started', async () => {
  const fwd = fakeForwarder();
  const run = start(fakeInstall(), { FASTSTEER_DEVTOOLS_FORWARDER: fwd.bin, FASTSTEER_DEVTOOLS_PUBKEY: 'k' });
  await run.ready;
  await new Promise((r) => setTimeout(r, 200));
  assert.ok(!fs.existsSync(path.join(fwd.dir, 'pid')));
  run.child.kill('SIGTERM');
  await run.exited;
});

test('with FASTSTEER_DEVTOOLS_FORWARD=1 the launcher runs the forwarder binary with the public key and the pod UID in its environment and stops it on SIGTERM', async () => {
  const fwd = fakeForwarder();
  const key = 'ab'.repeat(32);
  const uid = '0b7f3c2e-1d4a-4e5b-9c6d-7e8f9a0b1c2d';
  const run = start(fakeInstall(), {
    FASTSTEER_DEVTOOLS_FORWARD: '1',
    FASTSTEER_DEVTOOLS_FORWARDER: fwd.bin,
    FASTSTEER_DEVTOOLS_PUBKEY: key,
    FASTSTEER_POD_UID: uid,
  });
  await run.ready;
  assert.ok(await waitFor(path.join(fwd.dir, 'pid')), 'the forwarder did not start');
  assert.deepEqual(fs.readFileSync(path.join(fwd.dir, 'args'), 'utf8').trim().split('\n'), forwarderArgs());
  assert.equal(fs.readFileSync(path.join(fwd.dir, 'auth'), 'utf8'), `${key} ${uid}`);
  run.child.kill('SIGTERM');
  const { code } = await run.exited;
  assert.equal(code, 0);
  assert.ok(await waitFor(path.join(fwd.dir, 'term')), 'the forwarder was not stopped');
  assert.doesNotMatch(run.output(), new RegExp(key));
});

test('a missing forwarder binary leaves the Playwright server running', async () => {
  const run = start(fakeInstall(), {
    FASTSTEER_DEVTOOLS_FORWARD: '1',
    FASTSTEER_DEVTOOLS_FORWARDER: path.join(tmp(), 'missing'),
  });
  await run.ready;
  await new Promise((r) => setTimeout(r, 200));
  assert.equal(run.child.exitCode, null);
  assert.match(run.output(), /DevTools forwarder/);
  run.child.kill('SIGTERM');
  const { code } = await run.exited;
  assert.equal(code, 0);
});
