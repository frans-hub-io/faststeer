import { chromium } from 'playwright-core';
import { assert, env, finish, firstLine, kube, kubeTry, report, sessionPods, skip, step, wsBase } from '../../common/lib.mjs';

let browser;
try {
  browser = await chromium.connect(`${wsBase}/playwright`, {
    headers: { Authorization: `Bearer ${env.token}`, 'X-FastSteer-Team': env.team },
    timeout: 120000,
  });
} catch (err) {
  report(false, 'FS-N15 Playwright session opens', firstLine(err));
  finish();
  process.exit();
}

const pod = sessionPods('faststeer.franshub.io/kind=playwright')[0];
const name = pod.metadata.name;
const apiService = kube(['get', 'svc', 'kubernetes', '-n', 'default', '-o', 'jsonpath={.spec.clusterIP}']).trim();

function inPod(args) {
  return kubeTry(['exec', '-n', env.sessionsNamespace, name, '-c', 'browser', '--', ...args]);
}

await step('FS-N15 the pod has no service account token files', async () => {
  const res = inPod(['ls', '/var/run/secrets/kubernetes.io/serviceaccount']);
  assert(!res.ok, 'the token directory exists');
});

await step('FS-N15 the pod has no Kubernetes service environment', async () => {
  const res = inPod(['env']);
  assert(res.ok, 'env failed');
  assert(!/^KUBERNETES_(SERVICE_HOST|SERVICE_PORT|PORT)\S*=\S/m.test(res.out), 'a Kubernetes service variable has a value');
});

const connect = `const net=require('net');const s=net.connect({host:process.argv[1],port:443,timeout:5000});
s.on('connect',()=>{console.log('CONNECTED');process.exit(0)});
s.on('error',(e)=>{console.log('ERR '+e.code);process.exit(1)});
s.on('timeout',()=>{console.log('TIMEOUT');process.exit(1)});`;

if (env.egressEnforced) {
  await step('FS-N15 the pod cannot open a connection to the Kubernetes API Service', async () => {
    const res = inPod(['node', '-e', connect, apiService]);
    assert(!res.ok && !res.out.includes('CONNECTED'), `connection result: ${res.out.trim()}`);
  });
  await step('FS-N15 the pod cannot reach the API by its in-cluster DNS name', async () => {
    const script = `fetch('https://kubernetes.default.svc/version',{signal:AbortSignal.timeout(6000)}).then(r=>{console.log('STATUS '+r.status);process.exit(0)}).catch(e=>{console.log('ERR');process.exit(1)})`;
    const res = inPod(['node', '-e', script]);
    assert(!res.ok && !/STATUS/.test(res.out), `result: ${res.out.trim()}`);
  });
} else {
  skip('FS-N15 network reachability of the Kubernetes API', 'the CNI of this cluster does not enforce NetworkPolicy');
}

await step('FS-N15 the session service account may do nothing through RBAC', async () => {
  const account = `system:serviceaccount:${env.sessionsNamespace}:faststeer-session`;
  for (const verb of ['get', 'list', 'create', 'delete']) {
    const res = kubeTry(['auth', 'can-i', verb, 'pods', '--as', account, '-n', env.sessionsNamespace]);
    assert(res.out.trim() === 'no', `${verb} pods answered ${res.out.trim()}`);
  }
  const secrets = kubeTry(['auth', 'can-i', 'get', 'secrets', '--as', account, '-n', env.namespace]);
  assert(secrets.out.trim() === 'no', `get secrets answered ${secrets.out.trim()}`);
});

await browser.close();
finish();
