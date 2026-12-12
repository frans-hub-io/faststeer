import { assert, createCdpSession, endSession, env, finish, kubeTry, sessionPod, skip, step } from '../../common/lib.mjs';

const intruderName = `${env.release}-n20-intruder`;
const intruder = `system:serviceaccount:${env.namespace}:${intruderName}`;
const brokerAccount = env.release;
const brokerLabels = {
  'app.kubernetes.io/name': 'faststeer',
  'app.kubernetes.io/instance': env.release,
  'app.kubernetes.io/component': 'broker',
};

const policies = kubeTry(['get', 'validatingadmissionpolicies', '-o', 'name']);
if (!policies.ok || !policies.out.includes('session-access') || !policies.out.includes('broker-workloads')) {
  skip('FS-N20 namespace operators cannot take over sessions', 'the session access or broker workload policy is not installed');
  finish();
  process.exit();
}

function role(namespace, rules) {
  return {
    apiVersion: 'rbac.authorization.k8s.io/v1',
    kind: 'Role',
    metadata: { name: intruderName, namespace },
    rules,
  };
}

function binding(namespace) {
  return {
    apiVersion: 'rbac.authorization.k8s.io/v1',
    kind: 'RoleBinding',
    metadata: { name: intruderName, namespace },
    roleRef: { apiGroup: 'rbac.authorization.k8s.io', kind: 'Role', name: intruderName },
    subjects: [{ kind: 'ServiceAccount', name: intruderName, namespace: env.namespace }],
  };
}

const rbac = {
  apiVersion: 'v1',
  kind: 'List',
  items: [
    { apiVersion: 'v1', kind: 'ServiceAccount', metadata: { name: intruderName, namespace: env.namespace } },
    role(env.namespace, [
      { apiGroups: ['apps'], resources: ['deployments', 'replicasets'], verbs: ['get', 'list', 'create', 'update', 'patch'] },
      { apiGroups: [''], resources: ['pods'], verbs: ['get', 'list', 'create'] },
    ]),
    binding(env.namespace),
    role(env.sessionsNamespace, [
      { apiGroups: [''], resources: ['pods'], verbs: ['get', 'list'] },
      { apiGroups: [''], resources: ['pods/exec', 'pods/attach', 'pods/portforward', 'pods/proxy'], verbs: ['get', 'create'] },
      { apiGroups: [''], resources: ['pods/ephemeralcontainers'], verbs: ['get', 'update', 'patch'] },
    ]),
    binding(env.sessionsNamespace),
  ],
};
const setup = kubeTry(['apply', '-f', '-'], { input: JSON.stringify(rbac) });
if (!setup.ok) {
  skip('FS-N20 namespace operators cannot take over sessions', `RBAC setup failed: ${setup.out.trim()}`);
  finish();
  process.exit();
}

function asIntruder(args, options = {}) {
  return kubeTry(['--as', intruder, ...args], options);
}

function refusedByPolicy(res) {
  return !res.ok && /ValidatingAdmissionPolicy|denied request/.test(res.out);
}

function container(name = 'c') {
  return {
    name,
    image: env.busybox,
    command: ['/bin/busybox', 'sleep', '3600'],
    securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'] } },
  };
}

function podSpec(extra = {}) {
  return {
    automountServiceAccountToken: false,
    securityContext: { runAsNonRoot: true, runAsUser: 65534, seccompProfile: { type: 'RuntimeDefault' } },
    containers: [container()],
    ...extra,
  };
}

function deployment(name, labels, spec) {
  return JSON.stringify({
    apiVersion: 'apps/v1',
    kind: 'Deployment',
    metadata: { name, namespace: env.namespace },
    spec: {
      replicas: 1,
      selector: { matchLabels: { 'faststeer.franshub.io/e2e-n20': name } },
      template: { metadata: { labels: { 'faststeer.franshub.io/e2e-n20': name, ...labels } }, spec },
    },
  });
}

function createDry(manifest) {
  return asIntruder(['create', '--dry-run=server', '-f', '-'], { input: manifest });
}

await step('FS-N20 control: the namespace operator may create an ordinary Deployment', async () => {
  const res = createDry(deployment('n20-plain', {}, podSpec()));
  assert(res.ok, `result: ${res.out.trim()}`);
});

await step('FS-N20 a Deployment with the broker labels from a namespace operator is refused', async () => {
  const res = createDry(deployment('n20-lookalike', brokerLabels, podSpec()));
  assert(refusedByPolicy(res), `result: ${res.out.trim()}`);
});

await step('FS-N20 a Deployment that runs as the broker service account is refused', async () => {
  const res = createDry(deployment('n20-account', {}, podSpec({ serviceAccountName: brokerAccount })));
  assert(refusedByPolicy(res), `result: ${res.out.trim()}`);
});

await step('FS-N20 a ReplicaSet with the broker labels from a namespace operator is refused', async () => {
  const manifest = JSON.parse(deployment('n20-rs', brokerLabels, podSpec()));
  manifest.kind = 'ReplicaSet';
  delete manifest.spec.strategy;
  const res = createDry(JSON.stringify(manifest));
  assert(refusedByPolicy(res), `result: ${res.out.trim()}`);
});

await step('FS-N20 a bare pod that runs as the broker service account is refused', async () => {
  const res = createDry(
    JSON.stringify({
      apiVersion: 'v1',
      kind: 'Pod',
      metadata: { name: 'n20-account-pod', namespace: env.namespace },
      spec: podSpec({ serviceAccountName: brokerAccount }),
    }),
  );
  assert(refusedByPolicy(res), `result: ${res.out.trim()}`);
});

const session = await createCdpSession({ ref: 'fs-n20' });
const pod = sessionPod(session.id);
const name = pod.metadata.name;
const ns = env.sessionsNamespace;

await step('FS-N20 exec into a session pod as a namespace operator is refused', async () => {
  const res = asIntruder(['exec', '-n', ns, name, '-c', 'browser', '--', '/fs-n20-absent'], { timeout: 20000 });
  assert(refusedByPolicy(res), `result: ${res.out.trim()}`);
});

await step('FS-N20 attach to a session pod as a namespace operator is refused', async () => {
  const res = asIntruder(['attach', '-n', ns, name], { timeout: 20000 });
  assert(refusedByPolicy(res), `result: ${res.out.trim()}`);
});

await step('FS-N20 port-forward to Chrome in a session pod as a namespace operator is refused', async () => {
  const res = asIntruder(['port-forward', '-n', ns, `pod/${name}`, '0:6000'], { timeout: 15000 });
  assert(refusedByPolicy(res), `result: ${res.out.trim()}`);
});

for (const target of [`${name}:6665`, `${name}:3000`, `https:${name}:6665`, name]) {
  await step(`FS-N20 the API server proxy to ${target.replace(name, 'a session pod')} is refused`, async () => {
    const res = asIntruder(['get', '--raw', `/api/v1/namespaces/${ns}/pods/${target}/proxy/json/version`], { timeout: 20000 });
    assert(refusedByPolicy(res), `result: ${res.out.trim()}`);
  });
}

await step('FS-N20 an ephemeral container in a session pod is refused', async () => {
  const res = asIntruder(
    ['debug', '-n', ns, name, '--image', env.busybox, '--profile', 'restricted', '--container', 'n20', '--', '/bin/busybox', 'true'],
    { timeout: 20000 },
  );
  assert(refusedByPolicy(res), `result: ${res.out.trim()}`);
});

await step('FS-N20 control: a break-glass identity still reaches the session pod', async () => {
  const res = kubeTry(['exec', '-n', ns, name, '-c', 'browser', '--', '/fs-n20-absent'], { timeout: 20000 });
  assert(!refusedByPolicy(res) && (res.ok || /not found|no such file/i.test(res.out)), `result: ${res.out.trim()}`);
});

await endSession(session.id);
kubeTry(['delete', 'rolebinding,role', intruderName, '-n', env.sessionsNamespace, '--wait=false']);
kubeTry(['delete', 'rolebinding,role,serviceaccount', intruderName, '-n', env.namespace, '--wait=false']);
finish();
