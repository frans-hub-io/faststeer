import { assert, env, finish, kubeTry, skip, step } from '../../common/lib.mjs';

const user = `system:serviceaccount:${env.namespace}:${env.release}`;
const labels = [
  'app.kubernetes.io/managed-by: faststeer',
  'faststeer.franshub.io/session: "true"',
  `faststeer.franshub.io/instance: ${env.release}`,
  'faststeer.franshub.io/schema: "1"',
  'faststeer.franshub.io/team: web',
  'faststeer.franshub.io/session-id: n16',
];

function pod(name, mutate = {}) {
  const spec = {
    serviceAccountName: 'faststeer-session',
    automountServiceAccountToken: false,
    restartPolicy: 'Never',
    securityContext: { runAsNonRoot: true, runAsUser: 65534, seccompProfile: { type: 'RuntimeDefault' } },
    containers: [
      {
        name: 'c',
        image: env.busybox,
        securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'] } },
      },
    ],
    ...mutate,
  };
  return JSON.stringify({
    apiVersion: 'v1',
    kind: 'Pod',
    metadata: { name, namespace: env.sessionsNamespace, labels: Object.fromEntries(labels.map((l) => l.split(': ').map((p) => p.replaceAll('"', '')))) },
    spec,
  });
}

function asBroker(manifest) {
  return kubeTry(['--as', user, 'create', '--dry-run=server', '-f', '-'], { input: manifest });
}

const probe = kubeTry(['get', 'validatingadmissionpolicies', '-o', 'name']);
if (!probe.ok || !probe.out.includes('session-pods')) {
  skip('FS-N16 the broker admission policy', 'the policy is not installed');
  finish();
  process.exit();
}

function denied(res) {
  return !res.ok && /ValidatingAdmissionPolicy|violates PodSecurity/.test(res.out);
}

await step('FS-N16 a privileged pod is refused to the broker', async () => {
  const res = asBroker(
    pod('fs-n16-priv', {
      containers: [{ name: 'c', image: env.busybox, securityContext: { privileged: true, allowPrivilegeEscalation: true } }],
    }),
  );
  assert(denied(res), `result: ${res.out.trim()}`);
});

await step('FS-N16 a hostPath pod is refused to the broker', async () => {
  const res = asBroker(
    pod('fs-n16-host', {
      volumes: [{ name: 'host', hostPath: { path: '/' } }],
    }),
  );
  assert(denied(res), `result: ${res.out.trim()}`);
});

await step('FS-N16 a pod on the host network is refused to the broker', async () => {
  const res = asBroker(pod('fs-n16-net', { hostNetwork: true }));
  assert(denied(res), `result: ${res.out.trim()}`);
});

await step('FS-N16 an image outside the configured lists is refused to the broker', async () => {
  const res = asBroker(
    pod('fs-n16-image', {
      containers: [
        {
          name: 'c',
          image: 'registry.example.com/other/tool:1',
          securityContext: { allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: { drop: ['ALL'] } },
        },
      ],
    }),
  );
  assert(denied(res), `result: ${res.out.trim()}`);
});

await step('FS-N16 a pod that mounts the service account token is refused to the broker', async () => {
  const res = asBroker(pod('fs-n16-token', { automountServiceAccountToken: true }));
  assert(denied(res), `result: ${res.out.trim()}`);
});

await step('FS-N16 the broker cannot write a Secret without the store labels', async () => {
  const secret = JSON.stringify({ apiVersion: 'v1', kind: 'Secret', metadata: { name: 'fs-n16-plain', namespace: env.namespace }, stringData: { a: 'b' } });
  const res = asBroker(secret);
  assert(denied(res), `result: ${res.out.trim()}`);
});

finish();
