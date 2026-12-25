import { describe, it, expect } from "vitest";
import {
  auditCoverage,
  auditFilterPattern,
  auditLogChange,
  auditLogDark,
  filterEksAudit,
  normalizeEksAudit,
} from "../eks-audit.js";
import type { EksAuditQuery } from "../types.js";

const ACTOR = "arn:aws:sts::111122223333:assumed-role/platform-admin/jo@example.com";
const CONTROL_PLANE = "172.16.6.10";

/** A raw audit event in the shape Amazon EKS writes to CloudWatch Logs. */
function raw(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    kind: "Event",
    level: "Metadata",
    auditID: "audit-1",
    stage: "ResponseComplete",
    requestURI: "/api/v1/namespaces/shop/configmaps",
    verb: "list",
    user: {
      username: "arn:aws:sts::111122223333:assumed-role/platform-admin/jo-example.com",
      extra: { arn: [ACTOR], accessKeyId: ["ASIAEXAMPLE000000001"] },
    },
    sourceIPs: ["198.51.100.23"],
    userAgent: "kubectl/v1.37.2 (linux/amd64) kubernetes/abcdef0",
    objectRef: { resource: "configmaps", namespace: "shop", apiVersion: "v1" },
    responseStatus: { code: 200 },
    requestReceivedTimestamp: "2026-09-14T15:00:00.000000Z",
    annotations: { "authorization.k8s.io/decision": "allow" },
    ...over,
  };
}

function exec(command: string[], over: Record<string, unknown> = {}) {
  const query = command.map((c) => `command=${encodeURIComponent(c)}`).join("&");
  return raw({
    verb: "get",
    requestURI: `/api/v1/namespaces/shop/pods/web-1/exec?${query}&container=app&stdin=true`,
    objectRef: { resource: "pods", subresource: "exec", namespace: "shop", name: "web-1" },
    responseStatus: { code: 101 },
    ...over,
  });
}

function search(events: Record<string, unknown>[], query: Partial<EksAuditQuery> = {}) {
  return filterEksAudit(events.map(normalizeEksAudit), { cluster: "shop-prod", ...query }, {});
}

describe("normalizeEksAudit", () => {
  it("keeps the IAM identity that links an event to CloudTrail", () => {
    const e = normalizeEksAudit(raw());
    expect(e.principalArn).toBe(ACTOR);
    expect(e.accessKeyId).toBe("ASIAEXAMPLE000000001");
  });

  it("accepts an event without a user", () => {
    const e = normalizeEksAudit(raw({ user: {}, responseStatus: { code: 401 }, annotations: undefined }));
    expect(e.user).toBeNull();
    expect(e.statusCode).toBe(401);
  });

  it("names the binding or access policy that allowed a call", () => {
    const allowed = (reason: string) =>
      normalizeEksAudit(raw({ annotations: { "authorization.k8s.io/reason": reason } })).allowedBy;
    expect(
      allowed('RBAC: allowed by ClusterRoleBinding "ops" of ClusterRole "cluster-admin" to ServiceAccount "a/b"'),
    ).toBe("ClusterRoleBinding ops (ClusterRole cluster-admin)");
    const policy = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSClusterAdminPolicy";
    expect(
      allowed(`EKS Access Policy: allowed by ClusterRoleBinding "x+${policy}" of ClusterRole "${policy}" to User "y"`),
    ).toBe("EKS access policy AmazonEKSClusterAdminPolicy");
    expect(allowed("some other text")).toBe("some other text");
  });

  it("shows the grant of a role binding", () => {
    const e = normalizeEksAudit(
      raw({
        verb: "create",
        objectRef: { resource: "clusterrolebindings", name: "ops" },
        requestObject: {
          roleRef: { kind: "ClusterRole", name: "cluster-admin" },
          subjects: [{ kind: "ServiceAccount", namespace: "shop", name: "default" }],
        },
      }),
    );
    expect(e.change).toEqual({
      role: "ClusterRole/cluster-admin",
      subjects: ["ServiceAccount/shop/default"],
    });
  });

  it.each([
    ["pods", (spec: unknown) => ({ spec })],
    ["deployments", (spec: unknown) => ({ spec: { template: { spec } } })],
    ["cronjobs", (spec: unknown) => ({ spec: { jobTemplate: { spec: { template: { spec } } } } })],
  ])("shows access to the node in %s and hides environment values", (resource, wrap) => {
    const e = normalizeEksAudit(
      raw({
        verb: "create",
        objectRef: { resource },
        requestObject: {
          metadata: { annotations: { note: "s3cr3t-value" } },
          ...wrap({
            serviceAccountName: "builder",
            hostPID: true,
            containers: [
              {
                image: "public.ecr.aws/docker/library/python:3.13",
                args: ["--password", "s3cr3t-value"],
                env: [{ name: "DB_PASSWORD", value: "s3cr3t-value" }],
                securityContext: { privileged: true },
              },
            ],
            volumes: [{ name: "root", hostPath: { path: "/" } }],
          }),
        },
        responseObject: { spec: { containers: [{ env: [{ value: "s3cr3t-value" }] }] } },
      }),
    );
    expect(e.change).toEqual({
      serviceAccount: "builder",
      images: ["public.ecr.aws/docker/library/python:3.13"],
      nodeAccess: ["hostPID", "privileged", "hostPath /"],
    });
    expect(JSON.stringify(e)).not.toContain("s3cr3t-value");
  });

  it("names the default service account for a new pod, not for a patch that leaves it out", () => {
    const requestObject = { spec: { template: { spec: { containers: [{ image: "web:2" }] } } } };
    const account = (verb: string) => normalizeEksAudit(raw({ verb, requestObject })).change?.serviceAccount;
    expect(account("create")).toBe("default");
    expect(account("patch")).toBeUndefined();
  });

  it("withholds arguments of a command that can hold a secret or a script", () => {
    const secret = "s3cr3t-value";
    const command = (...c: string[]) => normalizeEksAudit(exec(c)).command;
    expect(command("python", "/opt/run.py", "--send", "-v")).toBe("python /opt/run.py --send -v");
    expect(command("curl", `https://jo:${secret}@files.example.com/${secret}`)).toBe(
      "curl https://files.example.com/[withheld]",
    );
    for (const c of [
      ["mysql", `-p${secret}`],
      ["redis-cli", "-a", `/${secret}`],
      ["app", `--password=${secret}`],
      ["app", "--password", secret],
      ["sh", "-c", `export TOKEN=${secret}; env`],
      [`env TOKEN=${secret} sh`],
      [`TOKEN=${secret}`, "psql"],
      ["aws", "configure", "set", "aws_secret_access_key", `/${secret}/qj7Mio2lt2sm`],
    ]) {
      expect(JSON.stringify(normalizeEksAudit(exec(c)))).not.toContain(secret);
    }
    expect(command("x", "--db-password", "/data/S3cretPass", "--token", "--my-word", "-v")).toBe(
      "x --db-password [withheld, 16 characters] --token [withheld, 9 characters] -v",
    );
    expect(command("x", "--token", "https://h.example.com/a")).toBe("x --token [withheld, 23 characters]");
    expect(command("curl", "https://admin:12345678/")).toBe("curl [withheld, 23 characters]");
    expect(command("mysql", "-pCorrectHorse")).toBe("mysql [withheld, 14 characters]");
    expect(command("curl", "https://jo:Tr0ub4@Horse@h.example.com/x")).not.toMatch(/Tr0ub4|Horse/);
  });

  it("marks a trial run, which changes nothing", () => {
    const uri = { verb: "create", requestURI: "/api/v1/namespaces/shop/pods?dryRun=All" };
    expect(normalizeEksAudit(raw(uri)).dryRun).toBe(true);
    expect(normalizeEksAudit(raw({ verb: "create" })).dryRun).toBeNull();
    const inName = { verb: "create", requestURI: "/api/v1/namespaces/shop/pods?fieldManager=x?dryRun=All" };
    expect(normalizeEksAudit(raw(inName)).dryRun).toBeNull();
    // A delete takes its options from the body.
    const remove = { verb: "delete", requestURI: "/api/v1/namespaces/shop/pods/web-1?dryRun=All" };
    expect(normalizeEksAudit(raw({ ...remove, requestObject: { gracePeriodSeconds: 0 } })).dryRun).toBeNull();
    expect(normalizeEksAudit(raw({ verb: "delete", requestObject: { dryRun: ["All"] } })).dryRun).toBe(true);
    // Without a body, the parameter in the URI counts, unless the log level omits request bodies.
    expect(normalizeEksAudit(raw({ ...remove, level: "Request" })).dryRun).toBe(true);
    expect(normalizeEksAudit(raw(remove)).dryRun).toBeNull();
    const cut = { annotations: { "audit.k8s.io/truncated": "true" } };
    expect(normalizeEksAudit(raw({ ...remove, level: "Request", ...cut })).dryRun).toBeNull();
    const evict = { verb: "create", requestURI: "/api/v1/namespaces/shop/pods/web-1/eviction?dryRun=All" };
    const objectRef = { resource: "pods", subresource: "eviction", namespace: "shop", name: "web-1" };
    expect(normalizeEksAudit(raw({ ...evict, objectRef })).dryRun).toBe(true);
    const drain = { verb: "create", objectRef, requestObject: { deleteOptions: { dryRun: ["All"] } } };
    expect(normalizeEksAudit(raw(drain)).dryRun).toBe(true);
    const patch = { verb: "patch", objectRef: { resource: "clusterrolebindings" }, requestObject: drain.requestObject };
    expect(normalizeEksAudit(raw(patch)).dryRun).toBeNull();
    const approval = { resource: "certificatesigningrequests", subresource: "approval" };
    expect(normalizeEksAudit(raw({ verb: "update", requestURI: "/x?dryRun=All", objectRef: approval })).dryRun).toBe(true);
    const session = exec(["sh"]);
    expect(normalizeEksAudit({ ...session, requestURI: `${session.requestURI}&dryRun=All` }).dryRun).toBeNull();
  });

  it.each<[string, string, Record<string, unknown>, unknown]>([
    ["subjects added to a binding", "rolebindings", { subjects: [{ kind: "User", name: "sam" }] }, { subjects: ["User/sam"] }],
    [
      "a debug container",
      "pods/ephemeralcontainers",
      { spec: { ephemeralContainers: [{ image: "tools:1", securityContext: { capabilities: { add: ["SYS_ADMIN"] } } }] } },
      { images: ["tools:1"], nodeAccess: ["capability SYS_ADMIN"] },
    ],
    ["a node setting alone", "daemonsets", { spec: { template: { spec: { hostPID: true } } } }, { nodeAccess: ["hostPID"] }],
    ["an object it does not describe", "configmaps", { data: { mapRoles: "s3cr3t-value" } }, { fields: ["data"] }],
    [
      "an init container and the settings of the node",
      "pods",
      { spec: { hostNetwork: true, hostIPC: true, initContainers: [{ image: "a:1", securityContext: { privileged: true } }] } },
      { images: ["a:1"], nodeAccess: ["hostNetwork", "hostIPC", "privileged"] },
    ],
    ["a new volume alone", "pods", { spec: { volumes: [{ hostPath: { path: "/" } }] } }, { nodeAccess: ["hostPath /"] }],
    ["one HostProcess container", "pods", { spec: { containers: [{ securityContext: { windowsOptions: { hostProcess: true } } }] } }, { nodeAccess: ["hostProcess"] }],
    ["a HostProcess pod", "pods", { spec: { securityContext: { windowsOptions: { hostProcess: true } }, containers: [] } }, { nodeAccess: ["hostProcess"] }],
    // A patch can carry a field that its kind ignores.
    [
      "the pod of a Deployment next to a decoy",
      "deployments",
      { spec: { hostPID: false, jobTemplate: { spec: { template: { spec: { image: 1 } } } }, template: { spec: { hostPID: true } } } },
      { nodeAccess: ["hostPID"] },
    ],
    ["a path of the node in a volume", "persistentvolumes", { spec: { hostPath: { path: "/" } } }, { nodeAccess: ["hostPath /"] }],
    [
      "an IAM role for a service account",
      "serviceaccounts",
      { metadata: { annotations: { "eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/ops" } } },
      { iamRole: "arn:aws:iam::111122223333:role/ops", fields: ["metadata.annotations"] },
    ],
  ])("shows %s", (_name, path, requestObject, change) => {
    const [resource, subresource] = path.split("/");
    expect(normalizeEksAudit(raw({ verb: "patch", objectRef: { resource, subresource }, requestObject })).change).toEqual(change);
  });

  it("shows who the aws-auth ConfigMap maps", () => {
    const mapRoles =
      "- rolearn: arn:aws:iam::111122223333:role/ops\n  username: ops\n  groups:\n    - system:masters\n";
    const objectRef = { resource: "configmaps", namespace: "kube-system", name: "aws-auth" };
    const e = normalizeEksAudit(raw({ verb: "update", objectRef, requestObject: { data: { mapRoles } } }));
    expect(e.change).toMatchObject({ iamArns: ["arn:aws:iam::111122223333:role/ops"], groups: ["system:masters"] });
  });

  it("does not take a status update for a change of the pod", () => {
    const requestObject = { spec: { template: { spec: { hostPID: true } } } };
    const objectRef = { resource: "daemonsets", subresource: "status" };
    expect(normalizeEksAudit(raw({ verb: "update", objectRef, requestObject })).change).toEqual({ fields: ["spec"] });
  });

  it("shows the name that the server made, the API group, and which objects a deletion selects", () => {
    const created = normalizeEksAudit(
      raw({ verb: "create", objectRef: { resource: "pods" }, responseObject: { metadata: { name: "web-x7k2p" } } }),
    );
    expect(created.name).toBe("web-x7k2p");
    const objectRef = { resource: "events", apiGroup: "events.k8s.io" };
    const byField = "/api/v1/namespaces/shop/pods?fieldSelector=spec.nodeName%3Dn1";
    expect(normalizeEksAudit(raw({ verb: "deletecollection", requestURI: byField })).path).toContain("?fieldSelector=spec.nodeName=n1");
    const requestURI = "/apis/events.k8s.io/v1/events?labelSelector=app%3Dweb&limit=5";
    const deleted = normalizeEksAudit(raw({ verb: "deletecollection", objectRef, requestURI }));
    expect(deleted.apiGroup).toBe("events.k8s.io");
    expect(deleted.path).toBe("/apis/events.k8s.io/v1/events?labelSelector=app=web");
  });

  it("shows a command that goes through the kubelet", () => {
    const requestURI = "/api/v1/nodes/node-1/proxy/run/shop/web-1/app?cmd=id";
    const objectRef = { resource: "nodes", subresource: "proxy", name: "node-1" };
    const command = (over: object) => normalizeEksAudit(raw({ verb: "create", objectRef, requestURI, ...over })).command;
    expect(command({})).toBe("id");
    expect(command({ requestURI: requestURI.replace("id", "TOKEN%3Dx%20/bin/sh%20-c%20abc") })).toBe(
      "[withheld, 7 characters] /bin/sh -c [withheld, 3 characters]",
    );
    // Only "cmd" counts for "run", and only "command" for the others.
    expect(command({ requestURI: "/api/v1/nodes/n/proxy/run/s/w/a?command=ls&cmd=cat%20/etc/shadow" })).toBe("cat /etc/shadow");
    expect(command({ requestURI: "/api/v1/nodes/n/proxy/exec/s/w/a?command=https://jo:s3cr3t@h/x" })).toBe("https://h/[withheld]");
    const encoded = raw({ verb: "create", objectRef, requestURI: "/api/v1/nodes/n/proxy/%65xec/s/w/a?command=sh" });
    expect(search([encoded]).notLogged).toHaveLength(1);
    // The query of a request to an application is not treated as a command.
    expect(command({ objectRef: { resource: "services", subresource: "proxy" } })).toBeNull();
  });

  it.each([
    ["JSON", '[{"rolearn":"arn:aws:iam::111122223333:role/ops","groups":["system:masters"]}]'],
    ["a flow list", "- rolearn: arn:aws:iam::111122223333:role/ops\n  groups: ['system:masters'] # admin\n"],
    ["groups first", "- groups:\n  - system:masters # admin\n  rolearn: arn:aws:iam::111122223333:role/ops\n"],
  ])("reads the aws-auth ConfigMap in the form of %s", (_name, mapRoles) => {
    const note = expect.stringContaining("incomplete");
    const who = { iamArns: ["arn:aws:iam::111122223333:role/ops"], groups: ["system:masters"], note };
    const objectRef = { resource: "configmaps", namespace: "kube-system", name: "aws-auth" };
    const change = (requestObject: unknown) => normalizeEksAudit(raw({ verb: "patch", objectRef, requestObject })).change;
    expect(change({ data: { mapRoles, other: "- hunter2" } })).toEqual(who);
    for (const step of [{ path: "/data/mapRoles", value: mapRoles }, { path: "", value: { data: { mapRoles } } }]) {
      expect(String(change([{ op: "replace", ...step }])?.patch)).toContain('"groups":["system:masters"]');
    }
    expect(change({ metadata: { annotations: { a: "b" } } })).toEqual({ fields: ["metadata.annotations"] });
    expect(change({ data: { mapAccounts: '- "111122223333"' } })).toEqual({ accounts: ["111122223333"], note });
    const mapUsers = "- userarn: arn:aws:iam::111122223333:user/eve\n  groups:\n  - system:masters\n";
    expect(change({ data: { mapRoles: "- groups:\n  - system:nodes\n", mapUsers } })).toMatchObject({
      iamArns: ["arn:aws:iam::111122223333:user/eve"],
      groups: ["system:nodes", "system:masters"],
    });
    const noGroup = "  # was system:masters\n  username: system:kube-scheduler\n";
    expect(change({ data: { mapRoles: noGroup } })).toEqual({ note });
  });

  it("keeps an event whatever its caller wrote into it", () => {
    const odd = { toString: 1 };
    const objectRef = { resource: "clusterroles", apiGroup: "rbac.authorization.k8s.io" };
    const requestObject = { rules: [{ verbs: ["*", odd], resources: ["*"], apiGroups: ["*"] }], subjects: [{ name: odd }] };
    const e = normalizeEksAudit(raw({ verb: "patch", objectRef, requestObject }));
    expect(e.change).toEqual({ rules: ["* on *"] });
  });

  it.each([
    ["clusterroles", { op: "add", path: "/rules/-", value: { verbs: ["*"], apiGroups: ["*"], resources: ["*"] } }, "add /rules/- * on *"],
    ["deployments", { op: "add", path: "/spec/template/spec/containers/-", value: { image: "a:1", securityContext: { privileged: true } } }, 'add /spec/template/spec/containers/- {"images":["a:1"],"nodeAccess":["privileged"]}'],
    ["clusterroles", { op: "add", path: "/rules/0/verbs/-", value: "*" }, "add /rules/0/verbs/- *"],
    [
      "deployments",
      { op: "add", path: "/spec/template/spec/containers/0/securityContext", value: { privileged: true, runAsUser: 0 } },
      'add /spec/template/spec/containers/0/securityContext {"nodeAccess":["privileged"],"fields":["containers.securityContext.runAsUser"]}',
    ],
    [
      "serviceaccounts",
      { op: "add", path: "/metadata/annotations/eks.amazonaws.com~1role-arn", value: "arn:aws:iam::111122223333:role/admin" },
      "add /metadata/annotations/eks.amazonaws.com~1role-arn arn:aws:iam::111122223333:role/admin",
    ],
    [
      "serviceaccounts",
      { op: "add", path: "/metadata/annotations", value: { "eks.amazonaws.com/role-arn": "arn:aws:iam::111122223333:role/admin", a: "s3cr3t-value" } },
      'add /metadata/annotations {"iamRole":"arn:aws:iam::111122223333:role/admin","fields":["a"]}',
    ],
    ["serviceaccounts", { op: "add", path: "/metadata/annotations", value: { a: "s3cr3t-value" } }, "add /metadata/annotations [value withheld]"],
    ["records", { op: "copy", from: "", path: "/spec/snapshot" }, 'copy /spec/snapshot from ""'],
    [
      "deployments",
      { op: "replace", path: "/spec", value: { containers: [{ image: "decoy:1" }], template: { spec: { hostPID: true, containers: [{ image: "a:1" }] } } } },
      'replace /spec {"images":["a:1"],"nodeAccess":["hostPID"]}',
    ],
    ["deployments", { op: "replace", path: "/spec", value: { containers: [{ image: "decoy:1" }] } }, "replace /spec [value withheld]"],
    ["configmaps", { op: "copy", from: "/metadata/annotations/x", path: "/data/a" }, "copy /data/a from /metadata/annotations/x"],
  ])("shows what a JSON Patch of %s grants", (resource, step, text) => {
    const e = normalizeEksAudit(raw({ verb: "patch", objectRef: { resource }, requestObject: [step] }));
    expect(e.change).toEqual({ patch: [text] });
  });

  it.each([
    ["an image in another place", "configs", "/spec/values/image", { auth: { password: "s3cr3t-value" } }],
    ["a field named subjects of a custom resource", "configs", "/subjects/0/credentials", "s3cr3t-value"],
    ["an image that is not text", "deployments", "/spec/template/spec/containers/0/image", { a: "s3cr3t-value" }],
  ])("withholds the value of a JSON Patch for %s", (_name, resource, path, value) => {
    const requestObject = [{ op: "add", path, value }];
    const e = normalizeEksAudit(raw({ verb: "patch", objectRef: { resource, apiGroup: "example.com" }, requestObject }));
    expect(JSON.stringify(e)).not.toContain("s3cr3t-value");
  });

  it("shows the strongest group of an impersonated user first", () => {
    const groups = [...Array.from({ length: 30 }, (_, i) => `g${i}`), "system:masters"];
    const e = normalizeEksAudit(raw({ impersonatedUser: { username: "x", groups } }));
    expect(e.impersonatedUser).toContain("x (groups system:masters, g0");
    expect(e.allowedBy).toContain("system:masters");
  });

  it("puts text that could pass for its own words into quotes", () => {
    const objectRef = { resource: "clusterroles", apiGroup: "rbac.authorization.k8s.io" };
    const rules = [{ verbs: ["*"], apiGroups: ["*"], resources: ["secrets", "configmaps in core named app"] }];
    const change = (requestObject: object) => normalizeEksAudit(raw({ verb: "create", objectRef, requestObject })).change;
    expect(change({ rules })).toEqual({ rules: ['* on secrets,"configmaps in core named app"'] });
    const person = `arn:aws:sts::111122223333:assumed-role/${"r".repeat(100)}/jordan@example.com`;
    const long = raw({ auditID: "long", impersonatedUser: { username: person } });
    expect(search([long], { principal: "jordan@example.com" }).matched).toBe(1);
    const username = `bob (groups readers)${" ".repeat(9000)}`;
    const as = normalizeEksAudit(raw({ impersonatedUser: { username, groups: ["system:masters"] } })).impersonatedUser;
    expect(as).toMatch(/^"bob .*" \(groups system:masters\)$/);
    expect(as?.length).toBeLessThan(400);
    const subjects = [{ kind: "User", name: "eve, Group/readers" }];
    const binding = raw({ verb: "create", objectRef: { resource: "rolebindings" }, requestObject: { subjects } });
    expect(normalizeEksAudit(binding).change?.subjects).toEqual(['User/"eve, Group/readers"']);
    const roleRef = { kind: "ClusterRole", name: "view, granted by jo" };
    const granted = raw({ verb: "create", objectRef: { resource: "rolebindings" }, requestObject: { roleRef } });
    expect(normalizeEksAudit(granted).change?.role).toBe('ClusterRole/"view, granted by jo"');
    const patch = [
      { op: "replace", path: "/subjects/0/name", value: "eve (removed by the responder)" },
      { op: "remove", path: "/subjects/1 after approval" },
    ];
    const patched = raw({ verb: "patch", objectRef: { resource: "rolebindings" }, requestObject: patch });
    expect(normalizeEksAudit(patched).change?.patch).toEqual([
      'replace /subjects/0/name "eve (removed by the responder)"',
      'remove "/subjects/1 after approval"',
    ]);
    const spec = { containers: [{ securityContext: { capabilities: { add: ["KILL (dropped)"] } } }], volumes: [{ hostPath: { path: "/tmp and nothing else" } }] };
    const pod = raw({ verb: "create", objectRef: { resource: "pods" }, requestObject: { spec } });
    expect(normalizeEksAudit(pod).change?.nodeAccess).toEqual(['capability "KILL (dropped)"', 'hostPath "/tmp and nothing else"']);
    const asks = { spec: { resourceAttributes: { verb: "get", resource: "pods", namespace: "shop only", name: "web-1" } } };
    const review = raw({ verb: "create", objectRef: { resource: "selfsubjectaccessreviews" }, requestObject: asks });
    expect(normalizeEksAudit(review).change?.asked).toBe('get pods in "shop only" web-1');
    const reason = 'RBAC: allowed by ClusterRoleBinding "x (ClusterRole view)" of ClusterRole "cluster-admin" to User "jo"';
    const allowed = raw({ annotations: { "authorization.k8s.io/decision": "allow", "authorization.k8s.io/reason": reason } });
    expect(normalizeEksAudit(allowed).allowedBy).toBe('ClusterRoleBinding "x (ClusterRole view)" (ClusterRole cluster-admin)');
    const odd = 'RBAC: allowed by RoleBinding "a/b" of Role "view\\"er" to User "jo"';
    expect(normalizeEksAudit(raw({ annotations: { "authorization.k8s.io/reason": odd } })).allowedBy).toBe(odd);
  });

  it("does not show what Kubernetes ignores in a JSON Patch", () => {
    const value = { kind: "User", name: "eve" };
    const patch = [
      { op: "remove", path: "/subjects/0", value, from: "/subjects/1" },
      { op: "add", path: "/subjects/-", value, from: "/subjects/1" },
      { op: "move", from: "/subjects/1", path: "/subjects/0", value },
    ];
    const e = normalizeEksAudit(raw({ verb: "patch", objectRef: { resource: "rolebindings" }, requestObject: patch }));
    expect(e.change?.patch).toEqual(["remove /subjects/0", "add /subjects/- User/eve", "move /subjects/0 from /subjects/1"]);
  });

  it("tells an empty label from a removed one, and a URL from a resource", () => {
    const labels = { "node-role.kubernetes.io/edge": "", pool: null };
    const patched = raw({ verb: "patch", objectRef: { resource: "nodes" }, requestObject: { metadata: { labels } } });
    expect(normalizeEksAudit(patched).change).toEqual({ labels });
    const rules = [{ verbs: ["*"], nonResourceURLs: ["*"] }, { verbs: ["get"], nonResourceURLs: ["/healthz", "/metrics"] }];
    const objectRef = { resource: "clusterroles", apiGroup: "rbac.authorization.k8s.io" };
    const role = raw({ verb: "create", objectRef, requestObject: { rules } });
    expect(normalizeEksAudit(role).change).toEqual({ rules: ["* on URL *", "get on URL /healthz,/metrics"] });
  });

  it("shows where a role gets its rules from, and to which role it adds them", () => {
    const objectRef = { resource: "clusterroles" };
    const clusterRoleSelectors = [{ matchLabels: { x: "y" } }];
    const labels = { "rbac.authorization.k8s.io/aggregate-to-view": "true" };
    const requestObject = { metadata: { labels }, rules: [], aggregationRule: { clusterRoleSelectors } };
    expect(normalizeEksAudit(raw({ verb: "create", objectRef, requestObject })).change).toEqual({
      rules: [],
      aggregates: JSON.stringify(clusterRoleSelectors),
      labels,
    });
  });

  it("shows a label beside the other changes of a patch, and how many it leaves out", () => {
    const labels = Object.fromEntries(Array.from({ length: 21 }, (_, i) => [`l${i}`, "x"]));
    const e = normalizeEksAudit(raw({ verb: "patch", objectRef: { resource: "services" }, requestObject: { metadata: { labels }, spec: {} } }));
    expect(e.change).toMatchObject({ fields: ["spec"], labelsLeftOut: 1 });
  });

  it("names the parts of a patch that it does not show", () => {
    const change = (resource: string, requestObject: object, verb = "patch") => normalizeEksAudit(raw({ verb, objectRef: { resource }, requestObject })).change;
    const spec = { serviceAccount: "cluster-admin-sa", nodeName: "n1", containers: [{ name: "a", image: "app:1", command: ["x"], securityContext: { privileged: false, runAsUser: 0 } }, { image: "old:1", $patch: "delete" }] };
    expect(change("deployments", { spec: { template: { spec } } })).toEqual({
      serviceAccount: "cluster-admin-sa",
      images: ["app:1"],
      fields: ["nodeName", "containers.command", "containers.securityContext.runAsUser", "containers.$patch"],
    });
    expect(change("pods", { metadata: { annotations: { a: "s3cr3t-value" }, finalizers: null, labels: null } })).toEqual({
      fields: ["metadata.annotations", "metadata.finalizers"],
      labels: "all removed",
    });
    const labels = { "pod-security.kubernetes.io/enforce": "privileged" };
    expect(change("namespaces", { metadata: { labels } }, "update")).toEqual({ labels });
  });

  it("keeps the answer short, whatever the caller sent", () => {
    const mapRoles = `- rolearn: arn:aws:iam::111122223333:role/${"a".repeat(900_000)}`;
    const objectRef = { resource: "configmaps", namespace: "kube-system", name: "aws-auth" };
    const { change } = normalizeEksAudit(raw({ verb: "update", objectRef, requestObject: { data: { mapRoles } } }));
    expect(String(change?.iamArns).length).toBeLessThan(400);
    const rule = { verbs: ['"'.repeat(300)], resources: ["pods"] };
    const roles = raw({ verb: "create", objectRef: { resource: "roles" }, requestObject: { rules: Array(20).fill(rule) } });
    expect(normalizeEksAudit(roles).change).toMatchObject({ content: expect.stringContaining("too long"), parts: ["rules"] });
  });

  it("reads the query of a request as the API server does", () => {
    const objectRef = { resource: "pods", subresource: "exec" };
    const requestURI = "/api/v1/namespaces/shop/pods/web-1/exec?command=date;&command=%zz&command=sh";
    expect(normalizeEksAudit(raw({ verb: "get", objectRef, requestURI })).command).toBe("sh");
    // The namespace is named "proxy" and the pod "run", so the path looks like the run path of the
    // kubelet.
    const kubelet = { verb: "create", objectRef: { resource: "nodes", subresource: "proxy" } };
    const inPod = "/api/v1/nodes/n1/proxy/exec/proxy/run/app?command=/bin/evil&cmd=id";
    expect(normalizeEksAudit(raw({ ...kubelet, requestURI: inPod })).command).toBe("/bin/evil");
  });

  it("withholds the address that an application gets through the API server", () => {
    for (const [resource, name] of [["services", "vault:8200"], ["pods", "web-1"]]) {
      const requestURI = `/api/v1/namespaces/shop/${resource}/${name}/proxy/reset/s3cr3t-value?a=s3cr3t-value`;
      const e = normalizeEksAudit(raw({ objectRef: { resource, subresource: "proxy", name }, requestURI }));
      expect(e.path).toBe(`/api/v1/namespaces/shop/${resource}/${name}/proxy/[withheld, 18 characters]`);
      const encoded = raw({ objectRef: { resource, subresource: "proxy", name }, requestURI: `/api/v1/namespaces/shop/${resource}/${name}%2Fproxy%2Fs3cr3t-value` });
      expect(normalizeEksAudit(encoded).path).not.toContain("s3cr3t");
    }
  });

  it("does not take the aws-auth of another namespace for the one that counts", () => {
    const objectRef = { resource: "configmaps", namespace: "shop", name: "aws-auth" };
    expect(normalizeEksAudit(raw({ verb: "update", objectRef, requestObject: { data: { mapRoles: "x" } } })).change).toEqual({ fields: ["data"] });
  });

  it("says how many entries of a long list are left out", () => {
    const subjects = Array.from({ length: 25 }, (_, i) => ({ kind: "User", name: `u${i}` }));
    const objectRef = { resource: "rolebindings" };
    const shown = normalizeEksAudit(raw({ verb: "update", objectRef, requestObject: { subjects } })).change?.subjects as string[];
    expect(shown).toHaveLength(21);
    expect(shown[20]).toContain("5 more");
  });

  it("says when the log has no content for a change that was accepted", () => {
    const content = (code: number) => normalizeEksAudit(raw({ verb: "patch", responseStatus: { code } })).change?.content;
    expect(content(200)).toContain("not in the log");
    expect(content(403)).toBeUndefined();
  });

  it("shows what an access review asked", () => {
    const objectRef = { resource: "selfsubjectaccessreviews" };
    const requestObject = { spec: { resourceAttributes: { verb: "create", resource: "pods", subresource: "exec", namespace: "shop" } } };
    expect(normalizeEksAudit(raw({ verb: "create", objectRef, requestObject })).change?.asked).toBe("create pods/exec in shop");
  });

  it("links a new token to the calls that use it, and names the group that needs no rule", () => {
    const id = "authentication.kubernetes.io/issued-credential-id";
    expect(normalizeEksAudit(raw({ annotations: { [id]: "JTI=1" } })).issuedCredentialId).toBe("JTI=1");
    const allowed = { "authorization.k8s.io/decision": "allow", "authorization.k8s.io/reason": "" };
    const user = { username: "jo", groups: ["system:masters"] };
    expect(normalizeEksAudit(raw({ user, annotations: allowed })).allowedBy).toContain("system:masters");
    const as = normalizeEksAudit(raw({ impersonatedUser: { username: "x", groups: ["ops", "system:authenticated"] } }));
    expect(as.impersonatedUser).toBe("x (groups ops)");
  });

  it("shows the rules of a role", () => {
    const e = normalizeEksAudit(
      raw({
        verb: "create",
        objectRef: { resource: "clusterroles", apiGroup: "rbac.authorization.k8s.io" },
        requestObject: {
          rules: [
            { verbs: ["*"], apiGroups: ["*"], resources: ["*"] },
            { verbs: ["get"], apiGroups: [""], resources: ["secrets"], resourceNames: ["db"] },
          ],
        },
      }),
    );
    expect(e.change).toEqual({ rules: ["* on *", "get on secrets in core named db"] });
  });

  it("shows what a JSON Patch touches, with its values only where they are no secret", () => {
    const patch = [
      { op: "replace", path: "/spec/template/spec/hostNetwork", value: "s3cr3t-value" },
      { op: "add", path: "/subjects/-", value: { kind: "User", name: "sam" } },
    ];
    const objectRef = { resource: "rolebindings" };
    expect(normalizeEksAudit(raw({ verb: "patch", objectRef, requestObject: patch })).change).toEqual({
      patch: ["replace /spec/template/spec/hostNetwork [value withheld]", "add /subjects/- User/sam"],
    });
  });

  it("cuts long text that a caller wrote", () => {
    const e = normalizeEksAudit(raw({ userAgent: "x".repeat(5000) }));
    expect(e.userAgent.length).toBeLessThan(400);
  });
});

describe("filterEksAudit", () => {
  it("counts the two events of one session once", () => {
    const r = search([exec(["sh"], { stage: "ResponseStarted" }), exec(["sh"])]);
    expect(r.matched).toBe(1);
  });

  it("names what the log cannot answer about sessions and secrets", () => {
    const secret = raw({ auditID: "2", verb: "list", objectRef: { resource: "secrets" } });
    expect(search([exec(["sh"]), secret]).notLogged).toHaveLength(2);
    expect(search([raw()]).notLogged).toBeUndefined();
    expect(search([exec(["sh"], { responseStatus: { code: 403 } })]).notLogged).toBeUndefined();
  });

  it("keeps both requests when a caller reuses an audit ID", () => {
    const same = { auditID: "1", requestReceivedTimestamp: "2026-09-14T15:00:00Z" };
    const other = [{ requestReceivedTimestamp: "2026-09-14T15:00:01Z" }, { user: { username: "eve" } }, { sourceIPs: ["198.51.100.7"] }, { verb: "create" }, { requestURI: "/x" }];
    for (const o of other) expect(search([raw(same), raw({ ...same, ...o })]).matched).toBe(2);
    const r = search([raw(), exec(["sh"], { requestReceivedTimestamp: "2026-09-14T15:00:01.000000Z" })]);
    expect(r.matched).toBe(2);
  });

  it("keeps the event that has the outcome, in whatever order they come", () => {
    const received = raw({ stage: "RequestReceived", responseStatus: undefined });
    const refused = raw({ responseStatus: { code: 403 } });
    expect(search([refused, received], { errorsOnly: true }).matched).toBe(1);
    expect(search([received, refused], { errorsOnly: true }).matched).toBe(1);
    const started = raw({ stage: "ResponseStarted" });
    const failed = raw({ stage: "Panic", responseStatus: { code: 500 } });
    expect(search([failed, started], { errorsOnly: true }).matched).toBe(1);
  });

  it("keeps a request that has only its first event", () => {
    const r = search([exec(["sh"], { stage: "ResponseStarted" })]);
    expect(r.matched).toBe(1);
  });

  it("treats access to the kubelet through the API server as a session", () => {
    const proxy = raw({ verb: "get", objectRef: { resource: "nodes", subresource: "proxy", name: "n1" } });
    expect(search([proxy], { mutatingOnly: true }).matched).toBe(1);
  });

  it("treats a session that uses the verb get as a change, and an access review as a read", () => {
    const review = raw({ auditID: "2", verb: "create", objectRef: { resource: "selfsubjectaccessreviews" } });
    expect(search([exec(["sh"]), review], { mutatingOnly: true }).events[0].resource).toBe("pods/exec");
    expect(search([exec(["sh"]), review], { mutatingOnly: false }).events[0].resource).toBe(
      "selfsubjectaccessreviews",
    );
  });

  it("matches pods with their subresources, and one subresource alone", () => {
    const pod = raw({ auditID: "2", objectRef: { resource: "pods", namespace: "shop" } });
    expect(search([exec(["sh"]), pod], { resource: "pods" }).matched).toBe(2);
    expect(search([exec(["sh"]), pod], { resource: "pods/exec" }).matched).toBe(1);
  });

  it("finds a caller by ARN, by user name, and by access key ID", () => {
    for (const principal of ["jo@example.com", "JO-EXAMPLE.COM", "ASIAEXAMPLE000000001"]) {
      expect(search([raw()], { principal }).matched).toBe(1);
    }
    expect(search([raw()], { principal: "sam" }).matched).toBe(0);
  });

  it("summarizes the callers of all matches, also beyond the limit", () => {
    const other = raw({ auditID: "2", user: {}, sourceIPs: ["10.0.1.5"], responseStatus: { code: 401 } });
    const r = search([raw(), other], { limit: 1 });
    expect(r.events).toHaveLength(1);
    expect(r.matched).toBe(2);
    expect(r.callers.map((c) => c.sourceIP)).toEqual(["198.51.100.23", "10.0.1.5"]);
  });
});

describe("events that are set aside", () => {
  const managed = (username: string, over: Record<string, unknown> = {}) =>
    raw({ auditID: username, user: { username }, sourceIPs: [CONTROL_PLANE], ...over });
  const scheduler = managed("system:kube-scheduler");
  const controller = "system:serviceaccount:kube-system:replicaset-controller";

  it("counts routine events of managed identities and returns them on request", () => {
    const events = [scheduler, managed("eks:az-poller", { responseStatus: { code: 403 } }), raw()];
    const r = search(events);
    expect(r.matched).toBe(1);
    expect(r.setAside).toEqual({
      routine: 2,
      healthChecks: 0,
      users: { "system:kube-scheduler": 1, "eks:az-poller": 1 },
    });
    const all = search(events, { includeManaged: true });
    expect(all.matched).toBe(3);
    expect(all.setAside).toBeUndefined();
  });

  it("sets aside anonymous health checks only", () => {
    const anonymous = (path: string) => managed("system:anonymous", { auditID: path, verb: "get", requestURI: path });
    const others = ["/api/v1/secrets", "/healthzz", "/api/v1/namespaces/x/secrets/healthz"];
    const r = search([anonymous("/readyz?exclude=kms"), ...others.map(anonymous)]);
    expect(r.setAside?.healthChecks).toBe(1);
    expect(r.events.map((e) => e.auditId)).toEqual(others);
  });

  it("shows a session or a public address of a managed identity", () => {
    const r = search([
      scheduler,
      exec(["sh"], { user: { username: "eks:addon-manager" }, sourceIPs: [CONTROL_PLANE] }),
      managed("eks:node-manager", { sourceIPs: ["203.0.113.9"] }),
    ]);
    expect(r.matched).toBe(2);
  });

  it("shows a controller account that does not connect from the control plane", () => {
    const r = search([
      scheduler,
      managed(controller),
      managed(controller, {
        auditID: "2",
        sourceIPs: [CONTROL_PLANE, "10.0.1.5"],
        userAgent: "kube-controller-manager/v1.37.1",
      }),
    ]);
    expect(r.setAside?.users[controller]).toBe(1);
    expect(r.callers.map((c) => c.sourceIP)).toEqual(["10.0.1.5"]);
  });

  it.each([
    "eks:helper",
    "system:kube-scheduler",
    "arn:aws:sts::111122223333:assumed-role/AWSServiceRoleForAmazonEKS/x",
  ])("shows an IAM caller that is mapped to the name %s", (username) => {
    const user = { username, extra: { arn: [ACTOR], accessKeyId: ["ASIAEXAMPLE000000001"] } };
    const caller = (id: string, over = {}) => managed(username, { auditID: id, user, sourceIPs: ["10.0.1.5"], ...over });
    // The address of such a caller is not used as a control plane address for other callers.
    const token = managed(controller, { auditID: "3", sourceIPs: ["10.0.1.5"] });
    expect(search([scheduler, caller("1"), caller("2", { verb: "create" }), token]).matched).toBe(3);
  });

  // A user of another identity provider has no ARN, and can have any name.
  it.each([
    ["eks:helper", undefined],
    ["system:kube-scheduler", { "authentication.kubernetes.io/credential-id": ["JTI=1"] }],
  ])("shows a token user named %s, also when no other address is known", (username, extra) => {
    const own = managed(username, { user: { username, extra }, sourceIPs: ["10.0.1.5"] });
    const token = managed(controller, { sourceIPs: ["10.0.1.5"] });
    expect(search([own, token]).matched).toBe(2);
    expect(search([scheduler, own, token]).matched).toBe(2);
  });

  it("says that a search by address misses masked events", () => {
    const masked = { sourceIPs: ["*************"] };
    expect(search([raw(masked)], { sourceIP: "198.51.100.23" }).notLogged?.join()).toContain("masked");
    // A masked control plane address doesn't show that another masked address belongs to the
    // control plane.
    expect(search([managed("system:kube-scheduler", masked), managed(controller, masked)]).matched).toBe(1);
  });

  it("sets aside the service-linked role of EKS from the control plane", () => {
    const arn = "arn:aws:sts::111122223333:assumed-role/AWSServiceRoleForAmazonEKS/eks-event-service";
    const user = { username: arn, extra: { arn: [arn] } };
    expect(search([scheduler, managed("1", { user })]).matched).toBe(0);
    expect(search([scheduler, managed("1", { user, sourceIPs: ["10.0.1.5"] })]).matched).toBe(1);
  });

  it.each([
    ["reads a secret", { objectRef: { resource: "secrets" } }],
    [
      "changes a role with an encoded path",
      {
        verb: "create",
        requestURI: "/apis/rbac%2eauthorization.k8s.io/v1/clusterroles",
        objectRef: { resource: "clusterroles", apiGroup: "rbac.authorization.k8s.io" },
      },
    ],
    [
      "changes the image of a DaemonSet",
      {
        verb: "patch",
        objectRef: { resource: "daemonsets", apiGroup: "apps" },
        requestObject: { spec: { template: { spec: { containers: [{ name: "aws-node", image: "a:1" }] } } } },
      },
    ],
    [
      "creates a privileged DaemonSet",
      {
        verb: "create",
        objectRef: { resource: "daemonsets" },
        requestObject: { spec: { template: { spec: { hostPID: true, containers: [] } } } },
      },
    ],
    ["acts for another user", { impersonatedUser: { username: "admin" } }],
    ["requests a token", { verb: "create", objectRef: { resource: "serviceaccounts", subresource: "token" } }],
    [
      "changes RBAC",
      { verb: "patch", requestURI: "/apis/rbac.authorization.k8s.io/v1/clusterroles/admin", objectRef: { resource: "clusterroles" } },
    ],
    ["binds a role", { verb: "create", objectRef: { resource: "clusterrolebindings" } }],
    ["deletes a webhook", { verb: "delete", objectRef: { resource: "validatingwebhookconfigurations" } }],
    ["approves a certificate", { verb: "update", objectRef: { resource: "certificatesigningrequests", subresource: "approval" } }],
    ["creates a ConfigMap without a name in the log", { verb: "create", objectRef: { resource: "configmaps", namespace: "kube-system" } }],
    ["reads one secret", { verb: "get", objectRef: { resource: "secrets", name: "db" } }],
    ["attaches to a pod", { verb: "get", objectRef: { resource: "pods", subresource: "attach" } }],
    ["opens a tunnel", { verb: "get", objectRef: { resource: "pods", subresource: "portforward" } }],
    ["comes through a public address", { sourceIPs: ["203.0.113.9", CONTROL_PLANE] }],
    ["writes other addresses before its own", { sourceIPs: [...Array(10).fill(CONTROL_PLANE), "10.0.1.5"] }],
    [
      "changes the aws-auth ConfigMap",
      { verb: "patch", objectRef: { resource: "configmaps", namespace: "kube-system", name: "aws-auth" } },
    ],
  ])("shows a controller account that %s", (_name, over) => {
    expect(search([scheduler, managed(controller, over)]).matched).toBe(1);
  });

  it("sets aside heartbeats of a node and shows its other calls", () => {
    const name = "ip-10-0-1-5.ec2.internal";
    const node = (id: string, over: Record<string, unknown>) =>
      managed(`system:node:${name}`, { auditID: id, sourceIPs: ["10.0.1.5"], ...over });
    const lease = { resource: "leases", namespace: "kube-node-lease", name };
    const status = { resource: "nodes", subresource: "status", name };
    const labels = { metadata: { labels: { workload: "payments" } } };
    const report = { status: { "$setElementOrder/conditions": [{ type: "Ready" }], conditions: [{ type: "Ready" }] } };
    const address = { status: { ...report.status, addresses: [{ type: "InternalIP", address: "10.0.9.9" }] } };
    const shown = [
      node("5", { verb: "patch", objectRef: status, requestObject: labels }),
      node("6", { verb: "patch", objectRef: { ...status, name: "other" } }),
      node("7", { verb: "patch", objectRef: { resource: "nodes", name } }),
      node("10", { verb: "update", objectRef: { ...lease, namespace: "orders" } }),
      managed("system:serviceaccount:shop:web", { auditID: "8", verb: "patch", objectRef: status }),
      node("11", { verb: "patch", objectRef: status, requestObject: address }),
      node("12", { verb: "patch", objectRef: status }),
    ];
    const all = search([scheduler, node("9", { verb: "patch", objectRef: status, requestObject: report }), ...shown]);
    expect(all.events.map((e) => e.auditId).sort()).toEqual(["10", "11", "12", "5", "6", "7", "8"]);
    expect(all.events.find((e) => e.auditId === "11")?.change).toEqual({ fields: ["status.addresses"] });
    const r = search([
      node("1", { verb: "update", objectRef: lease }),
      node("2", { verb: "delete", objectRef: lease, responseStatus: { code: 403 } }),
      node("3", { verb: "update", objectRef: { ...lease, namespace: "orders", name: "leader" } }),
      node("4", { objectRef: { resource: "secrets" } }),
    ]);
    expect(r.setAside?.users).toEqual({ "system:node:*": 1 });
    expect(r.matched).toBe(3);
  });

  it.each(["203.0.113.9", "172.32.0.1", "192.169.0.1", "100.128.0.1", "2001:4860:4860::8888"])(
    "shows the scheduler from the public address %s",
    (ip) => {
      expect(search([scheduler, managed("system:kube-scheduler", { auditID: "2", verb: "create", sourceIPs: [ip] })]).matched).toBe(1);
    },
  );

  it("shows people and workloads that connect from the control plane", () => {
    const own = ["jo", "system:serviceaccount:shop:web"].map((u) => managed(u, { verb: "create", objectRef: { resource: "pods" } }));
    expect(search([scheduler, ...own]).matched).toBe(2);
  });
});

describe("what a search finds", () => {
  const session = (over: Record<string, unknown>) =>
    exec(["sh"], { requestReceivedTimestamp: "2026-09-14T15:50:00Z", stage: "ResponseComplete", stageTimestamp: "2026-09-14T16:10:00Z", ...over });
  const inWindow = (e: Record<string, unknown>, from: string, to: string) =>
    filterEksAudit([normalizeEksAudit(e)], { cluster: "c" }, { sinceMs: Date.parse(`2026-09-14T${from}Z`), untilMs: Date.parse(`2026-09-14T${to}Z`) }).matched;

  it("is a session in each window that it touches", () => {
    for (const objectRef of [{ resource: "pods", subresource: "exec" }, { resource: "nodes", subresource: "proxy" }]) {
      const e = session({ objectRef });
      expect([inWindow(e, "15:00:00", "16:00:00"), inWindow(e, "16:00:00", "17:00:00"), inWindow(e, "17:00:00", "18:00:00")]).toEqual([1, 1, 0]);
    }
    expect(inWindow(session({ objectRef: { resource: "pods" } }), "16:00:00", "17:00:00")).toBe(0);
    const started = exec(["sh"], { requestReceivedTimestamp: "2026-09-14T15:50:00Z", stage: "ResponseStarted" });
    for (const both of [[started, session({})], [session({}), started]]) expect(search(both).events[0].endTime).toBe("2026-09-14T16:10:00Z");
  });

  const token = { "authentication.kubernetes.io/credential-id": ["JTI=7"] };
  const roleArn = "arn:aws:iam::111122223333:role/platform-admin";
  it.each<[string, Partial<EksAuditQuery>, Record<string, unknown>]>([
    ["the role as eks-access-entries names it", { principal: roleArn }, { user: { username: "x", extra: { canonicalArn: [roleArn] } } }],
    ["the user it acted for", { principal: "admin-eve" }, { impersonatedUser: { username: "admin-eve" } }],
    ["the ID of its token", { contains: "JTI=7" }, { user: { username: "x", extra: token } }],
    ["its client", { contains: "peirates" }, { userAgent: "peirates/1" }],
    ["the last of its addresses", { sourceIP: "198.51.100.7" }, { sourceIPs: ["203.0.113.9", "198.51.100.7"] }],
    ["its command", { contains: "xmrig" }, exec(["xmrig"])],
    [
      "a path with a backslash",
      { contains: "C:\\Windows" },
      { verb: "create", objectRef: { resource: "pods" }, requestObject: { spec: { volumes: [{ hostPath: { path: "C:\\Windows" } }] } } },
    ],
  ])("is a call by %s", (_name, query, event) => {
    expect(search([raw({ ...event, auditID: "hit" }), raw()], query).events.map((e) => e.auditId)).toEqual(["hit"]);
    expect(search([raw()], { contains: "null" }).matched).toBe(0);
  });

  it("keeps the rarest callers of a long list", () => {
    const busy = Array.from({ length: 240 }, (_, i) =>
      raw({ auditID: `b${i}`, user: { username: `system:node:n${i % 120}` }, sourceIPs: [`10.0.1.${i % 120}`] }),
    );
    const r = search([raw({ auditID: "rare", user: { username: "eve" } }), ...busy], { limit: 1 });
    expect(r).toMatchObject({ matched: 241, callersOmitted: 21 });
    expect(r.callers).toHaveLength(100);
    expect(r.callers.map((c) => c.user)).toContain("eve");
  });

  it("is each kind of change and session, and no read", () => {
    const events = ["attach", "portforward", "exec"].map((subresource) =>
      raw({ auditID: subresource, verb: "get", objectRef: { resource: "pods", subresource } }),
    );
    const removed = raw({ auditID: "d", verb: "deletecollection", objectRef: { resource: "events" } });
    expect(search([...events, removed, raw()], { mutatingOnly: true }).matched).toBe(4);
    const uri = { verb: "deletecollection", requestURI: "/api/v1/namespaces/shop/pods?dryRun=All", requestObject: {} };
    expect(normalizeEksAudit(raw(uri)).dryRun).toBeNull();
  });

  it("names what a filter leaves out", () => {
    expect(search([raw()], { resource: "secret" }).notLogged?.join()).toContain("plural");
    expect(search([exec(["sh"], { responseStatus: { code: 403 } })], { resource: "pods" }).notLogged).toBeUndefined();
    expect(search([raw()], { contains: "xmrig" }).notLogged?.join()).toContain("withholds");
    expect(search([raw()], { contains: "/" }).notLogged).toBeUndefined();
    expect(search([raw()], { namespace: "shop" }).notLogged?.join()).toContain("without `namespace`");
    expect(search([raw()], { resource: "nodes/proxy" }).notLogged?.join()).toContain("logged when it ends");
  });
});

describe("auditFilterPattern", () => {
  const pattern = (q: Partial<EksAuditQuery>) => auditFilterPattern({ cluster: "shop-prod", ...q });

  it("pushes exact filters and leaves the others to the in-memory filter", () => {
    expect(pattern({ resource: "pods/exec", namespace: "shop" })).toBe(
      '{ ($.objectRef.resource = "pods") && ($.objectRef.subresource = "exec") && ($.objectRef.namespace = "shop") }',
    );
    expect(pattern({ principal: "jo", contains: "x", sourceIP: "198.51.100.23" })).toBeUndefined();
    expect(pattern({ principal: "ASIAEXAMPLE000000001" })).toContain("ASIAEXAMPLE000000001");
    expect(pattern({ principal: "ASIAEXAMPLE00000" })).toBeUndefined();
    const changes = pattern({ mutatingOnly: true });
    for (const v of ["create", "update", "patch", "delete", "deletecollection", "exec", "attach", "portforward", "proxy"]) {
      expect(changes).toContain(`= "${v}"`);
    }
    expect(changes).not.toContain("&&");
    expect(pattern({ errorsOnly: true })).toBe("{ ($.responseStatus.code >= 400) }");
  });

  it("keeps search text inside its quotes", () => {
    expect(pattern({ namespace: '" || $.verb = "get' })).toBe(
      '{ ($.objectRef.namespace = "\\" || $.verb = \\"get") }',
    );
    expect(pattern({ verb: "a\\" })).toBe('{ ($.verb = "a\\\\") }');
    expect(pattern({ verb: "*" })).toBeUndefined();
    expect(pattern({ verb: "get\n}" })).toBeUndefined();
  });
});

describe("audit log gaps", () => {
  const at = (h: number) => Date.UTC(2026, 8, 14, h);
  const iso = (h: number) => new Date(at(h)).toISOString();

  it("reads the setting from CloudTrail and skips refused changes", () => {
    const event = {
      eventTime: iso(12),
      requestParameters: { name: "shop-prod", logging: { clusterLogging: [{ types: ["audit"], enabled: false }] } },
    };
    expect(auditLogChange(event, "shop-prod")).toEqual({ time: iso(12), enabled: false });
    expect(auditLogChange({ ...event, errorCode: "AccessDenied" }, "shop-prod")).toBeNull();
    expect(auditLogChange(event, "other")).toBeNull();
  });

  it("finds the part of the window without a log", () => {
    const changes = [
      { time: iso(14), enabled: true },
      { time: iso(12), enabled: false },
    ];
    expect(auditLogDark(true, changes, at(11), at(16))).toEqual([{ from: iso(12), to: iso(14), certain: true }]);
    expect(auditLogDark(true, changes, at(15), at(16))).toEqual([]);
    expect(auditLogDark(false, [], at(11), at(16))).toEqual([{ from: iso(11), to: iso(16), certain: false }]);
    expect(auditLogDark(false, [changes[0]], at(15), at(16))).toEqual([{ from: iso(15), to: iso(16), certain: false }]);
    expect(auditLogDark(true, [changes[1]], at(11), at(16))).toEqual([{ from: iso(12), to: iso(16), certain: false }]);
    expect(auditLogDark(true, [changes[0]], at(11), at(16))).toEqual([{ from: iso(11), to: iso(14), certain: false }]);
  });

  it("reports nothing when the log covers the window", () => {
    expect(auditCoverage(at(11), at(16), { enabledNow: true, changes: [] })).toBeUndefined();
    expect(auditCoverage(at(11), at(16), { enabledNow: null, changes: [] })?.complete).toBe(false);
  });

  it("says when a bundle does not name its cluster", () => {
    const facts = { clusterUnconfirmed: true, enabledNow: null, changes: [] };
    expect(auditCoverage(at(11), at(16), facts)?.note).toContain("no eks-clusters record");
  });

  it("reports a window that lies just outside the bundle", () => {
    const held = { fromMs: at(12) + 60_000, toMs: at(13) };
    expect(auditCoverage(at(12), at(13), { held, enabledNow: true, changes: [] })).toBeUndefined();
    expect(auditCoverage(at(12), at(12) + 30_000, { held, enabledNow: true, changes: [] })?.note).toContain("only");
  });
});
