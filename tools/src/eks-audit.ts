/**
 * Amazon EKS audit-log handling shared by both evidence backends.
 *
 * Turns raw Kubernetes audit events into EksAuditEvent records with a fixed set of
 * fields. Request bodies can hold environment variable values and tokens, so the raw
 * event is never returned: only the fields named here reach the agent.
 */

import { isIP } from "node:net";
import { isPublicAddress } from "./ip.js";
import type {
  EksAuditCaller,
  EksAuditEvent,
  EksAuditQuery,
  EksAuditResult,
  EksAuditSetAside,
  EvidenceCoverage,
} from "./types.js";
import { inWindow, type TimeWindow } from "./time-window.js";

/** The backend can't read the audit log. The message says why and what a person can do. */
export class AuditLogUnreadable extends Error {}

type Json = Record<string, unknown>;

const WRITE_VERBS = new Set(["create", "update", "patch", "delete", "deletecollection"]);
/** Subresources that open a session into a pod. Newer clients use the verb "get" for them. */
const SESSION_SUBRESOURCES = new Set(["exec", "attach", "portforward"]);
/** Creating one of these only checks permissions or identity. It changes nothing. */
const REVIEW_RESOURCES = new Set([
  "subjectaccessreviews",
  "selfsubjectaccessreviews",
  "selfsubjectrulesreviews",
  "localsubjectaccessreviews",
  "selfsubjectreviews",
  "tokenreviews",
]);
const HEALTH_PATHS = /^\/(healthz|livez|readyz)(\/|$)/;

/** Custom resources can have the same names in another API group. */
const isRbac = (resource: unknown, apiGroup: unknown) =>
  /^(cluster)?role(binding)?s$/.test(String(resource)) && (!apiGroup || apiGroup === "rbac.authorization.k8s.io");

const MAX_TEXT = 300;
const MAX_COMMAND = 1000;
const MAX_CHANGE = 10_000;
const MAX_CALLERS = 100;

const obj = (v: unknown): Json => (v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : {});
const list = (v: unknown): Json[] => (Array.isArray(v) ? v.map(obj) : []);
const str = (v: unknown, max = MAX_TEXT): string | null =>
  typeof v === "string" && v !== "" ? (v.length > max ? `${v.slice(0, max)}...` : v) : null;

/** Fields of a pod spec. A patch can hold only one of them. */
const POD_FIELDS = [
  "containers",
  "initContainers",
  "ephemeralContainers",
  "volumes",
  "serviceAccountName",
  "serviceAccount",
  "hostNetwork",
  "hostPID",
  "hostIPC",
];

/**
 * The pod spec of a pod, a workload, or a CronJob. The kind decides where to look, because a patch
 * can carry fields that its kind ignores.
 */
function podSpecOf(request: Json, resource: unknown): Json | null {
  const spec = obj(request.spec);
  const template = resource === "cronjobs" ? obj(obj(obj(spec.jobTemplate).spec).template) : obj(spec.template);
  const pod = resource === "pods" ? spec : obj(template.spec);
  return POD_FIELDS.some((f) => f in pod) ? pod : null;
}

/** The first entries of a list, and how many are left out. */
const capped = (items: string[]) =>
  items.length > 20 ? [...items.slice(0, 20), `... and ${items.length - 20} more, see auditId in the log`] : items;

/**
 * A value from the request. It gets quotes when its characters could make it look like the text of
 * this tool.
 */
const plain = (v: string) => (/^[\w.*\/:@+~-]+$/.test(v) ? v : JSON.stringify(v));

/** One rule of a role, with the API groups and resource names that limit it. */
function ruleOf(r: Json): string {
  const groups = texts(r.apiGroups).map((g) => g || "core");
  const names = texts(r.resourceNames);
  const joined = (items: string[]) => capped(items.map(plain)).join(",");
  const urls = texts(r.nonResourceURLs);
  return (
    `${joined(texts(r.verbs))} on ${joined(texts(r.resources))}${urls.length ? `URL ${joined(urls)}` : ""}` +
    (groups.length && !groups.includes("*") ? ` in ${joined(groups)}` : "") +
    (names.length ? ` named ${joined(names)}` : "")
  );
}

/** The strings of a list. A caller can put anything into a request, so other values are left out. */
const texts = (v: unknown) =>
  (Array.isArray(v) ? v : []).filter((x) => typeof x === "string").map((x: string) => x.slice(0, MAX_TEXT));

/** "Kind/namespace/name" of the subject of a role binding. */
const subjectOf = (s: Json) =>
  [s.kind, s.namespace, s.name].map((part) => str(part)).filter((p) => p !== null).map(plain).join("/");

/**
 * Who the aws-auth ConfigMap maps. Returns only IAM ARNs, account IDs, and group names, because the
 * rest of the text can hold a secret. YAML can write a name in many ways, so the list can be
 * incomplete.
 */
function authMapOf(data: Json): Json {
  const text = (key: string) => (typeof data[key] === "string" ? (data[key] as string) : "");
  const maps = `${text("mapRoles")}\n${text("mapUsers")}`.replace(/(^|[ \t])#.*|\busername["']?:[ \t]*["']?[^\s"',}]*/gm, "");
  const arns = maps.match(/arn:aws[a-z-]*:iam::\d{12}:[\w+=,.@/-]+/g) ?? [];
  const accounts = text("mapAccounts").match(/\b\d{12}\b/g) ?? [];
  const items = maps.split("\n").map((l) => /^[ \t]*-[ \t]*["']?([A-Za-z][\w:.-]*\w)["']?[ \t]*(#|$)/.exec(l)?.[1]);
  const groups = [...items, ...(maps.match(/\bsystem:[\w:.-]*\w/g) ?? [])].filter((g) => g !== undefined);
  const out: Json = {};
  if (arns.length) out.iamArns = capped([...new Set(arns)]);
  if (groups.length) out.groups = capped([...new Set(groups)]);
  if (accounts.length) out.accounts = capped([...new Set(accounts)]);
  if (text("mapRoles") || text("mapUsers") || text("mapAccounts")) {
    out.note = "may be incomplete, the whole map is in the log under auditId";
  }
  return out;
}

/** The annotation that gives a service account an IAM role through IRSA. */
const ROLE_ARN = "eks.amazonaws.com/role-arn";

const isAwsAuth = (ref: Json) =>
  ref.resource === "configmaps" && ref.namespace === "kube-system" && ref.name === "aws-auth";
const isWorkload = (ref: Json) =>
  /^(pods|deployments|daemonsets|statefulsets|replicasets|replicationcontrollers|jobs|cronjobs)$/.test(String(ref.resource));

const describe = (parts: Json) => (Object.keys(parts).length ? JSON.stringify(parts) : null);

/** One step of a JSON Patch. The value is shown only where it can't be a secret. */
function patchStep(p: Json, ref: Json): string {
  const path = str(p.path) ?? "";
  const value = p.value;
  const all = Array.isArray(value) ? list(value) : [obj(value)];
  const part = /\/(containers|initContainers|ephemeralContainers|volumes|spec)(\/(\d+|-))?$/.exec(path)?.[1];
  const text = typeof value === "string" ? plain(str(value) ?? "") : null;
  let shown: string | null = null;
  if (typeof value === "boolean") shown = String(value);
  else if (isWorkload(ref) && /\/(init|ephemeral)?containers\/(\d+|-)\/image$/i.test(path)) shown = text;
  else if (isRbac(ref.resource, ref.apiGroup)) {
    if (/^\/(subjects|roleRef)(\/|$)/.test(path)) shown = text ?? capped(all.map(subjectOf)).join(", ");
    else if (/^\/rules(\/(\d+|-))?$/.test(path)) shown = capped(all.map(ruleOf)).join("; ");
    else if (path.startsWith("/rules/")) shown = capped(typeof value === "string" ? [value] : texts(value)).map(plain).join(",");
  } else if (isAwsAuth(ref)) {
    const data = path === "" ? obj(obj(value).data) : path === "/data" ? obj(value) : { [path.replace("/data/", "")]: value };
    shown = describe(authMapOf(data));
  } else if (ref.resource === "serviceaccounts" && path.startsWith("/metadata/annotations")) {
    const { [ROLE_ARN]: role, ...others } = obj(value);
    const fields = capped(Object.keys(others));
    if (path === `/metadata/annotations/${ROLE_ARN.replace("/", "~1")}`) shown = text;
    else if (path === "/metadata/annotations" && role) shown = describe({ iamRole: str(role), ...(fields.length ? { fields } : {}) });
  } else if (path === "/spec") {
    const pod = podSpecOf({ spec: value }, ref.resource);
    shown = pod && describe(podChange(pod, "patch"));
  } else if (isWorkload(ref) && /\/(init|ephemeral)?containers\/\d+\/securityContext$/i.test(path)) {
    shown = describe(podChange({ containers: [{ securityContext: value }] }, "patch"));
  } else if (part) shown = describe(podChange(part === "spec" ? obj(value) : { [part]: all }, "patch"));
  const op = str(p.op) ?? "";
  // Kubernetes ignores a source or a value that the operation doesn't use.
  const moves = op === "copy" || op === "move";
  const from = moves && typeof p.from === "string" ? ` from ${plain(str(p.from) ?? "")}` : "";
  const unused = moves || op === "remove" || value === undefined;
  return `${plain(op)} ${plain(path)}${from}${unused ? "" : ` ${shown || "[value withheld]"}`}`;
}

/** Names of the fields that the answer does not describe. */
const notShown = (o: Json, shown: string[]) =>
  Object.keys(o).flatMap((k) => {
    if (k !== "securityContext") return shown.includes(k) ? [] : [k];
    const parts = Object.keys(obj(o[k])).filter((p) => !["privileged", "capabilities", "windowsOptions"].includes(p));
    return parts.map((p) => `${k}.${p}`);
  });

/** What a pod or a workload runs, and which of its settings give access to the node. */
function podChange(pod: Json, verb: unknown): Json {
  const out: Json = {};
  // A patch holds only what it changes, so a name that is missing there can still be set in the
  // object.
  const complete = verb !== "patch" && Array.isArray(pod.containers);
  // The API server also accepts the old name of this field.
  const account = str(pod.serviceAccountName) ?? str(pod.serviceAccount) ?? (complete ? "default" : null);
  if (account) out.serviceAccount = account;
  const given = ["initContainers", "containers", "ephemeralContainers"].flatMap((k) => list(pod[k]));
  const containers = given.filter((c) => c.$patch !== "delete");
  const images = containers.map((c) => str(c.image)).filter((i) => i !== null);
  if (images.length) out.images = capped(images);
  const access = ["hostNetwork", "hostPID", "hostIPC"].filter((k) => pod[k] === true);
  for (const c of containers) {
    const security = obj(c.securityContext);
    if (security.privileged === true) access.push("privileged");
    access.push(...texts(obj(security.capabilities).add).map((name) => `capability ${plain(name)}`));
  }
  // A HostProcess container of Windows, set for the pod or for one container.
  if ([pod, ...containers].some((c) => obj(obj(c.securityContext).windowsOptions).hostProcess === true)) {
    access.push("hostProcess");
  }
  for (const v of list(pod.volumes)) {
    const path = str(obj(v.hostPath).path);
    if (path) access.push(`hostPath ${plain(path)}`);
  }
  if (access.length) out.nodeAccess = capped([...new Set(access)]);
  if (verb === "patch") {
    const rest = [...notShown(pod, POD_FIELDS), ...given.flatMap((c) => notShown(c, ["name", "image"])).map((k) => `containers.${k}`)];
    if (rest.length) out.fields = capped([...new Set(rest)]);
  }
  return out;
}

/**
 * What a change set, without values that can hold a secret. If nothing here describes the change,
 * `fields` names the parts of the object in the request.
 */
function changeOf(raw: Json): Json | null {
  const ref = obj(raw.objectRef);
  if (Array.isArray(raw.requestObject)) {
    return { patch: capped(list(raw.requestObject).map((p) => patchStep(p, ref))) };
  }
  if (!WRITE_VERBS.has(String(raw.verb))) return null;
  if (!raw.requestObject) {
    const accepted = Number(obj(raw.responseStatus).code) < 300;
    const hasBody = (!ref.subresource || (ref.resource === "nodes" && ref.subresource === "status")) && !String(raw.verb).startsWith("delete");
    return accepted && hasBody ? { content: "not in the log, only that the request was made" } : null;
  }
  const request = obj(raw.requestObject);
  const out: Json = {};
  // A patch can carry fields that its kind ignores.
  const rbac = isRbac(ref.resource, ref.apiGroup);
  const binding = String(ref.resource).endsWith("bindings");
  if (rbac && binding) {
    const roleRef = obj(request.roleRef);
    if (roleRef.name) out.role = subjectOf({ kind: roleRef.kind, name: roleRef.name });
    if (Array.isArray(request.subjects)) out.subjects = capped(list(request.subjects).map(subjectOf));
  } else if (rbac) {
    if (Array.isArray(request.rules)) out.rules = capped(list(request.rules).map(ruleOf));
    // Kubernetes replaces the rules of an aggregated role with the rules of the roles that match.
    const { clusterRoleSelectors } = obj(request.aggregationRule);
    if (clusterRoleSelectors) out.aggregates = str(JSON.stringify(clusterRoleSelectors));
  }
  const iamRole = obj(obj(request.metadata).annotations)[ROLE_ARN];
  if (ref.resource === "serviceaccounts" && iamRole) out.iamRole = str(iamRole);
  if (isAwsAuth(ref)) Object.assign(out, authMapOf(obj(request.data)));
  if (REVIEW_RESOURCES.has(String(ref.resource))) {
    const asks = obj(obj(request.spec).resourceAttributes);
    const [verb, resource, subresource, namespace, name] = ["verb", "resource", "subresource", "namespace", "name"].map((k) => asks[k] && plain(str(asks[k]) ?? ""));
    const asked = [verb, [resource, subresource].filter(Boolean).join("/"), namespace && `in ${namespace}`, name];
    if (verb) out.asked = str(asked.filter(Boolean).join(" "));
  }
  const volumePath = str(obj(obj(request.spec).hostPath).path);
  if (ref.resource === "persistentvolumes" && !ref.subresource && volumePath) out.nodeAccess = [`hostPath ${plain(volumePath)}`];
  // The server ignores the spec in a status update.
  const pod = ref.subresource === "status" ? null : podSpecOf(request, ref.resource);
  if (pod) Object.assign(out, podChange(pod, raw.verb));
  if (ref.resource === "nodes" && ref.subresource === "status") {
    // The API server connects to the kubelet at the address in this status.
    const parts = Object.keys(obj(request.status)).filter((k) => k !== "conditions" && !k.startsWith("$"));
    if (parts.length) out.fields = capped(parts.map((k) => `status.${k}`));
  }
  if (!Object.keys(out).length) {
    const fields = Object.keys(request).filter((k) => !["kind", "apiVersion", "metadata", "status"].includes(k));
    if (fields.length) out.fields = capped(fields);
  }
  const metadata = obj(request.metadata);
  if (raw.verb === "patch") {
    const parts = Object.keys(metadata).filter((k) => !["name", "namespace", "labels", "uid", "resourceVersion", "creationTimestamp"].includes(k));
    if (parts.length) out.fields = [...((out.fields as string[] | undefined) ?? []), ...capped(parts.map((k) => `metadata.${k}`))];
    if (metadata.labels === null) out.labels = "all removed";
  }
  const labels = Object.entries(obj(metadata.labels));
  // A label can add the rules of a cluster role to another role, or set which pods a namespace admits.
  if (labels.length && (raw.verb === "patch" || ref.resource === "clusterroles" || ref.resource === "namespaces")) {
    out.labels = Object.fromEntries(
      labels.slice(0, 20).map(([k, v]) => [k.slice(0, MAX_TEXT), v === "" ? "" : str(v)]),
    );
    if (labels.length > 20) out.labelsLeftOut = labels.length - 20;
  }
  return Object.keys(out).length ? out : null;
}

/** A path as the server reads it. The log has it as the client wrote it. */
function decoded(path: string): string {
  try {
    return decodeURIComponent(path);
  } catch {
    return path;
  }
}

/** Query parameters of a request URI. A value can hold a question mark itself. */
function paramsOf(uri: string): URLSearchParams {
  const query = uri.includes("?") ? uri.slice(uri.indexOf("?") + 1) : "";
  // The API server ignores a query parameter with a semicolon or an invalid escape.
  return new URLSearchParams(query.split("&").filter((p) => !/;|%(?![\da-f]{2})/i.test(p)).join("&"));
}

/** Subresources that support a dry run. Token requests and pod sessions ignore it. */
const DRY_RUN_SUBRESOURCES = new Set(["eviction", "scale", "status", "ephemeralcontainers", "resize", "binding", "approval"]);

/**
 * True when a request was a dry run. A delete with a body ignores the parameter in the URI. So the
 * parameter counts only if the log level includes bodies and the event has none.
 */
function isDryRun(raw: Json, uri: string): boolean {
  const verb = String(raw.verb);
  const { subresource } = obj(raw.objectRef);
  const body = obj(raw.requestObject);
  if (!WRITE_VERBS.has(verb) || (subresource && !DRY_RUN_SUBRESOURCES.has(String(subresource)))) return false;
  const inUri = paramsOf(uri).getAll("dryRun").includes("All");
  if (!verb.startsWith("delete")) return inUri || (subresource === "eviction" && texts(obj(body.deleteOptions).dryRun).includes("All"));
  if (raw.requestObject) return texts(body.dryRun).includes("All");
  return inUri && raw.level !== "Metadata" && !obj(raw.annotations)["audit.k8s.io/truncated"];
}

/** Parts of a command that are shown: plain flags and absolute paths. */
const PLAIN_ARGUMENT =
  /^(-[A-Za-z]{1,3}|--[a-z][a-z-]*|\/(app|bin|data|dev|etc|home|host|lib|mnt|opt|proc|root|run|sbin|srv|sys|tmp|usr|var)\/[\w./-]*)$/;

/**
 * The command that opened an exec session. An argument can be a password or a whole script, so only
 * plain flags, absolute paths, and the host of a URL are shown.
 */
function commandOf(uri: string): string | null {
  // "run" of the kubelet takes the whole command in "cmd" and reads nothing else.
  const args = paramsOf(uri).getAll(/^\/api\/v1\/nodes\/[^/]+\/proxy\/run\//i.test(decoded(uri.split("?")[0])) ? "cmd" : "command");
  const [program, ...words] = (args[0] ?? "").trim().split(/\s+/);
  if (!program) return args.length ? "[empty]" : null;
  const show = (arg: string, i = 0, all: string[] = []) => {
    const secret = /^--?[\w-]*(password|passwd|secret|token)$/i.test(all[i - 1] ?? "");
    if (PLAIN_ARGUMENT.test(arg) && !secret) return arg;
    const host = !secret && /^(https?:\/\/)(?:[^/\s@]*@)?([\w.-]+(?::\d{1,5})?)(?:[/?#]|$)/.exec(arg);
    return host ? `${host[1]}${host[2]}/[withheld]` : `[withheld, ${arg.length} characters]`;
  };
  // The name of a program is shown. A shell also takes "NAME=value program".
  const first = /^[\w.+-]+$/.test(program) ? str(program) : show(program);
  return str([first, ...[...words, ...args.slice(1)].map(show)].join(" "), MAX_COMMAND);
}

/** "ClusterRoleBinding x (ClusterRole y)" from the authorizer's reason, or the reason itself. */
function allowedBy(reason: string | null): string | null {
  const m = /by (\w+Binding) "([^"\\]+)" of (\w+) "([^"\\]+)"/.exec(reason ?? "");
  if (!m) return str(reason);
  const policy = /cluster-access-policy\/(\w+)$/.exec(m[4]);
  return policy ? `EKS access policy ${policy[1]}` : `${m[1]} ${plain(m[2])} (${m[3]} ${plain(m[4])})`;
}

/**
 * A line that is longer than this and starts like an event is a new event, not the next part of the
 * last one.
 */
const MAX_LATER_PART_BYTES = 300_000;
/** After a line that is shorter than this, no other part follows. */
const MIN_OPEN_PART_BYTES = 250_000;

/**
 * Joins log lines into events. A line in CloudWatch Logs holds at most 1 MB, so a larger event
 * arrives as consecutive lines of one log stream.
 */
export class AuditLines {
  private readonly started = new Map<string, { text: string; at: number }>();
  private readonly failed: number[] = [];
  private readonly streams = new Set<string>();

  /**
   * `filtered`: the search returns only the lines that match, so the lines before a part can be
   * missing.
   */
  constructor(private readonly filtered = false) {}

  /** The event that this line completes, or null. */
  add(line: string, stream: string, at: number): Json | null {
    const bytes = Buffer.byteLength(line);
    let start = this.started.get(stream);
    this.started.delete(stream);
    if (start && bytes > MAX_LATER_PART_BYTES && line.startsWith('{"kind":"Event"')) {
      this.failed.push(start.at);
      start = undefined;
    }
    const text = (start?.text ?? "") + line;
    const event = parsed(text);
    // A line of this length can be a part of a larger event, so it isn't returned as an event.
    const unknownBefore = this.filtered || !this.streams.has(stream);
    this.streams.add(stream);
    if (event && unknownBefore && !start && bytes >= MIN_OPEN_PART_BYTES && bytes <= MAX_LATER_PART_BYTES) {
      this.failed.push(at);
      return null;
    }
    if (event) return event;
    if (bytes >= MIN_OPEN_PART_BYTES) {
      this.started.set(stream, { text, at: start?.at ?? at });
      return null;
    }
    this.failed.push(start?.at ?? at);
    // Parts of the event before are missing. This line can still be an event itself.
    return start ? parsed(line) : null;
  }

  /** Times of the lines and large events that could not be read. */
  unreadable(): number[] {
    return [...this.failed, ...[...this.started.values()].map((s) => s.at)];
  }
}

function parsed(text: string): Json | null {
  try {
    const event: unknown = JSON.parse(text);
    return Object.keys(obj(event)).length ? (event as Json) : null;
  } catch {
    return null;
  }
}

export function normalizeEksAudit(raw: Json): EksAuditEvent {
  const user = obj(raw.user);
  const extra = obj(user.extra);
  const first = (key: string) => str((extra[key] as unknown[] | undefined)?.[0]);
  const ref = obj(raw.objectRef);
  const annotations = obj(raw.annotations);
  const uri = typeof raw.requestURI === "string" ? raw.requestURI : "";
  const resource = str(ref.resource);
  const code = Number(obj(raw.responseStatus).code);
  const asUser = obj(raw.impersonatedUser);
  // The group that may do everything comes first, so that a long list can't hide it.
  const isMaster = (g: string) => g === "system:masters";
  const allGroups = texts(asUser.groups).filter((g) => g !== "system:authenticated");
  const asGroups = capped([...allGroups.filter(isMaster), ...allGroups.filter((g) => !isMaster(g))]);
  const params = paramsOf(uri);
  const selectors = ["labelSelector", "fieldSelector"]
    .filter((s) => raw.verb === "deletecollection" && params.get(s))
    .map((s) => `${s}=${params.get(s)}`);
  let path = uri.split("?")[0];
  // The rest of the path goes to the application. It can contain a token.
  const parts = ref.subresource === "proxy" && ref.resource !== "nodes" ? decoded(path).split("/") : [];
  const forwarded = parts.slice(8).join("/");
  if (forwarded) path = `${parts.slice(0, 8).join("/")}/[withheld, ${forwarded.length} characters]`;
  // The API server lets this group do everything and gives no reason.
  const superuser = texts((asUser.username ? asUser : user).groups).includes("system:masters");
  const reason = str(annotations["authorization.k8s.io/reason"], 1000);
  const decision = str(annotations["authorization.k8s.io/decision"]);
  let change: Json | null;
  try {
    change = changeOf(raw);
  } catch {
    // Text from the caller can make this fail. The event is still returned, without its change.
    change = { content: "could not be read, see auditId in the log" };
  }
  if (JSON.stringify(change).length > MAX_CHANGE) {
    change = { content: "too long to show, see auditId in the log", parts: Object.keys(change ?? {}) };
  }
  return {
    time: str(raw.requestReceivedTimestamp) ?? "",
    endTime:
      raw.stage === "ResponseComplete" && (SESSION_SUBRESOURCES.has(String(ref.subresource)) || (resource === "nodes" && ref.subresource === "proxy"))
        ? str(raw.stageTimestamp)
        : null,
    auditId: str(raw.auditID) ?? "",
    user: str(user.username),
    principalArn: first("arn"),
    roleArn: first("canonicalArn"),
    accessKeyId: first("accessKeyId"),
    impersonatedUser:
      str(asUser.username) && `${plain(str(asUser.username)!)}${asGroups.length ? ` (groups ${asGroups.map(plain).join(", ")})` : ""}`,
    podName: first("authentication.kubernetes.io/pod-name"),
    credentialId: first("authentication.kubernetes.io/credential-id"),
    issuedCredentialId: str(annotations["authentication.kubernetes.io/issued-credential-id"]),
    sourceIPs: Array.isArray(raw.sourceIPs) ? raw.sourceIPs.slice(-10).map(String) : [],
    userAgent: str(raw.userAgent) ?? "",
    verb: str(raw.verb) ?? "",
    resource: resource && ref.subresource ? `${resource}/${str(ref.subresource)}` : resource,
    apiGroup: str(ref.apiGroup),
    namespace: str(ref.namespace),
    // When a controller creates a pod, the API server generates the name, so only the response has
    // it.
    name:
      str(ref.name) ?? str(obj(obj(raw.responseObject).metadata).name) ?? str(obj(obj(raw.requestObject).metadata).name),
    path: str(path + (selectors.length ? `?${selectors.join("&")}` : "")) ?? "",
    statusCode: Number.isFinite(code) ? code : null,
    dryRun: isDryRun(raw, uri) || null,
    decision,
    allowedBy: allowedBy(reason) ?? (superuser && decision === "allow" ? "group system:masters, without an RBAC check" : null),
    command: ref.subresource === "exec" || (resource === "nodes" && ref.subresource === "proxy") ? commandOf(uri) : null,
    change,
  };
}

/** A session into a pod. nodes/proxy reaches the kubelet, which can run commands in every pod of the node. */
const isSession = (e: EksAuditEvent) =>
  e.resource === "nodes/proxy" || SESSION_SUBRESOURCES.has(e.resource?.split("/")[1] ?? "");

function isWrite(e: EksAuditEvent): boolean {
  if (isSession(e)) return true;
  return WRITE_VERBS.has(e.verb) && !REVIEW_RESOURCES.has(e.resource ?? "");
}

const CONTROL_PLANE_USER =
  /^(eks:|system:(apiserver|kube-controller-manager|kube-scheduler)$)/;
const CONTROL_PLANE_PROCESS = /^system:(apiserver|kube-controller-manager|kube-scheduler)$/;
const EKS_SERVICE_ROLE = /^arn:aws[a-z-]*:sts::\d{12}:assumed-role\/AWSServiceRoleForAmazonEKS(Nodegroup)?\//;

/**
 * True for a control plane component that signed in with a certificate of the cluster. The name
 * alone doesn't prove that, because an IAM caller or a user of another identity provider can have
 * it too. Older versions of Kubernetes don't log the certificate.
 */
const isControlPlane = (e: EksAuditEvent) =>
  !e.principalArn &&
  (e.credentialId
    ? CONTROL_PLANE_USER.test(e.user ?? "") && e.credentialId.startsWith("X509")
    : CONTROL_PLANE_PROCESS.test(e.user ?? ""));

/** A kubelet renewing its own lease or reporting on its own node. */
function isHeartbeat(e: EksAuditEvent): boolean {
  return (
    e.user === `system:node:${e.name}` &&
    ((e.resource === "leases" && e.namespace === "kube-node-lease") ||
      e.resource === "csinodes" ||
      // A patch of anything but conditions has a change. Labels decide which pods run on the node.
      (e.resource === "nodes/status" && e.verb === "patch" && !e.change)) &&
    !e.verb.startsWith("delete")
  );
}

/**
 * A write that can change who has access: RBAC, an admission webhook, a certificate, the aws-auth
 * ConfigMap, or a DaemonSet, which often has access to the node.
 */
const changesAccess = (e: EksAuditEvent) =>
  isWrite(e) &&
  (isRbac(e.resource, e.apiGroup) ||
    /^(mutating|validating)(webhookconfigurations|admissionpolic)/.test(e.resource ?? "") ||
    e.resource === "certificatesigningrequests/approval" ||
    e.resource === "daemonsets" ||
    (e.resource === "configmaps" && e.namespace === "kube-system" && (e.name ?? "aws-auth") === "aws-auth"));

/** The address that connected. A client can write every other entry of sourceIPs itself. */
const peerOf = (e: EksAuditEvent) => e.sourceIPs[e.sourceIPs.length - 1] ?? "";

/**
 * True for a routine event of an identity that Amazon EKS runs, or a kubelet heartbeat. A session
 * into a pod, an impersonated call, or a call from a public address is never routine.
 *
 * Others can get some of these identities, for example with a token for a kube-system service
 * account. Without a certificate of the cluster, an event is routine only from a control plane
 * address, and never when it touches a secret, requests a token, or changes who has access.
 */
function isRoutine(e: EksAuditEvent, controlPlane: Set<string>): boolean {
  if (isSession(e) || e.impersonatedUser || e.sourceIPs.some(isPublicAddress)) return false;
  if (isControlPlane(e) || isHeartbeat(e)) return true;
  const user = e.user ?? "";
  const named =
    user.startsWith("system:serviceaccount:kube-system:") ||
    CONTROL_PLANE_USER.test(user) ||
    EKS_SERVICE_ROLE.test(e.principalArn ?? "");
  if (!named || !controlPlane.has(peerOf(e))) return false;
  const sensitive =
    e.resource === "secrets" ||
    e.resource === "serviceaccounts/token" ||
    changesAccess(e);
  return !sensitive;
}

function isHealthCheck(e: EksAuditEvent): boolean {
  return e.user === "system:anonymous" && e.verb === "get" && HEALTH_PATHS.test(e.path);
}

/** A whole access key ID. A part of one is matched only in memory. */
const ACCESS_KEY_ID = /^(AKIA|ASIA)[A-Z0-9]{16}$/;

const unescaped = (json: string) => json.replace(/\\(["\\])/g, "$1");

function matches(e: EksAuditEvent, q: EksAuditQuery, w: TimeWindow): boolean {
  // A session matches every window that it overlaps.
  const untilEnd = e.endTime !== null && Date.parse(e.time) <= (w.untilMs ?? Infinity) && Date.parse(e.endTime) >= (w.sinceMs ?? 0);
  if (!untilEnd && !inWindow(e.time, w)) return false;
  if (q.verb && e.verb !== q.verb) return false;
  if (q.resource && e.resource !== q.resource && e.resource?.split("/")[0] !== q.resource) return false;
  if (q.namespace && e.namespace !== q.namespace) return false;
  if (q.sourceIP && !e.sourceIPs.includes(q.sourceIP)) return false;
  if (q.principal) {
    const hay = [e.user, e.principalArn, e.roleArn, e.accessKeyId, e.impersonatedUser].filter(Boolean).join(" ").toLowerCase();
    if (!hay.includes(q.principal.toLowerCase())) return false;
  }
  if (q.mutatingOnly === true && !isWrite(e)) return false;
  if (q.mutatingOnly === false && isWrite(e)) return false;
  if (q.errorsOnly === true && (e.statusCode ?? 0) < 400) return false;
  if (q.contains) {
    const json = e.change && JSON.stringify(e.change);
    // Text in quotes is escaped a second time inside of the JSON.
    const change = json && [json, unescaped(json), unescaped(unescaped(json))].join(" ");
    const hay = [e.name, e.podName, e.path, e.userAgent, e.command, e.credentialId, e.issuedCredentialId, change]
      .filter(Boolean)
      .join(" ")
      .toLowerCase();
    if (!hay.includes(q.contains.toLowerCase())) return false;
  }
  return true;
}

/** Everybody who made a matching request, busiest first. */
function callersOf(events: EksAuditEvent[]): EksAuditCaller[] {
  const callers = new Map<string, EksAuditCaller>();
  for (const e of events) {
    const id = { user: e.user, principalArn: e.principalArn, accessKeyId: e.accessKeyId, sourceIP: peerOf(e) };
    const key = JSON.stringify(id);
    const c = callers.get(key) ?? { ...id, count: 0, first: e.time, last: e.time };
    callers.set(key, { ...c, count: c.count + 1, last: e.time });
  }
  return [...callers.values()].sort((a, b) => b.count - a.count);
}

/** A call to the kubelet that runs no command, such as one for metrics. */
const isKubeletRead = (e: EksAuditEvent) =>
  e.resource === "nodes/proxy" && !/\/proxy\/(run|exec|attach|portForward)\//i.test(decoded(e.path));

/** What the log cannot answer about the events found. The report has to name these gaps. */
function notLogged(events: EksAuditEvent[], loaded: EksAuditEvent[], q: EksAuditQuery): string[] {
  const gaps: string[] = [];
  if (q.namespace) {
    gaps.push(
      "Requests for all namespaces, such as a list of all secrets, name no namespace, so they are not in this result. " +
        "Search again without `namespace`.",
    );
  }
  if (q.resource && !events.length) gaps.push("No event matched. Resource names are plural, such as `pods` or `secrets`.");
  if (q.contains && !events.length) {
    gaps.push("`contains` doesn't search values that the answer withholds or cuts. A person can search the log for them.");
  }
  if (q.resource?.startsWith("nodes")) {
    gaps.push("A command that went through nodes/proxy is logged when it ends. Search the hours after this window too.");
  }
  if (events.some((e) => isSession(e) && (e.statusCode ?? 0) < 400 && !isKubeletRead(e))) {
    gaps.push("What was typed in the pod sessions found here, and what they returned, is not in the audit log.");
  }
  if (loaded.some((e) => e.sourceIPs.some((ip) => !isIP(ip)))) {
    gaps.push("Some addresses are masked by a data protection policy, so a search by sourceIP misses those events.");
  }
  if (events.some((e) => e.resource === "secrets" && !isWrite(e) && (e.statusCode ?? 400) < 300)) {
    gaps.push("The log shows that secrets were read. It does not show their content.");
  }
  return gaps;
}

/**
 * Filter audit events. Both backends call this, so both apply a query the same way. `sample` holds
 * events outside the query that help to find the control plane addresses.
 */
export function filterEksAudit(
  all: EksAuditEvent[],
  q: EksAuditQuery,
  w: TimeWindow,
  sample: EksAuditEvent[] = [],
): EksAuditResult {
  // A long-running request leaves two events. A caller can choose the audit ID, so the ID
  // alone does not prove that two events belong together.
  const requests = new Map<string, EksAuditEvent>();
  for (const e of all) {
    const key = JSON.stringify([e.auditId, e.time, e.user, e.sourceIPs, e.verb, e.path]);
    // The first event has no status, or the status before a failure. Keep the outcome.
    const [status, before] = [e.statusCode ?? 0, requests.get(key)];
    if (status > (before?.statusCode ?? 0) || (status === (before?.statusCode ?? 0) && !before?.endTime)) requests.set(key, e);
  }
  const loaded = [...sample, ...all];
  const controlPlane = new Set(loaded.filter(isControlPlane).map(peerOf).filter(isIP));
  const events: EksAuditEvent[] = [];
  const setAside: EksAuditSetAside = { routine: 0, healthChecks: 0, users: {} };
  for (const e of requests.values()) {
    if (!matches(e, q, w)) continue;
    if (!q.includeManaged && isHealthCheck(e)) setAside.healthChecks += 1;
    else if (!q.includeManaged && isRoutine(e, controlPlane)) {
      setAside.routine += 1;
      const user = (e.user ?? e.principalArn ?? "").replace(/^system:node:.*/, "system:node:*");
      setAside.users[user] = (setAside.users[user] ?? 0) + 1;
    } else events.push(e);
  }
  events.sort((x, y) => x.time.localeCompare(y.time));
  const callers = callersOf(events);
  const gaps = notLogged(events, loaded, q);
  return {
    ...(gaps.length ? { notLogged: gaps } : {}),
    ...(setAside.routine + setAside.healthChecks > 0 ? { setAside } : {}),
    matched: events.length,
    // In a long list, a caller with a single request can be the threat actor.
    callers: callers.length > MAX_CALLERS ? [...callers.slice(0, MAX_CALLERS / 2), ...callers.slice(-MAX_CALLERS / 2)] : callers,
    ...(callers.length > MAX_CALLERS ? { callersOmitted: callers.length - MAX_CALLERS } : {}),
    events: events.slice(0, q.limit ?? 100),
  };
}

const quote = (v: string) => `"${v.replace(/\\/g, "\\\\").replace(/"/g, '\\"')}"`;
/** Values with other characters are matched only in memory, after the events are loaded. */
const PLAIN = /^[\x20-\x29\x2b-\x7e]+$/;

/**
 * The CloudWatch Logs filter pattern for the exact-match fields of a query. It only narrows what is
 * loaded, and filterEksAudit() applies every filter again. Substring filters stay out, because
 * patterns are case-sensitive. Nothing is excluded, because an exclusion also drops events without
 * the field.
 */
export function auditFilterPattern(q: EksAuditQuery): string | undefined {
  const terms: string[] = [];
  const equal = (field: string, value: string | undefined) => {
    if (value && PLAIN.test(value)) terms.push(`($.${field} = ${quote(value)})`);
  };
  equal("verb", q.verb);
  const [resource, subresource] = q.resource?.split("/") ?? [];
  equal("objectRef.resource", resource);
  equal("objectRef.subresource", subresource);
  equal("objectRef.namespace", q.namespace);
  if (q.principal && ACCESS_KEY_ID.test(q.principal)) {
    equal("user.extra.accessKeyId[0]", q.principal);
  }
  if (q.errorsOnly) terms.push("($.responseStatus.code >= 400)");
  if (q.mutatingOnly) {
    const verbs = [...WRITE_VERBS].map((v) => `($.verb = "${v}")`);
    const sessions = [...SESSION_SUBRESOURCES, "proxy"].map((s) => `($.objectRef.subresource = "${s}")`);
    terms.push(`(${[...verbs, ...sessions].join(" || ")})`);
  }
  return terms.length ? `{ ${terms.join(" && ")} }` : undefined;
}

/**
 * Finds lines that don't start or don't end like a whole event. They are parts of an event over 1
 * MB, and a filter on JSON fields skips them. CloudWatch Logs doesn't accept a quotation mark in
 * this pattern, so it is written as \x22.
 */
export const LARGE_EVENTS_PATTERN = "%[^}]$|^[^{]|^.[^\\x22]|^..[^k]%";

/** The longest time between two events, or undefined when it is 10 minutes or less. */
export function longestGap(events: EksAuditEvent[], fromMs: number, toMs: number): { fromMs: number; toMs: number } | undefined {
  const times = events.map((e) => Date.parse(e.time)).filter((t) => t >= fromMs && t < toMs).sort((a, b) => a - b);
  let gap = { fromMs: 0, toMs: 0 };
  times.forEach((t, i) => {
    const next = times[i + 1] ?? toMs;
    if (next - t > gap.toMs - gap.fromMs) gap = { fromMs: t, toMs: next };
  });
  return gap.toMs - gap.fromMs > 10 * 60 * 1000 ? gap : undefined;
}

/** A successful change of a cluster's audit log setting, from CloudTrail. */
export interface AuditLogChange {
  time: string;
  enabled: boolean;
}

/** Read the audit log setting from a CreateCluster or UpdateClusterConfig event. */
export function auditLogChange(event: Json, cluster: string): AuditLogChange | null {
  const p = obj(event.requestParameters);
  if (event.errorCode || (p.name ?? p.clusterName) !== cluster) return null;
  for (const entry of list(obj(p.logging).clusterLogging)) {
    if (Array.isArray(entry.types) && entry.types.includes("audit")) {
      return { time: String(event.eventTime ?? ""), enabled: entry.enabled === true };
    }
  }
  return null;
}

/** True when the audit log is on, from a cluster in the shape of DescribeCluster. */
export function auditEnabled(cluster: Json): boolean {
  return list(obj(cluster.logging).clusterLogging).some(
    (l) => l.enabled === true && Array.isArray(l.types) && l.types.includes("audit"),
  );
}

/** A part of the window that the audit log does not cover, or may not cover. */
export interface AuditLogDark {
  from: string;
  to: string;
  /**
   * False when the evidence leaves it open: nothing shows the state before the first known
   * change, or the log is on today although the last known change switched it off.
   */
  certain: boolean;
}

/** When the audit log was off, from today's setting and the changes that CloudTrail holds. */
export function auditLogDark(
  enabledNow: boolean,
  changes: AuditLogChange[],
  fromMs: number,
  toMs: number,
): AuditLogDark[] {
  const dark: AuditLogDark[] = [];
  const add = (startMs: number, endMs: number, certain: boolean) => {
    const from = Math.max(startMs, fromMs);
    const to = Math.min(endMs, toMs);
    if (from < to) dark.push({ from: new Date(from).toISOString(), to: new Date(to).toISOString(), certain });
  };
  const sorted = [...changes].sort((a, b) => a.time.localeCompare(b.time));
  if (!sorted.length) {
    // The change that switched it off is not known, so its time is not known either.
    if (!enabledNow) add(-Infinity, Infinity, false);
    return dark;
  }
  if (sorted[0].enabled) add(-Infinity, Date.parse(sorted[0].time), false);
  sorted.forEach((c, i) => {
    const next = sorted[i + 1];
    if (!c.enabled) add(Date.parse(c.time), next ? Date.parse(next.time) : Infinity, !!next || !enabledNow);
    // An update can be accepted and then fail.
    else if (!next && !enabledNow) add(Date.parse(c.time), Infinity, false);
  });
  return dark;
}

/**
 * How much of the window a bundle can leave uncovered, at its start or its end, before the result
 * gets a note.
 */
const EDGE_MS = 15 * 60 * 1000;

/** How complete an audit search is. Undefined when nothing is known to be missing. */
export function auditCoverage(
  fromMs: number,
  toMs: number,
  facts: {
    /** Time of the last event read, when the search stopped before the end of the log. */
    stoppedAt?: string;
    /** Log entries that could not be read, and the time of the first one, if it is known. */
    unreadable?: number;
    firstUnreadableMs?: number;
    /** True when the search for events that are larger than one line stopped early or failed. */
    largeUnsearched?: boolean;
    /** The longest time without any event, in a search without filters. */
    gap?: { fromMs: number; toMs: number };
    /** When the log has no event at the start of the window, the end of that gap. */
    silentUntilMs?: number;
    /** First and last event of a bundle, which can cover less than the window. */
    held?: { fromMs: number; toMs: number };
    /** True when a bundle does not say which cluster its audit log is from. */
    clusterUnconfirmed?: boolean;
    /** Null when the current setting could not be read. */
    enabledNow: boolean | null;
    changes: AuditLogChange[];
    /** True when CloudTrail could not be read for `changes`. */
    changesUnread?: boolean;
    /** Start of the time for which `changes` is complete, when it is limited. */
    changesFromMs?: number;
  },
): EvidenceCoverage | undefined {
  const notes: string[] = [];
  const iso = (ms: number) => new Date(ms).toISOString();
  if (facts.stoppedAt) {
    notes.push(
      Date.parse(facts.stoppedAt) - 2 * 60 * 1000 > fromMs
        ? `The search limit was reached. The log is read oldest first, and the last event read is from ` +
            `${facts.stoppedAt}. Search again from two minutes before that time, or filter by resource, ` +
            `verb, namespace, or access key ID.`
        : `The search limit was reached in the first minutes of the window. Search a shorter window, or filter by ` +
            `resource, verb, namespace, or access key ID.`,
    );
  }
  const { held } = facts;
  if (facts.clusterUnconfirmed) {
    notes.push("The bundle has no eks-clusters record, so nothing confirms that its audit log is from this cluster.");
  }
  if (
    held &&
    (held.fromMs > toMs || held.toMs < fromMs || held.fromMs - fromMs > EDGE_MS || toMs - held.toMs > EDGE_MS)
  ) {
    notes.push(`The bundle holds audit events from ${iso(held.fromMs)} to ${iso(held.toMs)} only.`);
  }
  if (facts.unreadable) {
    const first = facts.firstUnreadableMs;
    notes.push(
      `Log entries that could not be read, so they were not searched: ${facts.unreadable}.` +
        (first === undefined ? "" : ` The first one is from ${iso(first)}. Search around that time without filters.`),
    );
  }
  if (facts.largeUnsearched) {
    notes.push("The search for events larger than 1 MB did not finish. Search a shorter window to find them.");
  }
  if (facts.changesUnread) {
    notes.push("Changes to the log setting could not be read from CloudTrail.");
  }
  if (facts.enabledNow === null) {
    notes.push("The cluster's log setting could not be read, so times without an audit log are not known.");
  } else {
    if (facts.changesFromMs !== undefined && facts.changesFromMs > fromMs) {
      notes.push(`Changes to the log setting before ${iso(facts.changesFromMs)} are unknown.`);
    }
    for (const d of auditLogDark(facts.enabledNow, facts.changes, fromMs, toMs)) {
      notes.push(`The audit log ${d.certain ? "was" : "may have been"} off from ${d.from} to ${d.to}.`);
    }
  }
  if (facts.gap) {
    notes.push(
      `The audit log has no event of any kind from ${iso(facts.gap.fromMs)} to ${iso(facts.gap.toMs)}. A running ` +
        `cluster logs all the time, so events are missing. Search CloudTrail for DeleteLogStream.`,
    );
  }
  if (facts.silentUntilMs !== undefined) {
    notes.push(
      `The audit log has no events from ${iso(fromMs)} to ${iso(facts.silentUntilMs)}, not even from EKS ` +
        `itself. Later parts of the window may be missing too. Logging was off, the events have expired, ` +
        `or the cluster did not exist.`,
    );
  }
  if (!notes.length) return undefined;
  return {
    complete: false,
    requestedStart: iso(fromMs),
    requestedEnd: iso(toMs),
    note: `${notes.join(" ")} Treat missing results as a visibility gap.`,
  };
}
