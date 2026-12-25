/** Resource policies that IAM Access Analyzer watches: keys, queues, topics, secrets, roles and more. */

import { AccessAnalyzerClient, GetAnalyzedResourceCommand, paginateListAnalyzers, paginateListFindings, type AnalyzerSummary, type FindingSummary } from "@aws-sdk/client-accessanalyzer";
import type { ExposureFacts, Fact, Finding, NotRead } from "../exposure.js";
import { CALLER_KEYS, idOf, plainName } from "../policy.js";
import { all, notFollowed, read, type Clients } from "./aws-read.js";

/** Types with external access findings. Aliases of a function or a key, and versions of a function, have none. */
const COVERED =
  /^arn:[\w-]*:(s3:::[^/]+$|s3express:.*:bucket\/|iam::\d*:role\/|kms:.*:key\/|lambda:[^:]*:\d*:(function:[^:]+$|layer:)|sqs:|sns:|secretsmanager:.*:secret:|ec2:.*:snapshot\/|rds:.*:(cluster-)?snapshot:|ecr:.*:repository\/|elasticfilesystem:.*:file-system\/|dynamodb:.*:table\/)/;

const day = (date: Date | undefined) => date?.toISOString() ?? "a time that is missing";

/** One finding stands for one principal outside the zone of trust. */
function judge(f: FindingSummary, zone: string): Finding {
  const principals = Object.values(f.principal ?? {});
  const conditions = Object.entries(f.condition ?? {});
  const named = principals.includes("*")
    ? conditions.filter(([key]) => CALLER_KEYS.test(key)).flatMap(([, v]) => idOf(v) ?? [])
    : // The ARN of an identity provider has the account of the role, but its users come from outside.
      Object.entries(f.principal ?? {}).map(([type, p]) => (type === "Federated" ? p : (idOf(p) ?? p)));
  const accounts = f.isPublic ? [] : named;
  const actions = f.action ?? [];
  const detail = [
    `${f.status === "ARCHIVED" ? "archived finding, and the access is still there" : "active finding"}: ${principals.join(", ") || "a principal that is missing"}`,
    ` can use ${actions.slice(0, 10).join(", ") || "actions that are missing"}${actions.length > 10 ? `, and ${actions.length - 10} more` : ""}`,
    conditions.length ? `, limited by ${conditions.map(([key]) => plainName(key)).join(", ")}` : "",
    `. Found ${day(f.createdAt)}, updated ${day(f.updatedAt)}`,
  ].join("");
  const verdict = f.isPublic ? "shared with everyone" : f.isPublic === false && accounts.length ? "shared with listed accounts" : "unknown";
  return { step: `access from outside the ${zone}`, verdict, detail, ...(accounts.length ? { accounts } : {}) };
}

const zoneOf = ({ type }: AnalyzerSummary) => `${type === "ACCOUNT" ? "account" : "organization"} of the analyzer, its zone of trust`;

/** Checks that the analyzer covers the resource. An empty list of findings doesn't show that. */
async function provenClosed(client: AccessAnalyzerClient, analyzer: AnalyzerSummary, resourceArn: string): Promise<Fact<Finding>> {
  const found = await read(
    "access-analyzer:GetAnalyzedResource",
    async () => (await client.send(new GetAnalyzedResourceCommand({ analyzerArn: analyzer.arn, resourceArn }))).resource,
    { error: /^ResourceNotFoundException$/, value: undefined },
  );
  if ("notRead" in found) return found;
  const r = found.value;
  const unknown = (reason: string) => notFollowed(`analysis of the ${analyzer.type?.toLowerCase()} analyzer`, reason);
  if (!r?.analyzedAt) return unknown("no finding, and nothing shows that this resource was analyzed");
  if (r.error) return unknown(`it ended with an error: ${r.error}`);
  if (r.isPublic !== false || (r.status && r.status !== "RESOLVED")) return unknown("no finding, but the analysis doesn't say that the resource is closed");
  const detail = `analyzed ${day(r.analyzedAt)}: not public, and no active or archived finding. Sharing inside the zone of trust is not reported`;
  return { value: { step: `access from outside the ${zoneOf(analyzer)}`, verdict: "not exposed", detail } };
}

export async function policyFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const [, partition, service, inArn] = /^arn:([\w-]*):([\w-]+):([\w-]*):/.exec(id) ?? [];
  if (!service) return { findings: notFollowed(`resource ${id}`, "this kind needs the ARN of the resource") };
  const region = inArn || clients.region;
  const client = clients.get(AccessAnalyzerClient, region);
  const iamRegion = { aws: "us-east-1", "aws-us-gov": "us-gov-west-1" }[partition];
  const eventsRegion = service === "iam" && iamRegion ? iamRegion : region;
  const listed = await read("access-analyzer:ListAnalyzers", () => all(paginateListAnalyzers({ client }, {}), (p) => p.analyzers));
  if ("notRead" in listed) return { findings: listed, eventsRegion };
  const external = listed.value.filter((a) => a.type === "ACCOUNT" || a.type === "ORGANIZATION");
  const active = external.filter((a) => a.status === "ACTIVE");
  if (!active.length) {
    const states = external.map((a) => `${a.name} is ${a.status}`).join(", ");
    return { findings: notFollowed("external access analyzer", states || `this account has none in ${region}`), eventsRegion };
  }
  const findings: Finding[] = [];
  const missing: NotRead[] = [];
  const silent: AnalyzerSummary[] = [];
  for (const analyzer of active) {
    const found = await read("access-analyzer:ListFindings", () =>
      all(paginateListFindings({ client }, { analyzerArn: analyzer.arn, filter: { resource: { eq: [id] } } }), (p) => p.findings),
    );
    const open = "value" in found ? found.value.filter((f) => f.status !== "RESOLVED") : [];
    if ("notRead" in found) missing.push(found.notRead);
    else if (!open.length) silent.push(analyzer);
    for (const f of open) {
      if (f.error) missing.push(notFollowed(`finding of ${day(f.updatedAt)}`, `the analyzer could not read the policy: ${f.error}`).notRead);
      else findings.push(judge(f, zoneOf(analyzer)));
    }
  }
  if (silent.length === active.length && !COVERED.test(id)) {
    return { findings: notFollowed("external access findings", "IAM Access Analyzer doesn't cover this type of ARN"), eventsRegion };
  }
  for (const proof of await Promise.all(silent.map((a) => provenClosed(client, a, id)))) {
    if ("value" in proof) findings.push(proof.value);
    else missing.push(proof.notRead);
  }
  return { findings: { value: findings, missing }, eventsRegion };
}
