import { readFileSync } from "node:fs";
import { describe, it, expect } from "vitest";
import type { ExposureKind } from "../exposure.js";
import { EXPOSURE_KINDS } from "../exposure-kinds.js";
import { RUNS } from "./exposure-cases.js";
import { LISTS } from "./exposure-list-cases.js";
import { fail, onStubs, stubbed, type Call } from "./exposure-stubs.js";

/** Prefix of the IAM actions of a service, by its ID in the SDK. */
const PREFIX: Record<string, string> = {
  EC2: "ec2",
  EKS: "eks",
  "Elastic Load Balancing": "elasticloadbalancing",
  "Elastic Load Balancing v2": "elasticloadbalancing",
  RDS: "rds",
  S3: "s3",
  Lambda: "lambda",
  Redshift: "redshift",
  "Redshift Serverless": "redshift-serverless",
  Kafka: "kafka",
  "Database Migration Service": "dms",
  WAFV2: "wafv2",
  AccessAnalyzer: "access-analyzer",
  SSM: "ssm",
  OpenSearch: "es",
  OpenSearchServerless: "aoss",
  CloudFront: "cloudfront",
  AppRunner: "apprunner",
  "Global Accelerator": "globalaccelerator",
  Lightsail: "lightsail",
  Transfer: "transfer",
  "Route 53": "route53",
};
/** Calls whose action has another name, or that need more than one. */
const ACTIONS: Record<string, string[]> = {
  "S3 GetPublicAccessBlock": ["s3:GetBucketPublicAccessBlock"],
  "S3 Control GetPublicAccessBlock": ["s3:GetAccountPublicAccessBlock"],
  "S3 ListBuckets": ["s3:ListAllMyBuckets"],
  "WAFV2 GetWebACLForResource": ["wafv2:GetWebACLForResource", "wafv2:GetWebACL", "elasticloadbalancing:GetLoadBalancerWebACL"],
};

const actionsFor = ({ service, command }: Call): string[] => {
  if (service === "STS") return [];
  if (/^api ?gateway/i.test(service)) return ["apigateway:GET"];
  return ACTIONS[`${service} ${command}`] ?? [`${PREFIX[service] ?? service}:${command}`];
};

/** The IAM actions of all calls that the cases of a kind make. */
async function actionsOf(kind: string): Promise<string[]> {
  const calls: Call[] = [];
  for (const r of RUNS.filter((run) => run.kind === kind)) calls.push(...(await stubbed(r.kind, r.answers, r.id)).calls);
  return [...new Set(calls.flatMap(actionsFor))].sort();
}

/** The actions of the calls that list the resources of a kind. */
async function listActionsOf(kind: ExposureKind): Promise<string[]> {
  const refused = new Proxy(LISTS[kind].answers, { get: (own, key: string) => own[key] ?? fail("AccessDeniedException") });
  const { calls } = await onStubs(refused, (backend) => backend.allExposureFacts(kind));
  return calls.filter((c) => c.key in LISTS[kind].answers).flatMap(actionsFor);
}

const actionsIn = (text: string) => [...text.matchAll(/`([a-z0-9-]+:[A-Z]\w+)`/g)].map((m) => m[1]);

describe("the permissions of exposure_check", async () => {
  const used: Record<string, string[]> = {};
  for (const k of EXPOSURE_KINDS) used[k] = await actionsOf(k);
  const { Statement } = JSON.parse(readFileSync("docs/iam-readonly-policy.json", "utf-8")) as { Statement: { Sid: string; Effect: string; Action: string | string[]; Resource: string | string[] }[] };
  const doc = readFileSync("docs/IAM-POLICY.md", "utf-8");
  const row = (name: string) => doc.split("\n").find((l) => l.startsWith(`| \`${name}\` |`)) ?? "";
  const network = actionsIn(row("network path"));
  const listing: string[] = [];
  for (const k of EXPOSURE_KINDS) listing.push(...(await listActionsOf(k)));

  it.each([...EXPOSURE_KINDS])("are in the table for %s, not one too many", (kind) => {
    const text = row(kind);
    const listed = [...actionsIn(text), ...(text.includes("network path") ? network : [])];
    expect([...new Set(listed)].sort()).toEqual(used[kind]);
  });

  it("are in the table for a list, when no check needs them", () => {
    const checks = Object.values(used).flat();
    expect([...new Set(actionsIn(row("listing")))].sort()).toEqual([...new Set(listing.filter((a) => !checks.includes(a)))].sort());
  });

  it.each([...EXPOSURE_KINDS])("are named in the answer when a call for %s is refused", async (kind) => {
    // The test cases never use this error name themselves, so it marks the calls that fail here.
    const refused = fail("ExampleException");
    const named = new Set<string>();
    for (const { answers, id } of RUNS.filter((run) => run.kind === kind)) {
      const { calls } = await stubbed(kind, answers, id);
      for (const key of new Set(calls.map((c) => c.key).filter((k) => k in answers && !named.has(k)))) {
        const { result } = await stubbed(kind, { ...answers, [key]: refused }, id);
        for (const { action } of result.notRead.filter((n) => n.reason === "ExampleException")) {
          expect(calls.filter((c) => c.key === key).flatMap(actionsFor)).toContain(action);
          named.add(key);
        }
      }
    }
    for (const key of Object.keys(LISTS[kind].answers)) {
      const answers = new Proxy(LISTS[kind].answers, { get: (own, k: string) => (k === key ? refused : (own[k] ?? refused)) });
      const { value, calls } = await onStubs(answers, (backend) => backend.allExposureFacts(kind));
      expect(value.missing.map((m) => m.action)).toEqual(actionsFor(calls.find((c) => c.key === key)!));
    }
  });

  it("are in the policy, and the policy has no other ones for this tool", () => {
    const allowed = Statement.filter((s) => s.Effect === "Allow").flatMap((s) => s.Action);
    const all = [...new Set([...Object.values(used).flat(), ...listing])].sort();
    expect(all.filter((a) => !allowed.includes(a))).toEqual([]);
    const own = Statement.filter((s) => s.Sid.startsWith("Exposure")).flatMap((s) => s.Action);
    expect(own.filter((a) => !all.includes(a))).toEqual([]);
  });

  it("keep the values of API keys closed", () => {
    const paths = Statement.filter((s) => [s.Action].flat().some((a) => /^(apigateway:|\*)/.test(a))).flatMap((s) => s.Resource);
    expect(paths.length).toBeGreaterThan(0);
    for (const p of paths) expect(p).toMatch(/^arn:aws:apigateway:\*::\/(restapis|apis|domainnames)(\/\*\/[a-z]+(\/\*)?)?$/);
  });

  it("stand in the document as they stand in the policy file", () => {
    const [, policy] = /```json\n([\s\S]*?)\n```/.exec(doc) ?? [];
    expect(JSON.parse(policy)).toEqual({ Version: "2012-10-17", Statement });
  });

  it("fit into one managed policy", () => {
    expect(JSON.stringify({ Version: "2012-10-17", Statement }).replace(/\s/g, "").length).toBeLessThan(6144);
  });
});
