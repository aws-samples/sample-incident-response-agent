import { describe, it, expect } from "vitest";
import { RUNS } from "./exposure-cases.js";
import { CASES as DATA, KEY } from "./exposure-data-cases.js";
import { eni, NLB } from "./exposure-database-cases.js";
import { ACCOUNTS, ANY, CLOSED, EVERYONE, fail, LISTED, ME, network, SECRET, stubbed, UNKNOWN, type Answer, type Input } from "./exposure-stubs.js";

describe("exposure_check, kind by kind", () => {
  it.each(RUNS)("$name", async ({ kind, id, answers, verdict, more }) => {
    const { result } = await stubbed(kind, answers, id);
    expect(result.verdict).toBe(verdict);
    if (typeof more === "string") expect(result.access?.who).toBe(more);
    if (Array.isArray(more)) expect(result.accounts).toEqual(more);
    expect(JSON.stringify(result)).not.toContain(SECRET);
  });
});

/** Names of fields with free text, which can hold a secret in any service. */
const FREE_TEXT = {
  ...{ Description: SECRET, Comment: SECRET, Tags: [{ Key: SECRET, Value: SECRET }], UserData: SECRET, MasterUserPassword: SECRET },
  ...{ PendingModifiedValues: { MasterUserPassword: SECRET }, Variables: { [SECRET]: SECRET }, Environment: { Variables: { KEY: SECRET } } },
};
/**
 * Adds these fields to each object of an API answer. It skips maps whose keys are data, and the
 * statements and actions of AWS WAF, where only one field may be set.
 */
function planted(answer: unknown): unknown {
  if (Array.isArray(answer)) return answer.map(planted);
  if (!answer || Object.getPrototypeOf(answer) !== Object.prototype) return answer;
  const own = Object.entries(answer).map(([k, v]) => [k, /^(apiSummary|principal|condition|\w*Statement|\w*Action)$/.test(k) ? v : planted(v)]);
  return { ...FREE_TEXT, ...Object.fromEntries(own) };
}

/** A policy whose statements hold a secret in their name and in the value of a condition. */
const secretPolicy = JSON.stringify({
  Statement: [{ Sid: SECRET, Effect: "Allow", Principal: "*", Action: "*", Condition: { StringEquals: { "aws:Referer": SECRET } } }],
});

describe("a secret in an answer of AWS", () => {
  it.each(RUNS)("stays in the reader: $name", async ({ kind, id, answers, verdict }) => {
    const withSecrets = Object.fromEntries(Object.entries(answers).map(([key, answer]) => [key, (input: Input) => planted((answer as Answer)(input))]));
    const { result } = await stubbed(kind, withSecrets, id);
    expect(result.verdict).toBe(verdict);
    expect(JSON.stringify(result)).not.toContain(SECRET);
  });

  it.each([
    ["s3-bucket", { GetBucketPolicy: () => ({ Policy: secretPolicy }) }],
    ["ssm-document", { GetResourcePolicies: () => ({ Policies: [{ Policy: secretPolicy }] }), DescribeDocumentPermission: () => ({ AccountIds: [] }) }],
  ] as const)("stays in the reader when a policy holds it: %s", async (kind, changes) => {
    const { id, answers } = RUNS.find((r) => r.kind === kind)!;
    const { result } = await stubbed(kind, { ...answers, ...changes }, id);
    expect(JSON.stringify(result).toLowerCase()).toContain("aws:referer");
    expect(JSON.stringify(result)).not.toContain(SECRET);
  });
});

it.each([...new Map(RUNS.map((r) => [r.kind, r])).values()])("sets a time limit for every call: $kind", async ({ kind, id, answers }) => {
  const { calls } = await stubbed(kind, answers, id);
  expect(calls.filter((c) => !c.hasLimit)).toEqual([]);
});

it("says that the service may be missing in the Region when its endpoint has no address", async () => {
  const failing = async (code: string) => {
    const answers = { DescribeInstances: () => { throw Object.assign(new Error("example"), { code }); } };
    return (await stubbed("ec2-instance", answers, "i-0example")).result.notRead[0].reason;
  };
  expect(await failing("ENOTFOUND")).toBe("the name of the endpoint was not found. The service may not be available in this Region");
  expect(await failing("ECONNREFUSED")).toBe("ECONNREFUSED");
});

describe("a refused read", () => {
  // Each call of each case is refused once. The answer may get worse or unknown, and it names the action.
  it.each(RUNS)("never makes an answer look safe: $name", async ({ kind, id, answers }) => {
    const { result: before, calls } = await stubbed(kind, answers, id);
    for (const key of new Set(calls.map((c) => c.key))) {
      if (!(key in answers)) continue;
      const { result } = await stubbed(kind, { ...answers, [key]: fail("AccessDeniedException") }, id);
      const worst = [ANY, EVERYONE, UNKNOWN, LISTED, ACCOUNTS, CLOSED];
      if (result.verdict !== UNKNOWN) expect(worst.indexOf(result.verdict), key).toBeLessThanOrEqual(worst.indexOf(before.verdict));
      if (before.access?.who !== "nobody") expect(result.access?.who, key).not.toBe("nobody");
      if (result.verdict !== before.verdict || result.access?.who !== before.access?.who) {
        expect(result.notRead, key).toContainEqual(expect.objectContaining({ action: expect.stringMatching(/^[a-z0-9-]+:[A-Z]/), reason: "AccessDeniedException" }));
      }
    }
  });
});

it("asks the Region of a bucket, and says where its events are", async () => {
  const { kind, id, open } = DATA.find((c) => c.kind === "s3-bucket")!;
  const { result, calls } = await stubbed(kind, open, id);
  expect(result.eventsRegion).toBe("eu-west-1");
  expect(new Set(calls.filter((c) => /Policy|Acl|Block/.test(c.command)).map((c) => c.region))).toEqual(new Set(["eu-west-1"]));
});

it("asks for a bucket of the own account, in us-east-1 when it names no Region", async () => {
  const { kind, id, open } = DATA.find((c) => c.kind === "s3-bucket")!;
  const { calls } = await stubbed(kind, { ...open, GetBucketLocation: () => ({}) }, id, "eu-north-1");
  const reads = calls.filter((c) => c.service === "S3" && c.command !== "GetBucketLocation");
  expect(reads).toHaveLength(5);
  for (const c of reads) expect(c).toMatchObject({ region: "us-east-1", input: { Bucket: "reports", ExpectedBucketOwner: ME } });
});

const bucketCase = (name: string, region?: string) => {
  const { kind, id, answers } = RUNS.find((r) => r.name === `s3-bucket: ${name}`)!;
  return stubbed(kind, answers, id, region);
};

it("names the account of Amazon CloudFront that delivers logs to a bucket", async () => {
  const { result } = await bucketCase("with an ACL for the log delivery of Amazon CloudFront");
  expect(JSON.stringify(result.paths)).toContain("awslogsdelivery");
});

it("says that an origin access identity is not in the list of the own account", async () => {
  const { result } = await bucketCase("for an origin access identity that the own account doesn't have");
  expect(JSON.stringify(result.paths)).toContain("EEXAMPLE, which is not in the list of this account");
  const { result: unread } = await bucketCase("for an origin access identity, and the own ones can't be read");
  expect(JSON.stringify(unread.paths)).not.toContain("not in the list");
});

it("points to the distributions of an origin access identity of the own account", async () => {
  const { result, calls } = await bucketCase("for an origin access identity of the own account", "eu-north-1");
  expect(result.note).toMatch(/EOWN.*distributions/);
  expect(new Set(calls.filter((c) => c.service === "CloudFront").map((c) => c.region))).toEqual(new Set(["us-east-1"]));
});

it("does not ask for the origin access identities when the policy names none", async () => {
  const { calls } = await bucketCase("shared with another account");
  expect(calls.filter((c) => c.service === "CloudFront")).toEqual([]);
});

// Without these inputs, the call returns other resources too, or leaves some out.
it.each<[string, Record<string, object>]>([
  ["rds-instance: the ARN of a cluster", { DescribeDBClusters: { DBClusterIdentifier: `arn:aws:rds:us-east-1:${ME}:cluster:orders` }, DescribeDBInstances: { Filters: [{ Name: "db-cluster-id", Values: ["arn:cluster"] }] } }],
  ["redshift: a cluster open to everybody", { DescribeClusters: { ClusterIdentifier: "example" }, DescribeClusterSubnetGroups: { ClusterSubnetGroupName: "example-subnets" } }],
  ["dms-instance: open to everybody", { DescribeReplicationInstances: { Filters: [{ Name: "replication-instance-id", Values: ["example"] }] } }],
  ["resource-policy: analyzed and closed", { ListFindings: { analyzerArn: "arn:example", filter: { resource: { eq: [KEY] } } }, GetAnalyzedResource: { analyzerArn: "arn:example", resourceArn: KEY } }],
  ["ec2-instance: open to everybody", { DescribeInstances: { InstanceIds: ["i-0example"], IncludeManagedResources: true } }],
  ["ec2-instance: with an Elastic IP address in a delegated prefix", { DescribeAddresses: { Filters: [{ Name: "network-interface-id", Values: ["eni-0example"] }] } }],
  ["network-interface: open to everybody", { DescribeNetworkInterfaces: { NetworkInterfaceIds: ["eni-0example"], IncludeManagedResources: true } }],
  ["load-balancer: without a group", { DescribeNetworkInterfaces: { Filters: [{ Name: "attachment.instance-id", Values: ["i-0example"] }, { Name: "vpc-id", Values: ["vpc-0example"] }], IncludeManagedResources: true } }],
])("asks for the right resource only: %s", async (name, inputs) => {
  const { kind, id, answers } = RUNS.find((r) => r.name === name)!;
  const { calls } = await stubbed(kind, answers, id);
  for (const [command, input] of Object.entries(inputs)) expect(calls.find((c) => c.command === command)?.input).toEqual(input);
});

describe("an ARN of a Systems Manager document", () => {
  const { kind, open } = DATA.find((c) => c.kind === "ssm-document")!;

  it.each([
    ["is read in its own Region", `arn:aws:ssm:eu-west-1:${ME}:document/example`, ["eu-west-1", "eu-west-1"], CLOSED],
    ["of another account is not read", "arn:aws:ssm:us-east-1:444455556666:document/example", [], UNKNOWN],
  ])("%s", async (_name, arn, regions, verdict) => {
    const { result, calls } = await stubbed(kind, open, arn);
    expect(calls.filter((c) => c.service === "SSM").map((c) => c.region)).toEqual(regions);
    expect(result.verdict).toBe(verdict);
  });
});

describe("a bucket behind Amazon CloudFront", () => {
  it("points to the distribution of the own account that the policy names", async () => {
    const { kind, id, answers } = RUNS.find((r) => r.name === "s3-bucket: without a policy and with ACLs off")!;
    const Condition = { StringEquals: { "AWS:SourceArn": `arn:aws:cloudfront::${ME}:distribution/EEXAMPLE` } };
    const Statement = [{ Effect: "Allow", Principal: { Service: "cloudfront.amazonaws.com" }, Action: "s3:GetObject", Resource: "*", Condition }];
    const named = { GetBucketPolicy: () => ({ Policy: JSON.stringify({ Statement }) }), GetBucketPolicyStatus: () => ({ PolicyStatus: { IsPublic: false } }) };
    const { result } = await stubbed(kind, { ...answers, ...named }, id);
    expect(result).toMatchObject({ verdict: CLOSED, note: expect.stringContaining("EEXAMPLE") });
  });
});

describe("a resource policy", () => {
  const { kind, id, open } = DATA.find((c) => c.kind === "resource-policy")!;

  it("names the identity provider of a role, and not the account that both are in", async () => {
    const Federated = `arn:aws:iam::${ME}:oidc-provider/token.actions.githubusercontent.com`;
    const found = { status: "ACTIVE", isPublic: false, principal: { Federated }, action: ["sts:AssumeRoleWithWebIdentity"] };
    const { result } = await stubbed(kind, { ...open, ListFindings: () => ({ findings: [found] }) }, id);
    expect(result).toMatchObject({ verdict: ACCOUNTS, accounts: [Federated] });
  });

  it("is read in the Region of its ARN, and names the zone of trust, the times and only the keys of conditions", async () => {
    const found = { status: "ARCHIVED", isPublic: true, principal: { AWS: "*" }, action: ["kms:Decrypt"], condition: { "aws:UserAgent": "example-value", "aws:PrincipalTag/free text": "x" } };
    const createdAt = new Date("2026-12-01T10:00:00Z");
    const { result, calls } = await stubbed(kind, { ...open, ListFindings: () => ({ findings: [{ ...found, createdAt, updatedAt: createdAt }] }) }, id);
    expect(new Set(calls.filter((c) => c.service === "AccessAnalyzer").map((c) => c.region))).toEqual(new Set(["eu-west-1"]));
    const text = JSON.stringify(result.paths);
    for (const part of ["zone of trust", "archived", "Found 2026-12-01", "aws:UserAgent"]) expect(text).toContain(part);
    expect(text).not.toContain("example-value");
    expect(text).not.toContain("free text");
  });

  it.each([
    ["of a type that is not covered", "arn:aws:ssm:us-east-1:111122223333:document/example", "doesn't cover this type"],
    ["of a type that is covered, but not analyzed", id, "nothing shows that this resource was analyzed"],
    ["given without its ARN", "example", "needs the ARN"],
  ])("without a finding, %s, says why the answer is unknown", async (_name, arn, reason) => {
    const { result } = await stubbed(kind, { ...open, ListFindings: () => ({ findings: [] }), GetAnalyzedResource: fail("ResourceNotFoundException") }, arn);
    expect(result.verdict).toBe(UNKNOWN);
    expect(result.notRead[0].reason).toContain(reason);
  });

  it("that is closed says when it was analyzed, and what the zone of trust hides", async () => {
    const { result } = await stubbed(kind, { ...open, ListFindings: () => ({ findings: [] }) }, id);
    expect(result.verdict).toBe(CLOSED);
    const { step, detail } = result.paths[0].steps[0];
    expect(step).toContain("account of the analyzer, its zone of trust");
    expect(detail).toContain("analyzed 2026-12-03");
    expect(detail).toContain("Sharing inside the zone of trust is not reported");
  });
});

it.each([
  ["example-document", "us-east-1", "arn:aws:ssm:us-east-1:111122223333:document/example-document"],
  ["arn:aws:ssm:us-east-1:111122223333:document/example-document", "us-east-1", "arn:aws:ssm:us-east-1:111122223333:document/example-document"],
  ["example-document", "cn-north-1", "arn:aws-cn:ssm:cn-north-1:111122223333:document/example-document"],
  ["example-document", "us-gov-west-1", "arn:aws-us-gov:ssm:us-gov-west-1:111122223333:document/example-document"],
  ["example-document", "us-iso-east-1", undefined],
])("asks for the document %s in %s by its name, and for its policy by its ARN", async (given, region, arn) => {
  const { kind, open } = DATA.find((c) => c.kind === "ssm-document")!;
  const { result, calls } = await stubbed(kind, open, given, region);
  expect(calls.find((c) => c.command === "DescribeDocumentPermission")?.input.Name).toBe("example-document");
  expect(calls.find((c) => c.command === "GetResourcePolicies")?.input.ResourceArn).toBe(arn);
  expect(result.verdict).toBe(arn ? CLOSED : UNKNOWN);
});

it.each([
  ["aws", "us-east-1"],
  ["aws-us-gov", "us-gov-west-1"],
  ["aws-cn", "eu-west-1"],
])("says where CloudTrail records a change of a role in the partition %s", async (partition, region) => {
  const { kind, open } = DATA.find((c) => c.kind === "resource-policy")!;
  const { result } = await stubbed(kind, open, `arn:${partition}:iam::111122223333:role/example`, "eu-west-1");
  expect(result.eventsRegion).toBe(region);
});

describe("the owner of a network interface", () => {
  const attached = { Attachment: { InstanceId: "i-0example" } };
  it.each([
    ["an instance", attached, "the EC2 instance i-0example."],
    ["an EKS node", { ...attached, Description: "aws-K8S-i-0example" }, "a node whose Amazon EKS pods"],
    ["an EKS pod", { InterfaceType: "branch", Description: "aws-k8s-branch-eni" }, "an Amazon EKS pod"],
    ["somebody who writes like Amazon ECS", { Description: "arn:aws:ecs:us-east-1:111122223333:attachment/example-secret" }, "an unknown owner"],
    ["an ECS task", { Description: "arn:aws:ecs:us-east-1:111122223333:attachment/0a1b2c3d-0000-4000-8000-0a1b2c3d4e5f" }, "an Amazon ECS task, attachment 0a1b2c3d-0000-4000-8000-0a1b2c3d4e5f"],
    ["a Network Load Balancer", NLB, "the Network Load Balancer example-nlb. Next, check it with the kind load-balancer"],
    ["an Application Load Balancer", { Description: "ELB app/example-alb/0", RequesterId: "amazon-elb" }, "the Application Load Balancer example-alb."],
    ["a Classic Load Balancer", { Description: "ELB example-clb", RequesterId: "amazon-elb" }, "the Classic Load Balancer example-clb."],
    ["a load balancer without a known name", { InterfaceType: "network_load_balancer" }, "a load balancer that its description does not name."],
    ["a NAT gateway", { InterfaceType: "nat_gateway", Description: "Interface for NAT Gateway nat-0example" }, "the NAT gateway nat-0example."],
    ["Lambda", { InterfaceType: "lambda" }, "AWS Lambda functions"],
    ["a VPC endpoint", { InterfaceType: "vpc_endpoint", Description: "VPC Endpoint Interface vpce-0example" }, "the VPC endpoint vpce-0example."],
    ["a Gateway Load Balancer endpoint", { InterfaceType: "gateway_load_balancer_endpoint", Description: "VPC Endpoint Interface vpce-0example" }, "the VPC endpoint vpce-0example."],
    ["a VPC endpoint whose description names its service", { InterfaceType: "vpc_endpoint", Description: "VPC Endpoint Interface vpce-svc-0example" }, "a VPC endpoint that its description does not name."],
    ["a VPC endpoint without a known ID", { InterfaceType: "vpc_endpoint", Description: "and more text" }, "a VPC endpoint that its description does not name."],
    ["somebody else", { Description: "ELB app/example/0 and more text", RequesterId: "444455556666" }, "an unknown owner. Its type is interface, and 444455556666 created it."],
  ])("is %s", async (_name, over, owner) => {
    const { result } = await stubbed("network-interface", { ...network, ...eni(over) }, "eni-0example");
    expect(result.note).toContain(owner);
    expect(result.note).not.toContain("more text");
  });
});

describe("a resource that can't be looked up by its name alone", () => {
  it("asks for pages when it searches for an address", async () => {
    const { calls } = await stubbed("network-interface", { DescribeAddresses: () => ({}), DescribeNetworkInterfaces: () => ({}) }, "203.0.113.10");
    const searches = calls.filter((c) => c.command === "DescribeNetworkInterfaces");
    expect(searches.map((c) => c.input.MaxResults)).toEqual([1000, 1000]);
  });

  it("does not take a Classic Load Balancer of this Region for one of another", async () => {
    const { result, calls } = await stubbed("load-balancer", {}, "arn:aws:elasticloadbalancing:eu-west-1:111122223333:loadbalancer/web");
    expect([result.verdict, calls.length]).toEqual([UNKNOWN, 0]);
    expect(result.notRead[0].reason).toContain("it is in eu-west-1");
  });

  it("does not take a Classic Load Balancer of this account for one of another", async () => {
    const own = { ClassicDescribeLoadBalancers: () => ({ LoadBalancerDescriptions: [{ Scheme: "internal" }] }) };
    const { result } = await stubbed("load-balancer", own, "arn:aws:elasticloadbalancing:us-east-1:444455556666:loadbalancer/web");
    expect(result.verdict).toBe(UNKNOWN);
  });

  it("warns about the earlier owner of an Elastic IP address that nothing uses", async () => {
    const { result } = await stubbed("network-interface", { DescribeAddresses: () => ({ Addresses: [{ PublicIp: "203.0.113.10" }] }) }, "203.0.113.10");
    expect(result).toMatchObject({ verdict: CLOSED, note: expect.stringContaining("can have belonged to another resource") });
  });

  it("says that the address of an Amazon EKS pod can't be found", async () => {
    const { result } = await stubbed("network-interface", { DescribeNetworkInterfaces: () => ({}) }, "2600:1f14::7");
    expect(result.notRead[0].reason).toContain("Amazon EKS pod");
  });
});
