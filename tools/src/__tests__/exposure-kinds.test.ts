import { describe, it, expect } from "vitest";
import { RUNS } from "./exposure-cases.js";
import { CASES as DATA, KEY } from "./exposure-data-cases.js";
import { eni, NLB } from "./exposure-database-cases.js";
import { address, CASES as EDGE, NEXT, PRIVATE, records, SECRETS, twoZones, values, zones } from "./exposure-edge-cases.js";
import { CASES as SERVICE } from "./exposure-service-cases.js";
import { ACCOUNTS, allow, ANY, CLOSED, EVERYONE, fail, LISTED, ME, network, OTHER, policy, SECRET, stubbed, UNKNOWN, type Answer, type Input } from "./exposure-stubs.js";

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
    ["lambda-function", { GetPolicy: () => ({ Policy: secretPolicy }) }],
    ["ssm-document", { GetResourcePolicies: () => ({ Policies: [{ Policy: secretPolicy }] }), DescribeDocumentPermission: () => ({ AccountIds: [] }) }],
    ["opensearch", { DescribeDomain: () => ({ DomainStatus: { AccessPolicies: secretPolicy } }) }],
    ["api-gateway", { GetRestApis: () => ({ items: [{ id: "example123", policy: secretPolicy }] }) }],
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

describe("services at the edge", () => {
  it.each(SECRETS)("keeps secrets out of the answer: $kind", async ({ kind, id, answers }) => {
    const { result } = await stubbed(kind, { ...network, ...answers }, id);
    expect(result.notRead).toEqual([]);
    expect(JSON.stringify(result)).not.toContain(SECRET);
  });

  it("asks AWS Global Accelerator in its own Region, and names ten endpoints and a count", async () => {
    const { kind, id, open } = EDGE.find((c) => c.kind === "global-accelerator")!;
    const ids = Array.from({ length: 12 }, (_, n) => ({ EndpointId: `i-${n}example` }));
    const many = { ListEndpointGroups: () => ({ EndpointGroups: [{ EndpointGroupRegion: "eu-west-1", EndpointDescriptions: ids }] }) };
    const { result, calls } = await stubbed(kind, { ...open, ...many }, id);
    expect(new Set(calls.map((c) => c.region))).toEqual(new Set(["us-west-2"]));
    expect(result.eventsRegion).toBe("us-west-2");
    expect(result.openings).toEqual([{ protocol: "tcp", fromPort: 443, toPort: 443, source: "0.0.0.0/0" }]);
    expect(result.paths[0].steps[0].detail).toContain("ec2-instance i-9example in eu-west-1, and 2 more");
  });

  it.each([
    ["global-accelerator", "us-gov-west-1", undefined],
    ["global-accelerator", "cn-north-1", undefined],
    ["dns-record", "us-gov-east-1", "us-gov-west-1"],
    ["dns-record", "cn-north-1", "cn-northwest-1"],
    ["dns-record", "us-iso-east-1", undefined],
    ["cloudfront-distribution", "cn-north-1", "cn-northwest-1"],
    ["cloudfront-distribution", "us-gov-west-1", undefined],
  ] as const)("asks for %s from %s in the Region %s of the partition", async (kind, from, region) => {
    const { id, open } = [...EDGE, ...SERVICE].find((c) => c.kind === kind)!;
    const { result, calls } = await stubbed(kind, open, id, from);
    expect(new Set(calls.map((c) => c.region))).toEqual(new Set(region ? [region] : []));
    expect(result.eventsRegion).toBe(region);
    if (!region) expect(result.notRead[0].reason).toContain(`in the partition of ${from}`);
  });

  it("says when Amazon Lightsail is not in the Region", async () => {
    const down = { GetInstance: fail("Error"), GetRelationalDatabase: fail("Error") };
    const { result } = await stubbed("lightsail", down, "example", "me-south-1");
    expect(result.verdict).toBe(UNKNOWN);
    expect(result.notRead[0]).toMatchObject({ call: "Amazon Lightsail in me-south-1" });
  });

  it.each(NEXT)("names the next check for a record that leads to %s", async (target, next) => {
    for (const record of [{ AliasTarget: { DNSName: `${target}.` } }, ...["CNAME", "HTTPS", "SVCB"].map((Type) => ({ Type, ResourceRecords: [{ Value: Type === "CNAME" ? target : `1 ${target}.` }] }))]) {
      const { result } = await stubbed("dns-record", records({ Name: "www.example.com.", Type: "A", ...record }), "www.example.com");
      expect(result.verdict).toBe(UNKNOWN);
      expect(result.eventsRegion).toBe("us-east-1");
      expect(result.paths[0].steps[0]).toMatchObject({ result: "not read", detail: expect.stringContaining(`with the kind ${next}. `) });
    }
  });
});

describe("a DNS name", () => {
  const detailsOf = async (answers: Record<string, Answer>) => {
    const { result } = await stubbed("dns-record", answers, "app.dev.example.com");
    return { result, details: result.paths.map((p) => p.steps[0].detail) };
  };
  const own = address("app.dev.example.com.");

  it("without a record says so, and that another provider can answer", async () => {
    const { details } = await detailsOf(records(address("apt.dev.example.com.")));
    expect(details).toEqual([expect.stringMatching(/^no record and no wildcard .*Another DNS provider can still answer/)]);
  });

  it("in no public zone of the account says so, although AWS returns the zones after it", async () => {
    const { result } = await detailsOf(zones(PRIVATE, { Id: "/hostedzone/ZOTHER", Name: "example.org." }));
    expect(result.notRead).toMatchObject([{ call: "public zone of app.dev.example.com" }]);
  });

  it("keeps what other zones say when one zone can't be read", async () => {
    const answers = twoZones([own]);
    const child = (i: Input) => (i.HostedZoneId === "ZCHILD" ? fail("AccessDeniedException")(i) : answers.ListResourceRecordSets(i));
    const { result, details } = await detailsOf({ ...answers, ListResourceRecordSets: child });
    expect(details).toEqual([expect.stringContaining("203.0.113.10")]);
    expect(result.notRead).toMatchObject([{ action: "route53:ListResourceRecordSets" }]);
  });

  it("keeps what it found when a later search for zones fails", async () => {
    const answers = twoZones([], [own]);
    const parent = (i: Input) => (i.DNSName === "example.com" ? fail("Throttling")(i) : answers.ListHostedZonesByName(i));
    const { result, details } = await detailsOf({ ...answers, ListHostedZonesByName: parent });
    expect(details).toEqual([expect.stringContaining("203.0.113.10")]);
    expect(result.notRead).toMatchObject([{ action: "route53:ListHostedZonesByName" }]);
  });

  it("counts mail servers after the tenth, and names none for a dot", async () => {
    const mx = (...all: string[]) => records({ ...own, Type: "MX", ...values(...all) });
    expect((await detailsOf(mx(...Array.from({ length: 11 }, (_, n) => `10 mx${n}.example.net.`)))).details[0]).toContain("The record has 11 values");
    expect((await detailsOf(mx("0 ."))).details).toEqual(["its target is a dot, which says that the service of this record is not offered here. Other records of the name can still lead somewhere"]);
  });
});

describe("a function", () => {
  const { id, open } = SERVICE.find((c) => c.kind === "lambda-function")!;
  const stepsFor = async (...statements: object[]) => {
    const { result } = await stubbed("lambda-function", { ...open, GetPolicy: () => ({ Policy: policy(...statements) }) }, id);
    return JSON.stringify(result.paths);
  };

  it("names what everybody and another account can do with it", async () => {
    const steps = await stepsFor(allow("*", undefined, "lambda:InvokeFunction"), allow({ AWS: OTHER }, undefined, ["lambda:UpdateFunctionCode", "lambda:InvokeFunctionUrl"]));
    expect(steps).toContain("every AWS account can use the function. The policy allows lambda:InvokeFunction\"");
    expect(steps).toMatch(/names 444455556666.* It allows lambda:UpdateFunctionCode"/);
  });

  it("says when a policy gives others only half of what a URL with IAM needs", async () => {
    const urls = { ListFunctionUrlConfigs: () => ({ FunctionUrlConfigs: [{ AuthType: "AWS_IAM" }] }) };
    const GetPolicy = () => ({ Policy: policy(allow({ AWS: OTHER }, undefined, "lambda:InvokeFunctionUrl")) });
    const { result } = await stubbed("lambda-function", { ...open, ...urls, GetPolicy }, id);
    expect(result.access?.reason).toContain("It gives them one of two permissions");
  });

  it("leaves out an action that is no action", async () => {
    expect(await stepsFor(allow("*", undefined, ["lambda:*", `${SECRET} and more text`]))).not.toContain(SECRET);
  });

  it("answers fast for an action with many wildcards", async () => {
    expect(await stepsFor(allow("*", undefined, `${"*?".repeat(12)}x`))).toContain("every AWS account");
  }, 2000);
});

it.each([
  ["A", "203.0.113.10", "it leads to 203.0.113.10. Next, check each public address"],
  ["AAAA", "2600:1f14::7", "it leads to 2600:1f14::7. Next, check each public address"],
  ["HTTPS", "1 . alpn=h2", "it leads to www.example.com. Next"],
  ["HTTPS", "0 .", "its target is a dot"],
  ["CNAME", "example.us-east-1.elasticbeanstalk.com", "or without one its instance with the kind ec2-instance"],
])("says where a record of the type %s leads", async (Type, Value, text) => {
  const { result } = await stubbed("dns-record", records({ Name: "www.example.com.", Type, ResourceRecords: [{ Value }] }), "www.example.com");
  expect(result.paths[0].steps[0].detail).toContain(text);
});

describe("endpoints of a service", () => {
  const answerOf = (kind: string, name: string) => {
    const { id, open, rows } = SERVICE.find((c) => c.kind === kind)!;
    const [, changes] = rows.find((r) => r[0] === name)!;
    return stubbed(kind as "opensearch", { ...open, ...changes }, id);
  };

  it("names ten open methods, those for browsers last, and counts the rest", async () => {
    const { id, open } = SERVICE.find((c) => c.kind === "api-gateway")!;
    const paths = Array.from({ length: 11 }, (_, i) => [`/path-${i}`, { OPTIONS: { authorizationType: "NONE" }, GET: { authorizationType: "NONE" } }]);
    const { result } = await stubbed("api-gateway", { ...open, GetDeployment: () => ({ apiSummary: Object.fromEntries(paths) }) }, id);
    expect(result.access?.reason).toContain("GET /path-0, GET /path-1,");
    expect(result.access?.reason).toContain("GET /path-9, and 12 more");
    expect(result.access?.reason).not.toContain("only OPTIONS");
  });

  it.each([
    ["api-gateway", "with an API key only", "weak"],
    ["api-gateway", "with an open method that only browsers call first", "only OPTIONS methods"],
    ["api-gateway", "behind a custom domain name only", "that lead here: api.example.com"],
    ["api-gateway", "with the default endpoint off and routing rules", "routing rules of api.example.com"],
    ["api-gateway", "with the default endpoint off, and mappings that can't be read", "/domainnames/{name}/apimappings: AccessDeniedException"],
    ["api-gateway", "whose stages can't be read", "apigateway:GET on /restapis/{id}/stages: AccessDeniedException"],
    ["opensearch", "collection with public Dashboards only", "OpenSearch Dashboards of the collection"],
    ["cloudfront-distribution", "with signed URLs on some behaviors", "/a/*"],
    ["cloudfront-distribution", "with tenants", "distribution tenants"],
  ])("says for %s %s: %s %s", async (kind, name, text) => {
    expect(JSON.stringify((await answerOf(kind, name)).result)).toContain(text);
  });

  it("names a web ACL, a geo restriction, and an S3 origin without origin access control", async () => {
    const config = {
      Enabled: true,
      DefaultCacheBehavior: { TargetOriginId: "a" },
      WebACLId: "arn:aws:wafv2:us-east-1:111122223333:global/webacl/example-acl/0",
      Restrictions: { GeoRestriction: { RestrictionType: "whitelist", Items: ["SE", "NO"] } },
      Origins: {
        Items: [
          { Id: "a", DomainName: "plain.s3.amazonaws.com", S3OriginConfig: { OriginAccessIdentity: "" }, OriginAccessControlId: "" },
          { Id: "b", DomainName: "older.s3.amazonaws.com", S3OriginConfig: { OriginAccessIdentity: "origin-access-identity/cloudfront/EXAMPLE" } },
        ],
      },
    };
    const { result, calls } = await stubbed("cloudfront-distribution", { GetDistribution: () => ({ Distribution: { DistributionConfig: config } }) }, "EEXAMPLE");
    const { detail } = result.paths[0].steps[0];
    for (const text of ["web ACL example-acl", "allows only SE, NO", "S3 origins without origin access control or an origin access identity: plain.s3.amazonaws.com"]) expect(detail).toContain(text);
    expect(detail).not.toContain("older");
    expect([result.eventsRegion, calls[0].region]).toEqual(["us-east-1", "us-east-1"]);
  });

  it("asks for up to 500 REST APIs at a time", async () => {
    const { id, open } = SERVICE.find((c) => c.kind === "api-gateway")!;
    const { calls } = await stubbed("api-gateway", open, id);
    expect(calls.find((c) => c.command === "GetRestApis")?.input.limit).toBe(500);
  });

  it("reads mappings ten at a time, up to the first domain name without a client certificate", async () => {
    const { id, open } = SERVICE.find((c) => c.kind === "api-gateway")!;
    const Items = Array.from({ length: 40 }, (_, n) => ({ DomainName: `${n}.example.com`, ...(n === 3 ? { MutualTlsAuthentication: { TruststoreUri: "s3://example/a.pem" } } : {}) }));
    let [running, most] = [0, 0];
    const GetApiMappings = async (i: Input) => {
      most = Math.max(most, ++running);
      await new Promise((done) => setTimeout(done));
      running--;
      return { Items: /^(3|12)\./.test(String(i.DomainName)) ? [{ ApiId: id }] : [] };
    };
    const GetRestApis = () => ({ items: [{ id, disableExecuteApiEndpoint: true }] });
    const { result, calls } = await stubbed("api-gateway", { ...open, GetRestApis, GetDomainNames: () => ({ Items }), GetApiMappings }, id);
    expect(result.access?.who).toBe("anyone");
    expect(most).toBe(10);
    expect(calls.filter((c) => c.command === "GetApiMappings")).toHaveLength(20);
  });

  it("asks for a domain in the Region of its ARN, and for none of another account", async () => {
    const { open } = SERVICE.find((c) => c.kind === "opensearch")!;
    const { result, calls } = await stubbed("opensearch", open, "arn:aws:es:eu-west-1:111122223333:domain/logs");
    expect(calls.find((c) => c.command === "DescribeDomain")?.region).toBe("eu-west-1");
    expect(result.eventsRegion).toBe("eu-west-1");
    const { result: other, calls: none } = await stubbed("opensearch", {}, `arn:aws:es:us-east-1:${OTHER}:domain/logs`);
    expect(other.verdict).toBe(UNKNOWN);
    expect(none.map((c) => c.command)).toEqual(["GetCallerIdentity"]);
  });

  it("asks only for a domain when the ID says so", async () => {
    const { open } = SERVICE.find((c) => c.kind === "opensearch")!;
    const { calls } = await stubbed("opensearch", open, "domain/logs");
    expect(calls.map((c) => c.command)).not.toContain("BatchGetCollection");
    expect(calls[0].input).toEqual({ DomainName: "logs" });
  });

  it("asks only the service in the ARN", async () => {
    const { open } = SERVICE.find((c) => c.kind === "opensearch")!;
    const { calls } = await stubbed("opensearch", open, "arn:aws:es:us-east-1:111122223333:domain/logs");
    expect(new Set(calls.map((c) => c.command))).toEqual(new Set(["DescribeDomain", "GetCallerIdentity"]));
    const { calls: serverless } = await stubbed("opensearch", open, "arn:aws:aoss:us-east-1:111122223333:collection/example0");
    expect(serverless.filter((c) => c.service !== "STS").map((c) => c.input)).toEqual([{ ids: ["example0"] }]);
  });

  it("asks for no domain when the name is too long for one", async () => {
    const { open } = SERVICE.find((c) => c.kind === "opensearch")!;
    const { calls } = await stubbed("opensearch", open, "example-with-more-than-28-letters");
    expect(calls.map((c) => c.command)).toEqual(["BatchGetCollection"]);
  });

  it.each([
    ["cloudfront-distribution", "example.cloudfront.net", "the distribution ID or the ARN"],
    ["app-runner-service", "example", "the ARN of the service"],
  ] as const)("makes no call for %s %s, and says that it needs %s", async (kind, id, needed) => {
    const { result, calls } = await stubbed(kind, {}, id);
    expect(calls).toEqual([]);
    expect(result.verdict).toBe(UNKNOWN);
    expect(result.notRead[0].reason).toContain(needed);
  });
});
