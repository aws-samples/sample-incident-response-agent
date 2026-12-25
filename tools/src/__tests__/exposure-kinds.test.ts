import { describe, it, expect } from "vitest";
import { RUNS } from "./exposure-cases.js";
import { eni, NLB } from "./exposure-database-cases.js";
import { ACCOUNTS, ANY, CLOSED, EVERYONE, fail, LISTED, network, SECRET, stubbed, UNKNOWN, type Answer, type Input } from "./exposure-stubs.js";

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

describe("a secret in an answer of AWS", () => {
  it.each(RUNS)("stays in the reader: $name", async ({ kind, id, answers, verdict }) => {
    const withSecrets = Object.fromEntries(Object.entries(answers).map(([key, answer]) => [key, (input: Input) => planted((answer as Answer)(input))]));
    const { result } = await stubbed(kind, withSecrets, id);
    expect(result.verdict).toBe(verdict);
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
