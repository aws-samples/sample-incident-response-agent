import { describe, it, expect } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { LocalBundleBackend } from "../backends/local-bundle.js";
import type { ExposureKind } from "../exposure.js";
import { stubbed, type Answer, type Answers, type Input } from "./exposure-stubs.js";
import { registerTools } from "../tools.js";


const SUBNET = "subnet-0example";
const VPC = "vpc-0example";
const anywhere = [{ CidrIp: "0.0.0.0/0" }];
const tcp = (port: number, ranges: object = { IpRanges: anywhere }) => ({
  IpProtocol: "tcp",
  FromPort: port,
  ToPort: port,
  ...ranges,
});

/** An account in which a public instance and an internet-facing load balancer let everybody in. */
const account: Answers = {
  DescribeInstances: () => ({
    Reservations: [
      {
        Instances: [
          {
            NetworkInterfaces: [
              {
                NetworkInterfaceId: "eni-0example",
                SubnetId: SUBNET,
                VpcId: VPC,
                Groups: [{ GroupId: "sg-0example" }],
                Association: { PublicIp: "203.0.113.10" },
              },
            ],
          },
        ],
      },
    ],
  }),
  DescribeAddresses: () => ({ Addresses: [] }),
  DescribeRouteTables: () => ({
    RouteTables: [{ Routes: [{ GatewayId: "igw-0example", DestinationCidrBlock: "0.0.0.0/0", State: "active" }] }],
  }),
  DescribeVpcBlockPublicAccessOptions: () => ({ VpcBlockPublicAccessOptions: { InternetGatewayBlockMode: "off" } }),
  DescribeVpcBlockPublicAccessExclusions: () => ({ VpcBlockPublicAccessExclusions: [] }),
  DescribeNetworkAcls: () => ({
    NetworkAcls: [
      {
        Entries: [
          { RuleNumber: 100, RuleAction: "allow", Protocol: "-1", CidrBlock: "0.0.0.0/0", Egress: false },
          { RuleNumber: 1, RuleAction: "deny", Protocol: "-1", CidrBlock: "0.0.0.0/0", Egress: true },
        ],
      },
    ],
  }),
  DescribeSecurityGroups: () => ({ SecurityGroups: [{ IpPermissions: [tcp(443)] }] }),
  DescribeLoadBalancers: () => ({ LoadBalancers: [loadBalancer()] }),
  ClassicDescribeLoadBalancers: () => ({ LoadBalancerDescriptions: [] }),
  ClassicDescribeTags: () => ({ TagDescriptions: [] }),
  DescribeListeners: () => ({
    Listeners: [{ Protocol: "TCP", Port: 443, DefaultActions: [{ TargetGroupArn: "tg" }] }],
  }),
  GetWebACLForResource: () => ({}),
  DescribeTargetGroupAttributes: () => ({ Attributes: [{ Key: "preserve_client_ip.enabled", Value: "true" }] }),
  DescribeTargetHealth: () => ({ TargetHealthDescriptions: [{ Target: { Id: "i-0example", Port: 8443 } }] }),
  DescribeNetworkInterfaces: () => ({ NetworkInterfaces: [networkInterface("i-0example")] }),
};

function networkInterface(InstanceId: string, GroupId = "sg-0target", DeviceIndex = 0) {
  return { Attachment: { InstanceId, DeviceIndex }, Groups: [{ GroupId }] };
}

function loadBalancer(over: object = {}) {
  return {
    LoadBalancerArn: "arn:web",
    LoadBalancerName: "web",
    Type: "network",
    Scheme: "internet-facing",
    IpAddressType: "ipv4",
    VpcId: VPC,
    SecurityGroups: ["sg-0example"],
    AvailabilityZones: [{ SubnetId: SUBNET }],
    ...over,
  };
}

/** Read and judge a resource in the account above, with some answers replaced. */
const check = async (kind: ExposureKind, changes: Answers = {}, id = "x") => (await stubbed(kind, { ...account, ...changes }, id)).result;

/** Route, groups, and network ACL that let every IPv6 client in. */
const openIpv6: Answers = {
  DescribeRouteTables: () => ({
    RouteTables: [{ Routes: [{ GatewayId: "igw-0example", DestinationIpv6CidrBlock: "::/0" }] }],
  }),
  DescribeSecurityGroups: () => ({
    SecurityGroups: [{ IpPermissions: [tcp(443, { Ipv6Ranges: [{ CidrIpv6: "::/0" }] })] }],
  }),
  DescribeNetworkAcls: () => ({
    NetworkAcls: [{ Entries: [{ RuleNumber: 1, RuleAction: "allow", Protocol: "-1", Ipv6CidrBlock: "::/0" }] }],
  }),
};

const notFound: Answer = () => {
  throw Object.assign(new Error("does not exist"), { name: "InvalidInstanceID.NotFound" });
};
const refuse: Answer = () => {
  throw Object.assign(new Error("not authorized"), { name: "UnauthorizedOperation" });
};
const block = (mode: string) => ({
  DescribeVpcBlockPublicAccessOptions: () => ({ VpcBlockPublicAccessOptions: { InternetGatewayBlockMode: mode } }),
});
const exclude = (InternetGatewayExclusionMode: string, resource: string, State = "create-complete") => ({
  DescribeVpcBlockPublicAccessExclusions: () => ({
    VpcBlockPublicAccessExclusions: [
      { State, InternetGatewayExclusionMode, ResourceArn: `arn:aws:ec2:us-east-1:111122223333:${resource.split("-")[0]}/${resource}` },
    ],
  }),
});

describe("exposure of a resource that is not found", () => {
  it.each<[ExposureKind, string, string]>([
    ["ec2-instance", "DescribeInstances", "another Region"],
    ["load-balancer", "DescribeLoadBalancers", "another Region"],
    ["load-balancer", "ClassicDescribeLoadBalancers", "another Region"],
    ["eks-endpoint", "DescribeCluster", "another Region"],
  ])("is unknown for %s", async (kind, call, reason) => {
    const r = await check(kind, { DescribeLoadBalancers: () => ({ LoadBalancers: [] }), [call]: notFound });
    expect(r.verdict).toBe("unknown");
    expect(r.notRead[0].reason).toContain(reason);
  });

});

describe("exposure of an EC2 instance from live reads", () => {
  it.each<[string, Answers, string]>([
    ["an open path", {}, "reachable from any address"],
    ["the block for inbound traffic", block("block-ingress"), "not exposed"],
    ["the block in both directions", block("block-bidirectional"), "not exposed"],
    ["an exclusion for the subnet", { ...block("block-ingress"), ...exclude("allow-bidirectional", SUBNET) }, "reachable from any address"],
    ["an exclusion for the VPC", { ...block("block-ingress"), ...exclude("allow-bidirectional", VPC) }, "reachable from any address"],
    ["an exclusion for outbound traffic", { ...block("block-bidirectional"), ...exclude("allow-egress", SUBNET) }, "not exposed"],
    ["an exclusion for another subnet", { ...block("block-ingress"), ...exclude("allow-bidirectional", "subnet-0other") }, "not exposed"],
    [
      "a block that is still being switched on",
      {
        DescribeVpcBlockPublicAccessOptions: () => ({
          VpcBlockPublicAccessOptions: { InternetGatewayBlockMode: "block-ingress", State: "update-in-progress" },
        }),
      },
      "unknown",
    ],
    [
      "an exclusion while the block is being switched on",
      {
        DescribeVpcBlockPublicAccessOptions: () => ({
          VpcBlockPublicAccessOptions: { InternetGatewayBlockMode: "block-ingress", State: "update-in-progress" },
        }),
        ...exclude("allow-bidirectional", SUBNET),
      },
      "reachable from any address",
    ],
    ["a deleted exclusion", { ...block("block-ingress"), ...exclude("allow-bidirectional", SUBNET, "delete-complete") }, "not exposed"],
  ])("%s", async (_name, changes, verdict) => {
    expect((await check("ec2-instance", changes)).verdict).toBe(verdict);
  });

  it("uses the main route table for a subnet without its own", async () => {
    const DescribeRouteTables: Answer = (i) =>
      i.Filters?.[0].Name === "association.subnet-id" ? { RouteTables: [] } : { RouteTables: [{ Routes: [] }] };
    expect((await check("ec2-instance", { DescribeRouteTables })).verdict).toBe("not exposed");
  });

  it.each<[string, object, string]>([
    ["a NAT gateway", { NatGatewayId: "nat-0example", DestinationCidrBlock: "0.0.0.0/0" }, "not exposed"],
    ["a firewall endpoint", { GatewayId: "vpce-0example", DestinationCidrBlock: "0.0.0.0/0" }, "unknown"],
    ["an appliance", { NetworkInterfaceId: "eni-0other", DestinationCidrBlock: "0.0.0.0/0" }, "unknown"],
    ["an address of a route server", { IpAddress: "10.0.1.5", DestinationCidrBlock: "0.0.0.0/0" }, "unknown"],
    ["a peer with a private range", { NetworkInterfaceId: "eni-0other", DestinationCidrBlock: "10.1.0.0/16" }, "not exposed"],
    ["an internet gateway for a prefix list", { GatewayId: "igw-0example", DestinationPrefixListId: "pl-0example" }, "reachable from any address"],
  ])("judges a route through %s", async (_name, route, verdict) => {
    const DescribeRouteTables: Answer = () => ({ RouteTables: [{ Routes: [route] }] });
    expect((await check("ec2-instance", { DescribeRouteTables })).verdict).toBe(verdict);
  });

  it("does not take the block as an answer when an appliance can be excluded from it", async () => {
    const DescribeRouteTables: Answer = () => ({
      RouteTables: [
        {
          Routes: [
            { GatewayId: "vpce-0example", DestinationCidrBlock: "0.0.0.0/0" },
            { GatewayId: "igw-0example", DestinationCidrBlock: "198.51.100.0/24" },
          ],
        },
      ],
    });
    const r = await check("ec2-instance", { ...block("block-bidirectional"), DescribeRouteTables });
    expect(r.verdict).toBe("unknown");
  });

  it("does not take the groups as an answer when an appliance can change the source address", async () => {
    const DescribeRouteTables: Answer = () => ({
      RouteTables: [{ Routes: [{ NetworkInterfaceId: "eni-0other", DestinationCidrBlock: "0.0.0.0/0" }] }],
    });
    const DescribeSecurityGroups: Answer = () => ({
      SecurityGroups: [{ IpPermissions: [tcp(443, { IpRanges: [{ CidrIp: "10.0.1.5/32" }] })] }],
    });
    const r = await check("ec2-instance", { DescribeRouteTables, DescribeSecurityGroups });
    expect(r.verdict).toBe("unknown");
    // No step names a source when the source is unknown.
    expect(JSON.stringify(r)).not.toContain("0.0.0.0/0");
    // A group for isolation has no rule at all, and a network ACL can deny everything.
    const isolated: Answer = () => ({ SecurityGroups: [{ IpPermissions: [] }] });
    const byGroup = await check("ec2-instance", { DescribeRouteTables, DescribeSecurityGroups: isolated });
    expect(byGroup.verdict).toBe("not exposed");
    const denied: Answer = () => ({
      NetworkAcls: [{ Entries: [{ RuleNumber: 1, RuleAction: "deny", Protocol: "-1", CidrBlock: "0.0.0.0/0" }] }],
    });
    const byAcl = await check("ec2-instance", { DescribeRouteTables, DescribeNetworkAcls: denied });
    expect(byAcl.verdict).toBe("not exposed");
    const other: Answer = () => ({
      SecurityGroups: [{ IpPermissions: [tcp(443, { UserIdGroupPairs: [{ GroupId: "sg-0firewall" }] })] }],
    });
    expect((await check("ec2-instance", { DescribeRouteTables, DescribeSecurityGroups: other })).verdict).toBe("unknown");
    expect((await check("ec2-instance", { DescribeSecurityGroups: other })).verdict).toBe("not exposed");
  });

  it("is unknown for an address that is reached through a local gateway", async () => {
    const eni = { SubnetId: SUBNET, VpcId: VPC, Groups: [], Association: { CustomerOwnedIp: "198.51.100.8" } };
    const DescribeInstances: Answer = () => ({ Reservations: [{ Instances: [{ NetworkInterfaces: [eni] }] }] });
    // An internet gateway does not serve such an address.
    expect((await check("ec2-instance", { DescribeInstances })).verdict).toBe("not exposed");
    const r = await check("ec2-instance", {
      DescribeInstances,
      DescribeRouteTables: () => ({
        RouteTables: [{ Routes: [{ LocalGatewayId: "lgw-0example", DestinationCidrBlock: "0.0.0.0/0" }] }],
      }),
    });
    expect(r.verdict).toBe("unknown");
  });

  it.each([
    ["DescribeRouteTables", { RouteTables: [] }],
    ["DescribeNetworkAcls", { NetworkAcls: [] }],
    ["DescribeSecurityGroups", { SecurityGroups: [] }],
  ])("is unknown when %s returns nothing", async (call, answer) => {
    expect((await check("ec2-instance", { [call]: () => answer })).verdict).toBe("unknown");
  });

  it("says that an instance is stopped, and keeps the verdict", async () => {
    const eni = { SubnetId: SUBNET, VpcId: VPC, Groups: [{ GroupId: "sg-0example" }] };
    const stopped = (over: object): Answer => () => ({
      Reservations: [{ Instances: [{ State: { Name: "stopped" }, NetworkInterfaces: [{ ...eni, ...over }] }] }],
    });
    const elastic = stopped({ Association: { PublicIp: "203.0.113.10" } });
    const r = await check("ec2-instance", { DescribeInstances: elastic });
    expect(r.verdict).toBe("reachable from any address");
    expect(r.note).toContain("The instance is stopped");
    expect(r.note).not.toContain("may have had one before");
    const released = await check("ec2-instance", { DescribeInstances: stopped({}) });
    expect(released.verdict).toBe("not exposed");
    expect(released.note).toContain("may have had one before");
    expect((await check("ec2-instance")).note).toBeUndefined();
  });

  it("is unknown for a terminated instance", async () => {
    const DescribeInstances: Answer = () => ({ Reservations: [{ Instances: [{ State: { Name: "terminated" } }] }] });
    expect((await check("ec2-instance", { DescribeInstances })).verdict).toBe("unknown");
  });

  it("finds an IPv6 path through a prefix that is assigned to the interface", async () => {
    const DescribeInstances: Answer = () => ({
      Reservations: [
        {
          Instances: [
            {
              NetworkInterfaces: [
                { SubnetId: SUBNET, VpcId: VPC, Groups: [{ GroupId: "sg-0example" }], Ipv6Prefixes: [{ Ipv6Prefix: "2001:db8:1::/80" }] },
              ],
            },
          ],
        },
      ],
    });
    expect((await check("ec2-instance", { ...openIpv6, DescribeInstances })).verdict).toBe("reachable from any address");
  });

  it("does not take a deny for one ICMP type as a deny for all", async () => {
    const DescribeSecurityGroups: Answer = () => ({
      SecurityGroups: [{ IpPermissions: [{ IpProtocol: "icmp", FromPort: 8, ToPort: -1, IpRanges: anywhere }] }],
    });
    const entry = { Protocol: "1", CidrBlock: "0.0.0.0/0", Egress: false };
    const DescribeNetworkAcls: Answer = () => ({
      NetworkAcls: [
        {
          Entries: [
            { ...entry, RuleNumber: 1, RuleAction: "deny", IcmpTypeCode: { Type: 13, Code: 0 } },
            { ...entry, RuleNumber: 2, RuleAction: "allow", IcmpTypeCode: { Type: 8, Code: 0 } },
          ],
        },
      ],
    });
    const r = await check("ec2-instance", { DescribeSecurityGroups, DescribeNetworkAcls });
    expect(r.verdict).toBe("reachable from any address");
  });

  it("reads the ranges behind a prefix list", async () => {
    const DescribeSecurityGroups: Answer = () => ({
      SecurityGroups: [{ IpPermissions: [tcp(443, { PrefixListIds: [{ PrefixListId: "pl-0example" }] })] }],
    });
    const GetManagedPrefixListEntries: Answer = () => ({ Entries: [{ Cidr: "198.51.100.0/24" }] });
    const r = await check("ec2-instance", { DescribeSecurityGroups, GetManagedPrefixListEntries });
    expect(r.verdict).toBe("reachable from listed ranges");
    const refused = await check("ec2-instance", { DescribeSecurityGroups, GetManagedPrefixListEntries: refuse });
    expect(refused.verdict).toBe("unknown");
    expect(refused.notRead[0].action).toBe("ec2:GetManagedPrefixListEntries");
  });

  it("lets a rule that is open to everybody decide beside a prefix list that can't be read", async () => {
    const DescribeSecurityGroups: Answer = () => ({
      SecurityGroups: [{ IpPermissions: [tcp(443, { PrefixListIds: [{ PrefixListId: "pl-0example" }] }), tcp(443)] }],
    });
    const r = await check("ec2-instance", { DescribeSecurityGroups, GetManagedPrefixListEntries: notFound });
    expect(r.verdict).toBe("reachable from any address");
    expect(r.notRead[0].call).toBe("ec2:GetManagedPrefixListEntries for pl-0example");
  });

  it("does not use its own block setting for a subnet of another account", async () => {
    const tables = (routes: object[]): Answer => () => ({ RouteTables: [{ OwnerId: "111122223333", Routes: routes }] });
    const DescribeVpcBlockPublicAccessOptions: Answer = () => ({
      VpcBlockPublicAccessOptions: { InternetGatewayBlockMode: "block-ingress", AwsAccountId: "444455556666" },
    });
    const verdict = async (routes: object[]) =>
      check("ec2-instance", { DescribeVpcBlockPublicAccessOptions, DescribeRouteTables: tables(routes) });
    const shared = await verdict([{ GatewayId: "igw-0example", DestinationCidrBlock: "0.0.0.0/0" }]);
    expect(shared.verdict).toBe("unknown");
    expect(shared.notRead[0].reason).toContain("111122223333");
    expect((await verdict([])).verdict).toBe("not exposed");
  });

  it("does not count a private IPv6 address as a way in", async () => {
    const instance = (Ipv6Address: string): Answer => () => ({
      Reservations: [{ Instances: [{ NetworkInterfaces: [{ SubnetId: SUBNET, VpcId: VPC, Groups: [{ GroupId: "sg-0example" }], Ipv6Addresses: [{ Ipv6Address }] }] }] }],
    });
    const verdict = async (a: string) => (await check("ec2-instance", { ...openIpv6, DescribeInstances: instance(a) })).verdict;
    expect(await verdict("fd80::1")).toBe("not exposed");
    expect(await verdict("2001:db8::1")).toBe("reachable from any address");
  });

  it.each([
    "DescribeInstances",
    "DescribeRouteTables",
    "DescribeSecurityGroups",
    "DescribeNetworkAcls",
    "DescribeVpcBlockPublicAccessOptions",
  ])("is unknown and names the action when %s is refused", async (call) => {
    const r = await check("ec2-instance", { [call]: refuse });
    expect(r.verdict).toBe("unknown");
    expect(r.notRead).toEqual([{ call: `ec2:${call}`, action: `ec2:${call}`, reason: "UnauthorizedOperation" }]);
  });
});

describe("exposure of a load balancer from live reads", () => {
  const withoutGroup: Answer = () => ({ LoadBalancers: [loadBalancer({ SecurityGroups: undefined })] });

  it("judges the security groups on the listener ports only", async () => {
    expect((await check("load-balancer")).verdict).toBe("reachable from any address");
    const DescribeSecurityGroups: Answer = () => ({ SecurityGroups: [{ IpPermissions: [tcp(22)] }] });
    expect((await check("load-balancer", { DescribeSecurityGroups })).verdict).toBe("not exposed");
  });

  it.each<[string, object, string]>([
    ["a Gateway Load Balancer", { Type: "gateway", Scheme: undefined, SecurityGroups: undefined }, "Application, Network, and Classic"],
    ["customer-owned addresses", { Type: "application", CustomerOwnedIpv4Pool: "ipv4pool-coip-0example" }, "local gateway"],
  ])("is unknown for %s", async (_name, over, reason) => {
    const r = await check("load-balancer", { DescribeLoadBalancers: () => ({ LoadBalancers: [loadBalancer(over)] }) });
    expect(r.verdict).toBe("unknown");
    expect(r.notRead[0].reason).toContain(reason);
  });

  it("names the state of a load balancer that is not active", async () => {
    const DescribeLoadBalancers: Answer = () => ({ LoadBalancers: [loadBalancer({ State: { Code: "provisioning" } })] });
    expect((await check("load-balancer", { DescribeLoadBalancers })).note).toContain("provisioning");
  });

  it("is not exposed when it is internal", async () => {
    const DescribeLoadBalancers: Answer = () => ({ LoadBalancers: [loadBalancer({ Scheme: "internal" })] });
    expect((await check("load-balancer", { DescribeLoadBalancers })).verdict).toBe("not exposed");
  });

  it("checks whether an internal load balancer was opened to IPv6", async () => {
    const DescribeLoadBalancers: Answer = () => ({
      LoadBalancers: [loadBalancer({ Scheme: "internal", IpAddressType: "dualstack" })],
    });
    const deny = (Value: string): Answer => () => ({ Attributes: [{ Key: "ipv6.deny_all_igw_traffic", Value }] });
    const verdict = async (DescribeLoadBalancerAttributes: Answer) => {
      const changes = { DescribeLoadBalancers, DescribeLoadBalancerAttributes, ...openIpv6 };
      return (await check("load-balancer", changes)).verdict;
    };
    expect(await verdict(deny("true"))).toBe("not exposed");
    expect(await verdict(deny("false"))).toBe("reachable from any address");
    expect(await verdict(refuse)).toBe("unknown");
  });

  it("lets the groups of the targets decide when it has no group", async () => {
    const group = (cidr: string): Answer => () => ({
      SecurityGroups: [{ IpPermissions: [tcp(8443, { IpRanges: [{ CidrIp: cidr }] })] }],
    });
    const verdict = async (changes: Answers) =>
      (await check("load-balancer", { DescribeLoadBalancers: withoutGroup, ...changes })).verdict;
    expect(await verdict({ DescribeSecurityGroups: group("0.0.0.0/0") })).toBe("reachable from any address");
    expect(await verdict({ DescribeSecurityGroups: group("198.51.100.0/24") })).toBe("reachable from listed ranges");
    // Without the client address the groups of the targets see only the load balancer.
    const DescribeTargetGroupAttributes: Answer = () => ({ Attributes: [] });
    expect(await verdict({ DescribeSecurityGroups: group("10.0.0.0/8"), DescribeTargetGroupAttributes })).toBe(
      "reachable from any address",
    );
    expect(await verdict({ DescribeTargetHealth: refuse })).toBe("unknown");
    expect(await verdict({ DescribeNetworkInterfaces: () => ({ NetworkInterfaces: [] }) })).toBe("unknown");
    // A dual-stack load balancer reaches an IPv4 target for an IPv6 client with its own address.
    const dual: Answer = () => ({
      LoadBalancers: [loadBalancer({ SecurityGroups: undefined, IpAddressType: "dualstack" })],
    });
    expect(
      await verdict({ ...openIpv6, DescribeLoadBalancers: dual, DescribeSecurityGroups: group("10.0.0.0/8") }),
    ).toBe("reachable from any address");
  });

  describe("with several targets", () => {
    const targets = (...all: object[]): Answer => () => ({ TargetHealthDescriptions: all });
    const target = (Id: string, State = "healthy") => ({ Target: { Id, Port: 8443 }, TargetHealth: { State } });
    // Only sg-0open lets everybody in.
    const DescribeSecurityGroups: Answer = (i) => ({
      SecurityGroups: [
        { IpPermissions: [tcp(8443, { IpRanges: [{ CidrIp: i.GroupIds?.includes("sg-0open") ? "0.0.0.0/0" : "198.51.100.0/24" }] })] },
      ],
    });
    const run = (changes: Answers) =>
      check("load-balancer", { DescribeLoadBalancers: withoutGroup, DescribeSecurityGroups, ...changes });

    it("uses the primary interface of an instance", async () => {
      const DescribeNetworkInterfaces: Answer = () => ({
        NetworkInterfaces: [networkInterface("i-0example"), networkInterface("i-0example", "sg-0open", 1)],
      });
      expect((await run({ DescribeNetworkInterfaces })).verdict).toBe("reachable from listed ranges");
    });

    it("uses the first network card of an instance", async () => {
      const second = networkInterface("i-0example");
      const DescribeNetworkInterfaces: Answer = () => ({
        NetworkInterfaces: [
          networkInterface("i-0example", "sg-0open"),
          { ...second, Attachment: { ...second.Attachment, NetworkCardIndex: 1 } },
        ],
      });
      expect((await run({ DescribeNetworkInterfaces })).verdict).toBe("reachable from any address");
    });

    it("is unknown when a rule could send some clients to other targets", async () => {
      const dual: Answer = () => ({
        LoadBalancers: [loadBalancer({ SecurityGroups: undefined, IpAddressType: "dualstack" })],
      });
      const closed: Answer = () => ({ SecurityGroups: [{ IpPermissions: [] }] });
      const r = await run({ DescribeLoadBalancers: dual, DescribeSecurityGroups: closed });
      expect(r.verdict).toBe("unknown");
      expect(r.notRead[0].call).toBe("rules of the listeners");
    });

    it("keeps an open target when another one is not found", async () => {
      const DescribeTargetHealth = targets(target("i-0example"), target("10.9.0.9"));
      const network = (group: string): Answer => () => ({ NetworkInterfaces: [networkInterface("i-0example", group)] });
      const open = await run({ DescribeTargetHealth, DescribeNetworkInterfaces: network("sg-0open") });
      expect(open.verdict).toBe("reachable from any address");
      expect(open.notRead[0].call).toBe("target 10.9.0.9");
      expect((await run({ DescribeTargetHealth, DescribeNetworkInterfaces: network("sg-0") })).verdict).toBe("unknown");
      const leaving = targets(target("i-0example"), target("10.9.0.9", "draining"));
      expect((await run({ DescribeTargetHealth: leaving })).verdict).toBe("reachable from listed ranges");
    });

    it("leaves out a target group that gets no traffic", async () => {
      const TargetGroups = [{ TargetGroupArn: "tg", Weight: 1 }, { TargetGroupArn: "tg-old", Weight: 0 }];
      const DescribeListeners: Answer = () => ({
        Listeners: [{ Protocol: "TCP", Port: 443, DefaultActions: [{ ForwardConfig: { TargetGroups } }] }],
      });
      const DescribeTargetGroupAttributes: Answer = (i) => ({
        Attributes: [{ Key: "preserve_client_ip.enabled", Value: String(i.TargetGroupArn === "tg") }],
      });
      expect((await run({ DescribeListeners, DescribeTargetGroupAttributes })).verdict).toBe("reachable from listed ranges");
    });

    it("reads many targets with few calls", async () => {
      let calls = 0;
      const ids = Array.from({ length: 250 }, (_, i) => `i-${i}`);
      const counted = (answer: Answer): Answer => (i) => (calls++, answer(i));
      const r = await run({
        DescribeTargetHealth: targets(...ids.map((id) => target(id))),
        DescribeNetworkInterfaces: counted((i) => ({
          NetworkInterfaces: i.Filters?.[0].Values.map((id) => networkInterface(id)),
        })),
        DescribeSecurityGroups: counted(DescribeSecurityGroups),
      });
      expect(r.verdict).toBe("reachable from listed ranges");
      expect(calls).toBe(4);
    });
  });
});

describe("exposure of an EKS endpoint", () => {
  const DescribeCluster: Answer = () => ({
    cluster: { resourcesVpcConfig: { endpointPublicAccess: true, publicAccessCidrs: ["0.0.0.0/0"] } },
  });

  it("names the load balancers that carry the tag of the cluster", async () => {
    const DescribeLoadBalancers: Answer = (i) => ({
      LoadBalancers: [loadBalancer(i.Marker ? { LoadBalancerArn: "arn:api", LoadBalancerName: "api" } : {})],
      NextMarker: i.Marker ? undefined : "2",
    });
    const DescribeTags: Answer = (i) => ({
      TagDescriptions: i.ResourceArns?.map((ResourceArn) => ({
        ResourceArn,
        Tags: [{ Key: "elbv2.k8s.aws/cluster", Value: ResourceArn === "arn:api" ? "shop-prod" : "other" }],
      })),
    });
    const r = await check("eks-endpoint", { DescribeCluster, DescribeLoadBalancers, DescribeTags }, "shop-prod");
    expect(r.verdict).toBe("reachable from any address");
    expect(r.loadBalancers).toEqual(["api"]);
  });

  it("names the status of a cluster that is not active", async () => {
    const updating: Answer = () => ({
      cluster: {
        status: "UPDATING",
        resourcesVpcConfig: { endpointPublicAccess: true, publicAccessCidrs: ["0.0.0.0/0"] },
      },
    });
    const r = await check("eks-endpoint", { DescribeCluster: updating, DescribeLoadBalancers: refuse });
    expect(r.verdict).toBe("reachable from any address");
    expect(r.note).toContain("UPDATING");
  });

  it("keeps the verdict and reports the gap when load balancers cannot be read", async () => {
    const r = await check("eks-endpoint", { DescribeCluster, DescribeLoadBalancers: refuse });
    expect(r.verdict).toBe("reachable from any address");
    expect(r.notRead[0].action).toBe("elasticloadbalancing:DescribeLoadBalancers");
  });

  it("has no facts offline for a bundle without clusters", async () => {
    const here = dirname(fileURLToPath(import.meta.url));
    const bundle = new LocalBundleBackend(join(here, "fixtures", "mini-bundle"));
    expect(await bundle.exposureFacts("eks-endpoint", "shop-prod")).toBeNull();
    expect(await bundle.exposureFacts("ec2-instance", "i-0example")).toBeNull();
  });
});

const ANY = "reachable from any address";
const LISTED = "reachable from listed ranges";
const CLOSED = "not exposed";
const UNKNOWN = "unknown";

const everybody = { IpRanges: anywhere };
const groupRules = (...IpPermissions: object[]): Answers => ({ DescribeSecurityGroups: () => ({ SecurityGroups: [{ IpPermissions }] }) });
const udp = (port: number) => groupRules({ IpProtocol: "udp", FromPort: port, ToPort: port, ...everybody });
const listener = (Protocol: string, Port: number, over: object = {}): Answers => ({
  DescribeListeners: () => ({ Listeners: [{ Protocol, Port, DefaultActions: [{ TargetGroupArn: "tg" }], ...over }] }),
});
const balancer = (over: object): Answers => ({ DescribeLoadBalancers: () => ({ LoadBalancers: [loadBalancer(over)] }) });
const acl = (...Entries: object[]): Answers => ({ DescribeNetworkAcls: () => ({ NetworkAcls: [{ Entries }] }) });
const entry = (RuleNumber: number, RuleAction: string, port?: number) => ({
  RuleNumber,
  RuleAction,
  Protocol: port ? "6" : "-1",
  CidrBlock: "0.0.0.0/0",
  Egress: false,
  ...(port ? { PortRange: { From: port, To: port } } : {}),
});
const eni = (over: object = {}) => ({ NetworkInterfaceId: "eni-1", SubnetId: SUBNET, VpcId: VPC, Groups: [{ GroupId: "sg-0example" }], ...over });
const interfaces = (...NetworkInterfaces: object[]): Answers => ({
  DescribeInstances: () => ({ Reservations: [{ Instances: [{ NetworkInterfaces }] }] }),
});
const prefix = interfaces(eni({ Ipv4Prefixes: [{ Ipv4Prefix: "10.0.1.16/28" }] }));
const PUBLIC = { Association: { PublicIp: "203.0.113.9" } };
const routes = (...Routes: object[]): Answers => ({ DescribeRouteTables: () => ({ RouteTables: [{ Routes }] }) });
const igw = { GatewayId: "igw-0example", DestinationCidrBlock: "0.0.0.0/0", State: "active" };
const bySubnet = (i: Input) => i.Filters?.[0].Name === "association.subnet-id";
const target = (Id: string): Answers => ({ DescribeTargetHealth: () => ({ TargetHealthDescriptions: [{ Target: { Id, Port: 443 } }] }) });
const openGroup = (id: string): Answers => ({
  DescribeSecurityGroups: (i) => ({ SecurityGroups: i.GroupIds?.map((g) => ({ IpPermissions: g === id ? [tcp(443)] : [] })) }),
});
const prefixList = groupRules(tcp(443, { PrefixListIds: [{ PrefixListId: "pl-1" }] }));
const noGroup = { SecurityGroups: undefined };

describe("exposure of an EC2 instance, step by step", () => {
  it.each<[string, Answers, string]>([
    ["a group for all traffic", groupRules({ IpProtocol: "-1", ...everybody }), ANY],
    ["a group for all traffic, and a network ACL for one port", { ...groupRules({ IpProtocol: "-1", ...everybody }), ...acl(entry(100, "allow", 443)) }, ANY],
    ["its own block on, and no route table to see in a shared subnet", { ...block("block-ingress"), DescribeRouteTables: () => ({ RouteTables: [] }) }, UNKNOWN],
    ["an exclusion that failed", { ...block("block-ingress"), ...exclude("allow-bidirectional", SUBNET, "create-failed") }, CLOSED],
    ["an exclusion that was switched off", { ...block("block-ingress"), ...exclude("allow-bidirectional", SUBNET, "disable-complete") }, CLOSED],
    ["an exclusion that is being removed", { ...block("block-ingress"), ...exclude("allow-bidirectional", SUBNET, "delete-in-progress") }, ANY],
    ["an exclusion that is being narrowed", { ...block("block-ingress"), ...exclude("allow-egress", SUBNET, "update-in-progress") }, UNKNOWN],
    ["an exclusion whose change failed", { ...block("block-ingress"), ...exclude("allow-egress", SUBNET, "update-failed") }, UNKNOWN],
    ["exclusions that can't be read", { ...block("block-ingress"), DescribeVpcBlockPublicAccessExclusions: refuse }, UNKNOWN],
    ["a route to a gateway that is gone", routes({ ...igw, State: "blackhole" }), CLOSED],
    ["a route for IPv6 only", routes({ GatewayId: "igw-0example", DestinationIpv6CidrBlock: "::/0" }), CLOSED],
    ["an appliance for a prefix list", routes({ NetworkInterfaceId: "eni-9", DestinationPrefixListId: "pl-1" }), UNKNOWN],
    ["a NAT gateway", routes({ NatGatewayId: "nat-1", NetworkInterfaceId: "eni-2", DestinationCidrBlock: "0.0.0.0/0" }), CLOSED],
    ["a gateway endpoint for Amazon S3", routes({ GatewayId: "vpce-1", DestinationPrefixListId: "pl-1" }), CLOSED],
    [
      "a carrier gateway",
      { ...interfaces(eni({ Association: { CarrierIp: "198.51.100.9" } })), ...routes({ CarrierGatewayId: "cagw-1", DestinationCidrBlock: "0.0.0.0/0" }) },
      UNKNOWN,
    ],
    ["a local route before the one to the internet", routes({ GatewayId: "local", DestinationCidrBlock: "10.0.0.0/16", State: "active" }, igw), ANY],
    ["its own route table, when only the main one is open", { DescribeRouteTables: (i) => ({ RouteTables: [{ Routes: bySubnet(i) ? [] : [igw] }] }) }, CLOSED],
    ["its own route table before the main one", { DescribeRouteTables: (i) => ({ RouteTables: [{ Routes: bySubnet(i) ? [igw] : [] }] }) }, ANY],
    [
      "the main route table of its own VPC",
      {
        DescribeRouteTables: (i) => {
          const filters = i.Filters?.map((f) => `${f.Name}=${f.Values}`);
          const main = filters?.includes(`vpc-id=${VPC}`) && filters.includes("association.main=true");
          return { RouteTables: bySubnet(i) ? [] : [{ Routes: main ? [] : [igw] }] };
        },
      },
      CLOSED,
    ],
    ["a network ACL that denies other ports", acl(entry(80, "deny", 22), entry(90, "deny", 3389), entry(100, "allow")), ANY],
    [
      "a network ACL that denies all ICMP",
      {
        ...groupRules({ IpProtocol: "icmp", FromPort: -1, ToPort: -1, ...everybody }),
        ...acl({ ...entry(90, "deny"), Protocol: "1", IcmpTypeCode: { Type: -1, Code: -1 } }, entry(100, "allow")),
      },
      CLOSED,
    ],
    ["network ACL rules in another order", acl(entry(32767, "deny"), entry(100, "allow")), ANY],
    ["an address on a secondary private address", interfaces(eni({ PrivateIpAddresses: [{}, PUBLIC] })), ANY],
    ["a second interface with an address", { ...interfaces(eni({ Groups: [{ GroupId: "sg-a" }] }), eni({ Groups: [{ GroupId: "sg-b" }], ...PUBLIC })), ...openGroup("sg-b") }, ANY],
    ["a second group that is open", { ...interfaces(eni({ Groups: [{ GroupId: "sg-a" }, { GroupId: "sg-b" }], ...PUBLIC })), ...openGroup("sg-b") }, ANY],
    ["an IPv4 prefix without an Elastic IP address", prefix, CLOSED],
    [
      "an Elastic IP address in an IPv4 prefix",
      { ...prefix, DescribeAddresses: (i) => ({ Addresses: i.Filters?.[0].Values[0] === "eni-1" ? [{ PublicIp: "203.0.113.9" }] : [] }) },
      ANY,
    ],
    ["an IPv4 prefix whose addresses can't be read", { ...prefix, DescribeAddresses: refuse }, UNKNOWN],
    ["an IPv4 prefix that can't be read, without a route to the internet", { ...prefix, DescribeAddresses: refuse, ...routes() }, CLOSED],
    ["an IPv4 prefix beside a public address", interfaces(eni({ Ipv4Prefixes: [{ Ipv4Prefix: "10.0.1.16/28" }], ...PUBLIC })), ANY],
    ["an interface that names no group", interfaces(eni({ Groups: [], ...PUBLIC })), UNKNOWN],
    [
      "a prefix list with an open second page",
      { ...prefixList, GetManagedPrefixListEntries: (i) => (i.NextToken ? { Entries: [{ Cidr: "0.0.0.0/0" }] } : { Entries: [{ Cidr: "10.0.0.0/8" }], NextToken: "2" }) },
      ANY,
    ],
    ["routes that can't be read, and a group for private ranges", { ...groupRules(tcp(443, { IpRanges: [{ CidrIp: "10.0.0.0/8" }] })), DescribeRouteTables: refuse }, UNKNOWN],
  ])("with %s", async (_name, changes, verdict) => {
    expect((await check("ec2-instance", changes)).verdict).toBe(verdict);
  });
});

describe("exposure of a load balancer, step by step", () => {
  const ipTarget = { ...balancer(noGroup), ...target("10.0.1.5") };
  const address = (GroupId: string) => ({ PrivateIpAddresses: [{ PrivateIpAddress: "10.0.1.5" }], Groups: [{ GroupId }] });
  it.each<[string, Answers, string]>([
    ["a group for all traffic", groupRules({ IpProtocol: "-1", ...everybody }), ANY],
    ["a udp rule for another port", { ...listener("UDP", 443), ...udp(53) }, CLOSED],
    ["a tcp rule for a udp listener", listener("UDP", 443), CLOSED],
    ["a rule for ports above the listener", groupRules({ IpProtocol: "tcp", FromPort: 8000, ToPort: 9000, ...everybody }), CLOSED],
    ...["UDP", "TCP_UDP", "QUIC", "TCP_QUIC"].map((p): [string, Answers, string] => [`a ${p} listener`, { ...listener(p, 443), ...udp(443) }, ANY]),
    ...["TCP_UDP", "TCP_QUIC"].map((p): [string, Answers, string] => [`a ${p} listener, and a group for tcp`, listener(p, 443), ANY]),
    ["a second listener that is open", { DescribeListeners: () => ({ Listeners: [80, 443].map((Port) => ({ Protocol: "TCP", Port })) }) }, ANY],
    [
      "an open listener on the second page",
      { DescribeListeners: (i) => (i.Marker ? { Listeners: [{ Protocol: "TCP", Port: 443 }] } : { Listeners: [{ Protocol: "TCP", Port: 80 }], NextMarker: "2" }) },
      ANY,
    ],
    [
      "a second subnet that is public",
      {
        ...balancer({ AvailabilityZones: [{ SubnetId: "subnet-private" }, { SubnetId: SUBNET }] }),
        DescribeRouteTables: (i) => ({ RouteTables: [{ Routes: i.Filters?.[0].Values.includes(SUBNET) ? [igw] : [] }] }),
      },
      ANY,
    ],
    ["IPv6 addresses only for clients", { ...openIpv6, ...balancer({ Type: "application", IpAddressType: "dualstack-without-public-ipv4" }) }, ANY],
    [
      "IPv6 addresses only for clients, and no group",
      { ...openIpv6, ...balancer({ ...noGroup, IpAddressType: "dualstack-without-public-ipv4" }), ...target("2001:db8::5"), ...groupRules(), DescribeNetworkInterfaces: () => ({ NetworkInterfaces: [{ Ipv6Addresses: [{ Ipv6Address: "2001:db8::5" }], Groups: [{ GroupId: "sg-0" }] }] }) },
      UNKNOWN,
    ],
    [
      "an internal scheme, opened for IPv6, and a route for IPv4 only",
      {
        ...balancer({ Scheme: "internal", IpAddressType: "dualstack" }),
        DescribeLoadBalancerAttributes: () => ({ Attributes: [{ Key: "ipv6.deny_all_igw_traffic", Value: "false" }] }),
      },
      CLOSED,
    ],
    [
      "an IP address as target",
      { ...ipTarget, DescribeNetworkInterfaces: (i) => ({ NetworkInterfaces: i.Filters?.[0].Name === "addresses.private-ip-address" ? [address("sg-0")] : [] }) },
      ANY,
    ],
    [
      "a target whose address is in use in another VPC too",
      {
        ...ipTarget,
        ...openGroup("sg-open"),
        DescribeNetworkInterfaces: (i) => ({
          NetworkInterfaces: [address("sg-open"), ...(i.Filters?.some((f) => f.Name === "vpc-id" && f.Values.includes(VPC)) ? [] : [address("sg-closed")])],
        }),
      },
      ANY,
    ],
    [
      "a target group without a weight",
      { ...balancer(noGroup), ...groupRules(tcp(8443)), ...listener("TCP", 443, { DefaultActions: [{ ForwardConfig: { TargetGroups: [{ TargetGroupArn: "tg" }] } }] }) },
      ANY,
    ],
    [
      "a second target group that is open",
      {
        ...balancer(noGroup),
        ...groupRules(),
        ...listener("TCP", 443, { DefaultActions: [{ ForwardConfig: { TargetGroups: [{ TargetGroupArn: "tg" }, { TargetGroupArn: "tg-open" }] } }] }),
        DescribeTargetGroupAttributes: (i) => ({ Attributes: [{ Key: "preserve_client_ip.enabled", Value: String(i.TargetGroupArn === "tg") }] }),
      },
      ANY,
    ],
    [
      "targets that don't see the client address",
      {
        ...balancer(noGroup),
        ...groupRules(tcp(8443, { IpRanges: [{ CidrIp: "10.0.0.0/8" }] })),
        DescribeTargetGroupAttributes: () => ({ Attributes: [{ Key: "preserve_client_ip.enabled", Value: "false" }] }),
      },
      ANY,
    ],
    [
      "an IPv6 address as target, which does not see the address of an IPv4 client",
      {
        ...openIpv6,
        ...balancer({ ...noGroup, IpAddressType: "ipv4" }),
        ...target("2001:db8::5"),
        ...routes(igw),
        ...acl(entry(100, "allow")),
        DescribeNetworkInterfaces: (i) => ({
          NetworkInterfaces: i.Filters?.[0].Name === "ipv6-addresses.ipv6-address" ? [{ Ipv6Addresses: [{ Ipv6Address: "2001:db8::5" }], Groups: [{ GroupId: "sg-0" }] }] : [],
        }),
      },
      ANY,
    ],
    [
      "a target whose interface is on the second page",
      {
        ...ipTarget,
        DescribeNetworkInterfaces: (i) => (i.NextToken ? { NetworkInterfaces: [address("sg-0")] } : { NetworkInterfaces: [], NextToken: "2" }),
      },
      ANY,
    ],
    ["no targets yet", { ...balancer(noGroup), DescribeTargetHealth: () => ({ TargetHealthDescriptions: [] }) }, ANY],
  ])("with %s", async (_name, changes, verdict) => {
    expect((await check("load-balancer", changes)).verdict).toBe(verdict);
  });

  it.each<[string, string, Answers]>([
    ["elasticloadbalancing:DescribeListeners", "DescribeListeners", {}],
    ["ec2:DescribeSecurityGroups", "DescribeSecurityGroups", {}],
    ["ec2:GetManagedPrefixListEntries", "GetManagedPrefixListEntries", prefixList],
    ["elasticloadbalancing:DescribeTargetGroupAttributes", "DescribeTargetGroupAttributes", balancer(noGroup)],
    ["elasticloadbalancing:DescribeTargetHealth", "DescribeTargetHealth", balancer(noGroup)],
    ["ec2:DescribeNetworkInterfaces", "DescribeNetworkInterfaces", balancer(noGroup)],
    ["ec2:DescribeSecurityGroups", "DescribeSecurityGroups", balancer(noGroup)],
    ["ec2:GetManagedPrefixListEntries", "GetManagedPrefixListEntries", { ...balancer(noGroup), ...groupRules(tcp(8443, { PrefixListIds: [{ PrefixListId: "pl-1" }] })) }],
    ["elasticloadbalancing:DescribeLoadBalancers", "ClassicDescribeLoadBalancers", balancer({ Scheme: "internal" })],
    ["elasticloadbalancing:DescribeLoadBalancers", "DescribeLoadBalancers", { ClassicDescribeLoadBalancers: () => ({ LoadBalancerDescriptions: [classic({ Scheme: "internal" })] }) }],
  ])("is unknown and names %s when %s is refused", async (action, call, changes) => {
    const r = await check("load-balancer", { ...changes, [call]: refuse });
    expect(r.verdict).toBe(UNKNOWN);
    expect(r.notRead.map((n) => n.action)).toContain(action);
  });
});

function classic(over: object = {}) {
  return {
    LoadBalancerName: "web",
    Scheme: "internet-facing",
    VPCId: VPC,
    Subnets: [SUBNET],
    SecurityGroups: ["sg-0example"],
    ListenerDescriptions: [{ Listener: { Protocol: "TCP", LoadBalancerPort: 443, InstancePort: 31000 } }],
    ...over,
  };
}

describe("exposure of a Classic Load Balancer", () => {
  const only = (over: object = {}): Answers => ({
    DescribeLoadBalancers: notFound,
    ClassicDescribeLoadBalancers: () => ({ LoadBalancerDescriptions: [classic(over)] }),
  });

  it.each<[string, Answers, string]>([
    ["open to everybody", only(), ANY],
    ["with a group for a list", { ...only(), ...groupRules(tcp(443, { IpRanges: [{ CidrIp: "198.51.100.0/24" }] })) }, LISTED],
    ["with a group for the port of the nodes only", { ...only(), ...groupRules(tcp(31000)) }, CLOSED],
    ["that is internal", only({ Scheme: "internal" }), CLOSED],
    ["without a listener", only({ ListenerDescriptions: [] }), CLOSED],
    ["without a route to the internet", { ...only(), ...routes() }, CLOSED],
    ["with a second subnet that is public", {
      ...only({ Subnets: ["subnet-private", SUBNET] }),
      DescribeRouteTables: (i) => ({ RouteTables: [{ Routes: i.Filters?.[0].Values.includes(SUBNET) ? [igw] : [] }] }),
    }, ANY],
    ["with VPC Block Public Access", { ...only(), ...block("block-ingress") }, CLOSED],
    ["with a group that can't be read", { ...only(), DescribeSecurityGroups: refuse }, UNKNOWN],
    ["that can't be read", { DescribeLoadBalancers: notFound, ClassicDescribeLoadBalancers: refuse }, UNKNOWN],
  ])("%s", async (_name, changes, verdict) => {
    expect((await check("load-balancer", changes, "web")).verdict).toBe(verdict);
  });

  it("is read by its ARN, and only in its own API", async () => {
    const asked: Input[] = [];
    const answers = { ...only(), DescribeLoadBalancers: refuse, ClassicDescribeLoadBalancers: (i: Input) => (asked.push(i), { LoadBalancerDescriptions: [classic()] }) };
    const arn = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/";
    expect(await check("load-balancer", answers, `${arn}web`)).toMatchObject({ verdict: ANY, notRead: [] });
    expect(asked).toEqual([{ LoadBalancerNames: ["web"] }]);
    const other = `${arn}net/web/50dc6c495c0c9188`;
    const DescribeLoadBalancers: Answer = (i) => ({ LoadBalancers: i.LoadBalancerArns?.includes(other) ? [loadBalancer()] : [] });
    const r = await check("load-balancer", { DescribeLoadBalancers, ClassicDescribeLoadBalancers: refuse }, other);
    expect(r).toMatchObject({ verdict: ANY, notRead: [] });
  });

  it("lets the more open one decide when two load balancers have the same name", async () => {
    const both = (current: object, old: object) => ({ ...balancer(current), ClassicDescribeLoadBalancers: () => ({ LoadBalancerDescriptions: [classic(old)] }) });
    const internal = { Scheme: "internal" };
    const r = await check("load-balancer", both(internal, {}), "web");
    expect(r.verdict).toBe(ANY);
    expect(r.paths.map((p) => p.via)).toEqual(["web", `web (Classic) in ${SUBNET} (IPv4)`]);
    expect((await check("load-balancer", both({}, internal), "web")).verdict).toBe(ANY);
    expect((await check("load-balancer", both(internal, internal), "web")).verdict).toBe(CLOSED);
  });

  it("names the events that date a change", async () => {
    const { changeEvents } = await check("load-balancer", only(), "web");
    const shared = ["RestoreManagedPrefixListVersion", "DetachInternetGateway", "ModifyNetworkInterfaceAttribute"];
    expect(changeEvents).toEqual(expect.arrayContaining([...shared, "CreateLoadBalancerListeners", "ApplySecurityGroupsToLoadBalancer"]));
    const instance = await check("ec2-instance");
    expect(instance.changeEvents).toEqual(expect.arrayContaining([...shared, "StartInstances", "StopInstances"]));
  });
});

describe("load balancers of a cluster", () => {
  const DescribeCluster: Answer = () => ({ cluster: { resourcesVpcConfig: { endpointPublicAccess: false } } });
  const tagged = (Key: string, Value = "shop"): Answers => ({
    DescribeTags: () => ({ TagDescriptions: [{ ResourceArn: "arn:web", Tags: [{ Key, Value }] }] }),
  });
  const old = Array.from({ length: 45 }, (_, i) => classic({ LoadBalancerName: `n${i}` }));
  /** Three Classic Load Balancers with a tag, one in each batch of 20, on two pages. */
  const manyClassic: Answers = {
    ClassicDescribeLoadBalancers: (i) => (i.Marker ? { LoadBalancerDescriptions: old.slice(30) } : { LoadBalancerDescriptions: old.slice(0, 30), NextMarker: "2" }),
    ClassicDescribeTags: (i) => {
      if ((i.LoadBalancerNames?.length ?? 0) > 20) throw new Error("ValidationError");
      const Tags = (n: string) => [{ Key: `kubernetes.io/cluster/${["n1", "n25", "n44"].includes(n) ? "shop" : "other"}`, Value: "owned" }];
      return { TagDescriptions: i.LoadBalancerNames?.map((n) => ({ LoadBalancerName: n, Tags: Tags(n) })) };
    },
  };
  const names = async (changes: Answers) => (await check("eks-endpoint", { DescribeCluster, DescribeTags: () => ({}), ...changes }, "shop")).loadBalancers;

  it("have one of three tags", async () => {
    for (const key of ["eks:eks-cluster-name", "elbv2.k8s.aws/cluster"]) {
      expect(await names(tagged(key))).toEqual(["web"]);
      expect(await names(tagged(key, "other"))).toEqual([]);
    }
    expect(await names(tagged("kubernetes.io/cluster/shop", "owned"))).toEqual(["web"]);
  });

  it("can be more than one call for the tags takes, in both APIs", async () => {
    const many = Array.from({ length: 25 }, (_, i) => loadBalancer({ LoadBalancerArn: `a${i}`, LoadBalancerName: `v2-${i}` }));
    const DescribeTags: Answer = (i) => {
      if ((i.ResourceArns?.length ?? 0) > 20) throw new Error("TooManyResources");
      return { TagDescriptions: i.ResourceArns?.map((ResourceArn) => ({ ResourceArn, Tags: ResourceArn === "a24" ? [{ Key: "elbv2.k8s.aws/cluster", Value: "shop" }] : [] })) };
    };
    const found = await names({ DescribeLoadBalancers: () => ({ LoadBalancers: many }), DescribeTags, ...manyClassic });
    expect(found?.sort()).toEqual(["n1", "n25", "n44", "v2-24"]);
  });

  it("don't change the verdict of the endpoint, and the tool names what it doesn't list", async () => {
    const listed: Answer = () => ({ cluster: { resourcesVpcConfig: { endpointPublicAccess: true, publicAccessCidrs: ["198.51.100.7/32"] } } });
    const r = await check("eks-endpoint", { DescribeCluster: listed, DescribeTags: () => ({}) }, "shop");
    expect(r.verdict).toBe(LISTED);
    expect(r.notChecked.join()).toContain("only load balancers with a tag of the cluster");
  });

  it("are listed as far as they could be read", async () => {
    const r = await check("eks-endpoint", { DescribeCluster, DescribeLoadBalancers: refuse, ...manyClassic }, "shop");
    expect(r.loadBalancers).toHaveLength(3);
    expect(r.notRead[0].action).toBe("elasticloadbalancing:DescribeLoadBalancers");
    expect(r.verdict).toBe(CLOSED);
    const tags = await check("eks-endpoint", { DescribeCluster, ...tagged("elbv2.k8s.aws/cluster"), ...manyClassic, ClassicDescribeTags: refuse }, "shop");
    expect(tags.loadBalancers).toEqual(["web"]);
    expect(tags.notRead[0].action).toBe("elasticloadbalancing:DescribeTags");
  });
});

describe("the exposure_check tool on an evidence bundle", () => {
  const cluster = (name: string, endpointPublicAccess: boolean) => ({
    name,
    readAt: "2026-09-14T15:00:00Z",
    resourcesVpcConfig: { endpointPublicAccess, publicAccessCidrs: ["0.0.0.0/0"] },
  });

  async function call(kind: string, id?: string, clusters = [cluster("closed", false), cluster("shop-prod", true)]) {
    const dir = mkdtempSync(join(tmpdir(), "exposure-"));
    writeFileSync(join(dir, "account-state.json"), JSON.stringify({ "eks-clusters": clusters }));
    const server = new McpServer({ name: "tools", version: "0" });
    registerTools(server, new LocalBundleBackend(dir));
    const host = new Client({ name: "host", version: "0" });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(a), host.connect(b)]);
    const r = await host.callTool({ name: "exposure_check", arguments: { kind, id } });
    rmSync(dir, { recursive: true });
    const { text } = (r.content as { text: string }[])[0];
    return r.isError ? { error: text } : JSON.parse(text);
  }

  it("judges the endpoint of the cluster that was asked for", async () => {
    const r = await call("eks-endpoint", "shop-prod");
    expect(r).toMatchObject({ kind: "eks-endpoint", id: "shop-prod", verdict: ANY, readAt: "2026-09-14T15:00:00Z" });
    expect(r.notRead).toEqual([{ call: "load balancers of the cluster", reason: "not in the evidence bundle" }]);
    expect((await call("eks-endpoint", "closed")).verdict).toBe(CLOSED);
  });

  it("is unknown for what the bundle doesn't hold", async () => {
    for (const [kind, id] of [["eks-endpoint", "other"], ["load-balancer", "closed"]]) expect((await call(kind, id)).verdict).toBe(UNKNOWN);
  });

  it("lists the clusters of the bundle, and no other kind", async () => {
    const r = await call("eks-endpoint");
    expect(r).toMatchObject({ available: true, readAt: "2026-09-14T15:00:00Z", total: 2, notReached: [], resources: [{ id: "shop-prod", verdict: ANY }, { id: "closed", verdict: CLOSED }] });
    expect(await call("s3-bucket")).toMatchObject({ available: false, verdict: UNKNOWN });
    expect(await call("eks-endpoint", undefined, [])).toMatchObject({ available: false, verdict: UNKNOWN });
  });

  it("does not choose between two clusters of one name", async () => {
    const r = await call("eks-endpoint", "shop", [cluster("shop", false), cluster("shop", true)]);
    expect(r.error).toContain("more than one cluster");
  });
});
