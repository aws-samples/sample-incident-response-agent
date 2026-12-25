import { ANY, CLOSED, fail, LISTED, UNKNOWN, type Answers, type KindCases } from "./exposure-stubs.js";

const place = { SubnetId: "subnet-0example", VpcId: "vpc-0example", Groups: [{ GroupId: "sg-0example" }] };
const instance = (over: object = {}): Answers => ({
  DescribeInstances: () => ({ Reservations: [{ Instances: [{ NetworkInterfaces: [{ NetworkInterfaceId: "eni-0example", ...place, ...over }] }] }] }),
  DescribeAddresses: () => ({ Addresses: [{ PublicIp: "203.0.113.10" }] }),
});
const PUBLIC = { Association: { PublicIp: "203.0.113.10" } };
const balancer = (over: object = {}): Answers => ({
  DescribeLoadBalancers: () => ({
    LoadBalancers: [
      {
        LoadBalancerArn: "arn:web",
        LoadBalancerName: "web",
        Type: "application",
        Scheme: "internet-facing",
        IpAddressType: "ipv4",
        VpcId: "vpc-0example",
        SecurityGroups: ["sg-0example"],
        AvailabilityZones: [{ SubnetId: "subnet-0example" }],
        ...over,
      },
    ],
  }),
});
const NONE: Answers = { ClassicDescribeLoadBalancers: () => ({ LoadBalancerDescriptions: [] }) };
const withoutGroup = balancer({ Type: "network", SecurityGroups: undefined });
const targets: Answers = {
  DescribeTargetGroupAttributes: () => ({ Attributes: [{ Key: "preserve_client_ip.enabled", Value: "true" }] }),
  DescribeTargetHealth: () => ({ TargetHealthDescriptions: [{ Target: { Id: "i-0example", Port: 443 } }] }),
  DescribeNetworkInterfaces: () => ({ NetworkInterfaces: [{ Attachment: { InstanceId: "i-0example", DeviceIndex: 0 }, ...place }] }),
};
const rule = (IpProtocol: string, CidrIp = "0.0.0.0/0"): Answers => ({
  DescribeSecurityGroups: () => ({ SecurityGroups: [{ IpPermissions: [{ IpProtocol, FromPort: 443, ToPort: 443, IpRanges: [{ CidrIp }] }] }] }),
});
/** Entries of a network ACL. The default allows port 443 for everybody. */
const entries = (...all: object[]): Answers => ({
  DescribeNetworkAcls: () => ({ NetworkAcls: [{ Entries: all.map((e, i) => ({ RuleNumber: i + 1, RuleAction: "allow", CidrBlock: "0.0.0.0/0", PortRange: { From: 443, To: 443 }, ...e })) }] }),
});
const endpoint = (endpointPublicAccess: boolean, cidr = "0.0.0.0/0"): Answers => ({
  DescribeCluster: () => ({ cluster: { resourcesVpcConfig: { endpointPublicAccess, endpointPrivateAccess: true, publicAccessCidrs: [cidr] } } }),
});

export const CASES: KindCases[] = [
  {
    kind: "eks-endpoint",
    id: "shop",
    open: { ...endpoint(true), ...balancer(), ...NONE, DescribeTags: () => ({ TagDescriptions: [] }) },
    rows: [
      ["open to everybody", {}, ANY, "callers with credentials"],
      ["open to a list", endpoint(true, "198.51.100.0/24"), LISTED],
      ["with a private endpoint", endpoint(false), CLOSED],
      ["not found", { DescribeCluster: fail("ResourceNotFoundException") }, UNKNOWN],
      ["refused", { DescribeCluster: fail("AccessDeniedException") }, UNKNOWN],
    ],
  },
  {
    kind: "load-balancer",
    id: "web",
    inVpc: true,
    open: { ...balancer(), ...NONE, ...targets, GetWebACLForResource: () => ({}), DescribeListeners: () => ({ Listeners: [{ Protocol: "TCP", Port: 443, DefaultActions: [{ TargetGroupArn: "tg" }] }] }) },
    rows: [
      ["open to everybody", {}, ANY, "the application decides"],
      ["without a group", withoutGroup, ANY],
      [
        "without a group, whose targets don't see the client",
        { ...withoutGroup, ...rule("tcp", "10.0.0.0/8"), DescribeTargetGroupAttributes: () => ({ Attributes: [{ Key: "preserve_client_ip.enabled", Value: "false" }, { Key: "proxy_protocol_v2.enabled", Value: "true" }] }) },
        ANY,
      ],
      [
        "internal, with IPv6",
        { ...balancer({ Scheme: "internal", IpAddressType: "dualstack" }), DescribeLoadBalancerAttributes: () => ({ Attributes: [{ Key: "ipv6.deny_all_igw_traffic", Value: "true" }] }) },
        CLOSED,
      ],
      ["refused", { DescribeLoadBalancers: fail("AccessDenied") }, UNKNOWN],
    ],
  },
  {
    kind: "ec2-instance",
    id: "i-0example",
    inVpc: true,
    open: instance(PUBLIC),
    rows: [
      ["open to everybody", {}, ANY, "the application decides"],
      ["with an Elastic IP address in a delegated prefix", instance({ Ipv4Prefixes: [{ Ipv4Prefix: "10.0.1.16/28" }] }), ANY],
      ["without a public address", instance(), CLOSED],
      ["with a network ACL for its tcp port, after a deny for another protocol", entries({ RuleAction: "deny", Protocol: "50", PortRange: undefined }, { Protocol: "6" }), ANY],
      ["with a group and a network ACL for one udp port", { ...rule("udp"), ...entries({ Protocol: "17" }) }, ANY],
      ["refused", { DescribeInstances: fail("UnauthorizedOperation") }, UNKNOWN],
      ["not found", { DescribeInstances: fail("InvalidInstanceID.NotFound") }, UNKNOWN],
    ],
  },
];
