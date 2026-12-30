import { ANY, CLOSED, fail, LISTED, listed, UNKNOWN, type Answers, type KindCases } from "./exposure-stubs.js";

const ALB = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/example/0123456789abcdef";
const balancer = (over: object = {}): Answers => ({
  DescribeLoadBalancers: () => ({
    LoadBalancers: [
      {
        LoadBalancerArn: ALB,
        LoadBalancerName: "example",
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

const arnOf = (type: "ipset" | "rulegroup", name: string) => `arn:aws:wafv2:us-east-1:111122223333:regional/${type}/${name}/0example`;
const SETS: Record<string, string[] | undefined> = {
  office: ["198.51.100.0/24"],
  partner: ["203.0.113.0/24"],
  halves: ["0.0.0.0/1", "128.0.0.0/1"],
  lower: ["0.0.0.0/1"],
  upper: ["128.0.0.0/1"],
  "ipv6-halves": ["::/1", "8000::/1"],
  inside: ["10.0.0.0/8"],
  empty: [],
  ipv6: ["2001:db8::/32"],
  incomplete: undefined,
};

export const Allow = { Action: { Allow: {} } };
const Block = { Action: { Block: {} } };
const Count = { Action: { Count: {} } };
export const None = { OverrideAction: { None: {} } };
const CountGroup = { OverrideAction: { Count: {} } };

export const inSet = (name: string, over: object = {}) => ({ IPSetReferenceStatement: { ARN: arnOf("ipset", name), ...over } });
export const not = (Statement: object) => ({ NotStatement: { Statement } });
const header = { ByteMatchStatement: { SearchString: "example", FieldToMatch: { SingleHeader: { Name: "x-example" } } } };
const forwarded = { IPSetForwardedIPConfig: { HeaderName: "X-Forwarded-For", FallbackBehavior: "NO_MATCH", Position: "FIRST" } };
const label = { LabelMatchStatement: { Scope: "LABEL", Key: "example:trusted" } };
const managed = (VendorName: string, over: object = {}) => ({ ManagedRuleGroupStatement: { VendorName, Name: "ExampleRuleSet", ...over } });
export const group = (over: object = {}) => ({ RuleGroupReferenceStatement: { ARN: arnOf("rulegroup", "shared"), ...over } });

export const rule = (Name: string, action: object, Statement: object) => ({ Name, ...action, Statement });
/** Rules run in the order in which a case lists them, unless it says otherwise. */
const inOrder = (rules: object[]) => rules.map((r, i) => ({ Priority: i, ...r }));
export const acl = (DefaultAction: "Allow" | "Block", Rules: object[] = [], over: object = {}): Answers => ({
  GetWebACLForResource: () => ({ WebACL: { Name: "site", DefaultAction: { [DefaultAction]: {} }, Rules: inOrder(Rules), ...over } }),
});
export const groupWith = (...Rules: object[]): Answers => ({ GetRuleGroup: () => ({ RuleGroup: { Rules: inOrder(Rules) } }) });
const firewallManager = (Name: string, FirewallManagerStatement: object, OverrideAction: object = { None: {} }) => ({ Name, Priority: 0, OverrideAction, FirewallManagerStatement });

const office = rule("office", Allow, inSet("office"));
const onlyOffice = rule("only-office", Block, not(inSet("office")));
const anyHeader = rule("key", Allow, header);

const dualStack: Answers = {
  ...balancer({ IpAddressType: "dualstack" }),
  DescribeSecurityGroups: () => ({
    SecurityGroups: [{ IpPermissions: [{ IpProtocol: "tcp", FromPort: 443, ToPort: 443, IpRanges: [{ CidrIp: "0.0.0.0/0" }], Ipv6Ranges: [{ CidrIpv6: "::/0" }] }] }],
  }),
  DescribeRouteTables: () => ({
    RouteTables: [{ Routes: ["DestinationCidrBlock", "DestinationIpv6CidrBlock"].map((k, i) => ({ GatewayId: "igw-0example", State: "active", [k]: i ? "::/0" : "0.0.0.0/0" })) }],
  }),
  DescribeNetworkAcls: () => ({
    NetworkAcls: [{ Entries: ["CidrBlock", "Ipv6CidrBlock"].map((k, i) => ({ RuleNumber: i + 1, RuleAction: "allow", Protocol: "-1", [k]: i ? "::/0" : "0.0.0.0/0" })) }],
  }),
};

export const CASES: KindCases[] = [
  {
    kind: "load-balancer",
    id: ALB,
    open: {
      ...balancer(),
      DescribeListeners: () => ({ Listeners: [{ Protocol: "HTTPS", Port: 443 }] }),
      GetWebACLForResource: () => ({}),
      GetIPSet: (i) => ({ IPSet: { Addresses: SETS[i.Name as string] } }),
    },
    rows: [
      ["no web ACL", {}, ANY, "the application decides"],
      ["not found", { DescribeLoadBalancers: fail("LoadBalancerNotFoundException") }, UNKNOWN],
      ["AWS WAF refused", { GetWebACLForResource: fail("AccessDeniedException") }, ANY],
      ["AWS WAF refused, and a group for a list", { ...listed, GetWebACLForResource: fail("AccessDeniedException") }, LISTED],
      ["AWS WAF refused, and a group that lets nobody in", { DescribeSecurityGroups: () => ({ SecurityGroups: [{}] }), GetWebACLForResource: fail("AccessDeniedException") }, CLOSED],
      ["groups refused", { DescribeSecurityGroups: fail("AccessDeniedException"), ...acl("Block", [office]) }, UNKNOWN],

      ["default Block, Allow on an IP set", acl("Block", [office]), LISTED],
      ["default Allow, Block outside an IP set", acl("Allow", [onlyOffice]), LISTED],
      ["default Block without a rule lets nobody in", acl("Block"), LISTED],
      ["default Block, and an empty IP set", acl("Block", [rule("empty", Allow, inSet("empty"))]), LISTED],
      ["default Block, Allow on private addresses", acl("Block", [rule("inside", Allow, inSet("inside"))]), LISTED],
      ["the web ACL and the group have different lists", { ...acl("Block", [rule("partner", Allow, inSet("partner"))]), ...listed }, LISTED],
      ["an IP set with two halves of the internet", acl("Block", [rule("halves", Allow, inSet("halves"))]), ANY],
      ["two IP sets, each with one half of the internet", acl("Block", [rule("lower", Allow, inSet("lower")), rule("upper", Allow, inSet("upper"))]), ANY],
      ["default Allow", acl("Allow"), ANY],
      ["no default action", acl("Allow", [], { DefaultAction: undefined }), ANY],
      ["default Allow, Allow on an IP set", acl("Allow", [office]), ANY],
      ["Block on an IP set", acl("Allow", [rule("bad", Block, inSet("office"))]), ANY],
      ["Block outside an IP set after an Allow", acl("Allow", [anyHeader, onlyOffice]), ANY],
      ["Block outside an IP set before an Allow", acl("Allow", [onlyOffice, anyHeader]), LISTED],
      ["rules in another order than their priority", acl("Allow", [{ ...anyHeader, Priority: 1 }, { ...onlyOffice, Priority: 0 }]), LISTED],

      ["Allow on a header", acl("Block", [office, anyHeader]), ANY],
      ["Allow on a label", acl("Block", [rule("label", Allow, label)]), ANY],
      ["Allow outside an IP set", acl("Block", [rule("others", Allow, not(inSet("office")))]), ANY],
      ["Allow on nested conditions", acl("Block", [rule("both", Allow, { AndStatement: { Statements: [inSet("office"), header] } })]), ANY],
      ["Allow on a forwarded address", acl("Block", [rule("proxy", Allow, inSet("office", forwarded))]), ANY],
      ["Block outside a forwarded address", acl("Allow", [rule("proxy", Block, not(inSet("office", forwarded)))]), ANY],
      ["Block on a rate", acl("Allow", [rule("rate", Block, { RateBasedStatement: { Limit: 100, ScopeDownStatement: not(inSet("office")) } })]), ANY],
      ["Count outside an IP set", acl("Allow", [{ ...onlyOffice, ...Count }]), ANY],
      ["Captcha outside an IP set", acl("Allow", [{ ...onlyOffice, Action: { Captcha: {} } }]), ANY],
      ["Challenge for everybody else", acl("Block", [office, rule("bots", { Action: { Challenge: {} } }, header)]), LISTED],
      ["an action that the tool doesn't know", acl("Block", [rule("paid", { Action: { Monetize: {} } }, inSet("office"))]), ANY],
      ["an IP set that is refused", { ...acl("Block", [office]), GetIPSet: fail("AccessDeniedException") }, ANY],
      ["an IP set without its addresses", acl("Block", [rule("incomplete", Allow, inSet("incomplete"))]), ANY],

      ["an AWS managed group", acl("Block", [office, rule("aws", None, managed("AWS"))]), LISTED],
      ["an AWS managed group with an override to Allow", acl("Block", [rule("aws", None, managed("AWS", { RuleActionOverrides: [{ Name: "a", ActionToUse: { Allow: {} } }] }))]), ANY],
      ["an AWS managed group with an override to Count", acl("Block", [office, rule("aws", None, managed("AWS", { RuleActionOverrides: [{ Name: "a", ActionToUse: { Count: {} } }] }))]), LISTED],
      ["a group of another vendor", acl("Block", [office, rule("vendor", None, managed("Example Corp"))]), ANY],
      ["a group of another vendor that only counts", acl("Block", [office, rule("vendor", CountGroup, managed("Example Corp"))]), LISTED],
      ["a group with an Allow rule on an IP set", { ...acl("Block", [rule("shared", None, group())]), ...groupWith(office) }, LISTED],
      ["a group with a Block rule", { ...acl("Allow", [rule("shared", None, group())]), ...groupWith(onlyOffice) }, LISTED],
      ["a group with a Block rule that only counts", { ...acl("Allow", [rule("shared", CountGroup, group())]), ...groupWith(onlyOffice) }, ANY],
      ["a group with a Block rule that is excluded", { ...acl("Allow", [rule("shared", None, group({ ExcludedRules: [{ Name: "only-office" }] }))]), ...groupWith(onlyOffice) }, ANY],
      ["a group with an override to Count", { ...acl("Allow", [rule("shared", None, group({ RuleActionOverrides: [{ Name: "only-office", ActionToUse: { Count: {} } }] }))]), ...groupWith(onlyOffice) }, ANY],
      [
        "a group with an Allow beside two rules that only count",
        {
          ...acl("Block", [rule("shared", None, group({ ExcludedRules: [{ Name: "a" }], RuleActionOverrides: [{ Name: "b", ActionToUse: { Count: {} } }] }))]),
          ...groupWith({ ...onlyOffice, Name: "a" }, { ...onlyOffice, Name: "b" }, anyHeader),
        },
        ANY,
      ],
      ["a group with an override to Allow", { ...acl("Block", [office, rule("shared", None, group({ RuleActionOverrides: [{ Name: "key", ActionToUse: { Allow: {} } }] }))]), ...groupWith(rule("key", Block, header)) }, ANY],
      ["a group that is refused", { ...acl("Block", [office, rule("shared", None, group())]), GetRuleGroup: fail("AccessDeniedException") }, ANY],
      ["Firewall Manager blocks first", acl("Allow", [anyHeader], { PreProcessFirewallManagerRuleGroups: [firewallManager("first", group())] }), LISTED],
      ["Firewall Manager blocks last", acl("Allow", [anyHeader], { PostProcessFirewallManagerRuleGroups: [firewallManager("last", group())] }), ANY],
      ["Firewall Manager lets everybody in last", { ...acl("Block", [office], { PostProcessFirewallManagerRuleGroups: [firewallManager("last", group())] }), ...groupWith(anyHeader) }, ANY],
      ["Firewall Manager has a group of another vendor", acl("Block", [office], { PreProcessFirewallManagerRuleGroups: [firewallManager("first", managed("Example Corp"))] }), ANY],

      ["IPv6, and an IP set for IPv4", { ...dualStack, ...acl("Block", [office]) }, LISTED],
      ["IPv6, and Block outside an IPv4 set", { ...dualStack, ...acl("Allow", [onlyOffice]) }, LISTED],
      ["IPv6, and an IP set with two halves of it", { ...dualStack, ...acl("Block", [rule("halves", Allow, inSet("ipv6-halves"))]) }, ANY],
      ["IPv6, and Allow on a header", { ...dualStack, ...acl("Block", [office, rule("ipv6", Allow, inSet("ipv6")), anyHeader]) }, ANY],
    ].map(([name, changes, verdict, who]) => [name, { ...groupWith(onlyOffice), ...(changes as Answers) }, verdict, who]) as KindCases["rows"],
  },
];
