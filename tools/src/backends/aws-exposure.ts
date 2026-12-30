/**
 * Reads the configuration that decides whether a resource can be reached from the
 * internet. Uses only Describe and Get calls. Each read that fails is recorded as a fact,
 * so that the verdict can name it.
 */

import {
  DescribeAddressesCommand,
  DescribeVpcBlockPublicAccessExclusionsCommand,
  DescribeVpcBlockPublicAccessOptionsCommand,
  EC2Client,
  paginateDescribeInstances,
  paginateDescribeNetworkAcls,
  paginateDescribeNetworkInterfaces,
  paginateDescribeRouteTables,
  paginateDescribeSecurityGroups,
  paginateGetManagedPrefixListEntries,
  type DescribeNetworkInterfacesCommandInput,
  type Filter,
  type IpPermission,
  type NetworkInterface,
  type Route,
} from "@aws-sdk/client-ec2";
import { DescribeClusterCommand, EKSClient } from "@aws-sdk/client-eks";
import {
  DescribeTagsCommand as DescribeClassicTagsCommand,
  ElasticLoadBalancingClient,
  paginateDescribeLoadBalancers as paginateDescribeClassicLoadBalancers,
} from "@aws-sdk/client-elastic-load-balancing";
import {
  DescribeLoadBalancerAttributesCommand,
  DescribeTagsCommand,
  DescribeTargetGroupAttributesCommand,
  DescribeTargetHealthCommand,
  ElasticLoadBalancingV2Client,
  paginateDescribeListeners,
  paginateDescribeLoadBalancers,
  type Listener,
  type LoadBalancer,
} from "@aws-sdk/client-elastic-load-balancing-v2";
import { hasPublicAddress, isPublicAddress } from "../ip.js";
import { all, byToken, map, NOT_FOUND, notEmpty, notFollowed, read, type Clients } from "./aws-read.js";
import type {
  AclRule,
  ExposureFacts,
  Fact,
  NetworkPath,
  NotRead,
  Opening,
  Openings,
  Partly,
} from "../exposure.js";

/** Without this, an account can hide what an AWS service manages, such as nodes of EKS Auto Mode. */
const EVEN_IF_MANAGED = { IncludeManagedResources: true };

const PROTOCOLS: Record<string, string> = { "-1": "all", "1": "icmp", "6": "tcp", "17": "udp", "58": "icmpv6" };

// --- Security groups ---------------------------------------------------------

/** Sources of a rule: CIDR ranges, and the IDs of other groups, which admit no internet address. */
async function sourcesOf(ec2: EC2Client, p: IpPermission, missing: NotRead[]): Promise<string[]> {
  const sources = [
    ...(p.IpRanges ?? []).map((r) => r.CidrIp),
    ...(p.Ipv6Ranges ?? []).map((r) => r.CidrIpv6),
    ...(p.UserIdGroupPairs ?? []).map((g) => g.GroupId),
  ];
  for (const { PrefixListId } of p.PrefixListIds ?? []) {
    const entries = await read("ec2:GetManagedPrefixListEntries", () =>
      all(paginateGetManagedPrefixListEntries({ client: ec2 }, { PrefixListId }), (p) => p.Entries),
    );
    if ("notRead" in entries) missing.push({ ...entries.notRead, call: `ec2:GetManagedPrefixListEntries for ${PrefixListId}` });
    else sources.push(...entries.value.map((e) => e.Cidr));
  }
  return sources.filter((s): s is string => !!s);
}

/** What the inbound rules of security groups let in. */
export async function openingsOf(ec2: EC2Client, groupIds: string[]): Promise<Openings> {
  // Without IDs, the call returns every group of the Region.
  if (!groupIds.length) return notFollowed("security groups", "the resource names none");
  const groups = await read("ec2:DescribeSecurityGroups", async () =>
    notEmpty(await all(paginateDescribeSecurityGroups({ client: ec2 }, { GroupIds: groupIds }), (p) => p.SecurityGroups)),
  );
  if ("notRead" in groups) return groups;
  const openings: Opening[] = [];
  const missing: NotRead[] = [];
  for (const p of groups.value.flatMap((g) => g.IpPermissions ?? [])) {
    const sources = await sourcesOf(ec2, p, missing);
    const protocol = PROTOCOLS[p.IpProtocol ?? "-1"] ?? p.IpProtocol ?? "all";
    const hasPorts = protocol === "tcp" || protocol === "udp";
    const fromPort = (hasPorts && p.FromPort) || 0;
    const toPort = hasPorts ? (p.ToPort ?? 65535) : 65535;
    openings.push(...sources.map((source) => ({ protocol, fromPort, toPort, source })));
  }
  return { value: openings, missing };
}

// --- Subnets -----------------------------------------------------------------

/**
 * True when VPC Block Public Access stops inbound traffic to a subnet. For a shared subnet, the
 * setting of the owner's account counts, and this tool can't read it.
 */
async function blockedInbound(
  ec2: EC2Client,
  { subnetId, vpcId }: Entrance,
  owner: string | undefined,
): Promise<Fact<boolean>> {
  const on = await read("ec2:DescribeVpcBlockPublicAccessOptions", async () => {
    const r = await ec2.send(new DescribeVpcBlockPublicAccessOptionsCommand({}));
    const { InternetGatewayBlockMode: mode = "off", State, AwsAccountId } = r.VpcBlockPublicAccessOptions ?? {};
    return { off: mode === "off", State, AwsAccountId };
  });
  if ("notRead" in on) return on;
  if (owner && on.value.AwsAccountId && owner !== on.value.AwsAccountId) {
    return notFollowed("VPC Block Public Access", `the setting of account ${owner} counts, which shares this subnet`);
  }
  if (on.value.off) return { value: false };
  const exclusions = await read("ec2:DescribeVpcBlockPublicAccessExclusions", () =>
    all(
      byToken((NextToken) => ec2.send(new DescribeVpcBlockPublicAccessExclusionsCommand({ NextToken, MaxResults: 1000 })), (p) => p.NextToken),
      (p) => p.VpcBlockPublicAccessExclusions,
    ),
  );
  if ("notRead" in exclusions) return exclusions;
  const here = exclusions.value.filter(
    (e) =>
      !/^(create-failed|delete-complete|disable-complete)$/.test(e.State ?? "") &&
      (e.ResourceArn?.endsWith(`/${subnetId}`) || e.ResourceArn?.endsWith(`/${vpcId}`)),
  );
  // The other mode, allow-egress, lets traffic out and keeps inbound traffic blocked.
  const excluded = here.some((e) => e.InternetGatewayExclusionMode === "allow-bidirectional");
  const changing = [on.value.State, ...here.map((e) => e.State)].some((s) => /^update-(in-progress|failed)$/.test(s ?? ""));
  if (!excluded && changing) {
    return notFollowed("VPC Block Public Access", "the setting is being changed, so the block may not work yet");
  }
  return { value: !excluded };
}

interface Entrance {
  via: string;
  subnetId: string;
  vpcId: string;
  families: (4 | 6)[];
  /** True when the only IPv4 address is one that an internet gateway does not serve. */
  otherIpv4?: boolean;
  /** Set when the read that would show an Elastic IP address of a delegated prefix failed. */
  unseenIpv4?: { notRead: NotRead };
  openings: Openings;
  filter: string;
}

/** How a route table connects a subnet with the internet, for one address family. */
function internetRoutes(routes: Route[], family: 4 | 6, otherAddress: boolean): Fact<boolean>[] {
  const active = routes.filter(
    (r) =>
      r.State !== "blackhole" &&
      (r.DestinationPrefixListId || (family === 4 ? r.DestinationCidrBlock : r.DestinationIpv6CidrBlock)),
  );
  const direct = !otherAddress && active.some((r) => r.GatewayId?.startsWith("igw-"));
  // A firewall or another appliance can pass traffic on to and from an internet gateway. A local
  // gateway or a carrier gateway leads to the internet outside the Region.
  const hops = active
    .filter((r) => r.DestinationPrefixListId || hasPublicAddress(r.DestinationCidrBlock ?? r.DestinationIpv6CidrBlock ?? ""))
    .map((r) => {
      // The route of a gateway endpoint also has a prefix list and a vpce- target.
      const endpoint = !r.DestinationPrefixListId && r.GatewayId?.startsWith("vpce-") ? r.GatewayId : undefined;
      const appliance = r.NatGatewayId ? undefined : r.NetworkInterfaceId;
      return endpoint ?? appliance ?? r.LocalGatewayId ?? r.CarrierGatewayId ?? r.IpAddress;
    });
  const unfollowed = [...new Set(hops.filter((h) => h !== undefined))].map((hop) =>
    notFollowed(`route through ${hop}`, "this tool does not follow this kind of route"),
  );
  return direct || unfollowed.length === 0 ? [{ value: direct }, ...unfollowed] : unfollowed;
}

/** The ways into a subnet, one for each address family and route. */
export async function pathsThrough(ec2: EC2Client, e: Entrance): Promise<NetworkPath[]> {
  const bySubnet = [{ Name: "association.subnet-id", Values: [e.subnetId] }];
  const tables = await read("ec2:DescribeRouteTables", async () => {
    const find = (Filters: Filter[]) => all(paginateDescribeRouteTables({ client: ec2 }, { Filters }), (p) => p.RouteTables);
    const own = await find(bySubnet);
    if (own.length) return own;
    // A subnet without its own association uses the main route table of the VPC.
    const main = [
      { Name: "vpc-id", Values: [e.vpcId] },
      { Name: "association.main", Values: ["true"] },
    ];
    return notEmpty(await find(main));
  });
  const routes = map(tables, (all) => all.flatMap((t) => t.Routes ?? []));
  const [blockPublicAccess, networkAcl] = await Promise.all([
    blockedInbound(ec2, e, "value" in tables ? tables.value[0].OwnerId : undefined),
    read("ec2:DescribeNetworkAcls", async () => {
      const acls = await all(paginateDescribeNetworkAcls({ client: ec2 }, { Filters: bySubnet }), (p) => p.NetworkAcls);
      const entries = notEmpty(acls)
        .flatMap((a) => a.Entries ?? [])
        .filter((n) => !n.Egress)
        // A deny for one ICMP type leaves the other types open.
        .filter((n) => n.RuleAction === "allow" || (n.IcmpTypeCode?.Type ?? -1) === -1);
      return entries.map(
        (n): AclRule => ({
          number: n.RuleNumber ?? 0,
          allow: n.RuleAction === "allow",
          protocol: PROTOCOLS[n.Protocol ?? "-1"] ?? n.Protocol ?? "all",
          fromPort: n.PortRange?.From ?? 0,
          toPort: n.PortRange?.To ?? 65535,
          source: n.CidrBlock ?? n.Ipv6CidrBlock ?? "0.0.0.0/0",
        }),
      );
    }),
  ]);
  return e.families.flatMap((family) =>
    ("value" in routes ? internetRoutes(routes.value, family, family === 4 && !!e.otherIpv4) : [routes]).map((route) => ({
      via: `${e.via} in ${e.subnetId}`,
      family,
      internetRoute: family === 4 && e.unseenIpv4 && "value" in route && route.value ? e.unseenIpv4 : route,
      blockPublicAccess,
      openings: e.openings,
      filter: e.filter,
      networkAcl,
    })),
  );
}

// --- EC2 instance ------------------------------------------------------------

/** How many Elastic IP addresses an interface has. */
const elasticIpsOf = (ec2: EC2Client, id: string) =>
  read("ec2:DescribeAddresses", async () => {
    const Filters = [{ Name: "network-interface-id", Values: [id] }];
    return (await ec2.send(new DescribeAddressesCommand({ Filters }))).Addresses?.length ?? 0;
  });

/** What DescribeInstances and DescribeNetworkInterfaces both say about an interface. */
type Interface = Pick<
  NetworkInterface,
  "Association" | "PrivateIpAddresses" | "Ipv6Addresses" | "Ipv6Prefixes" | "Ipv4Prefixes" | "NetworkInterfaceId" | "Groups" | "SubnetId" | "VpcId"
>;

/** The network paths to one interface. There are none when it has no public address. */
async function pathsOfInterface(ec2: EC2Client, eni: Interface): Promise<NetworkPath[]> {
  const associations = [eni.Association, ...(eni.PrivateIpAddresses ?? []).map((a) => a.Association)];
  // An internet gateway drops traffic for a private IPv6 address.
  const ipv6 = [...(eni.Ipv6Addresses ?? []).map((a) => a.Ipv6Address), ...(eni.Ipv6Prefixes ?? []).map((p) => p.Ipv6Prefix)];
  // An address of a delegated prefix can have an Elastic IP address, which the instance does not show.
  const ofPrefix = eni.Ipv4Prefixes?.length ? await elasticIpsOf(ec2, eni.NetworkInterfaceId ?? "") : { value: 0 };
  const hasIpv4 = associations.some((a) => a?.PublicIp || a?.CarrierIp || a?.CustomerOwnedIp) || ("value" in ofPrefix && ofPrefix.value > 0);
  const unseenIpv4 = !hasIpv4 && "notRead" in ofPrefix ? ofPrefix : undefined;
  const families: (4 | 6)[] = [
    ...(hasIpv4 || unseenIpv4 ? [4 as const] : []),
    ...(ipv6.some((a) => a && hasPublicAddress(a)) ? [6 as const] : []),
  ];
  if (families.length === 0) return [];
  const groupIds = (eni.Groups ?? []).map((g) => g.GroupId ?? "");
  return pathsThrough(ec2, {
    via: eni.NetworkInterfaceId ?? "",
    subnetId: eni.SubnetId ?? "",
    vpcId: eni.VpcId ?? "",
    families,
    // Customer-owned and carrier addresses belong to a local gateway or a carrier gateway.
    otherIpv4: hasIpv4 && !associations.some((a) => a?.PublicIp) && !("value" in ofPrefix && ofPrefix.value > 0),
    unseenIpv4,
    openings: await openingsOf(ec2, groupIds),
    filter: groupIds.join(", "),
  });
}

export async function instanceFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const ec2 = clients.get(EC2Client);
  const found = await read("ec2:DescribeInstances", () =>
    all(paginateDescribeInstances({ client: ec2 }, { InstanceIds: [id], ...EVEN_IF_MANAGED }), (p) => p.Reservations),
  );
  if ("notRead" in found) return { paths: found };
  const instance = found.value[0]?.Instances?.[0];
  if (!instance) return { paths: notFollowed(`instance ${id}`, NOT_FOUND) };
  if (/terminated|shutting-down/.test(instance.State?.Name ?? "")) {
    return { paths: notFollowed(`instance ${id}`, "it was terminated, so its earlier configuration is gone") };
  }
  const state = instance.State?.Name ?? "running";
  const note = state === "running" ? undefined : `The instance is ${state}. The verdict describes its configuration now.`;
  const paths: NetworkPath[] = [];
  for (const eni of instance.NetworkInterfaces ?? []) paths.push(...(await pathsOfInterface(ec2, eni)));
  if (paths.length) return { note, paths: { value: paths } };
  const released =
    " A stop releases a public address that was assigned automatically, so the instance may have had one before.";
  return {
    note: note && /^stopp/.test(state) ? note + released : note,
    noPublicAddress: "the instance has no public address",
  };
}

// --- Network interface -------------------------------------------------------

/** Who an interface belongs to. Its creator can write anything into the description, so only known patterns count. */
function ownerOf(eni: NetworkInterface): string {
  const [type, text, instance] = [eni.InterfaceType ?? "interface", eni.Description ?? "", eni.Attachment?.InstanceId];
  const on = instance ? ` on the EC2 instance ${instance}` : "";
  if (isNatGateway(eni)) return `the NAT gateway ${/\bnat-\w+/.exec(text)?.[0] ?? "of this subnet"}`;
  if (isLoadBalancer(eni)) {
    const [, kind = "classic", name] = /^ELB (?:(app|net|gwy)\/)?([\w-]+)/.exec(text) ?? [];
    const names: Record<string, string> = { app: "Application", net: "Network", gwy: "Gateway", classic: "Classic" };
    const which = name ? `the ${names[kind]} Load Balancer ${name}` : "a load balancer that its description does not name";
    return `${which}. Next, check it with the kind load-balancer, which reads its listeners`;
  }
  if (/^(vpc|gateway_load_balancer)_endpoint$/.test(type)) {
    const endpoint = /^VPC Endpoint Interface (vpce-\w+)$/.exec(text)?.[1];
    return endpoint ? `the VPC endpoint ${endpoint}` : "a VPC endpoint that its description does not name";
  }
  if (type === "lambda") return "AWS Lambda functions that are connected to the VPC";
  const task = /^arn:aws[\w-]*:ecs:[\w-]+:\d+:attachment\/([0-9a-f-]{32,36})$/.exec(text);
  if (task) return `an Amazon ECS task${on}, attachment ${task[1]}`;
  if (/^aws-k8s-branch-eni/i.test(text)) return `an Amazon EKS pod${on}`;
  if (instance) return `the EC2 instance ${instance}${/^aws-k8s-/i.test(text) ? ", a node whose Amazon EKS pods can use it too" : ""}`;
  return `an unknown owner. Its type is ${type}, and ${eni.RequesterId ?? "an unknown requester"} created it`;
}

/** The API reference writes nat_gateway, and the SDK natGateway. */
const isNatGateway = (eni: NetworkInterface) => /^nat_?gateway$/i.test(eni.InterfaceType ?? "");
const isLoadBalancer = (eni: NetworkInterface) => eni.RequesterId === "amazon-elb" || /load_balancer$/.test(eni.InterfaceType ?? "");

/** The interface with an ID or a public address. Null for an Elastic IP address that nothing uses. */
async function findInterface(ec2: EC2Client, id: string): Promise<Fact<NetworkInterface | null>> {
  const isAllocation = id.startsWith("eipalloc-");
  if (!id.startsWith("eni-") && !isAllocation && !isPublicAddress(id)) {
    return notFollowed(id, "it is no interface ID, no public IP address, and no allocation ID of an Elastic IP address");
  }
  let input: DescribeNetworkInterfacesCommandInput = { NetworkInterfaceIds: [id] };
  let refused: { notRead: NotRead } | undefined;
  if (id.includes(":")) input = { Filters: [{ Name: "ipv6-addresses.ipv6-address", Values: [id] }] };
  else if (!id.startsWith("eni-")) {
    const query = isAllocation ? { AllocationIds: [id] } : { Filters: [{ Name: "public-ip", Values: [id] }] };
    const elastic = await read("ec2:DescribeAddresses", async () => (await ec2.send(new DescribeAddressesCommand(query))).Addresses?.[0]);
    if ("notRead" in elastic) refused = elastic;
    const address = "value" in elastic ? elastic.value : undefined;
    if (address?.NetworkInterfaceId) input = { NetworkInterfaceIds: [address.NetworkInterfaceId] };
    else if (address?.AssociationId || address?.InstanceId || address?.ServiceManaged) {
      return notFollowed(`Elastic IP address ${id}`, "it is in use, but the answer names no interface");
    } else if (address) return { value: null };
    else if (isAllocation) return refused ?? notFollowed(`Elastic IP address ${id}`, NOT_FOUND);
    // An address that was assigned automatically is no Elastic IP address.
    else input = { Filters: [{ Name: "association.public-ip", Values: [id] }] };
  }
  const find = (query: DescribeNetworkInterfacesCommandInput) =>
    read("ec2:DescribeNetworkInterfaces", () => all(paginateDescribeNetworkInterfaces({ client: ec2, pageSize: query.Filters ? 1000 : undefined }, { ...query, ...EVEN_IF_MANAGED }), (p) => p.NetworkInterfaces));
  let found = await find(input);
  // The first filter sees only the main address of an interface.
  if ("value" in found && !found.value.length && input.Filters?.[0].Name === "association.public-ip") {
    found = await find({ Filters: [{ Name: "addresses.association.public-ip", Values: [id] }] });
  }
  if ("notRead" in found) return found;
  const released = id.includes(":")
    ? " An address from a prefix of an interface, such as that of an Amazon EKS pod, can't be found this way."
    : " An address that was assigned automatically is released when its resource stops.";
  return found.value[0] ? { value: found.value[0] } : (refused ?? notFollowed(`network interface of ${id}`, NOT_FOUND + released));
}

export async function interfaceFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const ec2 = clients.get(EC2Client);
  const found = await findInterface(ec2, id);
  if ("notRead" in found) return { paths: found };
  const eni = found.value;
  const earlier = id.startsWith("eni-") ? "" : " At the time of the incident, the address can have belonged to another resource.";
  if (!eni) return { note: earlier.trim(), noPublicAddress: "nothing uses this Elastic IP address" };
  const note = `The interface ${eni.NetworkInterfaceId} belongs to ${ownerOf(eni)}.${earlier}`;
  if (isNatGateway(eni)) {
    const detail = "a NAT gateway takes no connection that starts on the internet";
    return { note, findings: { value: [{ step: "NAT gateway", verdict: "not exposed", detail }] } };
  }
  if (eni.InterfaceType === "global_accelerator_managed") {
    return { note, paths: notFollowed("AWS Global Accelerator", "it sends internet traffic through this interface, and this tool does not follow it") };
  }
  const paths = await pathsOfInterface(ec2, eni);
  if (!paths.length) return { note, noPublicAddress: "the interface has no public address" };
  if (!isLoadBalancer(eni) || eni.Groups?.length) return { note, paths: { value: paths } };
  const openings = notFollowed("load balancer", "it has no security group, so its listeners and targets decide. Check it with the kind load-balancer");
  return { note, paths: { value: paths.map((p) => ({ ...p, openings, filter: "no security group" })) } };
}

// --- Load balancer -----------------------------------------------------------

/** The protocols and port of a listener, as openings without a source. */
function portsOf(l: Listener): Omit<Opening, "source">[] {
  const names: Record<string, string[]> = {
    UDP: ["udp"],
    QUIC: ["udp"],
    TCP_UDP: ["tcp", "udp"],
    TCP_QUIC: ["tcp", "udp"],
  };
  const port = l.Port ?? 0;
  return (names[l.Protocol ?? ""] ?? ["tcp"]).map((protocol) => ({ protocol, fromPort: port, toPort: port }));
}

/**
 * The entries of `rules` that allow traffic on `port`, with the port of the listener in its place.
 */
const onPort = (rules: Opening[], port: number, listener: Omit<Opening, "source">): Opening[] =>
  rules
    .filter((r) => r.protocol === "all" || r.protocol === listener.protocol)
    .filter((r) => r.fromPort <= port && port <= r.toPort)
    .map((r) => ({ ...listener, source: r.source }));

const isIpv6 = (id: string) => id.includes(":") && !id.startsWith("arn:");

/** The security groups of targets, by target ID. Traffic for an instance ID goes to its primary interface. */
async function groupsOfTargets(ec2: EC2Client, ids: string[], vpcId: string): Promise<Fact<Map<string, string[]>>> {
  const groups = new Map<string, string[]>();
  const filters: [string, string[]][] = [
    ["attachment.instance-id", ids.filter((id) => id.startsWith("i-"))],
    ["ipv6-addresses.ipv6-address", ids.filter(isIpv6)],
    ["addresses.private-ip-address", ids.filter((id) => /^[\d.]+$/.test(id))],
  ];
  for (const [Name, values] of filters) {
    // A request takes at most 200 filter values.
    for (let i = 0; i < values.length; i += 100) {
      const Filters = [
        { Name, Values: values.slice(i, i + 100) },
        { Name: "vpc-id", Values: [vpcId] },
      ];
      const found = await read("ec2:DescribeNetworkInterfaces", () =>
        all(paginateDescribeNetworkInterfaces({ client: ec2 }, { Filters, ...EVEN_IF_MANAGED }), (p) => p.NetworkInterfaces),
      );
      if ("notRead" in found) return found;
      for (const n of found.value) {
        // Each network card has a device 0. The primary interface is on the first card.
        const { DeviceIndex, NetworkCardIndex = 0, InstanceId } = n.Attachment ?? {};
        const primary = DeviceIndex === 0 && NetworkCardIndex === 0 ? [InstanceId] : [];
        const addresses = [...(n.PrivateIpAddresses ?? []).map((a) => a.PrivateIpAddress), ...(n.Ipv6Addresses ?? []).map((a) => a.Ipv6Address)];
        for (const key of [...primary, ...addresses]) {
          if (key) groups.set(key, (n.Groups ?? []).map((g) => g.GroupId ?? "").sort());
        }
      }
    }
  }
  return { value: groups };
}

/** Target groups that a listener sends traffic to. One with the weight 0 gets none. */
const targetGroupsOf = (l: Listener) =>
  (l.DefaultActions ?? []).flatMap((a) =>
    a.ForwardConfig?.TargetGroups?.length
      ? a.ForwardConfig.TargetGroups.filter((g) => g.Weight !== 0).map((g) => g.TargetGroupArn)
      : [a.TargetGroupArn],
  );

/**
 * A Network Load Balancer without a security group lets every client in. The groups of its
 * targets narrow that only when the load balancer passes the client address on to them.
 */
async function openingsOfTargets({ ec2, elb }: { ec2: EC2Client; elb: ElasticLoadBalancingV2Client }, listeners: Listener[], lb: LoadBalancer): Promise<Openings> {
  const openings = new Map<string, Opening>();
  const missing: NotRead[] = [];
  if (lb.IpAddressType !== "ipv4") {
    // Listener rules can send IPv4 and IPv6 clients to different targets. Targets of an IPv6 target
    // group see IPv4 clients with an address of the load balancer.
    const reason = "this tool reads only the default action, and rules can treat IPv4 and IPv6 clients differently";
    missing.push(notFollowed("rules of the listeners", reason).notRead);
  }
  const add = (found: Opening[]) => found.forEach((o) => openings.set(JSON.stringify(o), o));
  // Many targets share their groups, so each combination is read once.
  const rulesOf = new Map<string, Promise<Openings>>();
  const uses = listeners.flatMap((l) => targetGroupsOf(l).map((arn) => ({ arn, ports: portsOf(l) })));
  for (const TargetGroupArn of new Set(uses.map((u) => u.arn).filter((arn) => arn !== undefined))) {
    const ports = uses.filter((u) => u.arn === TargetGroupArn).flatMap((u) => u.ports);
    const attributes = await read("elasticloadbalancing:DescribeTargetGroupAttributes", () =>
      elb.send(new DescribeTargetGroupAttributesCommand({ TargetGroupArn })),
    );
    const health = await read("elasticloadbalancing:DescribeTargetHealth", () =>
      elb.send(new DescribeTargetHealthCommand({ TargetGroupArn })),
    );
    if ("notRead" in attributes || "notRead" in health) {
      missing.push(...[attributes, health].flatMap((f) => ("notRead" in f ? [f.notRead] : [])));
      continue;
    }
    const passesClientOn = (attributes.value.Attributes ?? []).some(
      (a) => a.Key === "preserve_client_ip.enabled" && a.Value === "true",
    );
    // A target that is being removed gets no new connection, and its address may be gone.
    const targets = (health.value.TargetHealthDescriptions ?? [])
      .filter((t) => t.TargetHealth?.State !== "draining")
      .map((t) => ({ id: t.Target?.Id ?? "", port: t.Target?.Port }));
    if (!passesClientOn || targets.length === 0) {
      add(ports.flatMap((p) => ["0.0.0.0/0", "::/0"].map((source) => ({ ...p, source }))));
      continue;
    }
    const groups = await groupsOfTargets(ec2, [...new Set(targets.map((t) => t.id))], lb.VpcId ?? "");
    if ("notRead" in groups) {
      missing.push(groups.notRead);
      continue;
    }
    for (const { id, port } of targets) {
      // A target does not see the address of a client of the other address family.
      add(ports.map((p) => ({ ...p, source: isIpv6(id) ? "0.0.0.0/0" : "::/0" })));
      const groupIds = groups.value.get(id);
      if (!groupIds?.length) {
        const reason = id.startsWith("arn:")
          ? "it is a load balancer, and this tool does not follow its security groups"
          : "its network interface was not found";
        missing.push(notFollowed(`target ${id}`, reason).notRead);
        continue;
      }
      const key = groupIds.join();
      if (!rulesOf.has(key)) rulesOf.set(key, openingsOf(ec2, groupIds));
      const rules = await rulesOf.get(key)!;
      missing.push(...("notRead" in rules ? [rules.notRead] : (rules.missing ?? [])));
      if ("value" in rules) add(ports.flatMap((p) => onPort(rules.value, port ?? p.fromPort, p)));
    }
  }
  return { value: [...openings.values()], missing };
}

/** What `rules` let in on the ports of the listeners. */
export const onListeners = (rules: Openings, ports: Omit<Opening, "source">[]): Openings => ({
  ...map(rules, (all) => ports.flatMap((p) => onPort(all, p.fromPort, p))),
  missing: rules.missing,
});

const ON_LISTENERS = "on the listener ports";

/** The same name can be in use twice, once for a Classic Load Balancer. */
export async function loadBalancerFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  // The ARN of a Classic Load Balancer has only a name after "loadbalancer/".
  const [, region = clients.region, owner] = /^arn:[^:]+:elasticloadbalancing:([^:]+):(\d*):/.exec(id) ?? [];
  if (region !== clients.region) return { paths: notFollowed(`load balancer ${id}`, `it is in ${region}, and this tool reads ${clients.region}`) };
  const classicName = /:loadbalancer\/([^/]+)$/.exec(id)?.[1] ?? (id.startsWith("arn:") ? undefined : id);
  // It is read by its name, and another account can have one with the same name.
  if (owner && classicName && owner !== (await clients.account())) {
    return { paths: notFollowed(`load balancer ${id}`, "the account of the credentials is another one, or it could not be read") };
  }
  const found = await Promise.all([
    id !== classicName && classicName ? null : currentLoadBalancer(clients, id),
    classicName ? classicLoadBalancer(clients, classicName) : null,
  ]);
  const facts = found.filter((f) => f !== null);
  if (facts.length === 0) return { paths: notFollowed(`load balancer ${id}`, NOT_FOUND) };
  return together(facts);
}

/** The facts about resources that share a name. The more open one decides. */
export function together(facts: Partial<ExposureFacts>[]): Partial<ExposureFacts> {
  if (facts.length === 1) return facts[0];
  const paths = facts.flatMap((f) => (f.paths ? [f.paths] : []));
  return {
    note: facts.map((f) => f.note).filter(Boolean).join(" ") || undefined,
    noPublicAddress: facts.map((f) => f.noPublicAddress).find(Boolean),
    paths: {
      value: paths.flatMap((p) => ("value" in p ? p.value : [])),
      missing: paths.flatMap((p) => ("notRead" in p ? [p.notRead] : (p.missing ?? []))),
    },
  };
}

async function classicLoadBalancer(clients: Clients, name: string): Promise<Partial<ExposureFacts> | null> {
  const [ec2, classicElb] = [clients.get(EC2Client), clients.get(ElasticLoadBalancingClient)];
  const found = await read("elasticloadbalancing:DescribeLoadBalancers", () =>
    all(paginateDescribeClassicLoadBalancers({ client: classicElb }, { LoadBalancerNames: [name] }), (p) => p.LoadBalancerDescriptions),
  );
  if ("notRead" in found) return found.notRead.action ? { paths: found } : null;
  const lb = found.value[0];
  if (!lb) return null;
  if (lb.Scheme === "internal") return { noPublicAddress: "the load balancer is internal" };
  const ports = (lb.ListenerDescriptions ?? []).map(({ Listener: l }) => {
    const port = l?.LoadBalancerPort ?? 0;
    return { protocol: "tcp", fromPort: port, toPort: port };
  });
  const groupIds = lb.SecurityGroups ?? [];
  const openings = onListeners(await openingsOf(ec2, groupIds), ports);
  const entrance = {
    via: `${name} (Classic)`,
    vpcId: lb.VPCId ?? "",
    families: [4 as const],
    openings,
    filter: `${groupIds.join(", ")}, ${ON_LISTENERS}`,
  };
  const paths = await Promise.all((lb.Subnets ?? []).map((subnetId) => pathsThrough(ec2, { ...entrance, subnetId })));
  return { paths: { value: paths.flat() } };
}

async function currentLoadBalancer(clients: Clients, id: string): Promise<Partial<ExposureFacts> | null> {
  const [ec2, elb] = [clients.get(EC2Client), clients.get(ElasticLoadBalancingV2Client)];
  const found = await read("elasticloadbalancing:DescribeLoadBalancers", () =>
    all(paginateDescribeLoadBalancers({ client: elb }, id.startsWith("arn:") ? { LoadBalancerArns: [id] } : { Names: [id] }), (p) => p.LoadBalancers),
  );
  const lb = "value" in found ? found.value[0] : undefined;
  if (!lb) return "notRead" in found && found.notRead.action ? { paths: found } : null;
  if (lb.Type !== "application" && lb.Type !== "network") {
    const reason = "this tool checks Application, Network, and Classic Load Balancers only";
    return { paths: notFollowed(`load balancer of type ${lb.Type ?? "unknown"}`, reason) };
  }
  if (lb.CustomerOwnedIpv4Pool) {
    return { paths: notFollowed("customer-owned addresses", "this tool does not follow a path through a local gateway") };
  }
  const state = lb.State?.Code ?? "active";
  const note =
    state === "active" ? undefined : `The load balancer is in the state ${state}. The verdict describes its configuration.`;
  const type = lb.IpAddressType ?? "ipv4";
  let families: (4 | 6)[] = type === "ipv4" ? [4] : type === "dualstack" ? [4, 6] : [6];
  if (lb.Scheme === "internal") {
    // An internal load balancer with IPv6 is closed to internet gateways unless this attribute was changed.
    const denied = await read("elasticloadbalancing:DescribeLoadBalancerAttributes", async () => {
      if (type === "ipv4") return true;
      const r = await elb.send(new DescribeLoadBalancerAttributesCommand({ LoadBalancerArn: lb.LoadBalancerArn }));
      return r.Attributes?.find((a) => a.Key === "ipv6.deny_all_igw_traffic")?.Value !== "false";
    });
    if ("notRead" in denied) return { note, paths: denied };
    if (denied.value) return { note, noPublicAddress: "the load balancer is internal" };
    families = [6];
  }

  const listeners = await read("elasticloadbalancing:DescribeListeners", () =>
    all(paginateDescribeListeners({ client: elb }, { LoadBalancerArn: lb.LoadBalancerArn }), (p) => p.Listeners),
  );
  const groupIds = lb.SecurityGroups ?? [];
  let openings: Openings;
  if ("notRead" in listeners) openings = listeners;
  else if (groupIds.length === 0) openings = await openingsOfTargets({ ec2, elb }, listeners.value, lb);
  else openings = onListeners(await openingsOf(ec2, groupIds), listeners.value.flatMap(portsOf));
  const filter = groupIds.length
    ? `${groupIds.join(", ")}, ${ON_LISTENERS}`
    : "the load balancer has no security group; the targets' groups decide if the client IP is preserved";
  const webAcl = lb.Type === "application" ? await (await import("./aws-exposure-waf.js")).webAclOf(clients, lb.LoadBalancerArn) : undefined;
  const paths = await Promise.all(
    (lb.AvailabilityZones ?? []).map((zone) =>
      pathsThrough(ec2, {
        via: lb.LoadBalancerName ?? id,
        subnetId: zone.SubnetId ?? "",
        vpcId: lb.VpcId ?? "",
        families,
        openings,
        filter,
      }),
    ),
  );
  return { note, paths: { value: paths.flat().map((p) => ({ ...p, webAcl })) } };
}

// --- EKS endpoint ------------------------------------------------------------

/** Tags written by the AWS Load Balancer Controller, EKS Auto Mode, and the Kubernetes AWS provider. */
const isClusterTag = (key: string, value: string, cluster: string) =>
  ((key === "elbv2.k8s.aws/cluster" || key === "eks:eks-cluster-name") && value === cluster) ||
  key === `kubernetes.io/cluster/${cluster}`;

/** Names of the load balancers that are tagged with the name of a cluster. */
async function clusterLoadBalancers(clients: Clients, cluster: string): Promise<Partly<string[]>> {
  const [elb, classicElb] = [clients.get(ElasticLoadBalancingV2Client), clients.get(ElasticLoadBalancingClient)];
  const names = new Set<string>();
  const missing: NotRead[] = [];
  type Tagged = { id?: string; Tags?: { Key?: string; Value?: string }[] };
  const collect = async (list: () => Promise<{ id?: string; name?: string }[]>, tagsOf: (ids: string[]) => Promise<Tagged[]>) => {
    const found = await read("elasticloadbalancing:DescribeLoadBalancers", list);
    if ("notRead" in found) return void missing.push(found.notRead);
    // DescribeTags takes at most 20 load balancers.
    for (let i = 0; i < found.value.length; i += 20) {
      const part = found.value.slice(i, i + 20);
      const tagged = await read("elasticloadbalancing:DescribeTags", () => tagsOf(part.map((l) => l.id ?? "")));
      if ("notRead" in tagged) missing.push(tagged.notRead);
      else {
        for (const d of tagged.value) {
          if (!d.Tags?.some((t) => isClusterTag(t.Key ?? "", t.Value ?? "", cluster))) continue;
          names.add(part.find((l) => l.id === d.id)?.name ?? "");
        }
      }
    }
  };
  await Promise.all([
    collect(
      () =>
        all(paginateDescribeLoadBalancers({ client: elb }, {}), (p) =>
          p.LoadBalancers?.map((l) => ({ id: l.LoadBalancerArn, name: l.LoadBalancerName })),
        ),
      async (ResourceArns) => {
        const r = await elb.send(new DescribeTagsCommand({ ResourceArns }));
        return (r.TagDescriptions ?? []).map((d) => ({ id: d.ResourceArn, Tags: d.Tags }));
      },
    ),
    collect(
      () =>
        all(paginateDescribeClassicLoadBalancers({ client: classicElb }, {}), (p) =>
          p.LoadBalancerDescriptions?.map((l) => ({ id: l.LoadBalancerName, name: l.LoadBalancerName })),
        ),
      async (LoadBalancerNames) => {
        const r = await classicElb.send(new DescribeClassicTagsCommand({ LoadBalancerNames }));
        return (r.TagDescriptions ?? []).map((d) => ({ id: d.LoadBalancerName, Tags: d.Tags }));
      },
    ),
  ]);
  return missing.length && !names.size ? { notRead: missing[0] } : { value: [...names], missing };
}

export async function endpointFacts(clients: Clients, name: string): Promise<Partial<ExposureFacts>> {
  let note: string | undefined;
  const [endpoint, loadBalancers] = await Promise.all([
    read("eks:DescribeCluster", async () => {
      const { cluster } = await clients.get(EKSClient).send(new DescribeClusterCommand({ name }));
      const { status = "ACTIVE", resourcesVpcConfig: vpc } = cluster ?? {};
      if (status !== "ACTIVE") note = `The cluster is in the status ${status}. The verdict describes its configuration now.`;
      return { publicAccess: vpc?.endpointPublicAccess, cidrs: vpc?.publicAccessCidrs };
    }),
    clusterLoadBalancers(clients, name),
  ]);
  return { note, endpoint, loadBalancers };
}
