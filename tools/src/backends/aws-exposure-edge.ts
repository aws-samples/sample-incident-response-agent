/** Services at the edge of the account: accelerators, Lightsail, file transfer, client VPN, and DNS names. */

import { EC2Client, paginateDescribeClientVpnEndpoints, paginateDescribeVpcEndpoints } from "@aws-sdk/client-ec2";
import {
  DescribeAcceleratorCommand,
  GlobalAcceleratorClient,
  paginateListEndpointGroups,
  paginateListListeners,
  type EndpointGroup,
} from "@aws-sdk/client-global-accelerator";
import {
  GetInstanceCommand,
  GetRelationalDatabaseCommand,
  LightsailClient,
  RegionName,
  type InstancePortInfo,
} from "@aws-sdk/client-lightsail";
import {
  ListHostedZonesByNameCommand,
  ListResourceRecordSetsCommand,
  Route53Client,
  type ListHostedZonesByNameCommandInput,
  type ListResourceRecordSetsCommandInput,
  type ResourceRecordSet,
} from "@aws-sdk/client-route-53";
import { DescribeServerCommand, TransferClient, type DescribedServer } from "@aws-sdk/client-transfer";
import { describe, isAnyAddress, type Access, type ExposureFacts, type Finding, type NotRead, type Opening, type Partly } from "../exposure.js";
import type { ExposureKind } from "../exposure-kinds.js";
import { hasPublicAddress } from "../ip.js";
import { pathsTo } from "./aws-exposure-database.js";
import { all, byToken, type Clients, closed, familiesOf, firstTen, globalRegion, NOT_FOUND, notFollowed, read } from "./aws-read.js";

const EVERYBODY = "reachable from any address" as const;

/** One opening for all IPv4 addresses, one for all IPv6 addresses, or both. */
const fromAnywhere = (families: (4 | 6)[], protocol: string, fromPort: number, toPort = fromPort): Opening[] =>
  families.map((family) => ({ protocol, fromPort, toPort, source: family === 4 ? "0.0.0.0/0" : "::/0" }));

// --- AWS Global Accelerator --------------------------------------------------

/** The endpoints of a group, each with the kind that checks it. */
function endpointsOf(group: EndpointGroup): string[] {
  return (group.EndpointDescriptions ?? []).map(({ EndpointId: id = "an endpoint without an ID" }) => {
    if (/:loadbalancer\//.test(id)) return `load-balancer ${id}`;
    const kind = id.startsWith("i-") ? "ec2-instance " : id.startsWith("eipalloc-") ? "network-interface " : "";
    return `${kind}${id} in ${group.EndpointGroupRegion ?? "an unknown Region"}`;
  });
}

export async function acceleratorFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const region = globalRegion("AWS Global Accelerator", clients.region);
  if ("notRead" in region) return { findings: region };
  const eventsRegion = region.value;
  const client = clients.get(GlobalAcceleratorClient, eventsRegion);
  if (!id.startsWith("arn:")) return { eventsRegion, findings: notFollowed(id, "the service finds an accelerator by its ARN only") };
  const found = await read(
    "globalaccelerator:DescribeAccelerator",
    async () => (await client.send(new DescribeAcceleratorCommand({ AcceleratorArn: id }))).Accelerator,
    { error: /^AcceleratorNotFoundException$/, value: undefined },
  );
  if ("notRead" in found) return { eventsRegion, findings: found };
  if (!found.value) {
    const reason = "no standard accelerator has this ARN. It may be deleted, or be a custom routing accelerator, whose calls need more permissions";
    return { eventsRegion, findings: notFollowed(`accelerator ${id}`, reason) };
  }
  const listeners = await read("globalaccelerator:ListListeners", () =>
    all(paginateListListeners({ client }, { AcceleratorArn: id }), (p) => p.Listeners),
  );
  // The API reference gives true as the default of this field.
  const off = found.value.Enabled === false ? "the accelerator is off" : undefined;
  if ("notRead" in listeners && !off) return { eventsRegion, findings: listeners };
  const inUse = "value" in listeners ? listeners.value : [];
  const reason = off ?? (inUse.length ? undefined : "the accelerator has no listener, so it takes no connection");
  if (reason) {
    if (found.value.Status === "DEPLOYED") return { eventsRegion, findings: { value: [closed("accelerator", reason)] } };
    return { eventsRegion, findings: notFollowed("accelerator", `${reason}, but this change may not have reached every location yet`) };
  }
  const missing: NotRead[] = [];
  const endpoints = new Set<string>();
  for (const { ListenerArn } of inUse) {
    const groups = await read("globalaccelerator:ListEndpointGroups", () =>
      all(paginateListEndpointGroups({ client }, { ListenerArn }), (p) => p.EndpointGroups),
    );
    if ("notRead" in groups) missing.push(groups.notRead);
    else for (const name of groups.value.flatMap(endpointsOf)) endpoints.add(name);
  }
  const families = familiesOf(found.value.IpAddressType);
  const openings = inUse.flatMap((l) =>
    (l.PortRanges ?? []).flatMap((r) => fromAnywhere(families, (l.Protocol ?? "TCP").toLowerCase(), r.FromPort ?? 0, r.ToPort ?? 65535)),
  );
  const none = missing.length ? "What stands behind it could not be read" : "No endpoint stands behind it";
  const behind = endpoints.size ? `Next, check what stands behind it: ${firstTen([...endpoints])}` : none;
  const detail = `it is on and has a listener: ${describe(openings) || "its ports are missing in the answer"}. ${behind}`;
  const note =
    "An accelerator can reach an endpoint that has no public address and no route to an internet gateway. " +
    "So \"not exposed\" for one of these two reasons does not close this way in. The security groups of the endpoint can.";
  return { note, eventsRegion, findings: { value: [{ step: "accelerator", verdict: EVERYBODY, detail, openings }], missing } };
}

// --- Amazon Lightsail --------------------------------------------------------

type Judged = Partly<Finding[]> & { note?: string };

/** An instance and a database can have the same name. The more open one decides. */
export async function lightsailFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const facts = (await Promise.all([lightsailInstance(clients, id), lightsailDatabase(clients, id)])).filter((f) => f !== null);
  if (!facts.length) return { findings: notFollowed(`Lightsail instance or database ${id}`, NOT_FOUND) };
  const known = (Object.values(RegionName) as string[]).includes(clients.region);
  if (!known && facts.every((f) => "notRead" in f)) {
    return { findings: notFollowed(`Amazon Lightsail in ${clients.region}`, "the calls failed, and the SDK does not list this Region for the service") };
  }
  return {
    note: facts.flatMap((f) => f.note ?? []).join(" ") || undefined,
    findings: {
      value: facts.flatMap((f) => ("value" in f ? f.value : [])),
      missing: facts.flatMap((f) => ("notRead" in f ? [f.notRead] : (f.missing ?? []))),
    },
  };
}

const CONNECT = "lightsail-connect";

/** The sources that one firewall rule lets in. Undefined when the answer doesn't show them. */
function sourcesOf(p: InstancePortInfo, families: (4 | 6)[]): string[] | undefined {
  const { cidrs, ipv6Cidrs, cidrListAliases: aliases = [] } = p;
  const lists = families.map((family) => (family === 4 ? cidrs : ipv6Cidrs));
  const isEmpty = !cidrs?.length && !ipv6Cidrs?.length && !aliases.length;
  if (isEmpty || lists.includes(undefined) || aliases.some((a) => a !== CONNECT)) return undefined;
  const sources = [...lists.flatMap((l) => l ?? []).filter(hasPublicAddress), ...aliases];
  return sources.length || p.cidrListAliases ? sources : undefined;
}

async function lightsailInstance(clients: Clients, instanceName: string): Promise<Judged | null> {
  const found = await read("lightsail:GetInstance", async () =>
    (await clients.get(LightsailClient).send(new GetInstanceCommand({ instanceName }))).instance,
  );
  if ("notRead" in found) return found.notRead.action ? found : null;
  const instance = found.value;
  const state = instance?.state?.name ?? "in an unknown state";
  const note = state === "running" ? undefined : `The Lightsail instance is ${state}. The verdict describes its configuration now.`;
  const step = "firewall of the Lightsail instance";
  const families: (4 | 6)[] = [
    ...(instance?.publicIpAddress ? [4 as const] : []),
    ...(instance?.ipv6Addresses?.some(hasPublicAddress) ? [6 as const] : []),
  ];
  if (!families.length && state !== "stopped") {
    return { note, ...notFollowed(`address of ${instanceName}`, "the answer shows no public address, which only a stopped instance can lack") };
  }
  if (!families.length) {
    const released = " A stop releases an address that is not static, so it may have had one before.";
    return { note: note + released, value: [closed("public address", "the instance has none")] };
  }
  if (!instance?.networking?.ports) return { note, ...notFollowed(step, "it is missing in the answer") };
  const openings: Opening[] = [];
  const missing: NotRead[] = [];
  for (const p of instance.networking.ports) {
    const protocol = p.protocol ?? "all";
    const hasPorts = protocol === "tcp" || protocol === "udp";
    const [fromPort, toPort] = hasPorts ? [p.fromPort ?? 0, p.toPort ?? 65535] : [0, 65535];
    const sources = sourcesOf(p, families);
    if (sources) openings.push(...sources.map((source) => ({ protocol, fromPort, toPort, source })));
    else missing.push(notFollowed(`${step}, ${protocol} ${fromPort}-${toPort}`, "the answer does not say who gets in, or names an unknown alias").notRead);
  }
  if (!openings.length) return { note, value: missing.length ? [] : [closed(step, "it lets nothing in from outside")], missing };
  const verdict = isAnyAddress(openings) ? EVERYBODY : "reachable from listed ranges";
  const browser = openings.some((o) => o.source === CONNECT) ? `. ${CONNECT} stands for the browser client in the Lightsail console` : "";
  const access = { who: "the application decides", reason: "what listens on the instance answers" } as const;
  return { note, value: [{ step, verdict, detail: describe(openings) + browser, openings, access }], missing };
}

async function lightsailDatabase(clients: Clients, relationalDatabaseName: string): Promise<Judged | null> {
  const found = await read("lightsail:GetRelationalDatabase", async () =>
    (await clients.get(LightsailClient).send(new GetRelationalDatabaseCommand({ relationalDatabaseName }))).relationalDatabase,
  );
  if ("notRead" in found) return found.notRead.action ? found : null;
  const { publiclyAccessible: isPublic, masterEndpoint, state } = found.value ?? {};
  const step = "public mode of the Lightsail database";
  const note = state === "available" ? undefined : `The Lightsail database is in the state ${state ?? "unknown"}. The verdict describes its configuration now.`;
  if (isPublic === undefined) return { note, ...notFollowed(step, "the setting is missing in the answer") };
  if (!isPublic) return { note, value: [closed(step, "it is off")] };
  const openings = masterEndpoint?.port ? fromAnywhere([4], "tcp", masterEndpoint.port) : [];
  const access = { who: "callers with credentials", reason: "the database asks for a sign-in" } as const;
  return { note, value: [{ step, verdict: EVERYBODY, detail: "it is on, and no firewall protects the database", openings, access }] };
}

// --- AWS Transfer Family server ----------------------------------------------

/** The ports that are set for SFTP. */
const ownPorts = (server: DescribedServer) => (server.ProtocolDetails?.SftpPorts ?? []).flatMap((p) => p.SftpPort ?? []);

/** The ports of an endpoint in a VPC. Undefined when a protocol has other ports. Then every port counts. */
function transferPorts(server: DescribedServer): number[] | undefined {
  const protocols = server.Protocols ?? [];
  if (!protocols.length || protocols.some((p) => p !== "SFTP" && p !== "FTPS")) return undefined;
  const sftp = protocols.includes("SFTP") ? [22, 2222, 2223, 22000, ...ownPorts(server)] : [];
  const ftps = protocols.includes("FTPS") ? [21, 8192, 8193, 8194, 8195, 8196, 8197, 8198, 8199, 8200] : [];
  return [...new Set([...sftp, ...ftps])];
}

export async function transferFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const ServerId = id.replace(/^arn:.*:server\//, "");
  const found = await read("transfer:DescribeServer", async () => (await clients.get(TransferClient).send(new DescribeServerCommand({ ServerId }))).Server);
  if ("notRead" in found) return { findings: found };
  const server = found.value;
  if (!server) return { findings: notFollowed(`server ${ServerId}`, NOT_FOUND) };
  const { EndpointType: type, EndpointDetails: endpoint, State: state = "unknown" } = server;
  const online = state === "ONLINE" ? "" : ` The server is in the state ${state}, and only ONLINE takes transfers. The verdict describes its configuration.`;
  const note = `The identity provider has the type ${server.IdentityProviderType ?? "unknown"}.${online}`;
  const access: Access | undefined = server.Protocols?.includes("AS2")
    ? { who: "unknown", reason: "AS2 has no sign-in, and an agreement takes messages without a signature by default. This tool does not read the agreements" }
    : undefined;
  const families = familiesOf(server.IpAddressType);
  if (type === "PUBLIC") {
    const own = ownPorts(server);
    const openings = (own.length ? own : [22]).flatMap((port) => fromAnywhere(families, "tcp", port));
    const detail = `no security group protects this type: ${describe(openings)}`;
    return { note, access, findings: { value: [{ step: "endpoint type PUBLIC", verdict: EVERYBODY, detail, openings }] } };
  }
  if (type === "VPC_ENDPOINT") return { note, access, noPublicAddress: "the endpoint type VPC_ENDPOINT takes connections from inside the VPC only" };
  if (type !== "VPC") return { note, access, findings: notFollowed("endpoint type", `${type ?? "none"} is not a type that this tool knows`) };
  if (!endpoint) return { note, access, findings: notFollowed("endpoint details", "they are missing in the answer") };
  const isElastic = !!endpoint.AddressAllocationIds?.length;
  const open = families.filter((family) => family === 6 || isElastic);
  if (!open.length) return { note, access, noPublicAddress: "the endpoint is internal: it has no Elastic IP address" };
  // DescribeServer leaves the list of security groups empty.
  const VpcEndpointIds = endpoint.VpcEndpointId ? [endpoint.VpcEndpointId] : [];
  if (!VpcEndpointIds.length) return { note, access, paths: notFollowed("security groups", "the answer does not name the VPC endpoint") };
  const groups = await read("ec2:DescribeVpcEndpoints", async () => {
    const endpoints = await all(paginateDescribeVpcEndpoints({ client: clients.get(EC2Client) }, { VpcEndpointIds }), (p) => p.VpcEndpoints);
    return endpoints.flatMap((e) => e.Groups ?? []).map((g) => g.GroupId ?? "");
  });
  if ("notRead" in groups) return { note, access, paths: groups };
  const paths = await pathsTo(clients, {
    via: ServerId,
    vpcId: endpoint.VpcId,
    subnetIds: endpoint.SubnetIds ?? [],
    groupIds: groups.value,
    families: open,
    ports: transferPorts(server),
  });
  const internetRoute = notFollowed("IPv6 address", "this tool can't tell whether the internet reaches the IPv6 address of a VPC endpoint");
  return { note, access, paths: { value: paths.map((p) => (p.family === 6 && "value" in p.internetRoute && p.internetRoute.value ? { ...p, internetRoute } : p)) } };
}

// --- AWS Client VPN endpoint -------------------------------------------------

export async function clientVpnFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const found = await read("ec2:DescribeClientVpnEndpoints", () =>
    all(paginateDescribeClientVpnEndpoints({ client: clients.get(EC2Client) }, { ClientVpnEndpointIds: [id] }), (p) => p.ClientVpnEndpoints),
  );
  if ("notRead" in found) return { findings: found };
  const vpn = found.value[0];
  if (!vpn) return { findings: notFollowed(`Client VPN endpoint ${id}`, NOT_FOUND) };
  const step = "state of the endpoint";
  const state = vpn.Status?.Code ?? "missing in the answer";
  if (/^(pending-associate|pending|deleting|deleted)$/.test(state)) {
    return { findings: { value: [closed(step, `it is ${state}, and only an available endpoint takes connections`)] } };
  }
  if (state !== "available") return { findings: notFollowed(step, `it is ${state}`) };
  const { VpnPort: port, TransportProtocol: protocol = "udp" } = vpn;
  const openings = port ? fromAnywhere(familiesOf(vpn.EndpointIpAddressType), protocol, port) : [];
  const portal = vpn.SelfServicePortalUrl ? ". Its self-service portal is on too" : "";
  const detail = `it is available. Its security groups limit what connected clients reach, not who can connect${portal}`;
  const methods = (vpn.AuthenticationOptions ?? []).flatMap((a) => a.Type ?? []);
  const access = methods.length
    ? ({ who: "callers with credentials", reason: `sign-in with ${methods.join(" and ")}` } as const)
    : ({ who: "unknown", reason: "the answer names no sign-in method" } as const);
  return { findings: { value: [{ step, verdict: EVERYBODY, detail, openings, access }] } };
}

// --- Amazon Route 53 record --------------------------------------------------

/** The API adds a dot at the end of a name, and writes the asterisk as a code. */
export const plain = (name = "") => name.toLowerCase().replaceAll("\\052", "*").replace(/\.$/, "");
const parentOf = (name: string) => name.slice(name.indexOf(".") + 1);

/** Parts of the names that AWS gives to resources, and the kind that checks each one. */
const AWS_NAMES: [RegExp, ExposureKind][] = [
  [/\.elb\./, "load-balancer"],
  [/\.cloudfront\.(net|cn)$/, "cloudfront-distribution"],
  [/\.execute-api\./, "api-gateway"],
  [/(^|\.)s3[.-]/, "s3-bucket"],
  [/\.awsglobalaccelerator\.com$/, "global-accelerator"],
  [/\.awsapprunner\.com$/, "app-runner-service"],
  [/\.lambda-url\./, "lambda-function"],
  [/^ec2-/, "network-interface"],
  [/\.rds\./, "rds-instance"],
  [/\.redshift(-serverless)?\./, "redshift"],
  [/\.(es|aos|aoss)\./, "opensearch"],
  [/\.server\.transfer\./, "transfer-server"],
  [/\.clientvpn\./, "client-vpn-endpoint"],
];
const FREE = "If no resource of yours answers for this name, somebody else may be able to take it";

function leadsTo(target: string): string {
  if (!target) return "its target is a dot, which says that the service of this record is not offered here. Other records of the name can still lead somewhere";
  if (/\.elasticbeanstalk\./.test(target)) {
    return `it leads to ${target}. Next, check the load balancer of the environment with the kind load-balancer, or without one its instance with the kind ec2-instance. ${FREE}`;
  }
  const kind = AWS_NAMES.find(([part]) => part.test(target))?.[1];
  return `it leads to ${target}. Next, check it with the kind ${kind ?? "dns-record"}. ${FREE}`;
}

/**
 * Names the target of a record. Only the target shows whether something is exposed, so the verdict
 * is "unknown".
 */
function judgeRecord(record: ResourceRecordSet, zone: Zone): Finding {
  const { Type: type = "", AliasTarget: alias } = record;
  const values = (record.ResourceRecords ?? []).map((r) => (r.Value ?? "").trim().split(/\s+/));
  let detail = "its value is left out, because it can hold a secret";
  if (alias) detail = leadsTo(plain(alias.DNSName));
  else if (type === "A" || type === "AAAA") {
    detail = `it leads to ${firstTen(values.map((v) => v[0]))}. Next, check each public address with the kind network-interface`;
  } else if (type === "NS") detail = `it hands the name to the name servers ${firstTen(values.map((v) => plain(v[0])))}, and this tool can't check the zone there`;
  else if (/^(CNAME|MX|SRV)$/.test(type)) detail = values.slice(0, 10).map((v) => leadsTo(plain(v.at(-1)))).join(". ");
  else if (/^(HTTPS|SVCB)$/.test(type)) detail = values.slice(0, 10).map((v) => leadsTo(plain(v[1] === "." && v[0] !== "0" ? record.Name : v[1]))).join(". ");
  if (values.length > 10) detail += `. The record has ${values.length} values`;
  return { step: `${type} record ${plain(record.Name)} in the public zone ${zone.id}`, verdict: "unknown", detail };
}

interface Zone {
  id: string;
  name: string;
}

/** All public zones with exactly this name. The API takes the name as a starting point, not as a filter. */
async function publicZones(client: Route53Client, name: string): Promise<Zone[]> {
  let from: ListHostedZonesByNameCommandInput = { DNSName: name };
  const pages = byToken(
    () => client.send(new ListHostedZonesByNameCommand(from)),
    (p) => {
      from = { DNSName: p.NextDNSName, HostedZoneId: p.NextHostedZoneId };
      return p.IsTruncated && plain(p.NextDNSName) === name ? p.NextHostedZoneId : undefined;
    },
  );
  const zones = (await all(pages, (p) => p.HostedZones)).filter((z) => plain(z.Name) === name && !z.Config?.PrivateZone);
  return zones.map((z) => ({ id: (z.Id ?? "").replace("/hostedzone/", ""), name }));
}

/** The records of a zone, or only those with this name. The API takes the name as a starting point. */
export async function recordsOf(client: Route53Client, HostedZoneId?: string, name?: string): Promise<ResourceRecordSet[]> {
  let from: ListResourceRecordSetsCommandInput = { HostedZoneId, StartRecordName: name };
  const pages = byToken(
    () => client.send(new ListResourceRecordSetsCommand(from)),
    (p) => {
      from = { HostedZoneId, StartRecordName: p.NextRecordName, StartRecordType: p.NextRecordType, StartRecordIdentifier: p.NextRecordIdentifier };
      return p.IsTruncated && (!name || plain(p.NextRecordName) === name) ? p.NextRecordName : undefined;
    },
  );
  return (await all(pages, (p) => p.ResourceRecordSets)).filter((r) => !name || plain(r.Name) === name);
}

/** The records that can answer for a name: its own, a wildcard above it, or a parent that other name servers hold. */
async function answersIn(client: Route53Client, zone: Zone, name: string): Promise<ResourceRecordSet[]> {
  const own = await recordsOf(client, zone.id, name);
  if (own.length || name === zone.name) return own;
  const found: ResourceRecordSet[] = [];
  for (let parent = parentOf(name); ; parent = parentOf(parent)) {
    found.push(...(await recordsOf(client, zone.id, `*.${parent}`)));
    if (parent === zone.name) return found;
    found.push(...(await recordsOf(client, zone.id, parent)).filter((r) => r.Type === "NS"));
  }
}

export async function recordFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const region = globalRegion("Amazon Route 53", clients.region);
  if ("notRead" in region) return { findings: region };
  const eventsRegion = region.value;
  const client = clients.get(Route53Client, eventsRegion);
  const name = plain(id);
  if (!/^[\w*-]+(\.[\w*-]+)+$/.test(name)) {
    return { eventsRegion, findings: notFollowed("DNS name", "the ID is no full name. Leave out the protocol and the path, and write other letters in Punycode") };
  }
  const zones: Zone[] = [];
  const findings: Finding[] = [];
  const missing: NotRead[] = [];
  // If the name isn't delegated to the zone with the longest match, a zone above it answers. So
  // this reads those too.
  for (let suffix = name; suffix.includes("."); suffix = parentOf(suffix)) {
    const here = await read("route53:ListHostedZonesByName", () => publicZones(client, suffix));
    if ("notRead" in here) return { eventsRegion, findings: { value: findings, missing: [...missing, here.notRead] } };
    for (const zone of here.value) {
      const records = await read("route53:ListResourceRecordSets", () => answersIn(client, zone, name));
      if ("notRead" in records) missing.push(records.notRead);
      else findings.push(...records.value.map((r) => judgeRecord(r, zone)));
    }
    zones.push(...here.value);
  }
  if (!zones.length) {
    return { eventsRegion, findings: notFollowed(`public zone of ${name}`, "this account has none. Another account or another DNS provider can have it") };
  }
  if (!findings.length && !missing.length) {
    const detail = `no record and no wildcard has this name in the public zones of this account: ${firstTen(zones.map((z) => `${z.name} (${z.id})`))}. Another DNS provider can still answer for it`;
    findings.push({ step: "DNS name", verdict: "unknown", detail });
  }
  return { eventsRegion, findings: { value: findings, missing } };
}
