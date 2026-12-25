import { ANY, CLOSED, fail, LISTED, listed, ME, SECRET, UNKNOWN, type Answers, type KindCases } from "./exposure-stubs.js";

const SIGN_IN = "callers with credentials";
const APPLICATION = "the application decides";

// --- AWS Global Accelerator

const accelerator = (over: object = {}): Answers => ({ DescribeAccelerator: () => ({ Accelerator: { Enabled: true, Status: "DEPLOYED", IpAddressType: "IPV4", ...over } }) });
const https = { ListenerArn: "listener/1", Protocol: "TCP", PortRanges: [{ FromPort: 443, ToPort: 443 }] };
const listeners = (...Listeners: object[]): Answers => ({ ListListeners: () => ({ Listeners }) });
const endpoints = (EndpointDescriptions: object[], over: object = {}): Answers => ({
  ListEndpointGroups: () => ({ EndpointGroups: [{ EndpointGroupRegion: "us-east-1", EndpointDescriptions, ...over }] }),
});

// --- Amazon Lightsail

const rule = (over: object = {}) => ({ fromPort: 22, toPort: 22, protocol: "tcp", cidrs: ["0.0.0.0/0"], ipv6Cidrs: [], cidrListAliases: [], ...over });
const HALF = rule({ cidrs: ["0.0.0.0/1"], ipv6Cidrs: ["::/0"] });
const instance = (ports: object[] | undefined, over: object = {}): Answers => ({
  GetInstance: () => ({ instance: { state: { name: "running" }, publicIpAddress: "203.0.113.10", ipAddressType: "ipv4", networking: { ports }, ...over } }),
});
const database = (over: object = {}): Answers => ({
  GetRelationalDatabase: () => ({ relationalDatabase: { state: "available", publiclyAccessible: true, masterEndpoint: { port: 5432 }, ...over } }),
});
const noInstance: Answers = { GetInstance: fail("NotFoundException") };
const noDatabase: Answers = { GetRelationalDatabase: fail("NotFoundException") };
const DUAL = { ipv6Addresses: ["2600:1f18::10"], ipAddressType: "dualstack" };

// --- AWS Transfer Family

const server = (over: object = {}): Answers => ({
  DescribeServer: () => ({ Server: { State: "ONLINE", EndpointType: "PUBLIC", Protocols: ["SFTP"], IdentityProviderType: "SERVICE_MANAGED", IpAddressType: "IPV4", ...over } }),
});
const VPC = { VpcId: "vpc-0example", SubnetIds: ["subnet-0example"], VpcEndpointId: "vpce-0example" };
const inVpc = (over: object = {}, endpoint: object = {}) =>
  server({ EndpointType: "VPC", EndpointDetails: { ...VPC, AddressAllocationIds: ["eipalloc-0example"], ...endpoint }, ...over });
const groupOn = (port: number, over: object = { IpRanges: [{ CidrIp: "0.0.0.0/0" }] }): Answers => ({
  DescribeSecurityGroups: () => ({ SecurityGroups: [{ IpPermissions: [{ IpProtocol: "tcp", FromPort: port, ToPort: port, ...over }] }] }),
});
const vpcEndpoint = (...Groups: object[]): Answers => ({ DescribeVpcEndpoints: () => ({ VpcEndpoints: [{ Groups }] }) });
const NO_ROUTE: Answers = { DescribeRouteTables: () => ({ RouteTables: [{ Routes: [] }] }) };
const IPV6_ROUTE: Answers = {
  DescribeRouteTables: () => ({ RouteTables: [{ Routes: [{ GatewayId: "igw-0example", DestinationIpv6CidrBlock: "::/0", State: "active" }] }] }),
  DescribeNetworkAcls: () => ({ NetworkAcls: [{ Entries: [{ RuleNumber: 1, RuleAction: "allow", Protocol: "-1", Ipv6CidrBlock: "::/0" }] }] }),
  ...groupOn(22, { Ipv6Ranges: [{ CidrIpv6: "::/0" }] }),
};

// --- AWS Client VPN

const vpn = (over: object = {}): Answers => ({
  DescribeClientVpnEndpoints: () => ({
    ClientVpnEndpoints: [{ Status: { Code: "available" }, VpnPort: 443, TransportProtocol: "udp", AuthenticationOptions: [{ Type: "certificate-authentication" }], ...over }],
  }),
});

// --- Amazon Route 53

interface Zone {
  Id: string;
  Name: string;
  Config?: object;
}
interface Record {
  Name: string;
  Type: string;
  [field: string]: unknown;
}
const reversed = (name = "") => name.replace("\\052", "*").replace(/\.$/, "").split(".").reverse().join(".");
/** Route 53 sorts by the labels in reverse, starts at a name, and gives one item for each page here. */
function page<T extends { Name: string }>(items: T[], start: unknown, next: unknown, idOf: (item: T) => unknown) {
  const from = reversed(String(start));
  const sorted = items.filter((i) => reversed(i.Name) >= from).sort((a, b) => (reversed(a.Name) < reversed(b.Name) ? -1 : 1));
  const at = Math.max(0, sorted.findIndex((i) => next !== undefined && idOf(i) === next));
  return { item: sorted.slice(at, at + 1), following: sorted[at + 1] };
}
export const zones = (...all: Zone[]): Answers => ({
  ListHostedZonesByName: (i) => {
    const { item, following } = page(all, i.DNSName, i.HostedZoneId, (z) => z.Id);
    return { HostedZones: item, IsTruncated: !!following, NextDNSName: following?.Name, NextHostedZoneId: following?.Id };
  },
});
const inZones = (byZone: { [id: string]: Record[] }): Answers => ({
  ListResourceRecordSets: (i) => {
    const all = byZone[String(i.HostedZoneId)] ?? [];
    const { item, following } = page(all, i.StartRecordName, i.StartRecordIdentifier, (r) => r.SetIdentifier);
    return { ResourceRecordSets: item, IsTruncated: !!following, NextRecordName: following?.Name, NextRecordType: following?.Type, NextRecordIdentifier: following?.SetIdentifier };
  },
});
const PUBLIC: Zone = { Id: "/hostedzone/ZEXAMPLE", Name: "example.com." };
const SECOND: Zone = { Id: "/hostedzone/ZSECOND", Name: "example.com.", Config: { PrivateZone: false } };
export const PRIVATE: Zone = { Id: "/hostedzone/ZPRIVATE", Name: "example.com.", Config: { PrivateZone: true } };
const CHILD: Zone = { Id: "/hostedzone/ZCHILD", Name: "dev.example.com.", Config: { PrivateZone: false } };
export const values = (...all: string[]) => ({ ResourceRecords: all.map((Value) => ({ Value })) });
export const address = (Name: string, ...ips: string[]): Record => ({ Name, Type: "A", ...values(...(ips.length ? ips : ["203.0.113.10"])) });
const APEX: Record = { Name: "example.com.", Type: "NS", ...values("ns-1.example.net.") };
const toChild = (server: string): Record => ({ Name: "dev.example.com.", Type: "NS", ...values(server) });
export const records = (...own: Record[]): Answers => ({ ...zones(PUBLIC), ...inZones({ ZEXAMPLE: [APEX, ...own] }) });
export const twoZones = (parent: Record[], child: Record[] = []): Answers => ({
  ...zones(PUBLIC, CHILD),
  ...inZones({ ZEXAMPLE: [APEX, ...parent], ZCHILD: [toChild("ns-2.example.net."), ...child] }),
});

export const CASES: KindCases[] = [
  {
    kind: "global-accelerator",
    id: `arn:aws:globalaccelerator::${ME}:accelerator/0example`,
    open: { ...accelerator(), ...listeners(https), ...endpoints([{ EndpointId: "i-0example" }]) },
    rows: [
      ["on, with a listener", {}, ANY, APPLICATION],
      ["on, without the setting, whose default is on", accelerator({ Enabled: undefined }), ANY],
      ["on, without an endpoint", endpoints([]), ANY],
      ["on, whose endpoints can't be read", { ListEndpointGroups: fail("AccessDeniedException") }, ANY],
      ["off", accelerator({ Enabled: false }), CLOSED],
      ["off, but the change is still on its way", accelerator({ Enabled: false, Status: "IN_PROGRESS" }), UNKNOWN],
      ["without a listener", listeners(), CLOSED],
      ["whose listeners can't be read", { ListListeners: fail("AccessDeniedException") }, UNKNOWN],
      ["not found, or a custom routing accelerator", { DescribeAccelerator: fail("AcceleratorNotFoundException") }, UNKNOWN],
      ["refused", { DescribeAccelerator: fail("AccessDeniedException") }, UNKNOWN],
    ],
  },
  { kind: "global-accelerator", id: "example", open: {}, rows: [["a name instead of an ARN", {}, UNKNOWN]] },
  {
    kind: "lightsail",
    id: "example",
    open: { ...instance([rule()]), ...noDatabase },
    rows: [
      ["an instance open to everybody", {}, ANY, APPLICATION],
      ["an instance open to two halves of the internet", instance([HALF, rule({ cidrs: ["128.0.0.0/1"] })]), ANY],
      ["an instance open to a list", instance([rule({ cidrs: ["198.51.100.0/24"] })]), LISTED],
      ["an instance open to the browser client only", instance([rule({ cidrs: [], cidrListAliases: ["lightsail-connect"] })]), LISTED],
      ["an instance open to an alias that is not known", instance([rule({ cidrs: [], cidrListAliases: ["example"] })]), UNKNOWN],
      ["an instance open to private addresses only", instance([rule({ cidrs: ["10.0.0.0/8"] })]), CLOSED],
      ["an instance open to private addresses, whose aliases are missing", instance([rule({ cidrs: ["10.0.0.0/8"], cidrListAliases: undefined })]), UNKNOWN],
      ["an instance with IPv6, whose IPv4 firewall has private addresses", instance([rule({ cidrs: ["10.0.0.0/8"], ipv6Cidrs: ["::/0"] })], DUAL), ANY],
      ["an instance without an open port", instance([]), CLOSED],
      ["an instance without IPv6, open over IPv6 only", instance([rule({ cidrs: [], ipv6Cidrs: ["::/0"] })]), CLOSED],
      ["an instance with IPv6, whose IPv4 firewall is closed", instance([rule({ cidrs: [], ipv6Cidrs: ["::/0"] })], DUAL), ANY],
      ["an instance with IPv6 only", instance([rule({ cidrs: [], ipv6Cidrs: ["::/0"] })], { publicIpAddress: undefined, ipAddressType: "ipv6", ipv6Addresses: ["fe80::10", "2600:1f18::10"] }), ANY],
      ["an instance whose firewall is missing", instance(undefined), UNKNOWN],
      ["an instance whose ranges are missing", instance([rule({ cidrs: undefined })]), UNKNOWN],
      ["an instance whose IPv4 ranges are missing beside those for IPv6", instance([rule({ cidrs: undefined, ipv6Cidrs: ["::/0"] })]), UNKNOWN],
      ["an instance open to a list, and to an alias that is not known", instance([rule({ cidrs: ["198.51.100.0/24"] }), rule({ fromPort: 443, toPort: 443, cidrs: [], cidrListAliases: ["example"] })]), UNKNOWN],
      ["an instance with a rule for nobody", instance([rule({ cidrs: [] })]), UNKNOWN],
      ["a stopped instance without an address", instance([rule()], { publicIpAddress: undefined, state: { name: "stopped" } }), CLOSED],
      ["a stopped instance with a static address", instance([rule()], { isStaticIp: true, state: { name: "stopped" } }), ANY],
      ["a running instance without an address", instance([rule()], { publicIpAddress: undefined }), UNKNOWN],
      ["an instance that starts, without an address", instance([rule()], { publicIpAddress: undefined, state: { name: "pending" } }), UNKNOWN],
      ["a database in public mode", { ...noInstance, ...database() }, ANY, SIGN_IN],
      ["a database with public mode off", { ...noInstance, ...database({ publiclyAccessible: false }) }, CLOSED],
      ["a database whose setting is missing", { ...noInstance, ...database({ publiclyAccessible: undefined }) }, UNKNOWN],
      ["a closed instance and an open database", { ...instance([]), ...database() }, ANY, SIGN_IN],
      ["an open instance and an open database", database(), ANY, APPLICATION],
      ["a closed instance, and the database can't be read", { ...instance([]), GetRelationalDatabase: fail("AccessDeniedException") }, UNKNOWN],
      ["an instance open to a list, and the database can't be read", { ...instance([rule({ cidrs: ["198.51.100.0/24"] })]), GetRelationalDatabase: fail("AccessDeniedException") }, UNKNOWN],
      ["not found", noInstance, UNKNOWN],
      ["not ready in this Region", { ...noInstance, GetRelationalDatabase: fail("RegionSetupInProgressException") }, UNKNOWN],
      ["refused", { GetInstance: fail("AccessDeniedException"), GetRelationalDatabase: fail("AccessDeniedException") }, UNKNOWN],
    ],
  },
  {
    kind: "transfer-server",
    id: "s-0example",
    open: { ...inVpc(), ...vpcEndpoint({ GroupId: "sg-0example" }), ...groupOn(22) },
    inVpc: true,
    rows: [
      ["with a public endpoint", server(), ANY, SIGN_IN],
      ["with a public endpoint, and offline", server({ State: "OFFLINE" }), ANY],
      ["in a VPC, with an Elastic IP address", {}, ANY, SIGN_IN],
      ["in a VPC, with a group for a list", groupOn(22, { IpRanges: [{ CidrIp: "198.51.100.0/24" }] }), LISTED],
      ["in a VPC, with a group for the second SFTP port", groupOn(2222), ANY],
      ["in a VPC, with a group for the third SFTP port", groupOn(2223), ANY],
      ["in a VPC, with a group for the third SFTP port", groupOn(22000), ANY],
      ["in a VPC, whose second group is open", {
        ...vpcEndpoint({ GroupId: "sg-0example" }, { GroupId: "sg-1example" }),
        DescribeSecurityGroups: (i) => (i.GroupIds?.includes("sg-1example") ? groupOn(22) : listed).DescribeSecurityGroups(i),
      }, ANY],
      ["in a VPC, with a port of its own", { ...inVpc({ ProtocolDetails: { SftpPorts: [{ SftpPort: 2223 }] } }), ...groupOn(2223) }, ANY],
      ["in a VPC, with a group for another port", listed, CLOSED],
      ["in a VPC, with SFTP and a group for the FTPS port", groupOn(21), CLOSED],
      ["in a VPC, with FTPS", { ...inVpc({ Protocols: ["FTPS"] }), ...groupOn(21) }, ANY],
      ["in a VPC, with FTPS and a group for the SFTP port", inVpc({ Protocols: ["FTPS"] }), CLOSED],
      ["in a VPC, with SFTP and FTPS, and a group for the FTPS port", { ...inVpc({ Protocols: ["SFTP", "FTPS"] }), ...groupOn(21) }, ANY],
      ["in a VPC, with a protocol whose port is not known", { ...inVpc({ Protocols: ["AS2"] }), ...groupOn(5080) }, ANY, "unknown"],
      ["in a VPC, whose protocols are missing", { ...inVpc({ Protocols: undefined }), ...groupOn(5080) }, ANY],
      ["in a VPC, with SFTP and a protocol whose port is not known", { ...inVpc({ Protocols: ["SFTP", "AS2"] }), ...groupOn(5080) }, ANY],
      ["in a VPC, without a route to the internet", NO_ROUTE, CLOSED],
      ["in a VPC, without the details of the endpoint", server({ EndpointType: "VPC" }), UNKNOWN],
      ["in a VPC, without an Elastic IP address", inVpc({}, { AddressAllocationIds: undefined }), CLOSED],
      ["in a VPC, with an open IPv6 address", { ...inVpc({ IpAddressType: "DUALSTACK" }, { AddressAllocationIds: [] }), ...IPV6_ROUTE }, UNKNOWN],
      ["in a VPC, with an Elastic IP address that is closed and an open IPv6 address", { ...inVpc({ IpAddressType: "DUALSTACK" }), ...IPV6_ROUTE }, UNKNOWN],
      ["in a VPC, with an IPv6 address without a route", inVpc({ IpAddressType: "DUALSTACK" }, { AddressAllocationIds: [] }), CLOSED],
      ["in a VPC, whose groups DescribeServer leaves empty", vpcEndpoint(), UNKNOWN],
      ["in a VPC, whose VPC endpoint is missing", inVpc({}, { VpcEndpointId: undefined }), UNKNOWN],
      ["in a VPC, whose subnets are missing", inVpc({}, { SubnetIds: undefined }), UNKNOWN],
      ["with the older type of endpoint", server({ EndpointType: "VPC_ENDPOINT" }), CLOSED],
      ["whose type is missing", server({ EndpointType: undefined }), UNKNOWN],
      ["not found", { DescribeServer: fail("ResourceNotFoundException") }, UNKNOWN],
      ["refused", { DescribeServer: fail("AccessDeniedException") }, UNKNOWN],
    ],
  },
  {
    kind: "client-vpn-endpoint",
    id: "cvpn-endpoint-0example",
    open: vpn(),
    rows: [
      ["that is available", {}, ANY, SIGN_IN],
      ["that is available, without a sign-in method in the answer", vpn({ AuthenticationOptions: [] }), ANY, "unknown"],
      ["without a target network", vpn({ Status: { Code: "pending-associate" } }), CLOSED],
      ["that was deleted", vpn({ Status: { Code: "deleted" } }), CLOSED],
      ["whose state is missing", vpn({ Status: undefined }), UNKNOWN],
      ["whose state is not known", vpn({ Status: { Code: "example" } }), UNKNOWN],
      ["not found", { DescribeClientVpnEndpoints: fail("InvalidClientVpnEndpointId.NotFound") }, UNKNOWN],
      ["not found, with an empty answer", { DescribeClientVpnEndpoints: () => ({ ClientVpnEndpoints: [] }) }, UNKNOWN],
      ["refused", { DescribeClientVpnEndpoints: fail("UnauthorizedOperation") }, UNKNOWN],
    ],
  },
  {
    kind: "dns-record",
    id: "app.dev.example.com",
    open: records(),
    rows: [
      ["no such name in a public zone", {}, UNKNOWN],
      ["no such name in two public zones", { ...zones(PUBLIC, SECOND), ...inZones({}) }, UNKNOWN],
      ["a name in the second of two public zones", { ...zones(PUBLIC, SECOND), ...inZones({ ZSECOND: [address("app.dev.example.com.")] }) }, UNKNOWN],
      ["an address", records(address("app.dev.example.com.")), UNKNOWN],
      ["a wildcard", records(address("\\052.dev.example.com.")), UNKNOWN],
      ["a wildcard two levels above", records(address("\\052.example.com.")), UNKNOWN],
      ["a name that other name servers answer for", records(toChild("ns-9.example.org.")), UNKNOWN],
      ["no such name in a zone below, which the parent hands over", twoZones([toChild("ns-2.example.net.")]), UNKNOWN],
      ["no such name in a zone below, and a wildcard above it", twoZones([address("\\052.example.com.")]), UNKNOWN],
      ["no such name in a zone below that is not in use", twoZones([toChild("ns-9.example.org.")]), UNKNOWN],
      ["a name in a zone below", twoZones([], [address("app.dev.example.com.")]), UNKNOWN],
      ["only a private zone", { ...zones(PRIVATE), ...inZones({}) }, UNKNOWN],
      ["no zone", zones(), UNKNOWN],
      ["zones that can't be read", { ListHostedZonesByName: fail("AccessDeniedException") }, UNKNOWN],
      ["records that can't be read", { ListResourceRecordSets: fail("AccessDeniedException") }, UNKNOWN],
    ],
  },
  { kind: "dns-record", id: "https://app.example.com/", open: {}, rows: [["a URL instead of a name", {}, UNKNOWN]] },
  { kind: "dns-record", id: "Example.com.", open: records(), rows: [["the name of the zone itself", {}, UNKNOWN]] },
];

/** API answers with a secret in each field that the tool must not return. */
export const SECRETS: { kind: KindCases["kind"]; id: string; answers: Answers }[] = [
  {
    kind: "global-accelerator",
    id: `arn:aws:globalaccelerator::${ME}:accelerator/0example`,
    answers: {
      ...accelerator({ Name: SECRET, Events: [{ Message: SECRET }] }),
      ...listeners(https),
      ...endpoints([{ EndpointId: "eipalloc-0example", HealthReason: SECRET }], { HealthCheckPath: `/${SECRET}` }),
    },
  },
  {
    kind: "lightsail",
    id: "example",
    answers: {
      ...instance([rule({ accessFrom: SECRET, commonName: SECRET })], { username: SECRET, sshKeyName: SECRET, supportCode: SECRET, tags: [{ key: SECRET, value: SECRET }] }),
      ...database({
        masterUsername: SECRET,
        masterDatabaseName: SECRET,
        masterEndpoint: { port: 5432, address: SECRET },
        pendingModifiedValues: { masterUserPassword: SECRET },
        supportCode: SECRET,
        tags: [{ key: SECRET, value: SECRET }],
      }),
    },
  },
  {
    kind: "transfer-server",
    id: "s-0example",
    answers: {
      ...inVpc({
        HostKeyFingerprint: SECRET,
        PreAuthenticationLoginBanner: SECRET,
        PostAuthenticationLoginBanner: SECRET,
        IdentityProviderType: "API_GATEWAY",
        IdentityProviderDetails: { Url: SECRET, InvocationRole: SECRET, DirectoryId: SECRET, Function: SECRET },
        Certificate: SECRET,
        LoggingRole: SECRET,
        Tags: [{ Key: SECRET, Value: SECRET }],
      }),
      DescribeVpcEndpoints: () => ({ VpcEndpoints: [{ Groups: [{ GroupId: "sg-0example", GroupName: SECRET }], PolicyDocument: SECRET }] }),
    },
  },
  {
    kind: "client-vpn-endpoint",
    id: "cvpn-endpoint-0example",
    answers: vpn({
      Description: SECRET,
      ClientLoginBannerOptions: { Enabled: true, BannerText: SECRET },
      SelfServicePortalUrl: SECRET,
      ServerCertificateArn: SECRET,
      AuthenticationOptions: [{ Type: "federated-authentication", FederatedAuthentication: { SamlProviderArn: SECRET }, MutualAuthentication: { ClientRootCertificateChain: SECRET } }],
      Tags: [{ Key: SECRET, Value: SECRET }],
    }),
  },
  {
    kind: "dns-record",
    id: "app.example.com",
    answers: {
      ...zones({ ...PUBLIC, Config: { Comment: SECRET, PrivateZone: false }, CallerReference: SECRET } as Zone),
      ...inZones({
        ZEXAMPLE: ["TXT", "SPF", "CAA", "NAPTR", "TLSA"].map((Type, n) => ({ Name: "app.example.com.", Type, SetIdentifier: `${n} ${SECRET}`, ...values(`"${SECRET}"`) })),
      }),
    },
  },
];

/** The target of a DNS record, and the kind that the answer suggests for the next check. */
export const NEXT: [target: string, kind: KindCases["kind"]][] = [
  ["dualstack.example-alb-1234567890.eu-west-1.elb.amazonaws.com", "load-balancer"],
  ["example-nlb-0a1b2c3d4e5f6a7b.elb.us-east-1.amazonaws.com", "load-balancer"],
  ["d111111abcdef8.cloudfront.net", "cloudfront-distribution"],
  ["d-0example.execute-api.us-east-1.amazonaws.com", "api-gateway"],
  ["s3-website-us-east-1.amazonaws.com", "s3-bucket"],
  ["www.example.com.s3-website.eu-central-1.amazonaws.com", "s3-bucket"],
  ["a0example.awsglobalaccelerator.com", "global-accelerator"],
  ["example.us-east-1.awsapprunner.com", "app-runner-service"],
  ["0example.lambda-url.us-east-1.on.aws", "lambda-function"],
  ["ec2-203-0-113-10.compute-1.amazonaws.com", "network-interface"],
  ["example.0example.us-east-1.rds.amazonaws.com", "rds-instance"],
  ["example.0example.us-east-1.redshift.amazonaws.com", "redshift"],
  ["search-example-logs-0example.us-east-1.es.amazonaws.com", "opensearch"],
  ["search-example-logs-0example.aos.us-east-1.on.aws", "opensearch"],
  ["s-0example.server.transfer.us-east-1.amazonaws.com", "transfer-server"],
  ["x.cvpn-endpoint-0example.prod.clientvpn.us-east-1.amazonaws.com", "client-vpn-endpoint"],
  ["other.example.org", "dns-record"],
];
