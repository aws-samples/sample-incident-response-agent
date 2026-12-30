import { ANY, CLOSED, fail, LISTED, listed, ME, network, UNKNOWN, type Answers, type KindCases } from "./exposure-stubs.js";

const database = (over: object = {}) => ({
  DBInstanceIdentifier: "orders",
  PubliclyAccessible: true,
  Endpoint: { Port: 443 },
  NetworkType: "IPV4",
  DBSubnetGroup: { VpcId: "vpc-0example", Subnets: [{ SubnetIdentifier: "subnet-0example" }] },
  VpcSecurityGroups: [{ VpcSecurityGroupId: "sg-0example" }],
  ...over,
});
const noDbCluster: Answers = { DescribeDBClusters: fail("DBClusterNotFoundFault") };
const databases = (...DBInstances: object[]): Answers => ({ DescribeDBInstances: () => ({ DBInstances }), ...noDbCluster });
/** A cluster with the ID of the check, and its instances. The first answer is for the instance with that ID. */
const clusterOf = (members: object[] | string, over: object = {}, own?: object): Answers => ({
  DescribeDBInstances: (i) => {
    if (i.DBInstanceIdentifier) return own ? { DBInstances: [own] } : fail("DBInstanceNotFoundFault")(i);
    if (typeof members === "string") return fail(members)(i);
    return { DBInstances: i.Filters?.[0].Values[0] === "arn:cluster" ? members : [database()] };
  },
  DescribeDBClusters: () => ({ DBClusters: [{ DBClusterArn: "arn:cluster", ...over }] }),
});
const off = database({ PubliclyAccessible: false });
const optionGroup = { OptionGroupMemberships: [{ OptionGroupName: "default:oracle-ee-19" }, { OptionGroupName: "example-options" }] };
const withOptions: Answers = {
  ...databases(database({ ...optionGroup, Endpoint: { Port: 1521 } })),
  DescribeOptionGroups: (i) => ({ OptionGroupsList: i.OptionGroupName === "example-options" ? [{ Options: [{ OptionName: "Timezone" }, { OptionName: "SSL", Port: 2484 }] }] : [] }),
};
const gateway = (InternetAccessGatewayEnabled?: boolean): Answers => ({
  ...databases({ DBInstanceIdentifier: "orders", PubliclyAccessible: false, VPCNetworkingEnabled: false, DBClusterIdentifier: "orders-cluster" }),
  DescribeDBClusters: (i) => (i.DBClusterIdentifier === "orders-cluster" ? { DBClusters: [{ InternetAccessGatewayEnabled, VPCNetworkingEnabled: false }] } : fail("DBClusterNotFoundFault")(i)),
});

const NO_ROUTE: Answers = {
  DescribeRouteTables: () => ({ RouteTables: [{ Routes: [{ GatewayId: "local", DestinationCidrBlock: "172.31.0.0/16", State: "active" }] }] }),
};
/** A group that lets a source in on one port. */
const groupOn = (port: number, source: object = { IpRanges: [{ CidrIp: "0.0.0.0/0" }] }): Answers => ({
  DescribeSecurityGroups: () => ({ SecurityGroups: [{ IpPermissions: [{ IpProtocol: "tcp", FromPort: port, ToPort: port, ...source }] }] }),
});
/** The network ACL names the VPC, for services that don't. */
const inVpc: Answers = {
  DescribeNetworkAcls: () => ({ NetworkAcls: [{ ...network.DescribeNetworkAcls().NetworkAcls[0], VpcId: "vpc-0example" }] }),
};
const ipv6Network: Answers = {
  ...groupOn(443, { Ipv6Ranges: [{ CidrIpv6: "::/0" }] }),
  DescribeRouteTables: () => ({ RouteTables: [{ Routes: [{ GatewayId: "igw-0example", DestinationIpv6CidrBlock: "::/0", State: "active" }] }] }),
  DescribeNetworkAcls: () => ({ NetworkAcls: [{ VpcId: "vpc-0example", Entries: [{ RuleNumber: 1, RuleAction: "allow", Protocol: "-1", Ipv6CidrBlock: "::/0", Egress: false }] }] }),
};

export const eni = (over: object = {}): Answers => ({
  DescribeNetworkInterfaces: () => ({
    NetworkInterfaces: [
      {
        NetworkInterfaceId: "eni-0example",
        InterfaceType: "interface",
        Association: { PublicIp: "203.0.113.10" },
        SubnetId: "subnet-0example",
        VpcId: "vpc-0example",
        Groups: [{ GroupId: "sg-0example" }],
        ...over,
      },
    ],
  }),
});
/** Answers a search only when it has this filter. */
const eniBy = (name: string, value: string, over: object = {}): Answers => ({
  DescribeNetworkInterfaces: (i) => (i.Filters?.[0].Name === name && i.Filters[0].Values[0] === value ? eni(over).DescribeNetworkInterfaces(i) : { NetworkInterfaces: [] }),
});
const noInterface: Answers = { DescribeNetworkInterfaces: () => ({ NetworkInterfaces: [] }) };
const elasticIp = (...Addresses: object[]): Answers => ({ DescribeAddresses: () => ({ Addresses }) });
const unused = { ...elasticIp({ AllocationId: "eipalloc-0example", PublicIp: "203.0.113.10" }), ...noInterface };
export const NLB = { InterfaceType: "network_load_balancer", Description: "ELB net/example-nlb/0123456789abcdef", RequesterId: "amazon-elb" };

const redshift = (over: object = {}): Answers => ({
  DescribeClusters: () => ({
    Clusters: [
      {
        PubliclyAccessible: true,
        ClusterSubnetGroupName: "example-subnets",
        VpcId: "vpc-0example",
        VpcSecurityGroups: [{ VpcSecurityGroupId: "sg-0example" }],
        Endpoint: { Port: 443 },
        ...over,
      },
    ],
  }),
  DescribeClusterSubnetGroups: () => ({ ClusterSubnetGroups: [{ Subnets: [{ SubnetIdentifier: "subnet-0example" }] }] }),
});
const workgroup = (over: object = {}): Answers => ({
  ...inVpc,
  GetWorkgroup: () => ({
    workgroup: { publiclyAccessible: true, subnetIds: ["subnet-0example"], securityGroupIds: ["sg-0example"], endpoint: { port: 443 }, ...over },
  }),
});
const noCluster: Answers = { DescribeClusters: fail("ClusterNotFoundFault") };
const noWorkgroup: Answers = { GetWorkgroup: fail("ResourceNotFoundException") };

const IAM = { Sasl: { Iam: { Enabled: true }, Scram: { Enabled: false } }, Tls: { Enabled: false } };
const msk = (Type: string | undefined, NetworkType = "IPV4", ClientAuthentication: object = IAM): Answers => ({
  DescribeClusterV2: () => ({
    ClusterInfo: {
      ClusterType: "PROVISIONED",
      Provisioned: {
        BrokerNodeGroupInfo: {
          ClientSubnets: ["subnet-0example"],
          SecurityGroups: ["sg-0example"],
          ConnectivityInfo: { PublicAccess: { Type }, NetworkType },
        },
        ClientAuthentication,
      },
    },
  }),
});
const ON = "SERVICE_PROVIDED_EIPS";

const dms = (over: object = {}): Answers => ({
  DescribeReplicationInstances: () => ({
    ReplicationInstances: [
      {
        PubliclyAccessible: true,
        NetworkType: "IPV4",
        VpcSecurityGroups: [{ VpcSecurityGroupId: "sg-0example" }],
        ReplicationSubnetGroup: { VpcId: "vpc-0example", Subnets: [{ SubnetIdentifier: "subnet-0example" }] },
        ...over,
      },
    ],
  }),
});

export const CASES: KindCases[] = [
  {
    kind: "rds-instance",
    id: "orders",
    inVpc: true,
    open: databases(database()),
    rows: [
      ["open to everybody", {}, ANY, "callers with credentials"],
      ["with a group for a list", listed, LISTED],
      ["with a group for another port", databases(database({ Endpoint: { Port: 5432 } })), CLOSED],
      ["with a group for its own port", { ...databases(database({ Endpoint: { Port: 5432 } })), ...groupOn(5432) }, ANY],
      ["with public access off", databases(off), CLOSED],
      ["in subnets without a route to the internet", NO_ROUTE, CLOSED],
      ["with a group for the port of an option", { ...withOptions, ...groupOn(2484) }, ANY],
      ["with options, and a group for another port", { ...withOptions, ...groupOn(8080) }, CLOSED],
      ["whose options can't be read", { ...withOptions, ...groupOn(2484), DescribeOptionGroups: fail("AccessDenied") }, UNKNOWN],
      ["whose options can't be read, in subnets without a route", { ...withOptions, ...NO_ROUTE, DescribeOptionGroups: fail("AccessDenied") }, CLOSED],
      ["with a network type that is missing, and an open IPv6 address", { ...ipv6Network, ...databases(database({ NetworkType: undefined })) }, ANY],
      ["with an IPv4 address only, in a network that is open for IPv6", ipv6Network, CLOSED],
      ["whose port is missing", databases(database({ Endpoint: undefined })), UNKNOWN],
      ["whose setting is missing", databases(database({ PubliclyAccessible: undefined })), UNKNOWN],
      ["outside any VPC, with an internet access gateway", gateway(true), ANY, "callers with credentials"],
      ["outside any VPC, without the setting of the gateway", gateway(), UNKNOWN],
      ["an Aurora cluster with one public instance", clusterOf([off, database()]), ANY],
      ["an Aurora cluster with private instances", clusterOf([off]), CLOSED],
      ["an Aurora cluster without an instance in the answer", clusterOf([]), UNKNOWN],
      ["an Aurora cluster with a closed instance, and one without the setting", clusterOf([database({ PubliclyAccessible: undefined }), database({ Endpoint: { Port: 5432 } })]), UNKNOWN],
      ["an Aurora cluster with an instance that is missing in the answer", clusterOf([off], { DBClusterMembers: [{}, {}] }), UNKNOWN],
      ["private, and a cluster with the same name is public", clusterOf([database()], {}, off), ANY],
      ["private, and a cluster with the same name has a gateway", clusterOf([], { InternetAccessGatewayEnabled: true }, off), ANY],
      ["not found", { DescribeDBInstances: fail("DBInstanceNotFoundFault"), DescribeDBClusters: fail("DBClusterNotFoundFault") }, UNKNOWN],
      ["refused", { DescribeDBInstances: fail("AccessDenied") }, UNKNOWN],
      ["a cluster whose instances can't be read", clusterOf("AccessDenied"), UNKNOWN],
    ],
  },
  { kind: "rds-instance", id: `arn:aws:rds:us-east-1:${ME}:db:orders`, open: { DescribeDBInstances: () => ({ DBInstances: [off] }) }, rows: [["the ARN of an instance", {}, CLOSED]] },
  {
    kind: "rds-instance",
    id: `arn:aws:rds:us-east-1:${ME}:cluster:orders`,
    open: { ...clusterOf([off], {}, database()) },
    rows: [["the ARN of a cluster", {}, CLOSED]],
  },
  {
    kind: "network-interface",
    id: "eni-0example",
    inVpc: true,
    open: eni(),
    rows: [
      ["open to everybody", {}, ANY, "the application decides"],
      ["with a group for a list", listed, LISTED],
      ["with a group for another port", groupOn(8080), ANY],
      ["without a public address", eni({ Association: undefined }), CLOSED],
      ["in a subnet without a route to the internet", NO_ROUTE, CLOSED],
      ["with a public address on a second private one", eni({ Association: undefined, PrivateIpAddresses: [{}, { Association: { PublicIp: "203.0.113.11" } }] }), ANY],
      ["with an IPv6 address only", { ...ipv6Network, ...eni({ Association: undefined, Ipv6Addresses: [{ Ipv6Address: "2001:db8::10" }] }) }, ANY],
      ["with a carrier address and an open IPv6 address", { ...ipv6Network, ...eni({ Association: { CarrierIp: "198.51.100.9" }, Ipv6Addresses: [{ Ipv6Address: "2600:1f14::7" }] }) }, ANY],
      ["of a NAT gateway, as the API writes it", eni({ InterfaceType: "nat_gateway", Groups: [] }), CLOSED],
      ["of a NAT gateway, as the SDK writes it", eni({ InterfaceType: "natGateway", Groups: [] }), CLOSED],
      ["that only claims to belong to a NAT gateway", eni({ Description: "Interface for NAT Gateway nat-0example" }), ANY],
      ["of AWS Global Accelerator, without a public address", eni({ InterfaceType: "global_accelerator_managed", Association: undefined }), UNKNOWN],
      ["of a Network Load Balancer with a group", eni(NLB), ANY],
      ["of a Network Load Balancer without a group", eni({ ...NLB, Groups: [] }), UNKNOWN],
      ["without a group", eni({ Groups: [] }), UNKNOWN],
      ["not found", { DescribeNetworkInterfaces: fail("InvalidNetworkInterfaceID.NotFound") }, UNKNOWN],
      ["refused", { DescribeNetworkInterfaces: fail("UnauthorizedOperation") }, UNKNOWN],
    ],
  },
  {
    kind: "network-interface",
    id: "203.0.113.10",
    open: { ...eni(), ...elasticIp({ AssociationId: "eipassoc-0example", NetworkInterfaceId: "eni-0example" }) },
    rows: [
      ["an Elastic IP address in use", {}, ANY],
      ["an Elastic IP address that nothing uses", unused, CLOSED],
      ["an Elastic IP address in use, without an interface", { ...elasticIp({ AssociationId: "eipassoc-0example" }), ...noInterface }, UNKNOWN],
      ["an address that was assigned automatically", { ...elasticIp(), ...eniBy("association.public-ip", "203.0.113.10") }, ANY],
      ["an address on a second private one", { ...elasticIp(), ...eniBy("addresses.association.public-ip", "203.0.113.10") }, ANY],
      ["an address that is not in the account", { ...elasticIp(), ...noInterface }, UNKNOWN],
      ["an address whose Elastic IP can't be read", { DescribeAddresses: fail("UnauthorizedOperation"), ...noInterface }, UNKNOWN],
    ],
  },
  {
    kind: "network-interface",
    id: "eipalloc-0example",
    open: { ...eni(), ...elasticIp({ NetworkInterfaceId: "eni-0example" }) },
    rows: [
      ["an allocation in use", {}, ANY],
      ["an allocation that nothing uses", unused, CLOSED],
      ["an allocation that is not found", { DescribeAddresses: fail("InvalidAllocationID.NotFound") }, UNKNOWN],
      ["an allocation that can't be read", { DescribeAddresses: fail("UnauthorizedOperation") }, UNKNOWN],
    ],
  },
  { kind: "network-interface", id: "2001:db8::10", open: noInterface, rows: [["an IPv6 address that is not in the account", {}, UNKNOWN]] },
  {
    kind: "network-interface",
    id: "2600:1f14::11",
    open: { ...ipv6Network, ...eniBy("ipv6-addresses.ipv6-address", "2600:1f14::11", { Association: undefined, Ipv6Addresses: [{ Ipv6Address: "2600:1f14::11" }] }) },
    rows: [["an IPv6 address of an interface", {}, ANY]],
  },
  { kind: "network-interface", id: "10.0.0.10", open: {}, rows: [["a private address", {}, UNKNOWN]] },
  {
    kind: "redshift",
    id: "example",
    inVpc: true,
    open: { ...redshift(), ...noWorkgroup },
    rows: [
      ["a cluster open to everybody", {}, ANY, "callers with credentials"],
      ["a cluster with a group for a list", listed, LISTED],
      ["a cluster with a group for another port", redshift({ Endpoint: { Port: 5439 } }), CLOSED],
      ["a cluster with public access off", redshift({ PubliclyAccessible: false }), CLOSED],
      ["a cluster without the setting, whose default is off", redshift({ PubliclyAccessible: undefined }), CLOSED],
      ["a cluster in subnets without a route to the internet", NO_ROUTE, CLOSED],
      ["a cluster with an IPv6 address", { ...ipv6Network, ...redshift({ IpAddressType: "dualstack" }) }, ANY],
      ["a cluster whose port is missing", redshift({ Endpoint: undefined }), UNKNOWN],
      ["a cluster whose subnet group is missing", redshift({ ClusterSubnetGroupName: undefined }), UNKNOWN],
      ["a cluster whose subnets are missing", { DescribeClusterSubnetGroups: () => ({ ClusterSubnetGroups: [{}] }) }, UNKNOWN],
      ["a workgroup open to everybody", { ...noCluster, ...workgroup() }, ANY, "callers with credentials"],
      ["a workgroup with a group for a list", { ...noCluster, ...workgroup(), ...listed }, LISTED],
      ["a workgroup with public access off", { ...noCluster, ...workgroup({ publiclyAccessible: false }) }, CLOSED],
      ["a workgroup whose setting is missing", { ...noCluster, ...workgroup({ publiclyAccessible: undefined }) }, UNKNOWN],
      ["a closed cluster and an open workgroup", { ...redshift({ PubliclyAccessible: false }), ...workgroup() }, ANY],
      ["an open cluster and a closed workgroup", workgroup({ publiclyAccessible: false }), ANY],
      ["a closed cluster, and the workgroup can't be read", { ...redshift({ PubliclyAccessible: false }), GetWorkgroup: fail("AccessDeniedException") }, UNKNOWN],
      ["a cluster for a list, and the workgroup can't be read", { ...listed, GetWorkgroup: fail("AccessDeniedException") }, UNKNOWN],
      ["not found", noCluster, UNKNOWN],
      ["refused", { DescribeClusters: fail("AccessDenied"), GetWorkgroup: fail("AccessDeniedException") }, UNKNOWN],
    ],
  },
  {
    kind: "redshift",
    id: "dw",
    open: { ...redshift({ PubliclyAccessible: false }), GetWorkgroup: fail("ValidationException") },
    rows: [["a cluster with a name that is too short for a workgroup", {}, CLOSED]],
  },
  {
    kind: "msk-cluster",
    id: `arn:aws:kafka:us-east-1:${ME}:cluster/example/0example`,
    inVpc: true,
    open: { ...inVpc, ...groupOn(9198), ...msk(ON) },
    rows: [
      ["open to everybody", {}, ANY, "callers with credentials"],
      ["with a group for a list", groupOn(9198, { IpRanges: [{ CidrIp: "198.51.100.0/24" }] }), LISTED],
      ["with a group for the private port only", groupOn(9098), CLOSED],
      ["with a group for a sign-in method that is off", groupOn(9196), CLOSED],
      ["with a group for a sign-in method without a setting", { ...groupOn(9196), ...msk(ON, "IPV4", { Sasl: { Iam: { Enabled: true } } }) }, UNKNOWN],
      ["with a sign-in method without a setting, and its port closed", { ...groupOn(9098), ...msk(ON, "IPV4", { Sasl: { Iam: { Enabled: true } } }) }, CLOSED],
      ["with two methods, and a group for the second", { ...groupOn(9196), ...msk(ON, "IPV4", { Sasl: { Iam: { Enabled: true }, Scram: { Enabled: true } } }) }, ANY],
      ["with SCRAM", { ...groupOn(9196), ...msk(ON, "IPV4", { Sasl: { Scram: { Enabled: true } } }) }, ANY],
      ["with TLS", { ...groupOn(9194), ...msk(ON, "IPV4", { Tls: { Enabled: true } }) }, ANY],
      ["over IPv6", { ...ipv6Network, ...groupOn(20098, { Ipv6Ranges: [{ CidrIpv6: "::/0" }] }), ...msk(ON, "DUAL") }, ANY],
      ["with TLS over IPv6", { ...ipv6Network, ...groupOn(20094, { Ipv6Ranges: [{ CidrIpv6: "::/0" }] }), ...msk(ON, "DUAL", { Tls: { Enabled: true } }) }, ANY],
      ["with SCRAM over IPv6", { ...ipv6Network, ...groupOn(20096, { Ipv6Ranges: [{ CidrIpv6: "::/0" }] }), ...msk(ON, "DUAL", { Sasl: { Scram: { Enabled: true } } }) }, ANY],
      ["with a group for the IPv6 port, but IPv4 only", groupOn(20098), CLOSED],
      ["with public access off", msk("DISABLED"), CLOSED],
      ["whose setting is missing", msk(undefined), UNKNOWN],
      ["whose sign-in methods are missing", msk(ON, "IPV4", {}), UNKNOWN],
      ["Serverless", { DescribeClusterV2: () => ({ ClusterInfo: { ClusterType: "SERVERLESS", Serverless: {} } }) }, CLOSED],
      ["not found", { DescribeClusterV2: fail("NotFoundException") }, UNKNOWN],
      ["refused", { DescribeClusterV2: fail("ForbiddenException") }, UNKNOWN],
    ],
  },
  {
    kind: "dms-instance",
    id: "example",
    inVpc: true,
    open: dms(),
    rows: [
      ["open to everybody", {}, ANY, "unknown"],
      ["with a group for a list", listed, LISTED],
      ["with public access off", dms({ PubliclyAccessible: false }), CLOSED],
      ["without the setting, whose default is on", dms({ PubliclyAccessible: undefined }), ANY],
      ["in subnets without a route to the internet", NO_ROUTE, CLOSED],
      ["open over IPv6", { ...ipv6Network, ...dms({ NetworkType: "DUAL" }) }, ANY],
      ["with public access off and an open IPv6 address", { ...ipv6Network, ...dms({ PubliclyAccessible: false, NetworkType: "DUAL" }) }, CLOSED],
      ["not found", { DescribeReplicationInstances: fail("ResourceNotFoundFault") }, UNKNOWN],
      ["not found, with an empty answer", { DescribeReplicationInstances: () => ({ ReplicationInstances: [] }) }, UNKNOWN],
      ["refused", { DescribeReplicationInstances: fail("AccessDeniedException") }, UNKNOWN],
    ],
  },
];
