/** Databases and other resources that take connections at an address in a VPC. */

import { DatabaseMigrationServiceClient, paginateDescribeReplicationInstances } from "@aws-sdk/client-database-migration-service";
import { EC2Client, paginateDescribeNetworkAcls } from "@aws-sdk/client-ec2";
import { DescribeClusterV2Command, KafkaClient } from "@aws-sdk/client-kafka";
import { paginateDescribeDBClusters, paginateDescribeDBInstances, paginateDescribeOptionGroups, RDSClient, type DBInstance } from "@aws-sdk/client-rds";
import { paginateDescribeClusters, paginateDescribeClusterSubnetGroups, RedshiftClient } from "@aws-sdk/client-redshift";
import { GetWorkgroupCommand, RedshiftServerlessClient } from "@aws-sdk/client-redshift-serverless";
import type { ExposureFacts, Fact, NetworkPath } from "../exposure.js";
import { onListeners, openingsOf, pathsThrough, together } from "./aws-exposure.js";
import { all, type Clients, familiesOf, NOT_FOUND, notEmpty, notFollowed, read } from "./aws-read.js";

export interface Placement {
  via: string;
  /** Undefined when the service does not name it. */
  vpcId: string | undefined;
  subnetIds: string[];
  groupIds: string[];
  families: (4 | 6)[];
  /** Undefined when the resource has no port of its own. Then every port counts. */
  ports?: (number | undefined)[];
}

/**
 * The network paths to a resource with a public address. It can move to another subnet of its
 * group, so all of them count.
 */
export async function pathsTo(clients: Clients, p: Placement): Promise<NetworkPath[]> {
  const ec2 = clients.get(EC2Client);
  const rules = await openingsOf(ec2, p.groupIds);
  const ports = p.ports?.filter((port) => port !== undefined);
  let openings = rules;
  if (ports) openings = onListeners(rules, ports.map((port) => ({ protocol: "tcp", fromPort: port, toPort: port })));
  if (ports && (!ports.length || ports.length !== p.ports?.length)) openings = notFollowed(`port of ${p.via}`, "it is missing in the answer");
  const filter = `${p.groupIds.join(", ")}${ports ? `, on port ${ports.join(", ")}` : ""}`;
  let vpc: Fact<string> = { value: p.vpcId ?? "" };
  if (!p.subnetIds.length) vpc = notFollowed(`subnets of ${p.via}`, "the answer names none");
  else if (!p.vpcId) {
    const Filters = [{ Name: "association.subnet-id", Values: p.subnetIds.slice(0, 1) }];
    vpc = await read("ec2:DescribeNetworkAcls", async () =>
      notEmpty(await all(paginateDescribeNetworkAcls({ client: ec2 }, { Filters }), (a) => a.NetworkAcls))[0].VpcId ?? "",
    );
  }
  if ("notRead" in vpc) {
    return p.families.map((family) => ({ via: p.via, family, internetRoute: vpc, blockPublicAccess: vpc, openings, filter, networkAcl: vpc }));
  }
  const entrance = { via: p.via, vpcId: vpc.value, families: p.families, openings, filter };
  const paths = await Promise.all(p.subnetIds.map((subnetId) => pathsThrough(ec2, { ...entrance, subnetId })));
  return paths.flat();
}

// --- Amazon RDS and Amazon Aurora --------------------------------------------

const instancesOf = (clients: Clients, input: object) =>
  read("rds:DescribeDBInstances", () => all(paginateDescribeDBInstances({ client: clients.get(RDSClient) }, input), (p) => p.DBInstances));

/** An instance and a cluster can have the same name. */
export async function rdsFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const type = /^arn:[^:]*:rds:[^:]*:\d*:(\w+):/.exec(id)?.[1];
  const found = await Promise.all([type === "cluster" ? null : instanceFacts(clients, id), type === "db" ? null : clusterFacts(clients, id)]);
  const facts = found.filter((f) => f !== null);
  if (!facts.length) return { paths: notFollowed(`database ${id}`, NOT_FOUND) };
  return { ...together(facts), findings: facts.map((f) => f.findings).find(Boolean) };
}

async function instanceFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts> | null> {
  const found = await instancesOf(clients, { DBInstanceIdentifier: id });
  if ("notRead" in found) return found.notRead.action ? { paths: found } : null;
  const instance = found.value[0];
  if (instance?.VPCNetworkingEnabled === false) return clusterFacts(clients, instance.DBClusterIdentifier ?? id);
  return instance ? judgeInstances(clients, [instance]) : null;
}

/**
 * An Aurora cluster has the setting on its instances. An Aurora PostgreSQL cluster can also be
 * outside any VPC, and then a gateway of AWS connects it to the internet.
 */
async function clusterFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts> | null> {
  const found = await read("rds:DescribeDBClusters", () =>
    all(paginateDescribeDBClusters({ client: clients.get(RDSClient) }, { DBClusterIdentifier: id }), (p) => p.DBClusters),
  );
  if ("notRead" in found) return found.notRead.action ? { paths: found } : null;
  const cluster = found.value[0];
  if (!cluster) return null;
  if (cluster.InternetAccessGatewayEnabled) {
    const detail = "the cluster has an internet access gateway, which no security group protects";
    return { findings: { value: [{ step: "internet access gateway", verdict: "reachable from any address", detail }] } };
  }
  if (cluster.VPCNetworkingEnabled === false) return { paths: notFollowed(`internet access gateway of ${id}`, "the cluster has no VPC, and the answer does not name a gateway") };
  const members = await instancesOf(clients, { Filters: [{ Name: "db-cluster-id", Values: [cluster.DBClusterArn ?? id] }] });
  if ("notRead" in members) return { paths: members };
  if (members.value.length && members.value.length >= (cluster.DBClusterMembers?.length ?? 0)) return judgeInstances(clients, members.value);
  return { paths: notFollowed(`database cluster ${id}`, "the setting of an instance of it could not be read") };
}

async function judgeInstances(clients: Clients, instances: DBInstance[]): Promise<Partial<ExposureFacts>> {
  const missing = instances
    .filter((i) => i.PubliclyAccessible === undefined)
    .map((i) => notFollowed(`public access of ${i.DBInstanceIdentifier}`, "the setting is missing in the answer").notRead);
  const open = instances.filter((i) => i.PubliclyAccessible);
  if (open.length + missing.length === 0) {
    return { noPublicAddress: "public access is off, so the name of the database leads to a private address" };
  }
  const paths = await Promise.all(open.map((i) => instancePaths(clients, i)));
  return { paths: { value: paths.flat(), missing } };
}

async function instancePaths(clients: Clients, i: DBInstance): Promise<NetworkPath[]> {
  const via = i.DBInstanceIdentifier ?? "";
  const groupIds = (i.VpcSecurityGroups ?? []).map((g) => g.VpcSecurityGroupId ?? "");
  const place = {
    vpcId: i.DBSubnetGroup?.VpcId ?? "",
    subnetIds: (i.DBSubnetGroup?.Subnets ?? []).map((s) => s.SubnetIdentifier ?? ""),
    families: familiesOf(i.NetworkType),
  };
  const paths = [await pathsTo(clients, { ...place, via, groupIds, ports: [i.Endpoint?.Port] })];
  // An option such as SSL for Oracle has a port of its own, and can have security groups for it.
  for (const { OptionGroupName = "" } of i.OptionGroupMemberships ?? []) {
    if (/^(default:|$)/.test(OptionGroupName)) continue;
    const groups = await read("rds:DescribeOptionGroups", () =>
      all(paginateDescribeOptionGroups({ client: clients.get(RDSClient) }, { OptionGroupName }), (p) => p.OptionGroupsList),
    );
    if ("notRead" in groups) {
      const all = await pathsTo(clients, { ...place, via: `${via}, option group ${OptionGroupName}`, groupIds });
      paths.push(all.map((p) => ({ ...p, openings: groups })));
      continue;
    }
    for (const o of groups.value.flatMap((g) => g.Options ?? []).filter((o) => o.Port)) {
      const own = (o.VpcSecurityGroupMemberships ?? []).map((g) => g.VpcSecurityGroupId ?? "");
      paths.push(await pathsTo(clients, { ...place, via: `${via}, option ${o.OptionName}`, groupIds: [...new Set([...groupIds, ...own])], ports: [o.Port] }));
    }
  }
  return paths.flat();
}

// --- Amazon Redshift ---------------------------------------------------------

/** A provisioned cluster and a Serverless workgroup can have the same name. */
export async function redshiftFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const found = await Promise.all([redshiftCluster(clients, id), redshiftWorkgroup(clients, id)]);
  const facts = found.filter((f) => f !== null);
  return facts.length ? together(facts) : { paths: notFollowed(`cluster or workgroup ${id}`, NOT_FOUND) };
}

async function redshiftCluster(clients: Clients, id: string): Promise<Partial<ExposureFacts> | null> {
  const client = clients.get(RedshiftClient);
  const found = await read("redshift:DescribeClusters", () => all(paginateDescribeClusters({ client }, { ClusterIdentifier: id }), (p) => p.Clusters));
  if ("notRead" in found) return found.notRead.action ? { paths: found } : null;
  const cluster = found.value[0];
  if (!cluster) return null;
  // The API reference gives false as the default of this field.
  if (!cluster.PubliclyAccessible) return { noPublicAddress: "public access of the cluster is off" };
  // Without a name, the call returns every subnet group of the Region.
  const ClusterSubnetGroupName = cluster.ClusterSubnetGroupName;
  if (!ClusterSubnetGroupName) return { paths: notFollowed(`subnet group of the cluster ${id}`, "it is missing in the answer") };
  const groups = await read("redshift:DescribeClusterSubnetGroups", () =>
    all(paginateDescribeClusterSubnetGroups({ client }, { ClusterSubnetGroupName }), (p) => p.ClusterSubnetGroups),
  );
  if ("notRead" in groups) return { paths: groups };
  const value = await pathsTo(clients, {
    via: `cluster ${id}`,
    vpcId: cluster.VpcId,
    subnetIds: groups.value.flatMap((g) => g.Subnets ?? []).map((s) => s.SubnetIdentifier ?? ""),
    groupIds: (cluster.VpcSecurityGroups ?? []).map((g) => g.VpcSecurityGroupId ?? ""),
    families: familiesOf(cluster.IpAddressType),
    ports: [cluster.Endpoint?.Port],
  });
  return { paths: { value } };
}

async function redshiftWorkgroup(clients: Clients, workgroupName: string): Promise<Partial<ExposureFacts> | null> {
  // A cluster can have a shorter name. For a workgroup, that is an invalid request.
  if (!/^[a-z0-9-]{3,64}$/.test(workgroupName)) return null;
  const found = await read("redshift-serverless:GetWorkgroup", async () =>
    (await clients.get(RedshiftServerlessClient).send(new GetWorkgroupCommand({ workgroupName }))).workgroup,
  );
  if ("notRead" in found) return found.notRead.action ? { paths: found } : null;
  const group = found.value;
  if (group?.publiclyAccessible === false) return { noPublicAddress: "public access of the workgroup is off" };
  if (!group?.publiclyAccessible) return { paths: notFollowed(`public access of the workgroup ${workgroupName}`, "the setting is missing in the answer") };
  const value = await pathsTo(clients, {
    via: `workgroup ${workgroupName}`,
    vpcId: undefined,
    subnetIds: group.subnetIds ?? [],
    groupIds: group.securityGroupIds ?? [],
    families: familiesOf(group.ipAddressType),
    ports: [group.endpoint?.port ?? group.port],
  });
  return { paths: { value } };
}

// --- Amazon MSK --------------------------------------------------------------

/** Public access has its own ports. Over IPv6, public and private clients use the same ones. */
export async function mskFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const found = await read("kafka:DescribeClusterV2", async () =>
    (await clients.get(KafkaClient).send(new DescribeClusterV2Command({ ClusterArn: id }))).ClusterInfo,
  );
  if ("notRead" in found) return { paths: found };
  if (found.value?.ClusterType === "SERVERLESS") return { noPublicAddress: "a Serverless cluster has no public access" };
  const { BrokerNodeGroupInfo: brokers, ClientAuthentication: auth } = found.value?.Provisioned ?? {};
  const access = brokers?.ConnectivityInfo?.PublicAccess?.Type;
  if (access === "DISABLED") return { noPublicAddress: "public access of the cluster is off" };
  if (!access) return { paths: notFollowed("public access of the cluster", "the setting is missing in the answer") };
  const families = familiesOf(brokers?.ConnectivityInfo?.NetworkType);
  const portsEach = families.includes(6) ? 2 : 1;
  const methods = [
    { on: auth?.Tls?.Enabled, ports: [9194, 20094] },
    { on: auth?.Sasl?.Scram?.Enabled, ports: [9196, 20096] },
    { on: auth?.Sasl?.Iam?.Enabled, ports: [9198, 20098] },
  ];
  const portsWhere = (on: boolean | undefined) => methods.filter((m) => m.on === on).flatMap((m) => m.ports.slice(0, portsEach));
  const brokersOn = (ports: number[]) =>
    pathsTo(clients, {
      via: "brokers",
      vpcId: undefined,
      subnetIds: brokers?.ClientSubnets ?? [],
      groupIds: brokers?.SecurityGroups ?? [],
      families,
      ports,
    });
  const paths = await brokersOn(portsWhere(true));
  // A sign-in method without a setting matters only when the groups open its port.
  const unsure = portsWhere(undefined);
  const more = unsure.length && portsWhere(true).length ? await brokersOn(unsure) : [];
  const opened = more.filter((p) => !("value" in p.openings) || p.openings.value.length || p.openings.missing?.length);
  const openings = notFollowed("sign-in methods", `the setting for port ${unsure.join(", ")} is missing in the answer`);
  return { paths: { value: [...paths, ...opened.map((p) => ({ ...p, openings }))] } };
}

// --- AWS DMS replication instance --------------------------------------------

export async function dmsFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const client = clients.get(DatabaseMigrationServiceClient);
  const Filters = [{ Name: `replication-instance-${id.startsWith("arn:") ? "arn" : "id"}`, Values: [id] }];
  const found = await read("dms:DescribeReplicationInstances", () =>
    all(paginateDescribeReplicationInstances({ client }, { Filters }), (p) => p.ReplicationInstances),
  );
  if ("notRead" in found) return { paths: found };
  const instance = found.value[0];
  if (!instance) return { paths: notFollowed(`replication instance ${id}`, NOT_FOUND) };
  // The API reference gives true as the default of this field.
  const off = instance.PubliclyAccessible === false;
  const hasIpv6 = familiesOf(instance.NetworkType).length > 1 || !!instance.ReplicationInstanceIpv6Addresses?.length;
  if (off) return { noPublicAddress: "public access is off, and AWS DMS then closes the IPv6 address to the internet too" };
  const value = await pathsTo(clients, {
    via: instance.ReplicationInstanceIdentifier ?? id,
    vpcId: instance.ReplicationSubnetGroup?.VpcId,
    subnetIds: (instance.ReplicationSubnetGroup?.Subnets ?? []).map((s) => s.SubnetIdentifier ?? ""),
    groupIds: (instance.VpcSecurityGroups ?? []).map((g) => g.VpcSecurityGroupId ?? ""),
    families: hasIpv6 ? [4, 6] : [4],
  });
  return { paths: { value } };
}
