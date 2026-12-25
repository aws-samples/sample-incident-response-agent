/** Finds the resources of a kind, so that exposure_check can go over all of them. */

import type { ExposureFacts, ExposureKind, ListedFacts, NotRead } from "../exposure.js";
import { readExposureFacts } from "./aws-exposure-kinds.js";
import { all, byToken, globalRegion, notFollowed, read, type Clients } from "./aws-read.js";

const MAX_LISTED = 200;
const AT_ONCE = 8;

type Ids = (string | undefined)[];
/**
 * The IAM action of a list call, and the call. If one call fails, the results of the others are
 * still used.
 */
type ListCall = [action: string, ids: () => Promise<Ids>];
/** Without a page size, Amazon EC2 tries to put everything into one answer. */
const PAGE = { pageSize: 1000 };

/**
 * The Region to list in. If the service doesn't exist there, the call fails, and the answer says
 * so.
 */
const regionOf = (service: Parameters<typeof globalRegion>[0], { region }: Clients) => {
  const found = globalRegion(service, region);
  return "value" in found ? found.value : region;
};

const LISTS: Record<ExposureKind, (c: Clients) => AsyncGenerator<ListCall>> = {
  "eks-endpoint": async function* (c) {
    const { EKSClient, paginateListClusters } = await import("@aws-sdk/client-eks");
    yield ["eks:ListClusters", () => all(paginateListClusters({ client: c.get(EKSClient) }, {}), (p) => p.clusters)];
  },
  "load-balancer": async function* (c) {
    const v2 = await import("@aws-sdk/client-elastic-load-balancing-v2");
    const classic = await import("@aws-sdk/client-elastic-load-balancing");
    const action = "elasticloadbalancing:DescribeLoadBalancers";
    yield [action, () => all(v2.paginateDescribeLoadBalancers({ client: c.get(v2.ElasticLoadBalancingV2Client) }, {}), (p) => p.LoadBalancers?.map((l) => l.LoadBalancerArn))];
    yield [action, () => all(classic.paginateDescribeLoadBalancers({ client: c.get(classic.ElasticLoadBalancingClient) }, {}), (p) => p.LoadBalancerDescriptions?.map((l) => l.LoadBalancerName))];
  },
  "ec2-instance": async function* (c) {
    const { EC2Client, paginateDescribeInstances } = await import("@aws-sdk/client-ec2");
    const pages = () => paginateDescribeInstances({ client: c.get(EC2Client), ...PAGE }, { IncludeManagedResources: true });
    yield ["ec2:DescribeInstances", () => all(pages(), (p) => p.Reservations?.flatMap((r) => r.Instances ?? []).filter((i) => !/^(terminated|shutting-down)$/.test(i.State?.Name ?? "")).map((i) => i.InstanceId))];
  },
  "network-interface": async function* (c) {
    const { EC2Client, paginateDescribeNetworkInterfaces } = await import("@aws-sdk/client-ec2");
    const pages = () => paginateDescribeNetworkInterfaces({ client: c.get(EC2Client), ...PAGE }, { IncludeManagedResources: true });
    yield ["ec2:DescribeNetworkInterfaces", () => all(pages(), (p) => p.NetworkInterfaces?.map((n) => n.NetworkInterfaceId))];
  },
  "rds-instance": async function* (c) {
    const { paginateDescribeDBClusters, paginateDescribeDBInstances, RDSClient } = await import("@aws-sdk/client-rds");
    const client = c.get(RDSClient);
    yield ["rds:DescribeDBInstances", () => all(paginateDescribeDBInstances({ client }, {}), (p) => p.DBInstances?.map((i) => i.DBInstanceIdentifier))];
    // A cluster without an instance can still have an endpoint.
    yield ["rds:DescribeDBClusters", () => all(paginateDescribeDBClusters({ client }, {}), (p) => p.DBClusters?.filter((x) => !x.DBClusterMembers?.length).map((x) => x.DBClusterIdentifier))];
  },
  redshift: async function* (c) {
    const { paginateDescribeClusters, RedshiftClient } = await import("@aws-sdk/client-redshift");
    const { paginateListWorkgroups, RedshiftServerlessClient } = await import("@aws-sdk/client-redshift-serverless");
    yield ["redshift:DescribeClusters", () => all(paginateDescribeClusters({ client: c.get(RedshiftClient) }, {}), (p) => p.Clusters?.map((x) => x.ClusterIdentifier))];
    yield ["redshift-serverless:ListWorkgroups", () => all(paginateListWorkgroups({ client: c.get(RedshiftServerlessClient) }, {}), (p) => p.workgroups?.map((w) => w.workgroupName))];
  },
  "msk-cluster": async function* (c) {
    const { KafkaClient, paginateListClustersV2 } = await import("@aws-sdk/client-kafka");
    yield ["kafka:ListClustersV2", () => all(paginateListClustersV2({ client: c.get(KafkaClient) }, {}), (p) => p.ClusterInfoList?.map((x) => x.ClusterArn))];
  },
  "dms-instance": async function* (c) {
    const { DatabaseMigrationServiceClient, paginateDescribeReplicationInstances } = await import("@aws-sdk/client-database-migration-service");
    const pages = () => paginateDescribeReplicationInstances({ client: c.get(DatabaseMigrationServiceClient) }, {});
    yield ["dms:DescribeReplicationInstances", () => all(pages(), (p) => p.ReplicationInstances?.map((i) => i.ReplicationInstanceIdentifier))];
  },
  "s3-bucket": async function* (c) {
    const { paginateListBuckets, S3Client } = await import("@aws-sdk/client-s3");
    yield ["s3:ListAllMyBuckets", () => all(paginateListBuckets({ client: c.get(S3Client), ...PAGE }, {}), (p) => p.Buckets?.map((b) => b.Name))];
  },
  "ebs-snapshot": async function* (c) {
    const { EC2Client, paginateDescribeSnapshots } = await import("@aws-sdk/client-ec2");
    yield ["ec2:DescribeSnapshots", () => all(paginateDescribeSnapshots({ client: c.get(EC2Client), ...PAGE }, { OwnerIds: ["self"] }), (p) => p.Snapshots?.map((s) => s.SnapshotId))];
  },
  ami: async function* (c) {
    const { EC2Client, paginateDescribeImages } = await import("@aws-sdk/client-ec2");
    const input = { Owners: ["self"], IncludeDisabled: true };
    yield ["ec2:DescribeImages", () => all(paginateDescribeImages({ client: c.get(EC2Client) }, input), (p) => p.Images?.map((i) => i.ImageId))];
  },
  "rds-snapshot": async function* (c) {
    const { paginateDescribeDBClusterSnapshots, paginateDescribeDBSnapshots, RDSClient } = await import("@aws-sdk/client-rds");
    const client = c.get(RDSClient);
    // Only manual snapshots can be shared. A paginator writes its marker into the input, so each
    // list needs its own.
    const input = () => ({ SnapshotType: "manual" });
    yield ["rds:DescribeDBSnapshots", () => all(paginateDescribeDBSnapshots({ client }, input()), (p) => p.DBSnapshots?.map((s) => s.DBSnapshotIdentifier))];
    yield ["rds:DescribeDBClusterSnapshots", () => all(paginateDescribeDBClusterSnapshots({ client }, input()), (p) => p.DBClusterSnapshots?.map((s) => s.DBClusterSnapshotIdentifier))];
  },
  "ssm-document": async function* (c) {
    const { paginateListDocuments, SSMClient } = await import("@aws-sdk/client-ssm");
    const input = { Filters: [{ Key: "Owner", Values: ["Self"] }] };
    yield ["ssm:ListDocuments", () => all(paginateListDocuments({ client: c.get(SSMClient) }, input), (p) => p.DocumentIdentifiers?.map((d) => d.Name))];
  },
  "resource-policy": async function* (c) {
    const { AccessAnalyzerClient, paginateListAnalyzers, paginateListFindings } = await import("@aws-sdk/client-accessanalyzer");
    const client = c.get(AccessAnalyzerClient);
    let analyzers: (string | undefined)[] = [];
    yield ["access-analyzer:ListAnalyzers", async () => {
      const found = await all(paginateListAnalyzers({ client }, {}), (p) => p.analyzers);
      analyzers = found.filter((a) => a.status === "ACTIVE" && /^(ACCOUNT|ORGANIZATION)$/.test(a.type ?? "")).map((a) => a.arn);
      if (!analyzers.length) throw Object.assign(new Error("no analyzer"), { name: "NoActiveExternalAccessAnalyzer" });
      return [];
    }];
    const filter = { status: { eq: ["ACTIVE", "ARCHIVED"] } };
    for (const analyzerArn of analyzers) {
      yield ["access-analyzer:ListFindings", () => all(paginateListFindings({ client }, { analyzerArn, filter }), (p) => p.findings?.map((f) => f.resource))];
    }
  },
  "lambda-function": async function* (c) {
    const { LambdaClient, paginateListFunctions } = await import("@aws-sdk/client-lambda");
    yield ["lambda:ListFunctions", () => all(paginateListFunctions({ client: c.get(LambdaClient) }, {}), (p) => p.Functions?.map((f) => f.FunctionName))];
  },
  "api-gateway": async function* (c) {
    const { APIGatewayClient, paginateGetRestApis } = await import("@aws-sdk/client-api-gateway");
    const { ApiGatewayV2Client, GetApisCommand } = await import("@aws-sdk/client-apigatewayv2");
    const v2 = c.get(ApiGatewayV2Client);
    yield ["apigateway:GET", () => all(paginateGetRestApis({ client: c.get(APIGatewayClient), pageSize: 500 }, {}), (p) => p.items?.map((a) => a.id))];
    yield ["apigateway:GET", () => all(byToken((NextToken) => v2.send(new GetApisCommand({ NextToken })), (p) => p.NextToken), (p) => p.Items?.map((a) => a.ApiId))];
  },
  opensearch: async function* (c) {
    const { ListDomainNamesCommand, OpenSearchClient } = await import("@aws-sdk/client-opensearch");
    const { OpenSearchServerlessClient, paginateListCollections } = await import("@aws-sdk/client-opensearchserverless");
    yield ["es:ListDomainNames", async () => ((await c.get(OpenSearchClient).send(new ListDomainNamesCommand({}))).DomainNames ?? []).map((d) => d.DomainName && `domain/${d.DomainName}`)];
    yield ["aoss:ListCollections", () => all(paginateListCollections({ client: c.get(OpenSearchServerlessClient) }, {}), (p) => p.collectionSummaries?.map((x) => x.arn))];
  },
  "cloudfront-distribution": async function* (c) {
    const { CloudFrontClient, paginateListDistributions } = await import("@aws-sdk/client-cloudfront");
    const client = c.get(CloudFrontClient, regionOf("Amazon CloudFront", c));
    yield ["cloudfront:ListDistributions", () => all(paginateListDistributions({ client }, {}), (p) => p.DistributionList?.Items?.map((d) => d.Id))];
  },
  "app-runner-service": async function* (c) {
    const { AppRunnerClient, paginateListServices } = await import("@aws-sdk/client-apprunner");
    yield ["apprunner:ListServices", () => all(paginateListServices({ client: c.get(AppRunnerClient) }, {}), (p) => p.ServiceSummaryList?.map((s) => s.ServiceArn))];
  },
  "global-accelerator": async function* (c) {
    const { GlobalAcceleratorClient, paginateListAccelerators } = await import("@aws-sdk/client-global-accelerator");
    const client = c.get(GlobalAcceleratorClient, regionOf("AWS Global Accelerator", c));
    yield ["globalaccelerator:ListAccelerators", () => all(paginateListAccelerators({ client }, {}), (p) => p.Accelerators?.map((a) => a.AcceleratorArn))];
  },
  lightsail: async function* (c) {
    const { GetInstancesCommand, GetRelationalDatabasesCommand, LightsailClient } = await import("@aws-sdk/client-lightsail");
    const client = c.get(LightsailClient);
    yield ["lightsail:GetInstances", () => all(byToken((pageToken) => client.send(new GetInstancesCommand({ pageToken })), (p) => p.nextPageToken), (p) => p.instances?.map((i) => i.name))];
    yield ["lightsail:GetRelationalDatabases", () => all(byToken((pageToken) => client.send(new GetRelationalDatabasesCommand({ pageToken })), (p) => p.nextPageToken), (p) => p.relationalDatabases?.map((d) => d.name))];
  },
  "transfer-server": async function* (c) {
    const { paginateListServers, TransferClient } = await import("@aws-sdk/client-transfer");
    yield ["transfer:ListServers", () => all(paginateListServers({ client: c.get(TransferClient) }, {}), (p) => p.Servers?.map((s) => s.ServerId))];
  },
  "client-vpn-endpoint": async function* (c) {
    const { EC2Client, paginateDescribeClientVpnEndpoints } = await import("@aws-sdk/client-ec2");
    yield ["ec2:DescribeClientVpnEndpoints", () => all(paginateDescribeClientVpnEndpoints({ client: c.get(EC2Client) }, {}), (p) => p.ClientVpnEndpoints?.map((e) => e.ClientVpnEndpointId))];
  },
  "dns-record": async function* (c) {
    const { paginateListHostedZones, Route53Client } = await import("@aws-sdk/client-route-53");
    const { plain, recordsOf } = await import("./aws-exposure-edge.js");
    const client = c.get(Route53Client, regionOf("Amazon Route 53", c));
    let zones: (string | undefined)[] = [];
    yield ["route53:ListHostedZones", async () => {
      const found = await all(paginateListHostedZones({ client }, {}), (p) => p.HostedZones);
      zones = found.filter((z) => !z.Config?.PrivateZone).map((z) => z.Id);
      return [];
    }];
    for (const zone of zones) {
      yield ["route53:ListResourceRecordSets", async () =>
        (await recordsOf(client, zone)).filter((r) => /^(A|AAAA|CNAME|HTTPS|SVCB)$/.test(r.Type ?? "")).map((r) => plain(r.Name))];
    }
  },
};

/**
 * Checks resources in the order of their IDs, starting after the ID in `after`. Stops at MAX_LISTED
 * resources or at the time limit.
 */
export async function readAllFacts(clients: Clients, kind: ExposureKind, after = ""): Promise<ListedFacts> {
  const found = new Set<string>();
  const missing: NotRead[] = [];
  for await (const [action, ids] of LISTS[kind](clients)) {
    if (clients.signal.aborted) {
      missing.push(notFollowed(action, "not called, because the time was over").notRead);
      break;
    }
    const listed = await read(action, ids);
    if ("notRead" in listed) missing.push(listed.notRead);
    else for (const id of listed.value) found.add(id ?? "");
  }
  found.delete("");
  const left = [...found].filter((id) => id > after).sort();
  const waiting = left.slice(0, MAX_LISTED);
  const checked: ExposureFacts[] = [];
  const worker = async () => {
    for (let id = waiting.shift(); id; id = waiting.shift()) {
      const facts = await readExposureFacts(clients, kind, id);
      // The time limit stopped these reads, so the resource counts as not checked.
      if (clients.signal.aborted) return;
      checked.push(facts);
    }
  };
  await Promise.all(Array.from({ length: AT_ONCE }, worker));
  const done = new Set(checked.map((f) => f.id));
  const notReached = left.filter((id) => !done.has(id));
  // Checks finish in any order. `next` is the ID before the first resource without a result, so the
  // next call skips nothing and can repeat a few.
  const next = notReached.length ? left[left.indexOf(notReached[0]) - 1] : undefined;
  return { total: found.size, checked, notReached, next, missing };
}
