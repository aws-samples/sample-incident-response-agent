/** Canned answers for the calls that list the resources of a kind, on two pages where the call has pages. */

import type { ExposureKind } from "../exposure.js";
import type { Answer, Answers } from "./exposure-stubs.js";

/** The first page holds no item. `token` is the name in the answer, `input` the one in the request. */
const pages = (last: object, token = "NextToken", input = token): Answer => (i) => (i[input] ? last : { [token]: "2" });
const marker = (last: object) => pages(last, "Marker");

export const LISTS: Record<ExposureKind, { ids: string[]; answers: Answers }> = {
  "eks-endpoint": { ids: ["a"], answers: { ListClusters: pages({ clusters: ["a"] }, "nextToken") } },
  "load-balancer": {
    ids: ["arn:a", "classic"],
    answers: {
      DescribeLoadBalancers: (i) => (i.Names || i.LoadBalancerArns ? {} : pages({ LoadBalancers: [{ LoadBalancerArn: "arn:a" }] }, "NextMarker", "Marker")(i)),
      ClassicDescribeLoadBalancers: (i) => (i.LoadBalancerNames ? {} : pages({ LoadBalancerDescriptions: [{ LoadBalancerName: "classic" }] }, "NextMarker", "Marker")(i)),
    },
  },
  "ec2-instance": { ids: ["i-a"], answers: { DescribeInstances: pages({ Reservations: [{ Instances: [{ InstanceId: "i-a", NetworkInterfaces: [{ Association: { PublicIp: "203.0.113.10" } }] }] }] }) } },
  "network-interface": { ids: ["eni-a"], answers: { DescribeNetworkInterfaces: pages({ NetworkInterfaces: [{ NetworkInterfaceId: "eni-a", Association: { PublicIp: "203.0.113.10" } }] }) } },
  "rds-instance": {
    ids: ["a", "alone"],
    answers: {
      DescribeDBInstances: marker({ DBInstances: [{ DBInstanceIdentifier: "a" }] }),
      DescribeDBClusters: marker({ DBClusters: [{ DBClusterIdentifier: "full", DBClusterMembers: [{}] }, { DBClusterIdentifier: "alone" }] }),
    },
  },
  redshift: {
    ids: ["cluster-a", "workgroup-b"],
    answers: {
      DescribeClusters: marker({ Clusters: [{ ClusterIdentifier: "cluster-a", PubliclyAccessible: true }] }),
      ListWorkgroups: pages({ workgroups: [{ workgroupName: "workgroup-b" }] }, "nextToken"),
    },
  },
  "msk-cluster": { ids: ["arn:a"], answers: { ListClustersV2: pages({ ClusterInfoList: [{ ClusterArn: "arn:a" }] }) } },
  "dms-instance": { ids: ["a"], answers: { DescribeReplicationInstances: marker({ ReplicationInstances: [{ ReplicationInstanceIdentifier: "a" }] }) } },
  "s3-bucket": { ids: ["a"], answers: { ListBuckets: pages({ Buckets: [{ Name: "a" }] }, "ContinuationToken") } },
  "ebs-snapshot": { ids: ["snap-a"], answers: { DescribeSnapshots: pages({ Snapshots: [{ SnapshotId: "snap-a" }] }) } },
  ami: { ids: ["ami-a"], answers: { DescribeImages: pages({ Images: [{ ImageId: "ami-a" }] }) } },
  "rds-snapshot": {
    ids: ["a", "b"],
    answers: {
      DescribeDBSnapshots: marker({ DBSnapshots: [{ DBSnapshotIdentifier: "a" }] }),
      DescribeDBClusterSnapshots: marker({ DBClusterSnapshots: [{ DBClusterSnapshotIdentifier: "b" }] }),
    },
  },
  "ssm-document": { ids: ["a"], answers: { ListDocuments: pages({ DocumentIdentifiers: [{ Name: "a" }] }) } },
  "resource-policy": {
    ids: ["arn:aws:sqs:us-east-1:111122223333:a"],
    answers: {
      ListAnalyzers: pages({ analyzers: [{ arn: "analyzer", type: "ACCOUNT", status: "ACTIVE" }] }, "nextToken"),
      // A finding that is resolved comes back only without the filter.
      ListFindings: (i) => pages({ findings: [{ resource: i.filter ? "arn:aws:sqs:us-east-1:111122223333:a" : "arn:resolved" }] }, "nextToken")(i),
    },
  },
  "lambda-function": { ids: ["a"], answers: { ListFunctions: pages({ Functions: [{ FunctionName: "a" }] }, "NextMarker", "Marker") } },
  "api-gateway": {
    ids: ["rest", "http"],
    answers: { GetRestApis: pages({ items: [{ id: "rest" }] }, "position"), GetApis: pages({ Items: [{ ApiId: "http" }] }) },
  },
  opensearch: {
    ids: ["domain/a", "arn:aws:aoss:us-east-1:111122223333:collection/b"],
    answers: {
      ListDomainNames: () => ({ DomainNames: [{ DomainName: "a" }] }),
      ListCollections: pages({ collectionSummaries: [{ arn: "arn:aws:aoss:us-east-1:111122223333:collection/b" }] }, "nextToken"),
    },
  },
  "cloudfront-distribution": {
    ids: ["EA"],
    answers: { ListDistributions: (i) => ({ DistributionList: i.Marker ? { Items: [{ Id: "EA" }] } : { NextMarker: "2" } }) },
  },
  "app-runner-service": { ids: ["arn:a"], answers: { ListServices: pages({ ServiceSummaryList: [{ ServiceArn: "arn:a" }] }) } },
  "global-accelerator": { ids: ["arn:a"], answers: { ListAccelerators: pages({ Accelerators: [{ AcceleratorArn: "arn:a" }] }) } },
  lightsail: {
    ids: ["a", "b"],
    answers: {
      GetInstances: pages({ instances: [{ name: "a" }] }, "nextPageToken", "pageToken"),
      GetRelationalDatabases: pages({ relationalDatabases: [{ name: "b" }] }, "nextPageToken", "pageToken"),
    },
  },
  "transfer-server": { ids: ["s-a"], answers: { ListServers: pages({ Servers: [{ ServerId: "s-a" }] }) } },
  "client-vpn-endpoint": { ids: ["cvpn-endpoint-a"], answers: { DescribeClientVpnEndpoints: pages({ ClientVpnEndpoints: [{ ClientVpnEndpointId: "cvpn-endpoint-a" }] }) } },
  "dns-record": {
    ids: ["www.example.com", "*.example.com"],
    answers: {
      ListHostedZones: pages({ HostedZones: [{ Id: "/hostedzone/Z1", Name: "example.com." }, { Id: "/hostedzone/Z2", Config: { PrivateZone: true } }] }, "NextMarker", "Marker"),
      ListResourceRecordSets: (i) => {
        if (!/^(\/hostedzone\/)?Z1$/.test(i.HostedZoneId as string)) throw new Error("a private zone");
        const named = (Name: string, Type: string) => ({ Name, Type });
        if (i.StartRecordName) return { ResourceRecordSets: [named("www.example.com.", "A"), named("www.example.com.", "TXT")] };
        return { ResourceRecordSets: [named("example.com.", "NS"), named("\\052.example.com.", "CNAME")], IsTruncated: true, NextRecordName: "www.example.com." };
      },
    },
  },
};
