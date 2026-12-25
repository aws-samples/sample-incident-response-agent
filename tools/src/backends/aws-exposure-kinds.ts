/**
 * Maps each kind to the functions that read it. Their code loads with the first check that needs
 * it.
 */

import type { ExposureFacts, ExposureKind } from "../exposure.js";
import type { Clients } from "./aws-read.js";

export type Reader = (clients: Clients, id: string) => Promise<Partial<ExposureFacts>>;

const READERS: Record<ExposureKind, () => Promise<Reader>> = {
  "eks-endpoint": async () => (await import("./aws-exposure.js")).endpointFacts,
  "load-balancer": async () => (await import("./aws-exposure.js")).loadBalancerFacts,
  "ec2-instance": async () => (await import("./aws-exposure.js")).instanceFacts,
  "network-interface": async () => (await import("./aws-exposure.js")).interfaceFacts,
  "rds-instance": async () => (await import("./aws-exposure-database.js")).rdsFacts,
  redshift: async () => (await import("./aws-exposure-database.js")).redshiftFacts,
  "msk-cluster": async () => (await import("./aws-exposure-database.js")).mskFacts,
  "dms-instance": async () => (await import("./aws-exposure-database.js")).dmsFacts,
  "s3-bucket": async () => (await import("./aws-exposure-data.js")).bucketFacts,
  "ebs-snapshot": async () => (await import("./aws-exposure-data.js")).snapshotFacts,
  ami: async () => (await import("./aws-exposure-data.js")).imageFacts,
  "rds-snapshot": async () => (await import("./aws-exposure-data.js")).dbSnapshotFacts,
  "ssm-document": async () => (await import("./aws-exposure-data.js")).documentFacts,
  "resource-policy": async () => (await import("./aws-exposure-policy.js")).policyFacts,
  "lambda-function": async () => (await import("./aws-exposure-service.js")).functionFacts,
  "api-gateway": async () => (await import("./aws-exposure-api.js")).apiFacts,
  opensearch: async () => (await import("./aws-exposure-service.js")).openSearchFacts,
  "cloudfront-distribution": async () => (await import("./aws-exposure-service.js")).distributionFacts,
  "app-runner-service": async () => (await import("./aws-exposure-service.js")).appRunnerFacts,
  "global-accelerator": async () => (await import("./aws-exposure-edge.js")).acceleratorFacts,
  lightsail: async () => (await import("./aws-exposure-edge.js")).lightsailFacts,
  "transfer-server": async () => (await import("./aws-exposure-edge.js")).transferFacts,
  "client-vpn-endpoint": async () => (await import("./aws-exposure-edge.js")).clientVpnFacts,
  "dns-record": async () => (await import("./aws-exposure-edge.js")).recordFacts,
};

export async function readExposureFacts(clients: Clients, kind: ExposureKind, id: string): Promise<ExposureFacts> {
  const read = await READERS[kind]();
  const readAt = new Date().toISOString();
  return { kind, id, readAt, ...(await read(clients, id)) };
}
