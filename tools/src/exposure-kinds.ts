/**
 * The kinds of resource that exposure_check supports, and what applies to every resource of a kind:
 * the CloudTrail events that can date a change, what the tool doesn't check, and who can use the
 * resource when the network is open.
 */

export const EXPOSURE_KINDS = [
  "eks-endpoint",
  "load-balancer",
  "ec2-instance",
  "network-interface",
  "rds-instance",
  "redshift",
  "msk-cluster",
  "dms-instance",
] as const;
export type ExposureKind = (typeof EXPOSURE_KINDS)[number];

/** Who gets an answer from the service, once the network lets them in. */
export interface Access {
  who: "anyone" | "callers with credentials" | "the application decides" | "nobody" | "unknown";
  reason: string;
}

const VPC_CHANGES = [
  "AuthorizeSecurityGroupIngress",
  "ModifySecurityGroupRules",
  "RevokeSecurityGroupIngress",
  "ModifyManagedPrefixList",
  "RestoreManagedPrefixListVersion",
  "CreateRoute",
  "ReplaceRoute",
  "DeleteRoute",
  "AssociateRouteTable",
  "DisassociateRouteTable",
  "ReplaceRouteTableAssociation",
  "AttachInternetGateway",
  "DetachInternetGateway",
  "CreateNetworkAclEntry",
  "ReplaceNetworkAclEntry",
  "DeleteNetworkAclEntry",
  "ReplaceNetworkAclAssociation",
  "ModifyVpcBlockPublicAccessOptions",
  "CreateVpcBlockPublicAccessExclusion",
  "ModifyVpcBlockPublicAccessExclusion",
  "DeleteVpcBlockPublicAccessExclusion",
];
export const CHANGE_EVENTS: Record<ExposureKind, string[]> = {
  "eks-endpoint": ["CreateCluster", "UpdateClusterConfig"],
  "load-balancer": [
    "CreateLoadBalancer",
    "SetSecurityGroups",
    "SetSubnets",
    "SetIpAddressType",
    "ModifyLoadBalancerAttributes",
    "ModifyTargetGroupAttributes",
    "CreateListener",
    "ModifyListener",
    "DeleteListener",
    "RegisterTargets",
    "DeregisterTargets",
    // Classic Load Balancers
    "CreateLoadBalancerListeners",
    "DeleteLoadBalancerListeners",
    "ApplySecurityGroupsToLoadBalancer",
    "AttachLoadBalancerToSubnets",
    "DetachLoadBalancerFromSubnets",
    "RegisterInstancesWithLoadBalancer",
    "DeregisterInstancesFromLoadBalancer",
    // The security groups of targets
    "ModifyInstanceAttribute",
    "ModifyNetworkInterfaceAttribute",
    // AWS WAF
    "AssociateWebACL",
    "DisassociateWebACL",
    "UpdateWebACL",
    "UpdateIPSet",
    "UpdateRuleGroup",
    ...VPC_CHANGES,
  ],
  "ec2-instance": [
    "RunInstances",
    "StartInstances",
    "StopInstances",
    "AssociateAddress",
    "DisassociateAddress",
    "AssignIpv6Addresses",
    "AttachNetworkInterface",
    "DetachNetworkInterface",
    "UnassignIpv6Addresses",
    "ModifyInstanceAttribute",
    "ModifyNetworkInterfaceAttribute",
    ...VPC_CHANGES,
  ],
  "network-interface": [
    "CreateNetworkInterface",
    "AttachNetworkInterface",
    "DetachNetworkInterface",
    "UnassignIpv6Addresses",
    "ModifyNetworkInterfaceAttribute",
    "AssociateAddress",
    "DisassociateAddress",
    "AssignIpv6Addresses",
    "AssignPrivateIpAddresses",
    "RunInstances",
    "StartInstances",
    "ModifyInstanceAttribute",
    "SetSecurityGroups",
    ...VPC_CHANGES,
  ],
  "rds-instance": [
    "CreateDBInstance",
    "ModifyDBInstance",
    "RestoreDBInstanceFromDBSnapshot",
    "RestoreDBInstanceToPointInTime",
    "CreateDBInstanceReadReplica",
    "RestoreDBInstanceFromS3",
    "RestoreDBClusterFromS3",
    "StartDBInstance",
    "StopDBInstance",
    "StartDBCluster",
    "StopDBCluster",
    "SwitchoverBlueGreenDeployment",
    "CreateDBCluster",
    "ModifyDBCluster",
    "RestoreDBClusterFromSnapshot",
    "RestoreDBClusterToPointInTime",
    "ModifyDBSubnetGroup",
    "ModifyOptionGroup",
    ...VPC_CHANGES,
  ],
  redshift: [
    "CreateCluster",
    "ModifyCluster",
    "RestoreFromClusterSnapshot",
    "ModifyClusterSubnetGroup",
    // Serverless
    "CreateWorkgroup",
    "UpdateWorkgroup",
    ...VPC_CHANGES,
  ],
  "msk-cluster": ["UpdateConnectivity", "UpdateSecurity", "ModifyNetworkInterfaceAttribute", ...VPC_CHANGES],
  "dms-instance": ["CreateReplicationInstance", "ModifyReplicationInstance", "ModifyReplicationSubnetGroup", ...VPC_CHANGES],
};

const PRIVATE_PATHS = "private paths: VPC peering, transit gateways, AWS Cloud WAN, VPN, AWS PrivateLink";
const IN_FRONT =
  "services in front, which can reach a private address too: Amazon CloudFront, AWS Global Accelerator, Amazon API Gateway, AWS Verified Access";
const AT_GATEWAY = "settings at the internet gateway: its own route table, and a firewall attached to it";
const COUNTED_AS_OPEN = "routes and network ACL rules for a part of the internet: a route for a part counts for all of it, and a rule that denies only a part does not count";
const INSPECTION = "routes that lead to a Gateway Load Balancer endpoint for the addresses of a prefix list";
/** What this tool doesn't check on the path through a VPC. */
const VPC_PATH = [PRIVATE_PATHS, AT_GATEWAY, INSPECTION, COUNTED_AS_OPEN, "outbound network ACL rules"];
const BALANCED = "load balancers that send traffic to its private address: check them with the kind load-balancer";
export const NOT_CHECKED: Record<ExposureKind, string[]> = {
  "eks-endpoint": [
    PRIVATE_PATHS,
    "workloads: check each name in `loadBalancers`. It has only load balancers with a tag of the cluster. Others that " +
      "send traffic to it, and node ports, are not listed",
    "authentication: who can sign in, and what anonymous callers can read, such as the version",
  ],
  "load-balancer": [
    ...VPC_PATH,
    `${IN_FRONT}, and a Network Load Balancer that sends traffic to this one`,
    "listener rules, and authentication",
    "AWS WAF rules on anything but the address of the caller, such as a header, a path, or a request rate. For an " +
      "Application Load Balancer, the step AWS WAF counts such an Allow rule as open to everybody",
    "network ACLs of the targets' subnets",
  ],
  "ec2-instance": [
    ...VPC_PATH,
    `${IN_FRONT}, and load balancers that send traffic to the instance`,
    "access with AWS credentials: Session Manager, EC2 Instance Connect Endpoint",
    "whether anything is listening, and the host firewall",
  ],
  "network-interface": [
    ...VPC_PATH,
    `${IN_FRONT}, and load balancers that send traffic to the interface`,
    "whether anything is listening, and on which ports",
  ],
  "rds-instance": [...VPC_PATH, BALANCED, "Amazon RDS Proxy, the RDS Data API of an Aurora cluster, and branches of an Aurora PostgreSQL cluster", "snapshots of the database: they are shared on their own", "users of the database, who can have no password"],
  redshift: [...VPC_PATH, BALANCED, "the Amazon Redshift Data API and the query editor, which take AWS credentials", "snapshots and datashares: they are shared on their own"],
  "msk-cluster": [
    ...VPC_PATH,
    BALANCED,
    "security groups that somebody changed on the interfaces of the brokers. Amazon MSK can name older ones, so check each interface with the kind network-interface",
    "the cluster policy, which can let another account in over AWS PrivateLink",
    "Apache Kafka ACLs, and the policies of the callers",
  ],
  "dms-instance": [...VPC_PATH, "AWS DMS Serverless replications, and the databases that the instance connects to"],
};

const CREDENTIALS = "callers with credentials" as const;
/** The default for who gets an answer. A finding can say otherwise. */
export const ACCESS: Partial<Record<ExposureKind, Access>> = {
  "eks-endpoint": { who: CREDENTIALS, reason: "the Kubernetes API asks for a valid token" },
  "load-balancer": { who: "the application decides", reason: "the load balancer passes requests on" },
  "ec2-instance": { who: "the application decides", reason: "what listens on the instance answers" },
  "network-interface": { who: "the application decides", reason: "what listens at the interface answers" },
  "rds-instance": { who: CREDENTIALS, reason: "the database asks for a sign-in" },
  redshift: { who: CREDENTIALS, reason: "the database asks for a sign-in" },
  "msk-cluster": { who: CREDENTIALS, reason: "public access works only with a sign-in method" },
  "dms-instance": { who: "unknown", reason: "this tool can't tell what answers on a replication instance" },
};
