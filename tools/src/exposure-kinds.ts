/**
 * The kinds of resource that exposure_check supports, and what applies to every resource of a kind:
 * the CloudTrail events that can date a change, what the tool doesn't check, and who can use the
 * resource when the network is open.
 */

export const EXPOSURE_KINDS = [
  "eks-endpoint",
  "load-balancer",
  "ec2-instance",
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
};

const PRIVATE_PATHS = "private paths: VPC peering, transit gateways, AWS Cloud WAN, VPN, AWS PrivateLink";
const IN_FRONT =
  "services in front, which can reach a private address too: Amazon CloudFront, AWS Global Accelerator, Amazon API Gateway, AWS Verified Access";
const AT_GATEWAY = "settings at the internet gateway: its own route table, and a firewall attached to it";
const COUNTED_AS_OPEN = "routes and network ACL rules for a part of the internet: a route for a part counts for all of it, and a rule that denies only a part does not count";
const INSPECTION = "routes that lead to a Gateway Load Balancer endpoint for the addresses of a prefix list";
/** What this tool doesn't check on the path through a VPC. */
const VPC_PATH = [PRIVATE_PATHS, AT_GATEWAY, INSPECTION, COUNTED_AS_OPEN, "outbound network ACL rules"];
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
    "AWS WAF rules",
    "network ACLs of the targets' subnets",
  ],
  "ec2-instance": [
    ...VPC_PATH,
    `${IN_FRONT}, and load balancers that send traffic to the instance`,
    "access with AWS credentials: Session Manager, EC2 Instance Connect Endpoint",
    "whether anything is listening, and the host firewall",
  ],
};

const CREDENTIALS = "callers with credentials" as const;
/** The default for who gets an answer. A finding can say otherwise. */
export const ACCESS: Partial<Record<ExposureKind, Access>> = {
  "eks-endpoint": { who: CREDENTIALS, reason: "the Kubernetes API asks for a valid token" },
  "load-balancer": { who: "the application decides", reason: "the load balancer passes requests on" },
  "ec2-instance": { who: "the application decides", reason: "what listens on the instance answers" },
};
