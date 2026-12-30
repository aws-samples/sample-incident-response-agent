# Read-Only IAM Policy for Live Investigation

When you run the agent against a real AWS account (`SEC_BACKEND=aws`), it uses only
read APIs. This document gives a least-privilege IAM policy that grants exactly the
actions the tool server calls — nothing more.

> The agent never mutates account state. This policy contains no write, delete, or
> modify actions. Attaching it (and nothing broader) is the enforcement boundary.

## What the agent calls

Every action below maps to a specific call in the AWS backend
(`tools/src/backends/aws-readonly.ts`, and `aws-exposure*.ts` for `exposure_check`):

| Tool | AWS API | IAM action |
|------|---------|------------|
| `evidence_search`, `evidence_aggregate` | CloudTrail `LookupEvents` | `cloudtrail:LookupEvents` |
| `list_findings` | GuardDuty `ListDetectors`, `ListFindings`, `GetFindings` | `guardduty:ListDetectors`, `guardduty:ListFindings`, `guardduty:GetFindings` |
| `query_state` (iam-users) | IAM `ListUsers` | `iam:ListUsers` |
| `query_state` (iam-access-keys) | IAM `ListAccessKeys` | `iam:ListAccessKeys` |
| `query_state` (iam-roles) | IAM `ListRoles` | `iam:ListRoles` |
| `query_state` (ec2-instances) | EC2 `DescribeInstances` | `ec2:DescribeInstances` |
| `query_state` (s3-buckets) | S3 `ListBuckets` | `s3:ListAllMyBuckets` |
| `query_state` (eks-clusters) | EKS `ListClusters`, `DescribeCluster` | `eks:ListClusters`, `eks:DescribeCluster` |
| `query_state` (eks-access-entries) | EKS `ListAccessEntries`, `DescribeAccessEntry`, `ListAssociatedAccessPolicies` | `eks:ListAccessEntries`, `eks:DescribeAccessEntry`, `eks:ListAssociatedAccessPolicies` |
| `query_state` (eks-pod-identity-associations) | EKS `ListPodIdentityAssociations`, `DescribePodIdentityAssociation` | `eks:ListPodIdentityAssociations`, `eks:DescribePodIdentityAssociation` |
| `eks_audit_search` | CloudWatch Logs `FilterLogEvents`, EKS `DescribeCluster`, CloudTrail `LookupEvents` | `logs:FilterLogEvents`, `eks:DescribeCluster`, `cloudtrail:LookupEvents` |
| `exposure_check` | Many, by kind of resource | See [below](#what-exposure_check-needs-for-each-kind) |
| All evidence tools (the `account` field) | STS `GetCallerIdentity` | None required |

The tool server calls STS `GetCallerIdentity` once to report which account the
evidence comes from. That call needs no IAM permission and works even if a policy
explicitly denies it ([GetCallerIdentity in the AWS STS API Reference](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html)),
so the policy below doesn't include it.

The `dns_search`, `network_search`, and `s3_access_search` tools are not in the table
because the live AWS backend does not collect those sources today; they read Route 53
Resolver DNS query logs, VPC Flow Logs, and S3 server access logs from an offline
evidence bundle. They need no IAM permission in live mode, where they report the source
as a visibility gap. If a future contribution adds a live backend for one of them, add
its read API and IAM action here.

## What `exposure_check` needs for each kind

The policy below has one statement for each group of kinds, and you can leave out the ones that
you don't use. `ExposureNetwork` is also for databases and Transfer Family servers. When a
missing action could change the answer, the answer names it. The verdict is then `unknown` or the
more open one. Without the actions for AWS WAF, a load balancer can show as `reachable from any
address` although its web ACL lets in only listed ranges.

| Kind | IAM actions | Purpose |
|------|-------------|-------------------|
| `network path` | `ec2:DescribeSecurityGroups`, `ec2:DescribeRouteTables`, `ec2:DescribeNetworkAcls`, `ec2:DescribeVpcBlockPublicAccessOptions`, `ec2:DescribeVpcBlockPublicAccessExclusions`, `ec2:GetManagedPrefixListEntries` | Security groups, routes, network ACLs, and VPC Block Public Access |
| `eks-endpoint` | `eks:DescribeCluster`, `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeTags` | The endpoint setting and its ranges. The load balancers that carry the name of the cluster |
| `load-balancer` | `elasticloadbalancing:DescribeLoadBalancers`, `elasticloadbalancing:DescribeLoadBalancerAttributes`, `elasticloadbalancing:DescribeListeners`, `elasticloadbalancing:DescribeTargetGroupAttributes`, `elasticloadbalancing:DescribeTargetHealth`, `ec2:DescribeNetworkInterfaces`, `wafv2:GetWebACLForResource`, `wafv2:GetWebACL`, `elasticloadbalancing:GetLoadBalancerWebACL`, `wafv2:GetIPSet`, `wafv2:GetRuleGroup`, and those of the network path | Scheme, listeners, and targets that keep the address of the client. The rules of an attached web ACL |
| `ec2-instance` | `ec2:DescribeInstances`, `ec2:DescribeAddresses`, and those of the network path | Public addresses, also those of delegated prefixes, and state |
| `network-interface` | `ec2:DescribeNetworkInterfaces`, `ec2:DescribeAddresses`, and those of the network path | The owner and the public addresses, also by Elastic IP address |
| `rds-instance` | `rds:DescribeDBInstances`, `rds:DescribeDBClusters`, `rds:DescribeOptionGroups`, and those of the network path | The public access setting, the ports, also those of options, and the subnets |
| `redshift` | `redshift:DescribeClusters`, `redshift:DescribeClusterSubnetGroups`, `redshift-serverless:GetWorkgroup`, and those of the network path | The same for a provisioned cluster and for a Serverless workgroup |
| `msk-cluster` | `kafka:DescribeClusterV2`, and those of the network path | The public access setting and the sign-in methods |
| `dms-instance` | `dms:DescribeReplicationInstances`, and those of the network path | The public access setting and the subnets |
| `s3-bucket` | `s3:GetBucketLocation`, `s3:GetBucketPolicyStatus`, `s3:GetBucketPolicy`, `s3:GetBucketAcl`, `s3:GetBucketOwnershipControls`, `s3:GetBucketPublicAccessBlock`, `s3:GetAccountPublicAccessBlock`, `cloudfront:ListCloudFrontOriginAccessIdentities` | The Region of the bucket, its policy and ACL, and the settings that switch them off. Whether an origin access identity in the policy belongs to this account |
| `ebs-snapshot` | `ec2:DescribeSnapshotAttribute`, `ec2:GetSnapshotBlockPublicAccessState` | Who can create a volume, and the block of the Region |
| `ami` | `ec2:DescribeImageAttribute` | Who can launch the image |
| `rds-snapshot` | `rds:DescribeDBSnapshotAttributes`, `rds:DescribeDBClusterSnapshotAttributes` | Who can restore the snapshot of an instance or a cluster |
| `ssm-document` | `ssm:DescribeDocumentPermission`, `ssm:GetResourcePolicies`, `ssm:GetServiceSetting` | Who can use the document, also when AWS RAM shares it, and the block of the account |
| `resource-policy` | `access-analyzer:ListAnalyzers`, `access-analyzer:ListFindings`, `access-analyzer:GetAnalyzedResource` | Findings of an external access analyzer, and proof that it analyzed the resource |
| `lambda-function` | `lambda:ListFunctionUrlConfigs`, `lambda:GetPolicy` | Function URLs, and who can call them |
| `api-gateway` | `apigateway:GET` | Type, stages, methods, and custom domain names, on the paths below |
| `opensearch` | `es:DescribeDomain`, `aoss:BatchGetCollection`, `aoss:ListSecurityPolicies`, `aoss:GetSecurityPolicy` | VPC and access settings of a domain. Network policies of a Serverless collection |
| `cloudfront-distribution` | `cloudfront:GetDistribution` | On or off, signed URLs, web ACL, and origins |
| `app-runner-service` | `apprunner:DescribeService` | Whether the ingress is public, and the state |
| `global-accelerator` | `globalaccelerator:DescribeAccelerator`, `globalaccelerator:ListListeners`, `globalaccelerator:ListEndpointGroups` | On or off, ports, and what stands behind it |
| `lightsail` | `lightsail:GetInstance`, `lightsail:GetRelationalDatabase` | Address and firewall of an instance. The public mode of a database |
| `transfer-server` | `transfer:DescribeServer`, `ec2:DescribeVpcEndpoints`, and those of the network path | The endpoint type, and the security groups of an endpoint in a VPC |
| `client-vpn-endpoint` | `ec2:DescribeClientVpnEndpoints` | State, port, and sign-in methods |
| `dns-record` | `route53:ListHostedZonesByName`, `route53:ListResourceRecordSets` | The record in a public zone, and where it leads |
| `listing` | `eks:ListClusters`, `s3:ListAllMyBuckets`, `rds:DescribeDBSnapshots`, `rds:DescribeDBClusterSnapshots`, `redshift-serverless:ListWorkgroups`, `kafka:ListClustersV2`, `ec2:DescribeSnapshots`, `ec2:DescribeImages`, `ssm:ListDocuments`, `lambda:ListFunctions`, `es:ListDomainNames`, `aoss:ListCollections`, `cloudfront:ListDistributions`, `globalaccelerator:ListAccelerators`, `apprunner:ListServices`, `lightsail:GetInstances`, `lightsail:GetRelationalDatabases`, `transfer:ListServers`, `route53:ListHostedZones` | Finds the resources when no ID is given. Other kinds list with an action from their own row |

Most actions have the name of the API call. The exceptions:

- `apigateway:GET`: all reads of API Gateway
- `s3:ListAllMyBuckets`: `ListBuckets`
- `s3:GetBucketPublicAccessBlock` and `s3:GetAccountPublicAccessBlock`: `GetPublicAccessBlock`
- `wafv2:GetWebACL` and `elasticloadbalancing:GetLoadBalancerWebACL`: `GetWebACLForResource`
  needs them too

Some answers of AWS hold values that can be secret: stage variables (API Gateway), environment
variables (`lambda:ListFunctions`, `apprunner:DescribeService`), custom headers
(`cloudfront:GetDistribution`, `cloudfront:ListDistributions`), match strings
(`wafv2:GetWebACLForResource`, `wafv2:GetWebACL`, `wafv2:GetRuleGroup`), and TXT records
(`route53:ListResourceRecordSets`). The tool drops them, but whoever has the role can read them.

`apigateway:GET` covers most reads of API Gateway, and API keys with their values are among
them. So the policy names only the paths that the tool reads.

In December 2026, the AWS managed policy `SecurityAudit` had all of these actions except
`elasticloadbalancing:GetLoadBalancerWebACL`, `wafv2:GetIPSet`, `wafv2:GetRuleGroup`,
`redshift-serverless:GetWorkgroup`, `ssm:GetResourcePolicies`, `aoss:BatchGetCollection`,
`aoss:ListSecurityPolicies`, `aoss:GetSecurityPolicy`, `aoss:ListCollections`,
`lightsail:GetInstance`, `lightsail:GetRelationalDatabase`, and
`lightsail:GetRelationalDatabases`.

## The policy

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CloudTrailEventHistory",
      "Effect": "Allow",
      "Action": "cloudtrail:LookupEvents",
      "Resource": "*"
    },
    {
      "Sid": "GuardDutyFindings",
      "Effect": "Allow",
      "Action": [
        "guardduty:ListDetectors",
        "guardduty:ListFindings",
        "guardduty:GetFindings"
      ],
      "Resource": "*"
    },
    {
      "Sid": "IamReadOnly",
      "Effect": "Allow",
      "Action": [
        "iam:ListUsers",
        "iam:ListAccessKeys",
        "iam:ListRoles"
      ],
      "Resource": "*"
    },
    {
      "Sid": "Ec2Describe",
      "Effect": "Allow",
      "Action": "ec2:DescribeInstances",
      "Resource": "*"
    },
    {
      "Sid": "ExposureNetwork",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeAddresses",
        "ec2:DescribeNetworkAcls",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeRouteTables",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeVpcBlockPublicAccessExclusions",
        "ec2:DescribeVpcBlockPublicAccessOptions",
        "ec2:GetManagedPrefixListEntries",
        "elasticloadbalancing:DescribeListeners",
        "elasticloadbalancing:DescribeLoadBalancerAttributes",
        "elasticloadbalancing:DescribeLoadBalancers",
        "elasticloadbalancing:DescribeTags",
        "elasticloadbalancing:DescribeTargetGroupAttributes",
        "elasticloadbalancing:DescribeTargetHealth"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ExposureDatabases",
      "Effect": "Allow",
      "Action": [
        "dms:DescribeReplicationInstances",
        "kafka:DescribeClusterV2",
        "rds:DescribeDBClusters",
        "rds:DescribeDBInstances",
        "rds:DescribeOptionGroups",
        "redshift-serverless:GetWorkgroup",
        "redshift:DescribeClusterSubnetGroups",
        "redshift:DescribeClusters"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ExposureWaf",
      "Effect": "Allow",
      "Action": [
        "elasticloadbalancing:GetLoadBalancerWebACL",
        "wafv2:GetIPSet",
        "wafv2:GetRuleGroup",
        "wafv2:GetWebACL",
        "wafv2:GetWebACLForResource"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ExposureData",
      "Effect": "Allow",
      "Action": [
        "access-analyzer:GetAnalyzedResource",
        "access-analyzer:ListAnalyzers",
        "access-analyzer:ListFindings",
        "cloudfront:ListCloudFrontOriginAccessIdentities",
        "ec2:DescribeImageAttribute",
        "ec2:DescribeSnapshotAttribute",
        "ec2:GetSnapshotBlockPublicAccessState",
        "rds:DescribeDBClusterSnapshotAttributes",
        "rds:DescribeDBSnapshotAttributes",
        "s3:GetAccountPublicAccessBlock",
        "s3:GetBucketAcl",
        "s3:GetBucketLocation",
        "s3:GetBucketOwnershipControls",
        "s3:GetBucketPolicy",
        "s3:GetBucketPolicyStatus",
        "s3:GetBucketPublicAccessBlock",
        "ssm:DescribeDocumentPermission",
        "ssm:GetResourcePolicies",
        "ssm:GetServiceSetting"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ExposureServices",
      "Effect": "Allow",
      "Action": [
        "aoss:BatchGetCollection",
        "aoss:GetSecurityPolicy",
        "aoss:ListSecurityPolicies",
        "apprunner:DescribeService",
        "cloudfront:GetDistribution",
        "ec2:DescribeClientVpnEndpoints",
        "ec2:DescribeVpcEndpoints",
        "es:DescribeDomain",
        "globalaccelerator:DescribeAccelerator",
        "globalaccelerator:ListEndpointGroups",
        "globalaccelerator:ListListeners",
        "lambda:GetPolicy",
        "lambda:ListFunctionUrlConfigs",
        "lightsail:GetInstance",
        "lightsail:GetRelationalDatabase",
        "route53:ListHostedZonesByName",
        "route53:ListResourceRecordSets",
        "transfer:DescribeServer"
      ],
      "Resource": "*"
    },
    {
      "Sid": "ExposureApiGateway",
      "Effect": "Allow",
      "Action": "apigateway:GET",
      "Resource": [
        "arn:aws:apigateway:*::/restapis",
        "arn:aws:apigateway:*::/restapis/*/stages",
        "arn:aws:apigateway:*::/restapis/*/deployments/*",
        "arn:aws:apigateway:*::/apis",
        "arn:aws:apigateway:*::/apis/*/stages",
        "arn:aws:apigateway:*::/apis/*/routes",
        "arn:aws:apigateway:*::/domainnames",
        "arn:aws:apigateway:*::/domainnames/*/apimappings"
      ]
    },
    {
      "Sid": "ExposureList",
      "Effect": "Allow",
      "Action": [
        "aoss:ListCollections",
        "apprunner:ListServices",
        "cloudfront:ListDistributions",
        "ec2:DescribeImages",
        "ec2:DescribeSnapshots",
        "es:ListDomainNames",
        "globalaccelerator:ListAccelerators",
        "kafka:ListClustersV2",
        "lambda:ListFunctions",
        "lightsail:GetInstances",
        "lightsail:GetRelationalDatabases",
        "rds:DescribeDBClusterSnapshots",
        "rds:DescribeDBSnapshots",
        "redshift-serverless:ListWorkgroups",
        "route53:ListHostedZones",
        "ssm:ListDocuments",
        "transfer:ListServers"
      ],
      "Resource": "*"
    },
    {
      "Sid": "S3ListBuckets",
      "Effect": "Allow",
      "Action": "s3:ListAllMyBuckets",
      "Resource": "*"
    },
    {
      "Sid": "EksReadOnly",
      "Effect": "Allow",
      "Action": [
        "eks:ListClusters",
        "eks:DescribeCluster",
        "eks:ListAccessEntries",
        "eks:DescribeAccessEntry",
        "eks:ListAssociatedAccessPolicies",
        "eks:ListPodIdentityAssociations",
        "eks:DescribePodIdentityAssociation"
      ],
      "Resource": "*"
    },
    {
      "Sid": "EksAuditLog",
      "Effect": "Allow",
      "Action": "logs:FilterLogEvents",
      "Resource": "arn:aws:logs:*:*:log-group:/aws/eks/*/cluster:*"
    }
  ]
}
```

`logs:FilterLogEvents` is limited to the log groups that Amazon EKS creates for its
clusters. In AWS GovCloud (US) and the China Regions,
replace `arn:aws:` with `arn:aws-us-gov:` or `arn:aws-cn:`. You can also limit
`iam:ListAccessKeys`, every EKS action except `eks:ListClusters`, and many actions of
`exposure_check` to specific resources. The policy uses `*` for them because during an
investigation the agent needs to follow the evidence to whichever resource or user it turns
up. The other actions don't support resource-level permissions, so they require
`"Resource": "*"`. All actions are read-only.

A log group that is encrypted with a customer managed key stays a visibility gap, unless you
allow `kms:Decrypt` on that key. Limit it to CloudWatch Logs with the condition key
`kms:ViaService` and the value `logs.<region>.amazonaws.com`.

To limit the agent to one cluster, replace `*` in `EksReadOnly` with
`arn:aws:eks:*:*:cluster/<name>`, `arn:aws:eks:*:*:access-entry/<name>/*`, and
`arn:aws:eks:*:*:podidentityassociation/<name>/*`, and put the name into the ARN of
`EksAuditLog`. `eks:ListClusters` needs `*`, so give it a statement of its own. Then name the
cluster in each call, because `query_state` can't describe the other ones.

## Applying it

Attach the policy to the principal the agent runs as (an IAM role is preferred over
a long-lived user). For complete steps, including creating the role and its trust
policy, see [AUTHENTICATION.md](./AUTHENTICATION.md#1-assume-a-dedicated-read-only-investigation-role-recommended).

Create a customer-managed policy and role:

```bash
aws iam create-policy \
  --policy-name IncidentResponseReadOnly \
  --policy-document file://docs/iam-readonly-policy.json

# Attach to a role your agent session assumes, or to the running principal.
aws iam attach-role-policy \
  --role-name <your-investigation-role> \
  --policy-arn arn:aws:iam::<account-id>:policy/IncidentResponseReadOnly
```

If you have this policy from an earlier version, update it:

```bash
aws iam create-policy-version \
  --policy-arn arn:aws:iam::<account-id>:policy/IncidentResponseReadOnly \
  --policy-document file://docs/iam-readonly-policy.json \
  --set-as-default
```

Then run the agent against that account:

```bash
export SEC_BACKEND=aws
export AWS_REGION=us-east-1
export AWS_PROFILE=<profile-using-the-readonly-role>
```

## Notes and boundaries

- **Prefer AWS managed read-only policies for broader baselining.** If you want the
  agent to inspect more resource types than this project currently queries, AWS
  provides `arn:aws:iam::aws:policy/ReadOnlyAccess` (or `SecurityAudit`). Those are
  far broader than needed for the tools here; the scoped policy above is the
  least-privilege match for what the agent actually calls. `SecurityAudit` doesn't allow
  `logs:FilterLogEvents`, which `eks_audit_search` needs.
- **Data events are not covered by this policy.** CloudTrail `LookupEvents` returns
  management events only. S3 object-level and Bedrock knowledge base data events are
  not retrievable through the live backend; investigate those from delivered logs
  (an evidence bundle, CloudTrail Lake, or a log store).
- **Region scope.** `LookupEvents` is region-scoped. Set `AWS_REGION` to the region
  under investigation; repeat per region for multi-region incidents. CloudTrail records
  global-service events (IAM, AWS STS, `ConsoleLogin`, CloudFront) in us-east-1, so when
  `AWS_REGION` is another commercial Region the server also calls `LookupEvents` in
  us-east-1 and merges the results; each event's `lookupRegion` says which Region
  returned it. The policy above allows this (`"Resource": "*"`, no Region condition).
  If a service control policy or an `aws:RequestedRegion` condition denies us-east-1,
  searches still answer from `AWS_REGION` and carry a `coverage` note that the global
  events are missing.
- **No write path exists.** If a future contribution adds a tool that needs a new
  read action, update this policy and the table above together. The agent must never
  require a write, delete, or modify action.

The policy is also provided as a standalone file at
[`docs/iam-readonly-policy.json`](./iam-readonly-policy.json) for direct use with
`aws iam create-policy`.
