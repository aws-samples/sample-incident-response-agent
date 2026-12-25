import { ACCOUNTS, allow, CLOSED, EVERYONE, fail, LISTED, ME, OTHER, policy, UNKNOWN, type Answers, type KindCases } from "./exposure-stubs.js";

const OWN_ID = "a".repeat(64);
const OTHER_ID = "b".repeat(64);
/** The owner always has a grant of its own. */
const bucketAcl = (...grantees: object[]): Answers => ({
  GetBucketAcl: () => ({ Owner: { ID: OWN_ID }, Grants: [{ ID: OWN_ID }, ...grantees].map((Grantee) => ({ Grantee, Permission: "READ" })) }),
});
const bucket: Answers = {
  GetBucketLocation: () => ({ LocationConstraint: "eu-west-1" }),
  GetPublicAccessBlock: fail("NoSuchPublicAccessBlockConfiguration"),
  GetBucketPolicyStatus: fail("NoSuchBucketPolicy"),
  GetBucketPolicy: fail("NoSuchBucketPolicy"),
  GetBucketOwnershipControls: () => ({ OwnershipControls: { Rules: [{ ObjectOwnership: "BucketOwnerEnforced" }] } }),
  ...bucketAcl({ URI: "http://acs.amazonaws.com/groups/global/AllUsers" }),
};
const open: Answers = {
  GetBucketPolicyStatus: () => ({ PolicyStatus: { IsPublic: true } }),
  GetBucketPolicy: () => ({ Policy: policy(allow("*")) }),
};
const notPublic = (...statements: object[]): Answers => ({
  GetBucketPolicyStatus: () => ({ PolicyStatus: { IsPublic: false } }),
  GetBucketPolicy: () => ({ Policy: policy(...statements) }),
});
const block = (where: "bucket" | "account", key: string): Answers => ({
  GetPublicAccessBlock: (i) => ({ PublicAccessBlockConfiguration: { [key]: "AccountId" in i === (where === "account") } }),
});
const acls: Answers = { GetBucketOwnershipControls: fail("OwnershipControlsNotFoundError") };
/** AWS documents this ID for the account that delivers standard logs of Amazon CloudFront. */
const LOG_DELIVERY = "c4c1ede66af53448b93c283ce9448c4ba468c9432aa01d700d3878632f77d2d0";
const LOG_DELIVERY_IN_CHINA = "a52cb28745c0c06e84ec548334e44bfa7fc2a85c54af20cd59e4969344b7af56";
const CLOUDFRONT = { Service: "cloudfront.amazonaws.com" };
/**
 * A bucket policy that allows the identities in `inPolicy`, and the identities that this account
 * owns, one on each page.
 */
const identities = (inPolicy: string[], ...own: string[]): Answers => ({
  ...notPublic(...inPolicy.map((id) => allow({ AWS: `arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity ${id}` }))),
  ListCloudFrontOriginAccessIdentities: ({ Marker }) => {
    const n = Number(Marker ?? 0);
    const more = n + 1 < own.length;
    return { CloudFrontOriginAccessIdentityList: { Items: own.slice(n, n + 1).map((Id) => ({ Id })), IsTruncated: more, NextMarker: more ? String(n + 1) : undefined } };
  },
});
const HALVES = ["0.0.0.0/1", "128.0.0.0/1"];

const ORG = "arn:aws:organizations::111122223333:organization/o-example";
const OU = "arn:aws:organizations::111122223333:ou/o-example/ou-example";
const volumes = (...CreateVolumePermissions: object[]): Answers => ({ DescribeSnapshotAttribute: () => ({ CreateVolumePermissions }) });
const snapshotBlock = (State?: string): Answers => ({ GetSnapshotBlockPublicAccessState: () => ({ State }) });
const launch = (...LaunchPermissions: object[]): Answers => ({ DescribeImageAttribute: () => ({ LaunchPermissions }) });

const restore = (...AttributeValues: string[]) => [{ AttributeName: "restore", AttributeValues }];
const instanceSnapshot = (...names: string[]): Answers => ({
  DescribeDBSnapshotAttributes: () => ({ DBSnapshotAttributesResult: { DBSnapshotAttributes: restore(...names) } }),
});
const clusterSnapshot = (...names: string[]): Answers => ({
  DescribeDBClusterSnapshotAttributes: () => ({ DBClusterSnapshotAttributesResult: { DBClusterSnapshotAttributes: restore(...names) } }),
});

const document = (...AccountIds: string[]): Answers => ({ DescribeDocumentPermission: () => ({ AccountIds }) });
const fromRam = (...statements: object[]): Answers => ({ GetResourcePolicies: () => ({ Policies: statements.map((s) => ({ Policy: policy(s) })) }) });
const inOrg = (key: string, value: string) => allow("*", { StringEquals: { [key]: value } }, "ssm:GetDocument");

export const KEY = `arn:aws:kms:eu-west-1:${ME}:key/example`;
const analyzers = (...found: object[]): Answers => ({
  ListAnalyzers: () => ({ analyzers: found.map((a) => ({ arn: "arn:example", name: "example", type: "ACCOUNT", status: "ACTIVE", ...a })) }),
});
const finding = (over: object = {}) => ({
  status: "ACTIVE",
  isPublic: false,
  principal: { AWS: OTHER },
  action: ["kms:Decrypt"],
  condition: {},
  createdAt: new Date("2026-12-01T10:00:00Z"),
  updatedAt: new Date("2026-12-02T10:00:00Z"),
  ...over,
});
const findings = (...found: object[]): Answers => ({ ListFindings: () => ({ findings: found }) });
/** No finding, and what the analyzer says about the resource. */
const analysis = (over: object = {}): Answers => ({
  ...findings(),
  GetAnalyzedResource: () => ({ resource: { isPublic: false, analyzedAt: new Date("2026-12-03T10:00:00Z"), ...over } }),
});
const everybodyIf = (condition: object) => finding({ principal: { AWS: "*" }, condition });

export const CASES: KindCases[] = [
  {
    kind: "s3-bucket",
    id: "arn:aws:s3:::reports",
    open: bucket,
    rows: [
      ["without a policy and with ACLs off", {}, CLOSED],
      ["with a public policy", open, EVERYONE],
      ["with a public policy that the bucket restricts", { ...open, ...block("bucket", "RestrictPublicBuckets") }, CLOSED],
      ["with a public policy that the account restricts", { ...open, ...block("account", "RestrictPublicBuckets") }, CLOSED],
      ["with a public policy and only new policies blocked", { ...open, ...block("bucket", "BlockPublicPolicy") }, EVERYONE],
      ["with an ACL for everybody", acls, EVERYONE],
      ["with an ACL for everybody that is ignored", { ...acls, ...block("account", "IgnorePublicAcls") }, CLOSED],
      ["with an ACL for everybody, and only new ones blocked", { ...acls, ...block("bucket", "BlockPublicAcls") }, EVERYONE],
      ["with an ACL for everybody with an AWS account", { ...acls, ...bucketAcl({ URI: "http://acs.amazonaws.com/groups/global/AuthenticatedUsers" }) }, EVERYONE],
      ["with an ACL for its owner only", { ...acls, ...bucketAcl() }, CLOSED],
      ["with an ACL for another account", { ...acls, ...bucketAcl({ ID: OTHER_ID }) }, ACCOUNTS, [OTHER_ID]],
      ["with an ACL for another account, and public ACLs ignored", { ...acls, ...bucketAcl({ ID: OTHER_ID }), ...block("bucket", "IgnorePublicAcls") }, ACCOUNTS, [OTHER_ID]],
      ["with an ACL for the log delivery of Amazon CloudFront", { ...acls, ...bucketAcl({ ID: LOG_DELIVERY }) }, CLOSED],
      ["with an ACL for that log delivery in China", { ...acls, ...bucketAcl({ ID: LOG_DELIVERY_IN_CHINA }) }, CLOSED],
      ["with an ACL for that log delivery and another account", { ...acls, ...bucketAcl({ ID: LOG_DELIVERY }, { ID: OTHER_ID }) }, ACCOUNTS, [OTHER_ID]],
      ["with an ACL without an owner", { ...acls, GetBucketAcl: () => ({ Grants: [] }) }, UNKNOWN],
      ["open to an address range", notPublic(allow("*", { IpAddress: { "aws:SourceIp": "203.0.113.0/24" } })), LISTED],
      ["shared with another account", notPublic(allow({ AWS: [`arn:aws:iam::${OTHER}:root`, ME] })), ACCOUNTS, [OTHER]],
      ["open to ranges that cover the internet together", notPublic(allow("*", { IpAddress: { "aws:SourceIp": HALVES } })), EVERYONE],
      ["for everybody under a condition that we don't judge", notPublic(allow("*", { StringEquals: { "aws:SourceVpce": "vpce-0example" } })), UNKNOWN],
      ["shared with another account by its canonical user ID", notPublic(allow({ CanonicalUser: [OWN_ID, OTHER_ID] })), ACCOUNTS, [OTHER_ID]],
      ["for an origin access identity of the own account", identities(["EOWN"], "EOTHER", "EOWN"), CLOSED],
      ["for an origin access identity that the own account doesn't have", identities(["EEXAMPLE"], "EOWN"), UNKNOWN],
      ["for an own origin access identity, and the policy status can't be read", { ...identities(["EOWN"], "EOWN"), GetBucketPolicyStatus: fail("AccessDenied") }, UNKNOWN],
      ["for an own origin access identity, and the ACL can't be read", { ...identities(["EOWN"], "EOWN"), ...acls, GetBucketAcl: fail("AccessDenied") }, UNKNOWN],
      ["for two origin access identities, one of the own account", identities(["EEXAMPLE", "EOWN"], "EOWN"), UNKNOWN],
      ["for an origin access identity, and the own ones can't be read", { ...identities(["EOWN"]), ListCloudFrontOriginAccessIdentities: fail("AccessDenied") }, UNKNOWN],
      ["shared, and public policies are restricted", { ...notPublic(allow({ AWS: OTHER })), ...block("bucket", "RestrictPublicBuckets") }, ACCOUNTS, [OTHER]],
      [
        "public and shared, but restricted",
        { ...open, GetBucketPolicy: () => ({ Policy: policy(allow("*"), allow({ AWS: OTHER })) }), ...block("bucket", "RestrictPublicBuckets") },
        CLOSED,
      ],
      [
        "public but restricted, and a service can come from any account",
        { ...open, GetBucketPolicy: () => ({ Policy: policy(allow("*"), allow(CLOUDFRONT)) }), ...block("bucket", "RestrictPublicBuckets") },
        UNKNOWN,
      ],
      [
        "public but restricted, and everybody can call through a service",
        { ...open, GetBucketPolicy: () => ({ Policy: policy(allow("*"), allow("*", { StringEquals: { "aws:PrincipalServiceName": "cloudfront.amazonaws.com" } })) }), ...block("bucket", "RestrictPublicBuckets") },
        UNKNOWN,
      ],
      ["shared and restricted, and the policy status is empty", { ...notPublic(allow({ AWS: OTHER })), GetBucketPolicyStatus: () => ({ PolicyStatus: {} }), ...block("bucket", "RestrictPublicBuckets") }, UNKNOWN],
      [
        "public but restricted, and a service comes from another account",
        { ...open, GetBucketPolicy: () => ({ Policy: policy(allow("*"), allow(CLOUDFRONT, { StringEquals: { "aws:SourceAccount": OTHER } })) }), ...block("bucket", "RestrictPublicBuckets") },
        ACCOUNTS,
        [OTHER],
      ],
      ["whose policy can't be read", { GetBucketPolicy: fail("AccessDenied") }, UNKNOWN],
      ["whose policy is missing in the answer", { ...notPublic(), GetBucketPolicy: () => ({}) }, UNKNOWN],
      ["shared with an organization", notPublic(allow("*", { StringEquals: { "aws:PrincipalOrgID": "o-example" } })), ACCOUNTS, ["o-example"]],
      ["for its own account only", notPublic(allow({ AWS: ME })), CLOSED],
      ["whose policy status can't be read", { GetBucketPolicyStatus: fail("AccessDenied") }, UNKNOWN],
      ["whose policy status can't be read, but restricted", { GetBucketPolicyStatus: fail("AccessDenied"), ...block("bucket", "RestrictPublicBuckets") }, CLOSED],
      ["public, and the block can't be read", { ...open, GetPublicAccessBlock: fail("AccessDenied") }, UNKNOWN],
      ["whose ACL can't be read", { ...acls, GetBucketAcl: fail("AccessDenied") }, UNKNOWN],
      ["not found", { GetBucketLocation: fail("NoSuchBucket") }, UNKNOWN],
    ],
  },
  {
    kind: "ebs-snapshot",
    id: "snap-0example",
    open: { ...volumes({ Group: "all" }), ...snapshotBlock("unblocked") },
    rows: [
      ["public", {}, EVERYONE],
      ["public, and only new sharing is blocked", snapshotBlock("block-new-sharing"), EVERYONE],
      ["public, and all sharing is blocked", snapshotBlock("block-all-sharing"), CLOSED],
      ["public and shared, and all sharing is blocked", { ...volumes({ Group: "all" }, { UserId: OTHER }), ...snapshotBlock("block-all-sharing") }, ACCOUNTS, [OTHER]],
      ["shared with another account", volumes({ UserId: OTHER }, { UserId: ME }), ACCOUNTS, [OTHER]],
      ["not shared", volumes(), CLOSED],
      ["for its own account only", volumes({ UserId: ME }), CLOSED],
      ["public, and the block can't be read", { GetSnapshotBlockPublicAccessState: fail("UnauthorizedOperation") }, UNKNOWN],
      ["public, and the block has no state", snapshotBlock(), UNKNOWN],
      ["without a permission in the answer", { DescribeSnapshotAttribute: () => ({}) }, UNKNOWN],
      ["with an entry that names nobody", volumes({}), UNKNOWN],
      ["not found", { DescribeSnapshotAttribute: fail("InvalidSnapshot.NotFound") }, UNKNOWN],
      ["refused", { DescribeSnapshotAttribute: fail("UnauthorizedOperation") }, UNKNOWN],
    ],
  },
  {
    kind: "ami",
    id: "ami-0example",
    open: launch({ Group: "all" }),
    rows: [
      ["public", {}, EVERYONE],
      ["public and shared", launch({ Group: "all" }, { UserId: OTHER }), EVERYONE, [OTHER]],
      ["shared with an account, an organization and a unit", launch({ UserId: OTHER }, { UserId: ME }, { OrganizationArn: ORG }, { OrganizationalUnitArn: OU }), ACCOUNTS, [OTHER, ORG, OU]],
      ["not shared", launch(), CLOSED],
      ["with an entry that names nobody", launch({}), UNKNOWN],
      ["not found", { DescribeImageAttribute: fail("InvalidAMIID.NotFound") }, UNKNOWN],
      ["refused", { DescribeImageAttribute: fail("UnauthorizedOperation") }, UNKNOWN],
    ],
  },
  {
    kind: "rds-snapshot",
    id: "example-snapshot",
    open: { ...instanceSnapshot("all"), DescribeDBClusterSnapshotAttributes: fail("DBClusterSnapshotNotFoundFault") },
    rows: [
      ["public", {}, EVERYONE],
      ["public and shared", instanceSnapshot("all", OTHER), EVERYONE, [OTHER]],
      ["shared with another account", instanceSnapshot(OTHER, ME), ACCOUNTS, [OTHER]],
      ["not shared", instanceSnapshot(), CLOSED],
      ["without an entry for restore", { DescribeDBSnapshotAttributes: () => ({ DBSnapshotAttributesResult: { DBSnapshotAttributes: [] } }) }, CLOSED],
      ["with an entry for restore that names nobody", { DescribeDBSnapshotAttributes: () => ({ DBSnapshotAttributesResult: { DBSnapshotAttributes: [{ AttributeName: "restore" }] } }) }, UNKNOWN],
      ["with an entry without a name", { DescribeDBSnapshotAttributes: () => ({ DBSnapshotAttributesResult: { DBSnapshotAttributes: [{ AttributeValues: ["all"] }] } }) }, EVERYONE],
      ["that can't be read, and one of a cluster is private", { DescribeDBSnapshotAttributes: fail("AccessDenied"), ...clusterSnapshot() }, UNKNOWN],
      ["of a cluster", { DescribeDBSnapshotAttributes: fail("DBSnapshotNotFoundFault"), ...clusterSnapshot(OTHER) }, ACCOUNTS, [OTHER]],
      ["private, and one of a cluster with the same name is public", { ...instanceSnapshot(), ...clusterSnapshot("all") }, EVERYONE],
      ["private, and the one of a cluster can't be read", { ...instanceSnapshot(), DescribeDBClusterSnapshotAttributes: fail("AccessDenied") }, UNKNOWN],
      ["without a result", { DescribeDBSnapshotAttributes: () => ({}) }, UNKNOWN],
      ["not found", { DescribeDBSnapshotAttributes: fail("DBSnapshotNotFoundFault") }, UNKNOWN],
      ["refused", { DescribeDBSnapshotAttributes: fail("AccessDenied") }, UNKNOWN],
    ],
  },
  {
    kind: "ssm-document",
    id: "example-document",
    open: { ...document(), ...fromRam(), GetServiceSetting: () => ({ ServiceSetting: { SettingValue: "Disable" } }) },
    rows: [
      ["shared in neither way", {}, CLOSED],
      ["public, although new public shares are blocked", document("All"), EVERYONE],
      ["public, and the block can't be read", { ...document("all"), GetServiceSetting: fail("AccessDeniedException") }, EVERYONE],
      ["shared with another account", document(OTHER, ME), ACCOUNTS, [OTHER]],
      [
        "shared with an account on the second page",
        { DescribeDocumentPermission: (i) => (i.NextToken === "2" ? { AccountIds: [OTHER] } : { AccountIds: [], NextToken: "2" }) },
        ACCOUNTS,
        [OTHER],
      ],
      [
        "shared, and the second page can't be read",
        { DescribeDocumentPermission: (i) => (i.NextToken ? fail("AccessDeniedException")(i) : { AccountIds: [OTHER], NextToken: "2" }) },
        UNKNOWN,
      ],
      ["shared with an account over AWS RAM", fromRam(allow({ AWS: OTHER }, undefined, "ssm:GetDocument")), ACCOUNTS, [OTHER]],
      ["shared with an organization over AWS RAM", fromRam(inOrg("aws:PrincipalOrgID", "o-example")), ACCOUNTS, ["o-example"]],
      ["shared with a unit over AWS RAM", fromRam(inOrg("aws:PrincipalOrgPaths", "o-example/r-example/ou-example/*")), ACCOUNTS, ["o-example/r-example/ou-example/*"]],
      ["public over AWS RAM", fromRam(allow("*", undefined, "ssm:GetDocument")), EVERYONE],
      [
        "shared over AWS RAM, with a second statement that we don't judge",
        { GetResourcePolicies: () => ({ Policies: [{ Policy: policy(inOrg("aws:PrincipalOrgID", "o-example"), inOrg("aws:SourceVpce", "vpce-0example")) }] }) },
        UNKNOWN,
        ["o-example"],
      ],
      ["shared over AWS RAM, with a second policy that we don't judge", fromRam(allow({ AWS: OTHER }), inOrg("aws:SourceVpce", "vpce-0example")), UNKNOWN, [OTHER]],
      ["moved to AWS RAM", { DescribeDocumentPermission: fail("InvalidDocumentOperation"), ...fromRam(allow({ AWS: OTHER })) }, ACCOUNTS, [OTHER]],
      ["shared over AWS RAM, and the permission can't be read", { DescribeDocumentPermission: fail("AccessDeniedException"), ...fromRam(allow({ AWS: OTHER })) }, UNKNOWN],
      ["with a policy for its own account only", fromRam(allow({ AWS: ME })), CLOSED],
      ["whose permission can't be read, and without a policy", { DescribeDocumentPermission: fail("AccessDeniedException") }, UNKNOWN],
      ["whose policy can't be read", { GetResourcePolicies: fail("AccessDeniedException") }, UNKNOWN],
      ["whose policy is no JSON", { GetResourcePolicies: () => ({ Policies: [{ Policy: "example" }] }) }, UNKNOWN],
      ["whose policy has a condition that we don't judge", fromRam(inOrg("aws:SourceVpce", "vpce-0example")), UNKNOWN],
      ["without a list in the answer", { DescribeDocumentPermission: () => ({}) }, UNKNOWN],
      ["not found", { DescribeDocumentPermission: fail("InvalidDocument"), GetResourcePolicies: fail("ResourceNotFoundException") }, UNKNOWN],
    ],
  },
  {
    kind: "resource-policy",
    id: KEY,
    open: { ...analyzers({}), ...analysis(), ...findings(finding({ isPublic: true, principal: { AWS: "*" } })) },
    rows: [
      ["public", {}, EVERYONE],
      ["shared with another account", findings(finding()), ACCOUNTS, [OTHER]],
      ["shared with a role of another account", findings(finding({ principal: { AWS: `arn:aws:iam::${OTHER}:role/example` } })), ACCOUNTS, [OTHER]],
      ["shared, and somebody archived the finding", findings(finding({ status: "ARCHIVED" })), ACCOUNTS, [OTHER]],
      ["shared with an organization", findings(everybodyIf({ "aws:PrincipalOrgID": "o-example" })), ACCOUNTS, ["o-example"]],
      ["for everybody from a topic of another account", findings(everybodyIf({ "aws:SourceArn": `arn:aws:sns:eu-west-1:${OTHER}:example` })), ACCOUNTS, [OTHER]],
      ["for everybody, limited to roles of any account", findings(everybodyIf({ "aws:PrincipalArn": "arn:aws:iam::*:role/example" })), UNKNOWN],
      ["for everybody under another condition", findings(everybodyIf({ "aws:SourceVpce": "vpce-0example" })), UNKNOWN],
      ["shared, on the second page", { ListFindings: (i) => (i.nextToken === "2" ? { findings: [finding()] } : { findings: [], nextToken: "2" }) }, ACCOUNTS, [OTHER]],
      ["with a finding that doesn't say whether it is public", findings(finding({ isPublic: undefined })), UNKNOWN],
      ["that the analyzer could not read", findings({ status: "ACTIVE", error: "ACCESS_DENIED" }), UNKNOWN],
      ["analyzed and closed", analysis(), CLOSED],
      ["analyzed and closed, after a finding was resolved", { ...analysis({ status: "RESOLVED" }), ...findings(finding({ status: "RESOLVED" })) }, CLOSED],
      ["closed for its account and its organization", { ...analyzers({}, { type: "ORGANIZATION" }), ...analysis() }, CLOSED],
      [
        "closed for one analyzer, and not analyzed by the other",
        {
          ...analyzers({}, { arn: "arn:other", type: "ORGANIZATION" }),
          ...analysis(),
          GetAnalyzedResource: (i) => (i.analyzerArn === "arn:other" ? fail("ResourceNotFoundException")(i) : analysis().GetAnalyzedResource(i)),
        },
        UNKNOWN,
      ],
      [
        "shared for one analyzer, and not analyzed by the other",
        {
          ...analyzers({}, { arn: "arn:other", type: "ORGANIZATION" }),
          ListFindings: (i) => ({ findings: i.analyzerArn === "arn:other" ? [finding()] : [] }),
          GetAnalyzedResource: fail("ResourceNotFoundException"),
        },
        UNKNOWN,
        [OTHER],
      ],
      ["not analyzed", { ...findings(), GetAnalyzedResource: fail("ResourceNotFoundException") }, UNKNOWN],
      ["analyzed at an unknown time", analysis({ analyzedAt: undefined }), UNKNOWN],
      ["whose analysis has an error", analysis({ error: "INTERNAL_ERROR" }), UNKNOWN],
      ["whose analysis says public, without a finding", analysis({ isPublic: true }), UNKNOWN],
      ["whose analysis doesn't say whether it is public", analysis({ isPublic: undefined }), UNKNOWN],
      ["whose analysis names a finding that the list doesn't have", analysis({ status: "ACTIVE" }), UNKNOWN],
      ["whose analysis can't be read", { ...findings(), GetAnalyzedResource: fail("AccessDeniedException") }, UNKNOWN],
      ["without an analyzer", analyzers(), UNKNOWN],
      ["with an analyzer for unused access only", analyzers({ type: "ACCOUNT_UNUSED_ACCESS" }), UNKNOWN],
      ["with a disabled analyzer", analyzers({ status: "DISABLED" }), UNKNOWN],
      ["whose analyzers can't be read", { ListAnalyzers: fail("AccessDeniedException") }, UNKNOWN],
      ["whose findings can't be read", { ListFindings: fail("AccessDeniedException") }, UNKNOWN],
    ],
  },
];
