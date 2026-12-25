/** Data that a setting or a policy can share with everybody or with another account. */

import { CloudFrontClient, paginateListCloudFrontOriginAccessIdentities } from "@aws-sdk/client-cloudfront";
import {
  DescribeImageAttributeCommand,
  DescribeSnapshotAttributeCommand,
  EC2Client,
  GetSnapshotBlockPublicAccessStateCommand,
} from "@aws-sdk/client-ec2";
import { DescribeDBClusterSnapshotAttributesCommand, DescribeDBSnapshotAttributesCommand, RDSClient } from "@aws-sdk/client-rds";
import {
  GetBucketAclCommand,
  GetBucketLocationCommand,
  GetBucketOwnershipControlsCommand,
  GetBucketPolicyCommand,
  GetBucketPolicyStatusCommand,
  GetPublicAccessBlockCommand,
  S3Client,
} from "@aws-sdk/client-s3";
import { GetPublicAccessBlockCommand as GetAccountPublicAccessBlockCommand, S3ControlClient } from "@aws-sdk/client-s3-control";
import { DescribeDocumentPermissionCommand, GetServiceSettingCommand, paginateGetResourcePolicies, SSMClient } from "@aws-sdk/client-ssm";
import type { ExposureFacts, Fact, Finding } from "../exposure.js";
import { grantsOf, identityName } from "../policy.js";
import { all, byToken, type Clients, closed, firstTen, globalRegion, map, NOT_FOUND, notFollowed, read } from "./aws-read.js";

/** Collects the failed reads. */
export const missingOf = (...facts: Fact<unknown>[]) => facts.flatMap((f) => ("notRead" in f ? [f.notRead] : []));

/** Used when an answer lacks the field with the shares. The read then counts as failed. */
const incomplete = () => Object.assign(new Error("incomplete answer"), { name: "IncompleteAnswer" });

// --- Amazon S3 bucket --------------------------------------------------------

const GROUPS: Record<string, string> = {
  "http://acs.amazonaws.com/groups/global/AllUsers": "everybody",
  "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "everybody with an AWS account",
};

/** The accounts of Amazon CloudFront that deliver standard logs, the second one in China. AWS documents both IDs. */
const LOG_DELIVERY = ["c4c1ede66af53448b93c283ce9448c4ba468c9432aa01d700d3878632f77d2d0", "a52cb28745c0c06e84ec548334e44bfa7fc2a85c54af20cd59e4969344b7af56"];

/**
 * True if the statement names an AWS service as its principal, or in a condition on
 * `aws:PrincipalServiceName` or `aws:PrincipalIsAWSService`.
 */
const letsServicesIn = (s: Record<string, unknown>) =>
  !!(s.Principal as { Service?: unknown } | undefined)?.Service || /"aws:Principal(ServiceName|IsAWSService)/i.test(JSON.stringify(s.Condition ?? {}));

/**
 * Returns the identities that this account owns. The bucket policy doesn't say which account owns
 * an identity.
 */
async function ownIdentities(clients: Clients, ids: string[]): Promise<Fact<string[]>> {
  if (!ids.length) return { value: [] };
  const region = globalRegion("Amazon CloudFront", clients.region);
  if ("notRead" in region) return region;
  const client = clients.get(CloudFrontClient, region.value);
  const listed = await read("cloudfront:ListCloudFrontOriginAccessIdentities", () =>
    all(paginateListCloudFrontOriginAccessIdentities({ client }, {}), (p) => p.CloudFrontOriginAccessIdentityList?.Items),
  );
  return map(listed, (items) => ids.filter((id) => items.some((i) => i.Id === id)));
}

export async function bucketFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const Bucket = id.replace(/^arn:[\w-]*:s3:::/, "");
  const where = await read("s3:GetBucketLocation", async () => {
    const { LocationConstraint: c } = await clients.get(S3Client).send(new GetBucketLocationCommand({ Bucket }));
    return c === "EU" ? "eu-west-1" : (c ?? "us-east-1");
  });
  if ("notRead" in where) return { findings: where };
  const s3 = clients.get(S3Client, where.value);
  const account = await clients.account();
  // A name that now belongs to somebody else is refused.
  const bucket = { Bucket, ExpectedBucketOwner: /^\d{12}$/.test(account) ? account : undefined };
  const none = { error: /^NoSuchPublicAccessBlockConfiguration$/, value: {} };
  const [onBucket, onAccount, isPublic, policy, aclsOff, acl] = await Promise.all([
    read("s3:GetBucketPublicAccessBlock", async () => (await s3.send(new GetPublicAccessBlockCommand(bucket))).PublicAccessBlockConfiguration ?? {}, none),
    read("s3:GetAccountPublicAccessBlock", async () => {
      const control = clients.get(S3ControlClient, where.value);
      return (await control.send(new GetAccountPublicAccessBlockCommand({ AccountId: account }))).PublicAccessBlockConfiguration ?? {};
    }, none),
    read("s3:GetBucketPolicyStatus", async () => {
      const { PolicyStatus } = await s3.send(new GetBucketPolicyStatusCommand(bucket));
      if (PolicyStatus?.IsPublic === undefined) throw incomplete();
      return PolicyStatus.IsPublic;
    }, { error: /^NoSuchBucketPolicy$/, value: false }),
    read("s3:GetBucketPolicy", async () => {
      const text = (await s3.send(new GetBucketPolicyCommand(bucket))).Policy ?? "";
      return { all: grantsOf(text, account), services: grantsOf(text, account, letsServicesIn) };
    }, { error: /^NoSuchBucketPolicy$/, value: undefined }),
    read("s3:GetBucketOwnershipControls", async () => {
      const r = await s3.send(new GetBucketOwnershipControlsCommand(bucket));
      return r.OwnershipControls?.Rules?.some((x) => x.ObjectOwnership === "BucketOwnerEnforced") ?? false;
    }, { error: /^OwnershipControlsNotFoundError$/, value: false }),
    read("s3:GetBucketAcl", async () => {
      const { Grants, Owner } = await s3.send(new GetBucketAclCommand(bucket));
      if (!Grants || !Owner?.ID) throw incomplete();
      return { grants: Grants, owner: Owner.ID };
    }),
  ]);
  /**
   * A setting is on when the bucket or the account turns it on. If one of the two can't be read and
   * the other is off, the result isn't known.
   */
  const either = (key: "RestrictPublicBuckets" | "IgnorePublicAcls"): Fact<boolean> => {
    const both = [onBucket, onAccount].map((f) => map(f, (c) => (c as Record<string, unknown>)[key] === true));
    return both.find((f) => "value" in f && f.value) ?? both.find((f) => "notRead" in f) ?? { value: false };
  };
  const findings: Finding[] = [];
  const missing = [];
  let note: string | undefined;

  const restricted = either("RestrictPublicBuckets");
  const closedByBlock = "value" in restricted && restricted.value;
  // If the policy is public, the block also denies access to the accounts that the policy names,
  // but not to AWS services.
  const cutOff = closedByBlock && "value" in isPublic && isPublic.value;
  const grant = "value" in policy ? policy.value?.[cutOff ? "services" : "all"] : undefined;
  if ("value" in isPublic && !isPublic.value) findings.push(closed("bucket policy", "there is no policy that AWS calls public"));
  else if (closedByBlock) findings.push(closed("bucket policy", "Block Public Access limits a public policy to this account and AWS services"));
  else if ("value" in isPublic && "value" in restricted) {
    findings.push({ step: "bucket policy", verdict: "shared with everyone", detail: `AWS calls this policy public${grant?.denies ? DENIES : ""}` });
  } else missing.push(...missingOf(isPublic, restricted));
  missing.push(...missingOf(policy));
  if (grant) {
    const owner = "value" in acl ? acl.value.owner : undefined;
    const listed = await ownIdentities(clients, grant.identities);
    missing.push(...missingOf(listed));
    const own = "value" in listed ? listed.value : [];
    if (own.length) {
      findings.push(closed("bucket policy", `it lets in the CloudFront origin access identity ${own.join(", ")}, which belongs to this account`));
      note = `Distributions of Amazon CloudFront that use the origin access identity ${own.join(", ")} can serve this bucket to everybody. Next, check those distributions.`;
    }
    if (grant.distributions.length) {
      const text = `The policy lets distributions of Amazon CloudFront read this bucket, and they can serve it to everybody. Next, check them with the kind cloudfront-distribution: ${firstTen(grant.distributions)}.`;
      note = note ? `${note} ${text}` : text;
    }
    const unknown = grant.identities.filter((id) => !own.includes(id)).map(identityName);
    const unsure = grant.unsure.filter((name) => !own.map(identityName).includes(name));
    const others = {
      accounts: grant.accounts.filter((id) => id !== owner),
      unsure: "value" in listed ? unsure.map((name) => (unknown.includes(name) ? `${name}, which is not in the list of this account` : name)) : unsure,
    };
    const shares = policyFindings("bucket policy", { ...grant, ...others });
    findings.push(...shares);
    if (shares.length && closedByBlock) missing.push(...missingOf(isPublic));
  }

  const ignored = either("IgnorePublicAcls");
  if ("value" in aclsOff && aclsOff.value) findings.push(closed("bucket ACL", "ACLs are switched off for this bucket"));
  else if ("notRead" in acl) missing.push(acl.notRead);
  else {
    const { grants, owner } = acl.value;
    // The setting to ignore public ACLs leaves a grant to a single account in place.
    const others = grants.filter((g) => g.Grantee?.ID && ![owner, ...LOG_DELIVERY].includes(g.Grantee.ID));
    const logs = grants.filter((g) => LOG_DELIVERY.includes(g.Grantee?.ID ?? "")).map((g) => g.Permission);
    if (logs.length) findings.push(closed("bucket ACL", `${logs.join(", ")} for awslogsdelivery, the account of Amazon CloudFront that delivers standard logs. It is not counted as sharing`));
    if (others.length) {
      const detail = others.map((g) => `${g.Permission} for the account with the canonical user ID ${g.Grantee?.ID}`).join(", ");
      findings.push({ step: "bucket ACL", verdict: "shared with listed accounts", detail, accounts: others.map((g) => g.Grantee?.ID ?? "") });
    }
    const open = grants.filter((g) => GROUPS[g.Grantee?.URI ?? ""]);
    if ("value" in ignored && ignored.value) findings.push(closed("bucket ACL", "ACLs for everybody have no effect on this bucket"));
    else if (open.length === 0) findings.push(closed("bucket ACL", "no grant for everybody. Unless ACLs are switched off for this bucket, the ACL of a single object can still have one"));
    else if (missingOf(aclsOff, ignored).length) missing.push(...missingOf(aclsOff, ignored));
    else {
      const detail = open.map((g) => `${g.Permission} for ${GROUPS[g.Grantee?.URI ?? ""]}`).join(", ");
      findings.push({ step: "bucket ACL", verdict: "shared with everyone", detail });
    }
  }
  return { note, findings: { value: findings, missing }, eventsRegion: where.value };
}

const DENIES = ". The policy also has a Deny statement, which can narrow this";

/**
 * The findings from the statements of a policy. It adds none for `anyone` without ranges, so the
 * caller has to.
 */
export function policyFindings(step: string, grant: ReturnType<typeof grantsOf>): Finding[] {
  const findings: Finding[] = [];
  const add = (verdict: Finding["verdict"], detail: string, more = {}) => findings.push({ step, verdict, detail: detail + (grant.denies ? DENIES : ""), ...more });
  if (grant.ranges.length) add(grant.anyone ? "shared with everyone" : "reachable from listed ranges", `everybody from ${grant.ranges.join(", ")}`);
  if (grant.accounts.length) add("shared with listed accounts", `names ${grant.accounts.join(", ")}`, { accounts: grant.accounts });
  if (grant.conditions.length) add("unknown", `a statement for everybody is limited by ${grant.conditions.join(", ")}, which this tool does not judge`);
  if (grant.unsure.length) add("unknown", `it lets in ${grant.unsure.join(", ")}, and does not say for which account`);
  return findings;
}

// --- Permissions that name accounts ------------------------------------------

/** Whom a permission names: everybody, and accounts, organizations and organizational units. */
interface Permission {
  everyone: boolean;
  accounts: string[];
}

function permissionOf(names: (string | undefined)[] | undefined, own: string): Permission {
  if (!names || names.some((n) => !n)) throw incomplete();
  const isAll = (n: string | undefined) => n?.toLowerCase() === "all";
  const accounts = names.filter((n): n is string => !isAll(n) && n !== own);
  return { everyone: names.some(isAll), accounts: [...new Set(accounts)] };
}

const namedIn = (step: string, { accounts }: Permission): Finding[] =>
  accounts.length ? [{ step, verdict: "shared with listed accounts", detail: `names ${accounts.join(", ")}`, accounts }] : [];

/** Judges a permission that no other setting can block. */
function judgeNames(step: string, permission: Permission, note = ""): Finding[] {
  const findings = namedIn(step, permission);
  if (permission.everyone) findings.push({ step, verdict: "shared with everyone", detail: `it names everybody${note}` });
  return findings.length ? findings : [closed(step, "it names nobody outside this account")];
}

// --- Amazon EBS snapshot and Amazon Machine Image ----------------------------

/** The Region's block acts on a permission for everybody only, never on a share with a named account. */
export async function snapshotFacts(clients: Clients, SnapshotId: string): Promise<Partial<ExposureFacts>> {
  const [ec2, own] = [clients.get(EC2Client), await clients.account()];
  const permission = await read("ec2:DescribeSnapshotAttribute", async () => {
    const r = await ec2.send(new DescribeSnapshotAttributeCommand({ SnapshotId, Attribute: "createVolumePermission" }));
    return permissionOf(r.CreateVolumePermissions?.map((p) => p.Group ?? p.UserId), own);
  });
  if ("notRead" in permission) return { findings: permission };
  const step = "permission to create volumes";
  if (!permission.value.everyone) return { findings: { value: judgeNames(step, permission.value) } };
  const block = await read("ec2:GetSnapshotBlockPublicAccessState", async () => (await ec2.send(new GetSnapshotBlockPublicAccessStateCommand({}))).State);
  const mode = "value" in block ? block.value : undefined;
  if (mode === "unblocked" || mode === "block-new-sharing") {
    return { findings: { value: judgeNames(step, permission.value, `, and the Region's block is ${mode}, which leaves this open`) } };
  }
  const findings = namedIn(step, permission.value);
  if (mode === "block-all-sharing") {
    findings.push(closed(step, `it names everybody, but the Region's block is ${mode}. Without that block it is public again`));
    return { findings: { value: findings } };
  }
  findings.push({ step, verdict: "unknown", detail: "it names everybody, and the state of the Region's block is not known" });
  const unfamiliar = notFollowed("block public access of the Region", mode ? `its state is ${mode}` : "its state is missing in the answer");
  return { findings: { value: findings, missing: missingOf("value" in block ? unfamiliar : block) } };
}

export async function imageFacts(clients: Clients, ImageId: string): Promise<Partial<ExposureFacts>> {
  const [ec2, own] = [clients.get(EC2Client), await clients.account()];
  const permission = await read("ec2:DescribeImageAttribute", async () => {
    const r = await ec2.send(new DescribeImageAttributeCommand({ ImageId, Attribute: "launchPermission" }));
    return permissionOf(r.LaunchPermissions?.map((p) => p.Group ?? p.UserId ?? p.OrganizationArn ?? p.OrganizationalUnitArn), own);
  });
  return { findings: map(permission, (p) => judgeNames("launch permission", p, ". The Region's block for images stops new public shares only")) };
}

// --- Amazon RDS and Amazon Aurora snapshot -----------------------------------

/** A snapshot of an instance and one of a cluster can have the same name. */
export async function dbSnapshotFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const [rds, own] = [clients.get(RDSClient), await clients.account()];
  type Attributes = { AttributeName?: string; AttributeValues?: string[] }[];
  /** Without an entry for "restore", nobody else may restore the snapshot. */
  const restore = (attributes: Attributes | undefined) =>
    permissionOf(attributes?.filter((a) => (a.AttributeName ?? "restore") === "restore").flatMap((a) => a.AttributeValues ?? [undefined]), own);
  const both = await Promise.all([
    read("rds:DescribeDBSnapshotAttributes", async () => {
      const r = await rds.send(new DescribeDBSnapshotAttributesCommand({ DBSnapshotIdentifier: id }));
      return restore(r.DBSnapshotAttributesResult?.DBSnapshotAttributes);
    }),
    read("rds:DescribeDBClusterSnapshotAttributes", async () => {
      const r = await rds.send(new DescribeDBClusterSnapshotAttributesCommand({ DBClusterSnapshotIdentifier: id }));
      return restore(r.DBClusterSnapshotAttributesResult?.DBClusterSnapshotAttributes);
    }),
  ]);
  const findings = both.flatMap((permission, i) => {
    if ("notRead" in permission) return [];
    return judgeNames(`permission to restore the ${i ? "cluster" : "instance"} snapshot`, permission.value);
  });
  // Without an action, the read says that there is no snapshot of this type.
  const missing = missingOf(...both).filter((n) => n.action);
  if (!findings.length && !missing.length) return { findings: notFollowed(`snapshot ${id}`, NOT_FOUND) };
  return { findings: { value: findings, missing } };
}

// --- AWS Systems Manager document --------------------------------------------

/** Undefined where we don't know the partition: a wrong ARN could get an empty answer. */
function documentArn(id: string, region: string, account: string): string | undefined {
  if (id.startsWith("arn:")) return id;
  const partition = /^cn-/.test(region) ? "aws-cn" : /^us-gov-/.test(region) ? "aws-us-gov" : /^[a-z]{2}-[a-z]+-\d+$/.test(region) ? "aws" : undefined;
  return partition && /^\d{12}$/.test(account) ? `arn:${partition}:ssm:${region}:${account}:document/${id}` : undefined;
}

/** A document is shared by its permission or over AWS RAM, never both. Only the permission can name everybody. */
export async function documentFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const own = await clients.account();
  const [, inArn, owner] = /^arn:[\w-]+:ssm:([^:]*):(\d*):document\//.exec(id) ?? [];
  // Another Region or account can have a document with the same name.
  if (owner && owner !== own) return { findings: notFollowed(id, "the account of the credentials is another one, or it could not be read") };
  const region = inArn || clients.region;
  const eventsRegion = inArn || undefined;
  const ssm = clients.get(SSMClient, region);
  const permission = await read("ssm:DescribeDocumentPermission", async () => {
    const Name = id.replace(/^arn:.*:document\//, "");
    const page = (NextToken?: string) => ssm.send(new DescribeDocumentPermissionCommand({ Name, PermissionType: "Share", NextToken }));
    return permissionOf(await all(byToken(page, (p) => p.NextToken), (p) => p.AccountIds ?? [undefined]), own);
  });
  if ("value" in permission && permission.value.everyone) {
    const block = await read("ssm:GetServiceSetting", async () =>
      (await ssm.send(new GetServiceSettingCommand({ SettingId: "/ssm/documents/console/public-sharing-permission" }))).ServiceSetting?.SettingValue,
    );
    const state = "value" in block ? { Disable: "on", Enable: "off" }[block.value ?? ""] : undefined;
    const detail = `it names everybody. The account's block for public documents is ${state ?? "not known"}, and it stops new shares only`;
    const findings: Finding[] = [{ step: "share permission", verdict: "shared with everyone", detail }];
    return { findings: { value: [...findings, ...namedIn("share permission", permission.value)], missing: missingOf(block) }, eventsRegion };
  }
  if ("value" in permission && permission.value.accounts.length) return { findings: { value: namedIn("share permission", permission.value) }, eventsRegion };

  const ResourceArn = documentArn(id, region, own);
  const step = "policy from AWS RAM";
  const grants = ResourceArn
    ? await read("ssm:GetResourcePolicies", async () =>
        (await all(paginateGetResourcePolicies({ client: ssm }, { ResourceArn }), (p) => p.Policies)).map((p) => grantsOf(p.Policy ?? "", own)),
      )
    : notFollowed(step, "the ARN of the document is not known");
  // Once AWS RAM manages the share, the permission can't be read. Then only the resource policy
  // shows it.
  const moved = "value" in grants && grants.value.length > 0 && "notRead" in permission && /^(Invalid|Validation)/.test(permission.notRead.reason);
  const missing = moved ? [] : missingOf(permission, grants);
  const findings = ("value" in grants ? grants.value : []).flatMap((g) => [
    ...policyFindings(step, g),
    ...(g.anyone ? [{ step, verdict: "shared with everyone" as const, detail: `it names everybody${g.denies ? DENIES : ""}` }] : []),
  ]);
  if (!findings.length && !missing.length) findings.push(closed("share permission and policy from AWS RAM", "neither names another account"));
  return { findings: { value: findings, missing }, eventsRegion };
}
