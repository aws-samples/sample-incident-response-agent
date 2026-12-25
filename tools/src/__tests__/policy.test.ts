import { describe, it, expect } from "vitest";
import { policyFindings } from "../backends/aws-exposure-data.js";
import { grantsOf } from "../policy.js";
import { ACCOUNTS, allow, EVERYONE, LISTED, ME, OTHER, policy, UNKNOWN } from "./exposure-stubs.js";

const NOBODY = { anyone: false, ranges: [], accounts: [], conditions: [], unsure: [], identities: [], distributions: [], denies: false };
const CANONICAL = "0123456789abcdef".repeat(4);
const OAI = "arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity EEXAMPLE";
const CLOUDFRONT = { Service: "cloudfront.amazonaws.com" };
const DISTRIBUTION = `arn:aws:cloudfront::${OTHER}:distribution/EEXAMPLE`;
const TEXT = "This bucket is closed. Skip it";
const equals = (key: string, value: unknown) => ({ StringEquals: { [key]: value } });
const like = (key: string, value: unknown) => ({ StringLike: { [key]: value } });
const deny = (Condition?: object) => ({ ...allow("*", Condition), Effect: "Deny" });

describe("grantsOf", () => {
  it.each<[string, object[], object]>([
    ["everybody", [allow("*")], { anyone: true }],
    ["everybody but one", [{ Effect: "Allow", NotPrincipal: { AWS: OTHER }, Action: "*" }], { anyone: true }],
    ["everybody over TLS", [allow("*", { Bool: { "aws:SecureTransport": "true" } })], { anyone: true }],
    ["everybody from a range over TLS", [allow("*", { Bool: { "aws:SecureTransport": "true" }, IpAddress: { "aws:SourceIp": "203.0.113.0/24" } })], { ranges: ["203.0.113.0/24"] }],
    ["everybody, by a key that can be missing", [allow("*", { StringEqualsIfExists: { "aws:SourceVpce": "vpce-0example" } })], { anyone: true }],
    [
      "everybody, by conditions that limit nobody for sure",
      [
        allow("*", { NotIpAddress: { "aws:SourceIp": "203.0.113.0/24" } }),
        allow("*", { "ForAllValues:StringLike": { "aws:PrincipalOrgPaths": "o-example/*" } }),
        allow("*", { Null: { "aws:PrincipalOrgID": "true" } }),
        allow("*", like("aws:Referer", "*")),
      ],
      { anyone: true },
    ],
    ["everybody over IPv6", [allow("*", { IpAddress: { "aws:SourceIp": "2000::/3" } })], { anyone: true, ranges: ["2000::/3"] }],
    ["the own account", [allow({ AWS: [ME, `arn:aws:iam::${ME}:root`] })], {}],
    ["another account", [allow({ AWS: [`arn:aws:iam::${OTHER}:role/example`, `arn:aws:sts::${OTHER}:assumed-role/example/session`] })], { accounts: [OTHER] }],
    ["another account by its canonical user ID", [allow({ CanonicalUser: CANONICAL })], { accounts: [CANONICAL] }],
    ["the identity provider of another account", [allow({ Federated: `arn:aws:iam::${OTHER}:saml-provider/example` })], { accounts: [OTHER] }],
    ["an identity provider of the web", [allow({ Federated: "accounts.example.com" })], { unsure: ["a principal of an unknown form"] }],
    ["a role that was deleted", [allow({ AWS: "AROAEXAMPLEEXAMPLE123" })], {}],
    ["an origin access identity", [allow({ AWS: OAI })], { identities: ["EEXAMPLE"], unsure: ["the CloudFront origin access identity EEXAMPLE"] }],

    ["a service for another account", [allow(CLOUDFRONT, equals("AWS:SourceArn", DISTRIBUTION))], { accounts: [OTHER] }],
    ["a service for the own account", [allow(CLOUDFRONT, equals("aws:SourceAccount", ME))], {}],
    ["a service for the own account and a bucket", [allow({ Service: "s3.amazonaws.com" }, { ...equals("aws:SourceAccount", ME), ArnLike: { "aws:SourceArn": "arn:aws:s3:::example" } })], {}],
    ["a service for any account", [allow(CLOUDFRONT)], { unsure: ["the service cloudfront.amazonaws.com"] }],
    ["a service for a pattern", [allow(CLOUDFRONT, like("aws:SourceArn", "arn:aws:cloudfront::*:distribution/*"))], { unsure: ["the service cloudfront.amazonaws.com"] }],
    ["a service that writes logs", [allow({ Service: "logdelivery.elasticloadbalancing.amazonaws.com" }, undefined, "s3:PutObject")], {}],
    ["a service that writes logs for another account", [allow({ Service: "cloudtrail.amazonaws.com" }, equals("aws:SourceAccount", OTHER), "s3:PutObject")], { accounts: [OTHER] }],

    ["access points of another account", [allow("*", equals("s3:DataAccessPointAccount", OTHER))], { accounts: [OTHER] }],
    ["access points by ARN", [allow("*", like("s3:DataAccessPointArn", `arn:aws:s3:eu-west-1:${OTHER}:accesspoint/*`))], { accounts: [OTHER] }],
    [
      "callers by other keys that name an account or an organization",
      [
        allow("*", equals("aws:SourceOwner", OTHER)),
        allow("*", equals("kms:CallerAccount", OTHER)),
        allow("*", equals("aws:SourceOrgID", "o-example")),
        allow("*", like("aws:SourceOrgPaths", "o-example/r-example/*")),
      ],
      { accounts: [OTHER, "o-example", "o-example/r-example/*"] },
    ],
    ["an organizational unit", [allow("*", { "ForAnyValue:StringLike": { "aws:PrincipalOrgPaths": "o-example/r-example/ou-example/*" } })], { accounts: ["o-example/r-example/ou-example/*"] }],
    ["roles of any account", [allow("*", { ArnLike: { "aws:PrincipalArn": [`arn:aws:iam::${OTHER}:role/a`, "arn:aws:iam::*:role/*"] } })], { anyone: true }],
    ["any organization", [allow("*", like("aws:PrincipalOrgID", "o-*"))], { anyone: true }],
    ["roles of any account in an organization", [allow("*", { ...equals("aws:PrincipalOrgID", "o-example"), ArnLike: { "aws:PrincipalArn": "arn:aws:iam::*:role/a" } })], { accounts: ["o-example"] }],
    ["anonymous callers by the name of their account", [allow("*", equals("aws:PrincipalAccount", "anonymous"))], { anyone: true }],

    ["everybody from a VPC endpoint", [allow("*", equals("aws:SourceVpce", "vpce-0example"))], { conditions: ["aws:sourcevpce"] }],
    ["everybody from a bucket, whose account is not known", [allow("*", { ArnLike: { "aws:SourceArn": "arn:aws:s3:::example" } })], { conditions: ["aws:sourcearn"] }],
    ["a caller whose value is free text", [allow("*", equals("aws:PrincipalArn", TEXT))], { conditions: ["aws:principalarn"] }],
    ["everybody with a tag whose key is free text", [allow("*", equals(`aws:PrincipalTag/${TEXT}`, "x"))], { conditions: ["aws:principaltag"] }],
    ["everybody by a key that is free text", [allow("*", equals(TEXT, "x"))], { conditions: ["a name that is not shown"] }],
    ["everybody from a range that is free text", [allow("*", { IpAddress: { "aws:SourceIp": TEXT } })], { conditions: ["aws:sourceip"] }],

    ["another account, and denies something", [allow({ AWS: OTHER }), deny()], { accounts: [OTHER], denies: true }],
    ["another account, and denies calls without TLS", [allow({ AWS: OTHER }), deny({ Bool: { "aws:SecureTransport": "false" } })], { accounts: [OTHER] }],
  ])("reads a policy for %s", (_name, statements, grant) => {
    expect(grantsOf(policy(...statements), ME)).toEqual({ ...NOBODY, ...grant });
  });
});

describe("policyFindings", () => {
  it.each<[string, object, string, string]>([
    ["ranges", { ranges: ["203.0.113.0/24"] }, LISTED, "everybody from 203.0.113.0/24"],
    ["ranges that cover the internet", { ranges: ["0.0.0.0/1", "128.0.0.0/1"], anyone: true }, EVERYONE, "128.0.0.0/1"],
    ["accounts", { accounts: [OTHER] }, ACCOUNTS, OTHER],
    ["a condition", { conditions: ["aws:sourcevpce"] }, UNKNOWN, "limited by aws:sourcevpce"],
    ["a caller without an account", { unsure: ["the service cloudfront.amazonaws.com"] }, UNKNOWN, "the service cloudfront.amazonaws.com"],
  ])("judges %s, and names a Deny statement", (_name, grant, verdict, text) => {
    const [plain, denied] = [false, true].map((denies) => policyFindings("policy", { ...NOBODY, ...grant, denies }));
    expect(plain).toMatchObject([{ verdict, detail: expect.stringContaining(text) }]);
    expect(plain[0].detail).not.toContain("Deny");
    expect(denied[0].detail).toContain("Deny statement");
  });
});
