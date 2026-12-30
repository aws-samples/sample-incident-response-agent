/** Endpoints that a service opens to the internet, outside any VPC of the account. */

import { AppRunnerClient, DescribeServiceCommand } from "@aws-sdk/client-apprunner";
import { CloudFrontClient, GetDistributionCommand, type DefaultCacheBehavior, type DistributionConfig } from "@aws-sdk/client-cloudfront";
import { GetPolicyCommand, LambdaClient, paginateListFunctionUrlConfigs, type FunctionUrlConfig } from "@aws-sdk/client-lambda";
import { DescribeDomainCommand, OpenSearchClient } from "@aws-sdk/client-opensearch";
import {
  BatchGetCollectionCommand,
  GetSecurityPolicyCommand,
  OpenSearchServerlessClient,
  paginateListSecurityPolicies,
} from "@aws-sdk/client-opensearchserverless";
import type { Access, ExposureFacts, Finding, NotRead } from "../exposure.js";
import { grantsOf, type Grant } from "../policy.js";
import { policyFindings } from "./aws-exposure-data.js";
import { all, NOT_FOUND, notFollowed, read, type Clients, firstTen, globalRegion } from "./aws-read.js";

const ANY = "reachable from any address" as const;
const SIGNED = "callers with credentials" as const;

/** The name in the ARN of a web ACL. AWS WAF Classic gives an ID only. */
export const webAclName = (acl: string) => /webacl\/([\w-]+)/.exec(acl)?.[1] ?? acl;

// --- Resource policy of an endpoint ------------------------------------------

type PolicyAccess = Pick<Finding, "verdict" | "accounts"> & { access: Access };
export const ANYONE_ANYWHERE: PolicyAccess = { verdict: ANY, access: { who: "anyone", reason: "No resource policy limits the callers" } };
const DENIED = "a Deny statement that this tool does not judge can narrow that";

interface Statement {
  Effect?: string;
  Principal?: unknown;
  NotPrincipal?: unknown;
  Action?: string | string[];
  NotAction?: string | string[];
  Resource?: string | string[];
  Condition?: Record<string, Record<string, unknown>>;
}
const statementsIn = (policy: string) => [JSON.parse(policy).Statement ?? []].flat() as Statement[];
const distinct = (items: string[]) => [...new Set(items)];

/** Who can call without signing in, if every one of these grants has to allow the call. */
function withoutSignIn(grants: Grant[], denied: boolean): PolicyAccess {
  const accounts = distinct(grants.flatMap((g) => g.accounts));
  const result = (who: Access["who"], reason: string, verdict: Finding["verdict"] = ANY) => ({ verdict, accounts, access: { who, reason } });
  const limited = grants.filter((g) => !g.anyone);
  if (!limited.length) return denied ? result("unknown", `The policy lets everybody in, and ${DENIED}`) : result("anyone", "The policy lets everybody in");
  const conditions = distinct(limited.flatMap((g) => g.conditions));
  if (conditions.length) return result("unknown", `The policy lets callers in by ${conditions.join(", ")}, which this tool does not judge`);
  if (limited.every((g) => g.ranges.length)) {
    const others = accounts.length ? `, and ${accounts.join(", ")} from any address` : "";
    const ranges = distinct(limited.flatMap((g) => g.ranges)).join(", ");
    return result("anyone", `The policy lets everybody in from ${ranges}${others}`, others ? ANY : "reachable from listed ranges");
  }
  const unsure = distinct(limited.flatMap((g) => g.unsure));
  if (unsure.length) return result("unknown", `The policy lets in ${unsure.join(", ")}, and does not say for which account`);
  return result(SIGNED, `The policy lets nobody in without a sign-in${accounts.length ? `, and names ${accounts.join(", ")}` : ""}`);
}

/** The same for the policy of an endpoint where every caller needs a permission. */
export function policyAccess(text: string, account: string): PolicyAccess {
  try {
    // API Gateway returns the policy with escaped quotes.
    const policy = /^\s*\{\s*\\/.test(text) ? (JSON.parse(`"${text}"`) as string) : text;
    return withoutSignIn([grantsOf(policy, account)], statementsIn(policy).some(deniesStrangers));
  } catch {
    return { verdict: ANY, access: { who: "unknown", reason: "The policy could not be read as JSON" } };
  }
}

/** A statement that only refuses plain HTTP keeps nobody out. */
function deniesStrangers(s: Statement): boolean {
  const strangers = !!s.NotPrincipal || JSON.stringify(s.Principal ?? "").includes('"*"');
  const plainHttp = /^\{"Bool(IfExists)?":\{"aws:SecureTransport":\[?"?false"?\]?\}\}$/i.test(JSON.stringify(s.Condition ?? {}));
  return s.Effect === "Deny" && strangers && !plainHttp;
}

// --- AWS Lambda function -----------------------------------------------------

const CALL_URL = "lambda:InvokeFunctionUrl";
const INVOKE = "lambda:InvokeFunction";
const AUTH_TYPE = "lambda:functionurlauthtype";
const VIA_URL = "lambda:invokedviafunctionurl";

/** Compares as IAM does: in any case, with * for any text and ? for one character. */
function like(pattern: string, text: string): boolean {
  const letters = [...text.toLowerCase()];
  // True at n when the pattern so far fits the first n letters. A regular expression could take very long.
  let fits = [true, ...letters.map(() => false)];
  for (const c of pattern.toLowerCase()) {
    const first = fits.indexOf(true);
    fits = fits.map((_, n) => (c === "*" ? first >= 0 && first <= n : n > 0 && fits[n - 1] && (c === "?" || c === letters[n - 1])));
  }
  return fits[letters.length];
}

const isFor = ({ Action, NotAction }: Statement, action: string) =>
  NotAction ? ![NotAction].flat().some((a) => like(a, action)) : [Action ?? []].flat().some((a) => like(a, action));

/**
 * The statements that apply to one way of calling the function. Lambda conditions that this way
 * always meets are left out.
 */
function inContext(statements: Statement[], context: Map<string, string>): Statement[] {
  return statements.flatMap((s) => {
    const Condition: Statement["Condition"] = {};
    for (const [operator, keys] of Object.entries(s.Condition ?? {})) {
      for (const [key, value] of Object.entries(keys)) {
        const actual = context.get(key.toLowerCase());
        if (actual === undefined || !/^(StringEquals|StringLike|Bool)$/i.test(operator)) Condition[operator] = { ...Condition[operator], [key]: value };
        else if (![value].flat().some((v) => like(String(v), actual))) return [];
      }
    }
    return [{ ...s, Condition }];
  });
}

const grantOf = (Statement: Statement[], account: string) => grantsOf(JSON.stringify({ Statement }), account);
const letsOthersIn = (g: Grant) => g.anyone || g.ranges.length + g.accounts.length + g.conditions.length + g.unsure.length > 0;

/** A caller of a URL needs two permissions: for the URL, and for the function through it. */
function urlAccess({ AuthType, CreationTime = "" }: Partial<FunctionUrlConfig>, statements: Statement[], account: string): PolicyAccess {
  if (!AuthType) return { verdict: ANY, access: { who: "unknown", reason: "the AuthType is missing in the answer" } };
  const known = inContext(statements, new Map([[AUTH_TYPE, AuthType], [VIA_URL, "true"]]));
  const grants = [CALL_URL, INVOKE].map((action) => grantOf(known.filter((s) => isFor(s, action)), account));
  const [url, invoke] = grants;
  if (AuthType !== "NONE") {
    const limits = [...url.ranges, ...url.conditions].join(", ");
    const everyone = url.anyone ? ", and the policy lets every AWS account call it" : limits && `, and the policy lets every AWS account call it, limited by ${limits}`;
    const others = url.accounts.length ? `, and the policy names ${url.accounts.join(", ")}` : "";
    const half = (everyone || others) && !letsOthersIn(invoke) ? ". It gives them one of two permissions, and only URLs from before October 2025 may work without the other" : "";
    return { verdict: ANY, accounts: url.accounts, access: { who: SIGNED, reason: `AuthType ${AuthType}${everyone}${others}${half}` } };
  }
  const result = (who: Access["who"], reason: string) => ({ verdict: ANY, access: { who, reason: `AuthType NONE, but ${reason}` } });
  // New URLs need both permissions since October 2025.
  if (!letsOthersIn(url) || (!letsOthersIn(invoke) && CreationTime >= "2025-11")) return result("nobody", "no policy lets everybody call the URL, so callers get 403");
  if (!letsOthersIn(invoke)) return result("unknown", `one of two permissions is missing, which only URLs from before October 2025 may work without. This one is from ${CreationTime || "an unknown time"}`);
  const denied = known.some((s) => deniesStrangers(s) && (isFor(s, CALL_URL) || isFor(s, INVOKE)));
  const { access, ...rest } = withoutSignIn(grants, denied);
  return { ...rest, access: { ...access, reason: `AuthType NONE. ${access.reason}` } };
}

/** What a policy lets others do through the API of Lambda, which takes signed requests only. */
function sharesOf(step: string, statements: Statement[], account: string): Finding[] {
  const plain = (action: string) => (/^[\w:*?]{1,60}$/.test(action) ? action : "an action whose name is not shown");
  const actionsOf = ({ Action, NotAction }: Statement) =>
    NotAction ? [`everything but ${[NotAction].flat().map(plain).join(", ")}`] : [Action ?? []].flat().filter((a) => a.toLowerCase() !== CALL_URL.toLowerCase()).map(plain);
  const direct = inContext(statements, new Map([[AUTH_TYPE, ""], [VIA_URL, "false"]])).filter((s) => actionsOf(s).length);
  const actions = (pick: (g: Grant) => boolean) => firstTen(distinct(direct.filter((s) => pick(grantOf([s], account))).flatMap(actionsOf)));
  const grant = grantOf(direct, account);
  const access: Access = direct.some(deniesStrangers)
    ? { who: "unknown", reason: `the policy lets others use the function, and ${DENIED}` }
    : { who: SIGNED, reason: `the policy lets ${grant.anyone ? "every AWS account" : "others"} use the function through the API` };
  const findings = policyFindings(step, grant).map((f) => ({ ...f, access, detail: `${f.detail}. It allows ${actions((g) => !g.anyone && policyFindings(step, g).length > 0)}` }));
  if (!grant.anyone) return findings;
  const detail = `every AWS account can use the function. The policy allows ${actions((g) => g.anyone || g.ranges.length > 0)}`;
  return [{ step, verdict: "shared with everyone", detail, access }, ...findings];
}

export async function functionFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const lambda = clients.get(LambdaClient);
  const urls = await read("lambda:ListFunctionUrlConfigs", () =>
    all(paginateListFunctionUrlConfigs({ client: lambda }, { FunctionName: id }), (p) => p.FunctionUrlConfigs),
  );
  if ("notRead" in urls) return { findings: urls };
  const account = await clients.account();
  const missing: NotRead[] = [];
  const shares: Finding[] = [];
  /** The policy of the function, or of one of its aliases. Undefined when it could not be read. */
  const policyOf = async (Qualifier?: string) => {
    const policy = await read("lambda:GetPolicy", async () => statementsIn((await lambda.send(new GetPolicyCommand({ FunctionName: id, Qualifier }))).Policy ?? "{}"), {
      error: /^ResourceNotFoundException$/,
      value: [],
    });
    if ("value" in policy) shares.push(...sharesOf(Qualifier ? `policy of the alias ${Qualifier}` : "policy", policy.value, account));
    else missing.push(policy.notRead);
    return "value" in policy ? policy.value : undefined;
  };
  const own = await policyOf();
  const findings: Finding[] = [];
  for (const url of urls.value) {
    const alias = /:function:[^:]+:(.+)$/.exec(url.FunctionArn ?? "")?.[1];
    const onAlias = alias ? await policyOf(alias) : [];
    // The policy of the function counts for an alias when its resource covers the alias.
    const covers = ({ Resource }: Statement) => !alias || !Resource || [Resource].flat().some((r) => /[*?]/.test(r) || r.endsWith(`:${alias}`));
    let judged = urlAccess(url, [...(onAlias ?? []), ...(own ?? []).filter(covers)], account);
    if (!(own && onAlias) && url.AuthType === "NONE" && judged.access.who !== "anyone") {
      judged = { verdict: ANY, access: { who: "unknown", reason: "AuthType NONE, and a policy could not be read" } };
    }
    findings.push({ step: `function URL${alias ? ` of the alias ${alias}` : ""}`, detail: `AuthType ${url.AuthType}`, ...judged });
  }
  if (!findings.length) findings.push({ step: "function URL", verdict: "not exposed", detail: "the function has none" });
  return { findings: { value: [...findings, ...shares], missing } };
}

// --- Amazon OpenSearch Service -----------------------------------------------

interface Judged {
  value: Finding[];
  missing: NotRead[];
}

/** A domain and a Serverless collection can have the same name. */
export async function openSearchFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const [, inArn, owner, type, name = id] = /^(?:arn:[\w-]+:(?:es|aoss):([^:]*):(\d*):)?(domain|collection)\/([\w-]+)$/.exec(id) ?? [];
  // Another Region or account can have a domain with the same name.
  if (owner && owner !== (await clients.account())) return { findings: notFollowed(id, "the ARN does not have the account of the credentials") };
  const region = inArn || clients.region;
  const found = await Promise.all([
    // A longer name is an invalid request, and only a collection can have it.
    type === "collection" || name.length > 28 ? null : domainFindings(clients, region, name),
    type === "domain" ? null : collectionFindings(clients, region, type ? { ids: [name] } : { names: [id] }),
  ]);
  const judged = found.filter((f) => f !== null);
  if (!judged.length) return { findings: notFollowed(`domain or collection ${id}`, NOT_FOUND) };
  return { eventsRegion: inArn, findings: { value: judged.flatMap((j) => j.value), missing: judged.flatMap((j) => j.missing) } };
}

async function domainFindings(clients: Clients, region: string, DomainName: string): Promise<Judged | null> {
  const found = await read("es:DescribeDomain", async () => (await clients.get(OpenSearchClient, region).send(new DescribeDomainCommand({ DomainName }))).DomainStatus);
  if ("notRead" in found) return found.notRead.action ? { value: [], missing: [found.notRead] } : null;
  const domain = found.value;
  if (!domain) return { value: [], missing: [notFollowed(`domain ${DomainName}`, "the answer is empty").notRead] };
  const step = "domain";
  if (domain.VPCOptions?.VPCId) {
    const detail = `the domain is in ${domain.VPCOptions.VPCId}. Its endpoint has no public access, and clients need a way into the VPC`;
    return { value: [{ step, verdict: "not exposed", detail }], missing: [] };
  }
  const policy = domain.AccessPolicies
    ? policyAccess(domain.AccessPolicies, await clients.account())
    : { verdict: ANY, access: { who: SIGNED, reason: "Without an access policy, requests need a signature" } };
  const { Enabled: fineGrained, AnonymousAuthEnabled: anonymous } = domain.AdvancedSecurityOptions ?? {};
  let { access } = policy;
  if (fineGrained && !anonymous) access = { who: SIGNED, reason: "fine-grained access control is on and takes no anonymous caller" };
  else if (fineGrained) access = { ...access, reason: `fine-grained access control is on, but still takes anonymous callers. ${access.reason}` };
  const detail = `the endpoint is public${domain.Deleted ? ", and the domain is being deleted" : ""}. ${policy.access.reason}`;
  return { value: [{ ...policy, step, detail, access }], missing: [] };
}

interface NetworkPolicy {
  Rules?: { ResourceType?: string; Resource?: string[] }[];
  AllowFromPublic?: boolean;
  SourceVPCEs?: string[];
  SourceServices?: string[];
}

type Rules = (NetworkPolicy & { policy: string })[];
/** The rules of all network policies. AWS does not say whether the filter by resource finds patterns. */
async function networkRules(client: OpenSearchServerlessClient): Promise<{ rules: Rules; missing: NotRead[] }> {
  const policies = await read("aoss:ListSecurityPolicies", () => all(paginateListSecurityPolicies({ client, pageSize: 100 }, { type: "network" }), (p) => p.securityPolicySummaries));
  if ("notRead" in policies) return { rules: [], missing: [policies.notRead] };
  const missing: NotRead[] = [];
  const rules: Rules = [];
  const readPolicy = async ({ name = "" }) => {
    const policy = await read("aoss:GetSecurityPolicy", async () =>
      (await client.send(new GetSecurityPolicyCommand({ type: "network", name }))).securityPolicyDetail?.policy,
    );
    if ("notRead" in policy) missing.push(policy.notRead);
    else if (!policy.value) missing.push(notFollowed(`network policy ${name}`, "it is missing in the answer").notRead);
    else rules.push(...([policy.value].flat() as NetworkPolicy[]).map((r) => ({ ...r, policy: name })));
  };
  // Ten at a time stay below the time limit and the request rate of the service.
  for (let i = 0; i < policies.value.length; i += 10) await Promise.all(policies.value.slice(i, i + 10).map(readPolicy));
  return { rules, missing };
}

/** If one rule makes the collection public, it is public, even if other rules are private. */
async function collectionFindings(clients: Clients, region: string, input: { ids: string[] } | { names: string[] }): Promise<Judged | null> {
  const client = clients.get(OpenSearchServerlessClient, region);
  const found = await read("aoss:BatchGetCollection", () => client.send(new BatchGetCollectionCommand(input)));
  if ("notRead" in found) return found.notRead.action ? { value: [], missing: [found.notRead] } : null;
  const collection = found.value.collectionDetails?.[0];
  if (!collection?.name) {
    const code = found.value.collectionErrorDetails?.[0]?.errorCode;
    return !code || /not_?found/i.test(code) ? null : { value: [], missing: [notFollowed("aoss:BatchGetCollection", code).notRead] };
  }
  const { rules, missing: unread } = await networkRules(client);
  const matches = (pattern: string) => {
    const [prefix, ...rest] = pattern.split("*");
    return rest.length ? `collection/${collection.name}`.startsWith(prefix) : pattern === `collection/${collection.name}`;
  };
  const value: Finding[] = [];
  const missing = [...unread];
  const allRead = !missing.length;
  const isNamed = (r: NetworkPolicy, ...types: string[]) => r.Rules?.some((x) => types.includes(x.ResourceType ?? "") && x.Resource?.some(matches));
  for (const [type, step] of [["collection", "collection endpoint"], ["dashboard", "OpenSearch Dashboards of the collection"]]) {
    const own = rules.filter((r) => isNamed(r, type));
    const open = own.find((r) => r.AllowFromPublic);
    if (open) {
      const access = { who: SIGNED, reason: "OpenSearch Serverless answers only callers that a data access policy names" };
      value.push({ step, verdict: ANY, detail: `the network policy ${open.policy} lets public networks in`, access });
    } else if (own.length && own.every((r) => r.AllowFromPublic === false)) {
      const sources = [...new Set(own.flatMap((r) => [...(r.SourceVPCEs ?? []), ...(r.SourceServices ?? [])]))];
      value.push({ step, verdict: "not exposed", detail: `network policies let in only ${firstTen(sources) || "private sources"}` });
    } else if (allRead && !own.length && rules.some((r) => isNamed(r, "collection", "dashboard"))) {
      value.push({ step, verdict: "not exposed", detail: "network policies name the collection, and none of them lets anybody in here" });
    } else if (allRead) missing.push(notFollowed(`network policy for the ${step}`, "no rule that says public or private was found").notRead);
  }
  return { value, missing };
}

// --- Amazon CloudFront distribution ------------------------------------------

const isSigned = (b: Partial<DefaultCacheBehavior>) => !!b.TrustedKeyGroups?.Enabled || !!b.TrustedSigners?.Enabled;
/** The origin or a function can ask for a sign-in. Files in a bucket go to everybody. */
const isJudgedBehind = (b: Partial<DefaultCacheBehavior>, { Origins, OriginGroups }: DistributionConfig) => {
  const group = OriginGroups?.Items?.find((g) => g.Id === b.TargetOriginId)?.Members?.Items?.map((m) => m.OriginId);
  const origins = Origins?.Items?.filter((o) => (group ?? [b.TargetOriginId]).includes(o.Id)) ?? [];
  const isApplication = origins.map((o) => !!o.VpcOriginConfig || (!!o.CustomOriginConfig && !/\.s3-website[.-]/.test(o.DomainName ?? "")));
  const hasFunction = !!b.FunctionAssociations?.Quantity || !!b.LambdaFunctionAssociations?.Quantity;
  return hasFunction || (isApplication.length > 0 && !isApplication.includes(false));
};

export async function distributionFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const region = globalRegion("Amazon CloudFront", clients.region);
  if ("notRead" in region) return { findings: region };
  const eventsRegion = region.value;
  const unknown = (call: string, reason: string) => ({ eventsRegion, findings: notFollowed(call, reason) });
  const Id = id.replace(/^arn:[\w-]+:cloudfront::\d*:distribution\//, "");
  if (!/^\w+$/.test(Id)) return unknown(`distribution ${id}`, "this check needs the distribution ID or the ARN. The list of this tool has IDs without domain names. The answer for an enabled distribution names its domain");
  const client = clients.get(CloudFrontClient, eventsRegion);
  const found = await read("cloudfront:GetDistribution", async () => (await client.send(new GetDistributionCommand({ Id }))).Distribution, {
    error: /^NoSuchDistribution$/,
    value: undefined,
  });
  if ("notRead" in found) return { eventsRegion, findings: found };
  if (!found.value) return unknown(`distribution ${id}`, "not found in this account. It may be deleted, or belong to another account.");
  const { DistributionConfig: config, Status, DomainName } = found.value;
  if (config?.Enabled === undefined) return unknown(`distribution ${id}`, "the setting that turns it on is missing in the answer");
  const step = "distribution";
  if (!config.Enabled) {
    if (Status !== "Deployed") return unknown(`distribution ${id}`, "it is disabled, but the change has not reached every edge location yet");
    return { eventsRegion, findings: { value: [{ step, verdict: "not exposed", detail: "the distribution is disabled" }] } };
  }
  if (config.ConnectionMode === "tenant-only") {
    return unknown("distribution tenants", "each one has its own domain names, on and off setting, web ACL, and geo restriction, and this tool does not read them");
  }
  const origins = config.Origins?.Items ?? [];
  const behaviors = [...(config.CacheBehaviors?.Items ?? []), { ...config.DefaultCacheBehavior, PathPattern: "the default behavior" }];
  const open = behaviors.filter((b) => !isSigned(b));
  const files = open.filter((b) => !isJudgedBehind(b, config));
  const names = (some: typeof behaviors) => firstTen(some.map((b) => b.PathPattern ?? ""));
  let access: Access = { who: "the application decides", reason: `no signed URL or cookie is needed for ${names(open)}. The origin or a function can ask for a sign-in` };
  if (files.length) access = { who: "anyone", reason: `no signed URL or cookie is needed for ${names(files)}` };
  if (!open.length) access = { who: SIGNED, reason: "every cache behavior needs a signed URL or cookie" };
  else if (config.ViewerMtlsConfig?.Mode === "required") access = { who: SIGNED, reason: "every viewer needs a client certificate" };
  if (Status !== "Deployed" && access.who !== "anyone") access = { who: "unknown", reason: "the last change has not reached every edge location, and an older setting can be more open" };

  const details = [`${DomainName} is enabled`];
  if (config.WebACLId) details.push(`it has the web ACL ${webAclName(config.WebACLId)}, which is not judged`);
  const { RestrictionType: geo = "none", Items: countries = [] } = config.Restrictions?.GeoRestriction ?? {};
  if (geo !== "none") details.push(`a geo restriction ${geo === "whitelist" ? "allows only" : "blocks"} ${firstTen(countries)}`);
  const plain = origins.filter((o) => o.S3OriginConfig && !o.S3OriginConfig.OriginAccessIdentity && !o.OriginAccessControlId);
  if (plain.length) details.push(`S3 origins without origin access control or an origin access identity: ${firstTen(plain.map((o) => o.DomainName ?? ""))}`);
  if (config.Staging) details.push("it is a staging distribution, which gets a part of the traffic of another one");
  return { eventsRegion, findings: { value: [{ step, verdict: ANY, detail: details.join("; "), access }] } };
}

// --- AWS App Runner service --------------------------------------------------

export async function appRunnerFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  if (!id.startsWith("arn:")) return { findings: notFollowed(`service ${id}`, "this check needs the ARN of the service") };
  const found = await read("apprunner:DescribeService", async () => {
    const { Service } = await clients.get(AppRunnerClient).send(new DescribeServiceCommand({ ServiceArn: id }));
    return { status: Service?.Status, isPublic: Service?.NetworkConfiguration?.IngressConfiguration?.IsPubliclyAccessible };
  });
  if ("notRead" in found) return { findings: found };
  const { status, isPublic } = found.value;
  const step = "ingress";
  if (isPublic === false) return { findings: { value: [{ step, verdict: "not exposed", detail: "the service takes requests only from inside a VPC" }] } };
  if (!status) return { findings: notFollowed("status of the service", "it is missing in the answer") };
  // A service is public unless the setting says otherwise.
  const detail = `the ingress is public, and the service is ${status}`;
  const stopped = /^(PAUSED|DELETED|CREATE_FAILED)$/.test(status);
  const access: Access = stopped
    ? { who: "nobody", reason: `the service is ${status}, so nothing answers` }
    : { who: "anyone", reason: "App Runner asks for no sign-in. What the application checks is not known" };
  const note = status === "PAUSED" ? "The service is paused. When it resumes, it is public again." : undefined;
  return { note, findings: { value: [{ step, verdict: ANY, detail, access }] } };
}
