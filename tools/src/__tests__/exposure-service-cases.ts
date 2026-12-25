import { ACCOUNTS, allow, ANY, CLOSED, EVERYONE, fail, LISTED, ME, OTHER, policy, SECRET, UNKNOWN, type Answers, type KindCases } from "./exposure-stubs.js";

const FUNCTION = `arn:aws:lambda:us-east-1:${ME}:function:report`;
const url = (AuthType: string, alias = "") => ({ FunctionArn: `${FUNCTION}${alias}`, AuthType });
const urls = (...FunctionUrlConfigs: object[]): Answers => ({ ListFunctionUrlConfigs: () => ({ FunctionUrlConfigs }) });
const byUrl = { ...allow("*", { StringEquals: { "lambda:FunctionUrlAuthType": "NONE" } }, "lambda:InvokeFunctionUrl"), Resource: FUNCTION };
const viaUrl = { ...allow("*", { Bool: { "lambda:InvokedViaFunctionUrl": "true" } }, "lambda:InvokeFunction"), Resource: FUNCTION };
/** The policy of the function, and that of the alias live. */
const policies = (own: object[], live: object[] = []): Answers => ({
  GetPolicy: (i) => {
    const statements = { "": own, live }[String(i.Qualifier ?? "")];
    if (!statements?.length) throw Object.assign(new Error("x"), { name: "ResourceNotFoundException" });
    return { Policy: policy(...statements) };
  },
});
const URL_NONE = { StringEquals: { "lambda:FunctionUrlAuthType": "NONE" } };
const URL_IAM = { StringEquals: { "lambda:FunctionUrlAuthType": "AWS_IAM" } };
const VIA_URL = { Bool: { "lambda:InvokedViaFunctionUrl": "true" } };
const ALIASES = { Resource: `${FUNCTION}:*` };
const NOT_JUDGED = { StringEquals: { "aws:UserAgent": "example" } };
const invokedBy = (principal: unknown, condition?: object) => allow(principal, condition, "lambda:InvokeFunction");
const openTo = (range: object) => [allow("*", { ...URL_NONE, ...range }, "lambda:InvokeFunctionUrl"), invokedBy("*", { ...VIA_URL, ...range })];

const RANGE = { IpAddress: { "aws:SourceIp": "203.0.113.0/24" } };
const REFUSED = fail("AccessDeniedException");

// --- Amazon API Gateway ---

type Methods = Record<string, Record<string, object>>;
const open1 = { authorizationType: "NONE", apiKeyRequired: false };
const iam = { authorizationType: "AWS_IAM", apiKeyRequired: false };
const cognito = { authorizationType: "COGNITO_USER_POOLS", apiKeyRequired: false };
const restStages = (...item: object[]): Answers => ({ GetStages: () => ({ item }) });
const summary = (apiSummary: Methods | undefined): Answers => ({ GetDeployment: (i) => ({ description: SECRET, ...(String(i.embed) === "apisummary" ? { apiSummary } : {}) }) });
const rest = (methods: Methods, api: object = {}): Answers => ({
  GetApis: () => ({ Items: [] }),
  GetRestApis: (i) =>
    i.position ? { items: [{ id: "example123", endpointConfiguration: { types: ["REGIONAL"] }, description: SECRET, tags: { key: SECRET }, ...api }] } : { items: [{ id: "other" }], position: "2" },
  ...restStages({ stageName: "prod", deploymentId: "example1", description: SECRET, variables: { password: SECRET } }),
  ...summary(methods),
});
const gatewayPolicy = (...statements: object[]) => ({ policy: policy(...statements).replaceAll('"', '\\"') });
const PRIVATE = { endpointConfiguration: { types: ["PRIVATE"] } };
const invoke = (principal: unknown, condition?: object) => allow(principal, condition, "execute-api:Invoke");
const httpApi = (ProtocolType: string, routes: object[], api: object = {}): Answers => ({
  GetRestApis: () => ({ items: [] }),
  GetApis: (i) => (i.NextToken ? { Items: [{ ApiId: "example123", ProtocolType, Description: SECRET, ...api }] } : { Items: [{ ApiId: "other" }], NextToken: "2" }),
  GetStages: (i) => (i.NextToken ? { Items: [{ StageName: "$default", AutoDeploy: true, DeploymentId: "example1", StageVariables: { password: SECRET } }] } : { Items: [], NextToken: "2" }),
  GetRoutes: (i) => (i.NextToken ? { Items: routes } : { Items: [], NextToken: "2" }),
});
const route = (RouteKey: string, AuthorizationType: string | undefined = "NONE", ApiKeyRequired = false) => ({
  RouteKey,
  AuthorizationType,
  ApiKeyRequired,
  Target: SECRET,
  RequestParameters: { [SECRET]: {} },
});
/** A stage that serves its last deployment until somebody makes the next one. */
const MANUAL: Answers = { GetStages: () => ({ Items: [{ StageName: "prod", AutoDeploy: false, DeploymentId: "example1" }] }) };
const domains = (...Items: object[]): Answers => ({
  GetDomainNames: (i) => (i.NextToken ? { Items } : { Items: [{ DomainName: "other.example.com" }], NextToken: "2" }),
  GetApiMappings: (i) => ({ Items: [{ ApiId: String(i.DomainName).startsWith("api") ? "example123" : "other", Stage: "prod" }] }),
});
const mutualTls = { MutualTlsAuthentication: { TruststoreUri: `s3://${SECRET}` } };
const off = { disableExecuteApiEndpoint: true };

// --- Amazon OpenSearch Service ---

const domain = (over: object): Answers => ({
  DescribeDomain: () => ({
    DomainStatus: { Endpoint: "search-logs.example.com", AdvancedOptions: { key: SECRET }, AdvancedSecurityOptions: { Enabled: false, JWTOptions: { PublicKey: SECRET } }, ...over },
  }),
  BatchGetCollection: () => ({ collectionDetails: [], collectionErrorDetails: [{ name: "logs", errorCode: "NOT_FOUND", errorMessage: SECRET }] }),
});
const fineGrained = (over: object = {}) => ({ AdvancedSecurityOptions: { Enabled: true, AnonymousAuthEnabled: false, ...over } });
const http = (principal: unknown, condition?: object) => ({ AccessPolicies: policy({ ...allow(principal, condition, "es:ESHttp*"), Sid: SECRET }) });
const denyOthers = { Effect: "Deny", Principal: "*", Action: "es:*", Condition: { NotIpAddress: { "aws:SourceIp": "203.0.113.0/24" } } };
const rule = (isPublic: boolean | undefined, Resource: string, types = ["collection", "dashboard"]) => ({
  Description: SECRET,
  Rules: types.map((ResourceType) => ({ ResourceType, Resource: [`collection/${Resource}`] })),
  AllowFromPublic: isPublic,
  ...(isPublic ? {} : { SourceVPCEs: ["vpce-0example"] }),
});
/** One page and one network policy for each rule. */
const collection = (...rules: (object | undefined)[]): Answers => ({
  DescribeDomain: fail("ResourceNotFoundException"),
  BatchGetCollection: () => ({ collectionDetails: [{ name: "logs", status: "ACTIVE", description: SECRET }] }),
  ListSecurityPolicies: (i) => {
    const n = Number(i.nextToken ?? 0);
    return { securityPolicySummaries: n in rules ? [{ name: `network-${n}` }] : [], nextToken: n + 1 < rules.length ? `${n + 1}` : undefined };
  },
  GetSecurityPolicy: (i) => ({ securityPolicyDetail: { description: SECRET, policy: rules[Number(String(i.name).split("-")[1])] && [rules[Number(String(i.name).split("-")[1])]].flat() } }),
});

// --- Amazon CloudFront ---

const signed = { TrustedKeyGroups: { Enabled: true, Quantity: 1, Items: ["example"] } };
const customHeaders = { CustomHeaders: { Quantity: 1, Items: [{ HeaderName: "x-origin-verify", HeaderValue: SECRET }] } };
const bucketOrigin = { Id: "files", DomainName: "reports.s3.amazonaws.com", S3OriginConfig: { OriginAccessIdentity: "" }, OriginAccessControlId: "example", ...customHeaders };
const appOrigin = { Id: "app", DomainName: "app.example.com", CustomOriginConfig: {}, OriginPath: `/${SECRET}`, ...customHeaders };
const distribution = (over: object = {}, Status = "Deployed"): Answers => ({
  GetDistribution: () => ({
    Distribution: {
      Status,
      DomainName: "example.cloudfront.net",
      DistributionConfig: {
        Enabled: true,
        Comment: SECRET,
        CallerReference: SECRET,
        DefaultRootObject: SECRET,
        Origins: { Items: [bucketOrigin, appOrigin] },
        DefaultCacheBehavior: { TargetOriginId: "files", ForwardedValues: { QueryStringCacheKeys: { Items: [SECRET] } }, ResponseHeadersPolicyId: SECRET },
        ...over,
      },
    },
  }),
});
const group = (...ids: string[]) => ({
  Origins: { Items: [bucketOrigin, appOrigin, { ...appOrigin, Id: "app2" }] },
  OriginGroups: { Items: [{ Id: "group", Members: { Items: ids.map((OriginId) => ({ OriginId })) } }] },
});
const later = (...Items: object[]) => ({ CacheBehaviors: { Quantity: Items.length, Items } });

// --- AWS App Runner ---

const environment = { RuntimeEnvironmentVariables: { [`${SECRET}-name`]: SECRET }, RuntimeEnvironmentSecrets: { [SECRET]: SECRET }, StartCommand: SECRET };
const appRunner = (Status: string | undefined, IsPubliclyAccessible: boolean | undefined): Answers => ({
  DescribeService: () => ({
    Service: {
      Status,
      NetworkConfiguration: { IngressConfiguration: { IsPubliclyAccessible } },
      SourceConfiguration: {
        AuthenticationConfiguration: { AccessRoleArn: SECRET, ConnectionArn: SECRET },
        ImageRepository: { ImageIdentifier: SECRET, ImageConfiguration: environment },
        CodeRepository: { CodeConfiguration: { CodeConfigurationValues: { ...environment, BuildCommand: SECRET } } },
      },
    },
  }),
});

export const CASES: KindCases[] = [
  {
    kind: "lambda-function",
    id: "report",
    open: { ...urls(), ...policies([]) },
    rows: [
      ["without a URL and a policy", {}, CLOSED],
      ["with a URL for everybody", { ...urls(url("NONE")), ...policies([byUrl, viaUrl]) }, ANY, "anyone"],
      ["with a URL for everybody, and no policy", urls(url("NONE")), ANY, "nobody"],
      ["with a URL for everybody, and one of two permissions", { ...urls(url("NONE")), ...policies([byUrl]) }, ANY, "unknown"],
      ["with a URL that asks for IAM", urls(url("AWS_IAM")), ANY, "callers with credentials"],
      ["with a URL on an alias", { ...urls(url("AWS_IAM"), url("NONE", ":live")), ...policies([], [byUrl, viaUrl]) }, ANY, "anyone"],
      ["with a URL whose policy can't be read", { ...urls(url("NONE")), GetPolicy: fail("AccessDeniedException") }, ANY, "unknown"],
      ["with a new URL, and one of two permissions", { ...urls({ ...url("NONE"), CreationTime: "2026-01-10T10:00:00.000Z" }), ...policies([byUrl]) }, ANY, "nobody"],
      ["with a URL from October 2025, and one of two permissions", { ...urls({ ...url("NONE"), CreationTime: "2025-10-31T10:00:00.000Z" }), ...policies([byUrl]) }, ANY, "unknown"],
      ["with a URL on an alias whose policy can't be read", { ...urls(url("NONE", ":live")), GetPolicy: (i) => (i.Qualifier ? REFUSED(i) : { Policy: policy() }) }, ANY, "unknown"],
      ["with a URL for everybody by a pattern of its type", { ...urls(url("NONE")), ...policies([allow("*", { StringLike: { "lambda:FunctionUrlAuthType": ["AWS_IAM", "N*"] } }, "lambda:InvokeFunctionUrl"), viaUrl]) }, ANY, "anyone"],
      ["with a URL for everybody unless it asks for IAM", { ...urls(url("NONE")), ...policies([allow("*", { StringNotEquals: { "lambda:FunctionUrlAuthType": "AWS_IAM" } }, "lambda:InvokeFunctionUrl"), viaUrl]) }, ANY, "anyone"],
      ["with a URL that only another account can call", { ...urls(url("NONE")), ...policies([allow({ AWS: OTHER }, URL_NONE, "lambda:InvokeFunctionUrl"), invokedBy({ AWS: OTHER }, VIA_URL)]) }, ANY, "callers with credentials"],
      ["with a URL for an address range", { ...urls(url("NONE")), ...policies(openTo(RANGE)) }, LISTED, "anyone"],
      ["with a URL for an address range that is limited once", { ...urls(url("NONE")), ...policies([openTo(RANGE)[0], viaUrl]) }, LISTED, "anyone"],
      ["with a URL for a condition that is not judged", { ...urls(url("NONE")), ...policies([allow("*", { StringEquals: { ...URL_NONE.StringEquals, ...NOT_JUDGED.StringEquals } }, "lambda:InvokeFunctionUrl"), viaUrl]) }, ANY, "unknown"],
      ["with a URL, and a permission for another account", { ...urls(url("NONE")), ...policies([allow({ AWS: OTHER }, undefined, "lambda:*")]) }, ANY, "callers with credentials"],
      ["with a URL for everybody by a wildcard", { ...urls(url("NONE")), ...policies([allow("*", undefined, "LAMBDA:?nvoke*")]) }, ANY, "anyone"],
      ["with a URL for everybody by one of two actions", { ...urls(url("NONE")), ...policies([allow("*", undefined, ["lambda:GetFunction", "lambda:InvokeFunction*"])]) }, ANY, "anyone"],
      ["with a URL for everybody by what a permission leaves out", { ...urls(url("NONE")), ...policies([{ Effect: "Allow", Principal: "*", NotAction: "lambda:Delete*" }]) }, ANY, "anyone"],
      ["with a URL for everybody, and a Deny statement", { ...urls(url("NONE")), ...policies([byUrl, viaUrl, { ...denyOthers, Action: "lambda:InvokeFunctionUrl" }]) }, ANY, "unknown"],
      ["with a URL for everybody, and a Deny statement for another action", { ...urls(url("NONE")), ...policies([byUrl, viaUrl, { ...denyOthers, Action: "lambda:GetFunction" }]) }, ANY, "anyone"],
      ["with a URL, and a permission from the time when it asked for IAM", { ...urls(url("NONE")), ...policies([allow("*", URL_IAM, "lambda:InvokeFunctionUrl"), viaUrl]) }, ANY, "nobody"],
      ["with a URL that nobody can call, and that every account can invoke", { ...urls(url("NONE")), ...policies([invokedBy("*")]) }, ANY, "callers with credentials"],
      ["with a URL that asks for IAM, for another account", { ...urls(url("AWS_IAM")), ...policies([allow({ AWS: OTHER }, URL_IAM, "lambda:InvokeFunctionUrl"), invokedBy({ AWS: OTHER }, VIA_URL)]) }, ANY, [OTHER]],
      ["with a URL that asks for IAM, and that every account can call", { ...urls(url("AWS_IAM")), ...policies([allow("*", undefined, "lambda:*")]) }, ANY, "callers with credentials"],
      ["with a URL for everybody, and one that misses a permission", { ...urls(url("NONE"), url("NONE", ":live")), ...policies([byUrl], [byUrl, viaUrl]) }, ANY, "anyone"],
      ["with a URL on an alias that the policy of the function covers", { ...urls(url("NONE", ":live")), ...policies([{ ...byUrl, Resource: `${FUNCTION}:live` }, { ...viaUrl, ...ALIASES }]) }, ANY, "anyone"],
      ["with a URL on an alias that the policy of the function leaves out", { ...urls(url("NONE", ":live")), ...policies([byUrl, viaUrl]) }, ANY, "nobody"],
      ["with a URL on an alias that another account can invoke", { ...urls(url("AWS_IAM", ":live")), ...policies([], [invokedBy({ AWS: OTHER })]) }, ANY, [OTHER]],
      ["with a URL that nobody can call, and that another account can invoke", { ...urls(url("NONE")), ...policies([invokedBy({ AWS: OTHER })]) }, ANY, "callers with credentials"],
      ["that every account can invoke by a wildcard", policies([allow("*", undefined, "lambda:Invoke*")]), EVERYONE, "callers with credentials"],
      ["that every account can use, but not delete", policies([{ Effect: "Allow", Principal: "*", NotAction: "lambda:Delete*" }]), EVERYONE],
      ["that every account can invoke, but not by a URL", policies([invokedBy("*", { Bool: { "lambda:InvokedViaFunctionUrl": "false" } })]), EVERYONE],
      ["that every account can invoke, and a Deny statement", policies([invokedBy("*"), { ...denyOthers, Action: "lambda:*" }]), EVERYONE, "unknown"],
      ["whose code another account can change", policies([allow({ AWS: OTHER }, undefined, ["lambda:GetFunction", "lambda:UpdateFunctionCode"])]), ACCOUNTS, [OTHER]],
      ["with permissions for a URL that is gone", policies([byUrl, viaUrl]), CLOSED],
      ["that everybody can invoke by a condition that is not judged", policies([invokedBy("*", NOT_JUDGED)]), UNKNOWN],
      ["that every account can invoke", policies([allow("*", undefined, "lambda:InvokeFunction")]), EVERYONE],
      ["that every account can invoke by the second of two actions", policies([allow("*", undefined, ["lambda:InvokeFunctionUrl", "lambda:InvokeFunction"])]), EVERYONE],
      ["that another account can invoke", policies([allow({ AWS: OTHER }, undefined, "lambda:*")]), ACCOUNTS, [OTHER]],
      ["with a URL that a service without an account may call", { ...urls(url("NONE")), ...policies([allow({ Service: "s3.amazonaws.com" }, undefined, "lambda:*")]) }, ANY, "unknown"],
      ["with a URL whose AuthType is missing", { ...urls({ ...url("NONE"), AuthType: undefined }), ...policies([byUrl, viaUrl]) }, ANY, "unknown"],
      ["that a service invokes", policies([allow({ Service: "s3.amazonaws.com" }, { StringEquals: { "aws:SourceAccount": ME } }, "lambda:InvokeFunction")]), CLOSED],
      ["whose policy can't be read", { GetPolicy: fail("AccessDeniedException") }, UNKNOWN],
      ["not found", { ListFunctionUrlConfigs: fail("ResourceNotFoundException") }, UNKNOWN],
    ],
  },
  {
    kind: "api-gateway",
    id: "example123",
    open: rest({ "/pets": { GET: open1, POST: iam } }),
    rows: [
      ["with an open method", {}, ANY, "anyone"],
      ["with an authorizer on each method", summary({ "/pets": { GET: iam, POST: cognito } }), ANY, "callers with credentials"],
      ["with an API key only", summary({ "/pets": { GET: { ...open1, apiKeyRequired: true } } }), ANY, "callers with credentials"],
      ["with an open method that only browsers call first", summary({ "/pets": { OPTIONS: open1, GET: iam } }), ANY, "anyone"],
      ["with an open method for an address range", rest({ "/pets": { GET: open1 } }, gatewayPolicy(invoke("*", RANGE))), LISTED, "anyone"],
      ["with an authorizer that the address range binds too", rest({ "/pets": { GET: cognito } }, gatewayPolicy(invoke("*", RANGE))), LISTED, "callers with credentials"],
      ["with an authorizer that lets callers in past the address range", rest({ "/pets": { GET: iam } }, gatewayPolicy(invoke("*", RANGE))), ANY, "callers with credentials"],
      ["with a range that is the whole internet", rest({ "/pets": { GET: open1 } }, gatewayPolicy(invoke("*", { IpAddress: { "aws:SourceIp": ["0.0.0.0/1", "128.0.0.0/1"] } }))), ANY, "anyone"],
      ["with a policy for another account", rest({ "/pets": { GET: open1 } }, gatewayPolicy(invoke({ AWS: OTHER }))), ANY, "callers with credentials"],
      ["with a policy for another account, by name", rest({ "/pets": { GET: open1 } }, gatewayPolicy(invoke({ AWS: OTHER }))), ANY, [OTHER]],
      ["with a policy that also denies", rest({ "/pets": { GET: open1 } }, gatewayPolicy(invoke("*"), denyOthers)), ANY, "unknown"],
      ["with a policy that is no JSON", rest({ "/pets": { GET: open1 } }, { policy: SECRET }), ANY, "unknown"],
      ["private, for every VPC endpoint", rest({}, { ...PRIVATE, ...gatewayPolicy(invoke("*")) }), EVERYONE, "unknown"],
      ["private, for another account", rest({}, { ...PRIVATE, ...gatewayPolicy(invoke({ AWS: OTHER })) }), ACCOUNTS, [OTHER]],
      ["private, for one VPC", rest({}, { ...PRIVATE, ...gatewayPolicy(invoke("*"), { ...denyOthers, Condition: { StringNotEquals: { "aws:SourceVpc": "vpc-0example" } } }) }), UNKNOWN],
      ["private, for everybody on a VPC endpoint", rest({}, { ...PRIVATE, ...gatewayPolicy(invoke("*", { StringEquals: { "aws:SourceVpce": "vpce-0example" } })) }), UNKNOWN],
      ["private, with a policy that is no JSON", rest({}, { ...PRIVATE, policy: SECRET }), UNKNOWN],
      ["private, for the own account", rest({}, { ...PRIVATE, ...gatewayPolicy(invoke({ AWS: ME })) }), CLOSED],
      ["with a policy for a private range, which matches no caller", rest({ "/pets": { GET: open1 } }, gatewayPolicy(invoke("*", { IpAddress: { "aws:SourceIp": "10.0.0.0/8" } }))), ANY, "callers with credentials"],
      ["private", rest({ "/pets": { GET: open1 } }, PRIVATE), CLOSED],
      ["without a stage", restStages(), CLOSED],
      ["with an open method in a canary", {
        ...restStages({ stageName: "prod", deploymentId: "example1", canarySettings: { deploymentId: "example2", stageVariableOverrides: { password: SECRET } } }),
        GetDeployment: (i) => ({ apiSummary: { "/pets": { GET: i.deploymentId === "example2" ? open1 : iam } } }),
      }, ANY, "anyone"],
      ["with an open method beside a canary that asks for IAM", {
        ...restStages({ stageName: "prod", deploymentId: "example1", canarySettings: { deploymentId: "example2" } }),
        GetDeployment: (i) => ({ apiSummary: { "/pets": { GET: i.deploymentId === "example2" ? iam : open1 } } }),
      }, ANY, "anyone"],
      ["with a deployment that has no summary", summary(undefined), ANY, "unknown"],
      ["with an open method in the second stage", {
        ...restStages({ stageName: "prod", deploymentId: "example1" }, { stageName: "test", deploymentId: "example2" }),
        GetDeployment: (i) => ({ apiSummary: { "/pets": { GET: i.deploymentId === "example2" ? open1 : iam } } }),
      }, ANY, "anyone"],
      ["with a method that names no authorization type", summary({ "/pets": { GET: {}, POST: iam } }), ANY, "unknown"],
      ["whose stages can't be read", { GetStages: REFUSED }, ANY, "unknown"],
      ["with an address range, and a deployment that can't be read", { ...rest({}, gatewayPolicy(invoke("*", RANGE))), GetDeployment: REFUSED }, UNKNOWN],
      ["behind a custom domain name only", { ...rest({ "/pets": { GET: open1 } }, off), ...domains({ DomainName: "api.example.com" }) }, ANY, "anyone"],
      ["behind a custom domain name with mutual TLS", { ...rest({ "/pets": { GET: open1 } }, off), ...domains({ DomainName: "api.example.com", ...mutualTls }) }, ANY, "callers with credentials"],
      ["behind mutual TLS that the default endpoint goes around", { ...rest({ "/pets": { GET: open1 } }), ...domains({ DomainName: "api.example.com", ...mutualTls }) }, ANY, "anyone"],
      ["behind mutual TLS for one of two names", { ...rest({ "/pets": { GET: open1 } }, off), ...domains({ DomainName: "api.example.com", ...mutualTls }, { DomainName: "api2.example.com" }) }, ANY, "anyone"],
      ["behind mutual TLS, and a second name with routing rules", {
        ...rest({ "/pets": { GET: open1 } }, off),
        ...domains({ DomainName: "api.example.com", ...mutualTls }, { DomainName: "www.example.com", RoutingMode: "ROUTING_RULE_THEN_API_MAPPING" }),
      }, ANY, "unknown"],
      ["for HTTP behind mutual TLS, and a mapping to another API", {
        ...httpApi("HTTP", [route("GET /pets")], { DisableExecuteApiEndpoint: true }),
        ...domains({ DomainName: "api.example.com", ...mutualTls }),
        GetApiMappings: (i) => ({ Items: [{ ApiId: "other" }, ...(i.DomainName === "api.example.com" ? [{ ApiId: "example123" }] : [])] }),
      }, ANY, "callers with credentials"],
      ["for an address range, with the default endpoint off, and names that can't be read", { ...rest({ "/pets": { GET: open1 } }, { ...off, ...gatewayPolicy(invoke("*", RANGE)) }), GetDomainNames: REFUSED }, UNKNOWN, "unknown"],
      ["with the default endpoint off and no custom domain name", { ...rest({ "/pets": { GET: open1 } }, off), ...domains() }, ANY, "unknown"],
      ["with the default endpoint off and routing rules", { ...rest({ "/pets": { GET: open1 } }, off), ...domains({ DomainName: "api.example.com", RoutingMode: "ROUTING_RULE_ONLY" }) }, ANY, "unknown"],
      ["with the default endpoint off, and mappings that can't be read", { ...rest({ "/pets": { GET: open1 } }, off), ...domains({ DomainName: "api.example.com" }), GetApiMappings: REFUSED }, ANY, "unknown"],
      ["for HTTP with an open route", httpApi("HTTP", [route("GET /pets"), route("POST /pets", "JWT")]), ANY, "anyone"],
      ["for HTTP with a key that has no effect", httpApi("HTTP", [route("GET /pets", "NONE", true)]), ANY, "anyone"],
      ["for HTTP with authorizers", httpApi("HTTP", [route("GET /pets", "JWT")]), ANY, "callers with credentials"],
      ["for HTTP with a stage that can serve older routes", { ...httpApi("HTTP", [route("GET /pets", "JWT")]), ...MANUAL }, ANY, "unknown"],
      ["for HTTP with a stage that can serve deleted routes", { ...httpApi("HTTP", []), ...MANUAL }, ANY, "unknown"],
      ["for HTTP with a stage that has no deployment", { ...httpApi("HTTP", [route("GET /pets")]), GetStages: () => ({ Items: [{ StageName: "test", AutoDeploy: false }] }) }, CLOSED],
      ["for WebSocket with an authorizer at the connection", httpApi("WEBSOCKET", [route("$connect", "AWS_IAM"), route("send"), route("$default")]), ANY, "callers with credentials"],
      ["for WebSocket without a route for the connection", httpApi("WEBSOCKET", [route("send", "AWS_IAM")]), ANY, "anyone"],
      ["for WebSocket with a key", httpApi("WEBSOCKET", [route("$connect", "NONE", true)]), ANY, "callers with credentials"],
      ["not found", { GetRestApis: () => ({ items: [] }) }, UNKNOWN],
      ["refused", { GetRestApis: REFUSED }, UNKNOWN],
    ],
  },
  {
    kind: "opensearch",
    id: "logs",
    open: domain(http("*")),
    rows: [
      ["domain with a policy for everybody", {}, ANY, "anyone"],
      ["domain with everybody in the policy, by TLS only", domain(http("*", { Bool: { "aws:SecureTransport": "true" } })), ANY, "anyone"],
      ["domain with everybody in the policy, and fine-grained access control", domain({ ...http("*"), ...fineGrained() }), ANY, "callers with credentials"],
      ["domain with fine-grained access control that still takes anonymous callers", domain({ ...http("*"), ...fineGrained({ AnonymousAuthEnabled: true }) }), ANY, "anyone"],
      ["domain for an address range", domain(http("*", RANGE)), LISTED, "anyone"],
      ["domain for an address range and another account", domain({ AccessPolicies: policy(allow("*", RANGE), allow({ AWS: OTHER })) }), ANY, [OTHER]],
      ["domain with a condition that is not judged", domain(http("*", { StringEquals: { "aws:Referer": SECRET } })), ANY, "unknown"],
      ["domain with a policy that also denies", domain({ AccessPolicies: policy(allow("*"), denyOthers) }), ANY, "unknown"],
      ["domain with a policy that denies plain HTTP only", domain({ AccessPolicies: policy(allow("*"), { ...denyOthers, Condition: { Bool: { "aws:SecureTransport": "false" } } }) }), ANY, "anyone"],
      ["domain with a policy that denies everybody", domain({ AccessPolicies: policy(allow("*"), { ...denyOthers, Principal: { AWS: "*" }, Condition: undefined }) }), ANY, "unknown"],
      ["domain with a policy that denies everybody else", domain({ AccessPolicies: policy(allow("*"), { ...denyOthers, Principal: undefined, NotPrincipal: { AWS: OTHER }, Condition: undefined }) }), ANY, "unknown"],
      ["domain with a policy that denies plain HTTP from other addresses", domain({ AccessPolicies: policy(allow("*"), { ...denyOthers, Condition: { Bool: { "aws:SecureTransport": "false" }, ...denyOthers.Condition } }) }), ANY, "unknown"],
      ["domain with a policy that denies every call over TLS", domain({ AccessPolicies: policy(allow("*"), { ...denyOthers, Condition: { Bool: { "aws:SecureTransport": "true" } } }) }), ANY, "unknown"],
      ["domain for an origin access identity", domain(http({ AWS: "arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity EEXAMPLE" })), ANY, "unknown"],
      ["domain for another account", domain(http({ AWS: `arn:aws:iam::${OTHER}:root` })), ANY, "callers with credentials"],
      ["domain without a policy", domain({}), ANY, "callers with credentials"],
      ["domain in a VPC", domain({ ...http("*"), VPCOptions: { VPCId: "vpc-0example" } }), CLOSED],
      ["domain with an empty VPC setting", domain({ ...http("*"), VPCOptions: {} }), ANY, "anyone"],
      ["collection with a public rule", collection(rule(true, "logs")), ANY, "callers with credentials"],
      ["collection with a private rule", collection(rule(false, "logs")), CLOSED],
      ["collection with a private rule, and an empty answer for the domain", { ...collection(rule(false, "logs")), DescribeDomain: () => ({}) }, UNKNOWN],
      ["collection with a public pattern on a later page", collection(rule(false, "logs"), rule(true, "lo*")), ANY, "callers with credentials"],
      ["collection with public Dashboards only", collection(rule(false, "*"), rule(true, "logs", ["dashboard"])), ANY, "callers with credentials"],
      ["collection with a public rule in the last place of eleven policies", collection(...Array.from({ length: 10 }, () => rule(false, "logs")), [
        rule(false, "other"),
        { AllowFromPublic: true, Rules: [{ ResourceType: "dashboard", Resource: ["collection/other"] }, { ResourceType: "collection", Resource: ["collection/other", "collection/logs"] }] },
      ]), ANY, "callers with credentials"],
      ["collection with a public endpoint and private Dashboards", collection(rule(true, "logs", ["collection"]), rule(false, "logs", ["dashboard"])), ANY, "callers with credentials"],
      ["collection with a public rule for another one", collection(rule(false, "logs"), rule(true, "log"), rule(true, "logs-old*")), CLOSED],
      ["collection without a rule for it", collection(rule(true, "other")), UNKNOWN],
      ["collection with a rule that does not say", collection(rule(undefined, "logs")), UNKNOWN],
      ["collection with a private rule, and one that does not say", collection(rule(false, "logs"), rule(undefined, "logs")), UNKNOWN],
      ["collection with a private rule for one of two endpoints", collection(rule(false, "logs", ["collection"])), CLOSED],
      ["collection with a rule that is missing in the answer", { ...collection(rule(false, "logs")), GetSecurityPolicy: () => ({}) }, UNKNOWN],
      ["collection with a private rule, and another policy that is missing in the answer", collection(rule(false, "logs"), undefined), UNKNOWN],
      ["collection with a public rule, and another policy that can't be read", {
        ...collection(rule(true, "logs"), rule(false, "logs")),
        GetSecurityPolicy: (i) => (i.name === "network-0" ? { securityPolicyDetail: { policy: [rule(true, "logs")] } } : REFUSED(i)),
      }, ANY, "callers with credentials"],
      ["collection whose policies can't be read", { ...collection(rule(false, "logs")), GetSecurityPolicy: REFUSED }, UNKNOWN],
      ["domain in a VPC, and a public collection with the same name", { ...collection(rule(true, "logs")), DescribeDomain: domain({ VPCOptions: { VPCId: "vpc-0example" } }).DescribeDomain }, ANY, "callers with credentials"],
      ["domain in a VPC, and collections can't be read", { ...domain({ VPCOptions: { VPCId: "vpc-0example" } }), BatchGetCollection: REFUSED }, UNKNOWN],
      ["domain in a VPC, and an error for the collection", { ...domain({ VPCOptions: { VPCId: "vpc-0example" } }), BatchGetCollection: () => ({ collectionErrorDetails: [{ errorCode: "INTERNAL_ERROR" }] }) }, UNKNOWN],
      ["not found", { DescribeDomain: fail("ResourceNotFoundException") }, UNKNOWN],
      ["refused", { DescribeDomain: REFUSED }, UNKNOWN],
    ],
  },
  {
    kind: "cloudfront-distribution",
    id: `arn:aws:cloudfront::${ME}:distribution/EEXAMPLE`,
    open: distribution(),
    rows: [
      ["with files for everybody", {}, ANY, "anyone"],
      ["with signed URLs on each behavior", distribution({ DefaultCacheBehavior: signed, ...later({ PathPattern: "/a/*", TrustedSigners: { Enabled: true } }) }), ANY, "callers with credentials"],
      ["with signed URLs on some behaviors", distribution({ DefaultCacheBehavior: signed, ...later({ PathPattern: "/a/*", TargetOriginId: "files" }) }), ANY, "anyone"],
      ["with signed URLs on all but the default behavior", distribution(later({ PathPattern: "/a/*", ...signed })), ANY, "anyone"],
      ["with signed URLs that have not reached every location", distribution({ DefaultCacheBehavior: signed }, "InProgress"), ANY, "unknown"],
      ["in front of a group of applications", distribution({ ...group("app", "app2"), DefaultCacheBehavior: { TargetOriginId: "group" } }), ANY, "the application decides"],
      ["in front of a group with a bucket", distribution({ ...group("app", "files"), DefaultCacheBehavior: { TargetOriginId: "group" } }), ANY, "anyone"],
      ["with key groups that are off", distribution({ DefaultCacheBehavior: { TargetOriginId: "files", TrustedKeyGroups: { Enabled: false, Quantity: 1 } } }), ANY, "anyone"],
      ["in front of an application", distribution({ DefaultCacheBehavior: { TargetOriginId: "app" } }), ANY, "the application decides"],
      ["in front of a website in a bucket", distribution({ Origins: { Items: [{ ...appOrigin, DomainName: "reports.s3-website-us-east-1.amazonaws.com" }] }, DefaultCacheBehavior: { TargetOriginId: "app" } }), ANY, "anyone"],
      ["with a function at the edge", distribution({ DefaultCacheBehavior: { TargetOriginId: "files", FunctionAssociations: { Quantity: 1, Items: [{ FunctionARN: SECRET }] } } }), ANY, "the application decides"],
      ["with mutual TLS", distribution({ ViewerMtlsConfig: { Mode: "required" } }), ANY, "callers with credentials"],
      ["with mutual TLS that has not reached every location", distribution({ ViewerMtlsConfig: { Mode: "required" } }, "InProgress"), ANY, "unknown"],
      ["with mutual TLS that is optional", distribution({ ViewerMtlsConfig: { Mode: "optional" } }), ANY, "anyone"],
      ["disabled", distribution({ Enabled: false }), CLOSED],
      ["disabled a moment ago", distribution({ Enabled: false }, "InProgress"), UNKNOWN],
      ["with tenants", distribution({ ConnectionMode: "tenant-only" }), UNKNOWN],
      ["with an empty configuration", { GetDistribution: () => ({ Distribution: { DistributionConfig: {} } }) }, UNKNOWN],
      ["not found", { GetDistribution: fail("NoSuchDistribution") }, UNKNOWN],
      ["refused", { GetDistribution: fail("AccessDenied") }, UNKNOWN],
    ],
  },
  {
    kind: "app-runner-service",
    id: `arn:aws:apprunner:us-east-1:${ME}:service/example/0`,
    open: appRunner("RUNNING", true),
    rows: [
      ["with public ingress", {}, ANY, "anyone"],
      ["without the setting, which is public by default", appRunner("RUNNING", undefined), ANY, "anyone"],
      ["during an update", appRunner("OPERATION_IN_PROGRESS", true), ANY, "anyone"],
      ["paused", appRunner("PAUSED", true), ANY, "nobody"],
      ["after a deletion that failed", appRunner("DELETE_FAILED", true), ANY, "anyone"],
      ["private", appRunner("RUNNING", false), CLOSED],
      ["without a status", appRunner(undefined, true), UNKNOWN],
      ["not found", { DescribeService: fail("ResourceNotFoundException") }, UNKNOWN],
      ["refused", { DescribeService: REFUSED }, UNKNOWN],
    ],
  },
];
