/** APIs of Amazon API Gateway. */

import { APIGatewayClient, GetDeploymentCommand, GetStagesCommand as GetRestStagesCommand, paginateGetRestApis } from "@aws-sdk/client-api-gateway";
import {
  ApiGatewayV2Client,
  GetApiMappingsCommand,
  GetApisCommand,
  GetDomainNamesCommand,
  GetRoutesCommand,
  GetStagesCommand,
} from "@aws-sdk/client-apigatewayv2";
import type { Access, ExposureFacts, Fact, NotRead, Partly } from "../exposure.js";
import { missingOf } from "./aws-exposure-data.js";
import { ANYONE_ANYWHERE, policyAccess, webAclName } from "./aws-exposure-service.js";
import { all, byToken, type Clients, closed, firstTen, map, NOT_FOUND, notFollowed, read } from "./aws-read.js";

/** A method of a REST API or a route of another API, and what it asks for. */
interface Method {
  name: string;
  /** Undefined when the answer does not say. */
  authorization: string | undefined;
  key: boolean;
}

interface Api {
  type: string;
  isPrivate?: boolean;
  defaultEndpointOff?: boolean;
  policy?: string;
  /** Names of stages that serve a deployment. */
  stages: Fact<string[]>;
  methods: Partly<Method[]>;
  notes: string[];
}

/** One IAM action covers every read, so the call names the path too. */
async function get<T>(path: string, fn: () => Promise<T>): Promise<Fact<T>> {
  const fact = await read("apigateway:GET", fn);
  return "notRead" in fact ? { notRead: { ...fact.notRead, call: `apigateway:GET on ${path}` } } : fact;
}

/**
 * An ID doesn't show whether it belongs to a REST API or to an HTTP or WebSocket API, so this tries
 * both.
 */
export async function apiFacts(clients: Clients, id: string): Promise<Partial<ExposureFacts>> {
  const apiId = /\/(?:rest)?apis\/(\w+)/.exec(id)?.[1] ?? id;
  const rest = await restApi(clients, apiId);
  const found = "value" in rest ? [rest] : [rest, await httpApi(clients, apiId)];
  const api = found.find((f) => "value" in f);
  if (!api || !("value" in api)) {
    const refused = found.find((f) => "notRead" in f && f.notRead.action);
    return { findings: refused && "notRead" in refused ? refused : notFollowed(`API ${id}`, NOT_FOUND) };
  }
  return judgeApi(clients, apiId, api.value);
}

/**
 * Reads the methods from the summary of a deployment. The summary shows what is live, and it leaves
 * out the integrations, which can hold a secret.
 */
async function restApi(clients: Clients, restApiId: string): Promise<Fact<Api>> {
  const client = clients.get(APIGatewayClient);
  // The list has the whole API, and AWS policies such as SecurityAudit allow only the list.
  const apis = await get("/restapis", () => all(paginateGetRestApis({ client, pageSize: 500 }, {}), (p) => p.items));
  const api = map(apis, (some) => some.find((a) => a.id === restApiId));
  if ("notRead" in api) return api;
  if (!api.value) return notFollowed("REST API", NOT_FOUND);
  const { endpointConfiguration, disableExecuteApiEndpoint: defaultEndpointOff, policy } = api.value;
  const isPrivate = endpointConfiguration?.types?.includes("PRIVATE");
  const about = { type: "REST API", isPrivate, defaultEndpointOff, policy };
  if (isPrivate) return { value: { ...about, stages: { value: [] }, methods: { value: [] }, notes: [] } };
  const stages = await get("/restapis/{id}/stages", async () => (await client.send(new GetRestStagesCommand({ restApiId }))).item ?? []);
  if ("notRead" in stages) return { value: { ...about, stages, methods: stages, notes: [] } };
  const methods: Method[] = [];
  const missing: NotRead[] = [];
  // A canary has a deployment of its own on the same stage.
  const deployments = stages.value.flatMap((s) => [s.deploymentId, ...(s.canarySettings?.deploymentId ? [s.canarySettings.deploymentId] : [])]);
  for (const deploymentId of new Set(deployments)) {
    const summary = await get("/restapis/{id}/deployments/{id}", async () =>
      deploymentId && (await client.send(new GetDeploymentCommand({ restApiId, deploymentId, embed: ["apisummary"] }))).apiSummary,
    );
    if ("notRead" in summary) missing.push(summary.notRead);
    else if (!summary.value) missing.push(notFollowed(`methods of the deployment ${deploymentId ?? "of a stage"}`, "they are missing in the answer").notRead);
    else {
      for (const [path, verbs] of Object.entries(summary.value)) {
        methods.push(...Object.entries(verbs).map(([verb, m]) => ({ name: `${verb} ${path}`, authorization: m.authorizationType, key: m.apiKeyRequired === true })));
      }
    }
  }
  const acls = stages.value.flatMap((s) => (s.webAclArn ? [`the stage ${s.stageName} has the web ACL ${webAclName(s.webAclArn)}, which is not judged`] : []));
  return { value: { ...about, stages: { value: stages.value.map((s) => s.stageName ?? "") }, methods: { value: methods, missing }, notes: acls } };
}

async function httpApi(clients: Clients, ApiId: string): Promise<Fact<Api>> {
  const client = clients.get(ApiGatewayV2Client);
  const apis = await get("/apis", () => all(byToken((NextToken) => client.send(new GetApisCommand({ NextToken })), (p) => p.NextToken), (p) => p.Items));
  const api = map(apis, (some) => some.find((a) => a.ApiId === ApiId));
  if ("notRead" in api) return api;
  if (!api.value) return notFollowed("HTTP or WebSocket API", NOT_FOUND);
  const [stages, routes] = await Promise.all([
    get("/apis/{id}/stages", () => all(byToken((NextToken) => client.send(new GetStagesCommand({ ApiId, NextToken })), (p) => p.NextToken), (p) => p.Items)),
    get("/apis/{id}/routes", () => all(byToken((NextToken) => client.send(new GetRoutesCommand({ ApiId, NextToken })), (p) => p.NextToken), (p) => p.Items)),
  ]);
  const isWebSocket = api.value.ProtocolType === "WEBSOCKET";
  const methods = map(routes, (some): Method[] => {
    // A key on a route of an HTTP API has no effect.
    const all = some.map((r) => ({ name: r.RouteKey ?? "", authorization: r.AuthorizationType, key: isWebSocket && r.ApiKeyRequired === true }));
    if (!isWebSocket || !all.length) return all;
    // Callers of a WebSocket API are checked only when they connect. Without that route, nothing checks them.
    const connect = all.filter((m) => m.name === "$connect");
    return connect.length ? connect : [{ name: "$connect (not defined)", authorization: "NONE", key: false }];
  });
  const serving = "value" in stages ? stages.value.filter((s) => s.DeploymentId || s.AutoDeploy) : [];
  const manual = serving.filter((s) => !s.AutoDeploy).map((s) => s.StageName);
  const older = notFollowed(`routes that the stages ${manual.join(", ")} serve`, "a stage serves its last deployment, and only the routes as edited now can be read");
  return {
    value: {
      type: isWebSocket ? "WebSocket API" : "HTTP API",
      defaultEndpointOff: api.value.DisableExecuteApiEndpoint,
      stages: "value" in stages ? { value: serving.map((s) => s.StageName ?? "") } : stages,
      methods: { ...methods, missing: manual.length ? [older.notRead] : [] },
      notes: [],
    },
  };
}

/** Custom domain names with a mapping to the API. The first one without a client certificate ends the search. */
async function domainsOf(clients: Clients, apiId: string): Promise<{ value: { name: string; mutualTls: boolean }[]; missing: NotRead[] }> {
  const client = clients.get(ApiGatewayV2Client);
  const names = await get("/domainnames", () =>
    all(byToken((NextToken) => client.send(new GetDomainNamesCommand({ NextToken })), (p) => p.NextToken), (p) => p.Items),
  );
  if ("notRead" in names) return { value: [], missing: [names.notRead] };
  const domains = names.value.map((d) => ({ name: d.DomainName ?? "", mode: d.RoutingMode ?? "API_MAPPING_ONLY", mutualTls: !!d.MutualTlsAuthentication?.TruststoreUri }));
  const value: { name: string; mutualTls: boolean }[] = [];
  const missing = domains
    .filter((d) => !/MAPPING_ONLY$/.test(d.mode))
    .map((d) => notFollowed(`routing rules of ${d.name}`, "they can send traffic to this API, and this tool does not read them").notRead);
  const mapped = domains.filter((d) => d.mode !== "ROUTING_RULE_ONLY");
  // Ten at a time, because the whole account has ten requests a second.
  for (let i = 0; i < mapped.length && value.every((d) => d.mutualTls); i += 10) {
    await Promise.all(mapped.slice(i, i + 10).map(async (domain) => {
      const DomainName = domain.name;
      const mappings = await get("/domainnames/{name}/apimappings", () =>
        all(byToken((NextToken) => client.send(new GetApiMappingsCommand({ DomainName, NextToken })), (p) => p.NextToken), (p) => p.Items),
      );
      if ("notRead" in mappings) missing.push(mappings.notRead);
      else if (mappings.value.some((m) => m.ApiId === apiId)) value.push(domain);
    }));
  }
  return { value, missing };
}

async function judgeApi(clients: Clients, apiId: string, api: Api): Promise<Partial<ExposureFacts>> {
  const step = api.type;
  const account = await clients.account();
  const policy = api.policy ? policyAccess(api.policy, account) : ANYONE_ANYWHERE;
  if (api.isPrivate) {
    const named = policy.accounts?.length ? ("shared with listed accounts" as const) : ("not exposed" as const);
    const everyone = policy.access.who === "anyone" && policy.verdict === "reachable from any address";
    const verdict = !api.policy ? "not exposed" : everyone ? "shared with everyone" : policy.access.who === "callers with credentials" ? named : "unknown";
    const about = api.policy ? policy.access.reason : "Without a resource policy, nobody gets in";
    const detail = `the API is private, so callers need a VPC endpoint, which can be in any account. ${about}`;
    const access: Access = { who: "unknown", reason: "what the methods of a private API ask for is not read" };
    return { findings: { value: [{ step, verdict, detail, access, accounts: policy.accounts }] } };
  }
  const stages = "value" in api.stages ? api.stages.value : [];
  if ("value" in api.stages && !stages.length) return { findings: { value: [closed(step, "no stage serves a deployment of the API, so nothing answers")] } };
  const methods = "value" in api.methods ? api.methods.value : [];
  const missing = [...missingOf(api.stages, api.methods), ...(api.methods.missing ?? [])];
  // Browsers call OPTIONS before a request, so these methods are often open on purpose.
  const isPreflight = (m: Method) => m.name.startsWith("OPTIONS ");
  const without = methods.filter((m) => m.authorization === "NONE").sort((a, b) => Number(isPreflight(a)) - Number(isPreflight(b)));
  const namesOf = (some: Method[]) => firstTen([...new Set(some.map((m) => m.name))]);
  const open = without.filter((m) => !m.key);
  const keyOnly = without.filter((m) => m.key);
  const unsure = methods.filter((m) => !m.authorization);

  let access: Access;
  if (open.length) {
    const only = open.every(isPreflight) ? ", but only OPTIONS methods, which browsers call before a request" : "";
    access = { who: policy.access.who, reason: `no authorizer and no key${only}: ${namesOf(open)}. ${policy.access.reason}` };
  } else if (missing.length) access = { who: "unknown", reason: `${missing[0].call}: ${missing[0].reason}` };
  else if (unsure.length) access = { who: "unknown", reason: `the answer names no authorization type for ${namesOf(unsure)}` };
  else if (keyOnly.length) {
    access = { who: "callers with credentials", reason: `only an API key, which is weak and no sign-in: ${namesOf(keyOnly)}` };
  } else if (methods.length) {
    access = { who: "callers with credentials", reason: `each method has an authorizer: ${[...new Set(methods.map((m) => m.authorization))].join(", ")}` };
  } else access = { who: "nobody", reason: "the API has no method or route" };

  const details = [stages.length ? `stages ${stages.join(", ")}` : "no stage is known to serve it", ...api.notes];
  if (api.defaultEndpointOff && access.who !== "nobody") {
    const domains = await domainsOf(clients, apiId);
    missing.push(...domains.missing);
    details.push(`the default endpoint is off once that setting is in effect. Custom domain names that lead here: ${domains.value.map((d) => d.name).join(", ") || "none that was found"}`);
    if (domains.value.some((d) => !d.mutualTls)) {
      // The access depends on the methods, so nothing changes here.
    } else if (domains.missing.length) access = { who: "unknown", reason: `the default endpoint is off. ${domains.missing[0].call}: ${domains.missing[0].reason}` };
    else if (domains.value.length) access = { who: "callers with credentials", reason: "every custom domain name of the API asks for a client certificate. The default endpoint is off once that setting is in effect" };
    else access = { who: "unknown", reason: "the default endpoint is off and no mapping was found, but that setting can still wait for a deployment or, for a REST API, for a change of a stage" };
  }
  // A caller whom IAM or a Lambda authorizer allows needs no permission in the resource policy.
  const pastPolicy = methods.some((m) => m.authorization !== "NONE" && m.authorization !== "COGNITO_USER_POOLS");
  const verdict = pastPolicy || !(methods.length || missing.length) ? ("reachable from any address" as const) : policy.verdict;
  if (verdict === "reachable from listed ranges") details.push(policy.access.reason);
  return { findings: { value: [{ step, verdict, detail: details.join("; "), access, accounts: policy.accounts }], missing } };
}
