import { describe, it, expect } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { AwsReadOnlyBackend } from "../backends/aws-readonly.js";
import { LocalBundleBackend } from "../backends/local-bundle.js";
import { registerTools } from "../tools.js";

type Input = Record<string, unknown>;

/** A backend whose EKS client gives canned answers. */
function backendWith(answer: (command: string, input: Input) => unknown) {
  const calls: { command: string; input: Input }[] = [];
  const b = new AwsReadOnlyBackend({ region: "us-east-1" });
  const clients = b as unknown as Record<"eks" | "sts", { send: unknown }>;
  clients.eks.send = async (c: { constructor: { name: string }; input: Input }) => {
    calls.push({ command: c.constructor.name, input: c.input });
    return answer(c.constructor.name, c.input);
  };
  clients.sts.send = async () => ({ Account: "111122223333" });
  return { b, calls };
}

/** Call query_state the way a host does. */
async function queryState(backend: AwsReadOnlyBackend, args: Input) {
  const server = new McpServer({ name: "tools", version: "0" });
  registerTools(server, backend);
  const host = new Client({ name: "host", version: "0" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), host.connect(b)]);
  const r = await host.callTool({ name: "query_state", arguments: args });
  return JSON.parse((r.content as { text: string }[])[0].text);
}

describe("AwsReadOnlyBackend EKS state", () => {
  it("lists connected clusters too, without the code that registers them", async () => {
    const { b, calls } = backendWith((c) =>
      c === "ListClustersCommand"
        ? { clusters: ["edge"] }
        : { cluster: { name: "edge", connectorConfig: { provider: "OTHER", activationCode: "s3cr3t-value" } } },
    );
    const found = JSON.stringify(await b.queryState("eks-clusters"));
    expect(calls[0].input).toMatchObject({ include: ["all"] });
    expect(found).toContain("OTHER");
    expect(found).not.toContain("s3cr3t-value");
  });

  it("names who can enter the cluster without an access entry", async () => {
    const { b } = backendWith(() => ({ accessEntries: [] }));
    const answer = await queryState(b, { kind: "eks-access-entries", selector: "shop-prod" });
    expect(answer.note).toContain("if authenticationMode includes CONFIG_MAP");
  });

  it("says when nothing was found", async () => {
    const { b } = backendWith(() => ({ associations: [], accessEntries: [] }));
    for (const kind of ["eks-pod-identity-associations", "eks-access-entries"]) {
      expect((await queryState(b, { kind, selector: "shop-prod" })).note).toContain("No record was found");
    }
  });

  it("reads one cluster by its name", async () => {
    const { b } = backendWith((_c, i) => ({ cluster: { name: i.name } }));
    expect((await b.queryState("eks-clusters", "shop-prod")).map((r) => r.id)).toEqual(["shop-prod"]);
  });

  it("asks for the cluster name", async () => {
    await expect(backendWith(() => ({})).b.queryState("eks-access-entries")).rejects.toThrow("cluster name");
  });

  it("adds the access policies to each access entry", async () => {
    const principalArn = "arn:aws:iam::111122223333:role/ops";
    const policy = {
      policyArn: "arn:aws:eks::aws:cluster-access-policy/AmazonEKSAdminPolicy",
      accessScope: { type: "namespace", namespaces: ["shop"] },
    };
    const { b } = backendWith((c) =>
      c === "ListAccessEntriesCommand"
        ? { accessEntries: [principalArn] }
        : c === "DescribeAccessEntryCommand"
          ? { accessEntry: { principalArn, kubernetesGroups: ["ops"] } }
          : { associatedAccessPolicies: [policy] },
    );
    const [entry] = await b.queryState("eks-access-entries", "shop-prod");
    expect(entry).toMatchObject({
      id: principalArn,
      attributes: { kubernetesGroups: ["ops"], accessPolicies: [policy] },
    });
  });

  it("adds the role to each pod identity association", async () => {
    const { b } = backendWith((c) =>
      c === "ListPodIdentityAssociationsCommand"
        ? { associations: [{ associationId: "a-1" }] }
        : { association: { associationId: "a-1", roleArn: "arn:aws:iam::111122223333:role/orders" } },
    );
    const [association] = await b.queryState("eks-pod-identity-associations", "shop-prod");
    expect(association.attributes.roleArn).toBe("arn:aws:iam::111122223333:role/orders");
  });
});

describe("LocalBundleBackend EKS state", () => {
  async function inBundle<T>(state: object, use: (b: LocalBundleBackend) => Promise<T>): Promise<T> {
    const dir = mkdtempSync(join(tmpdir(), "bundle-"));
    writeFileSync(join(dir, "account-state.json"), JSON.stringify(state));
    try {
      return await use(new LocalBundleBackend(dir));
    } finally {
      rmSync(dir, { recursive: true });
    }
  }

  it("holds back the code that registers a cluster", async () => {
    const cluster = { name: "edge", certificateAuthority: { data: "x" }, connectorConfig: { activationCode: "x" } };
    const [record] = await inBundle({ "eks-clusters": [cluster] }, (b) => b.queryState("eks-clusters"));
    expect(JSON.parse(JSON.stringify(record.attributes))).toEqual({ name: "edge", connectorConfig: {} });
  });

  it("selects access records by cluster name, and access keys by user name", async () => {
    const state = {
      "eks-access-entries": [
        { id: "arn:aws:iam::111122223333:role/ops", clusterName: "shop-prod" },
        { id: "arn:aws:iam::111122223333:role/dev", clusterName: "shop-dev" },
      ],
      "iam-access-keys": [{ id: "AKIAIOSFODNN7EXAMPLE", userName: "jordan" }],
    };
    await inBundle(state, async (b) => {
      expect((await b.queryState("eks-access-entries", "shop-prod")).map((r) => r.id)).toEqual(["arn:aws:iam::111122223333:role/ops"]);
      expect(await b.queryState("iam-access-keys", "jordan")).toHaveLength(1);
      expect(await b.queryState("iam-access-keys", "casey")).toHaveLength(0);
    });
  });
});
