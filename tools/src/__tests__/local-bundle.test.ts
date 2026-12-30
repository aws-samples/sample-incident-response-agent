import { describe, it, expect } from "vitest";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { LocalBundleBackend } from "../backends/local-bundle.js";
import { buildBackendFromEnv } from "../config.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const BUNDLE = join(HERE, "fixtures", "mini-bundle");

function backend() {
  return new LocalBundleBackend(BUNDLE);
}

describe("LocalBundleBackend.searchEvents", () => {
  it("returns all events (mgmt + data) sorted by time", async () => {
    const events = await backend().searchEvents({});
    expect(events.length).toBe(8);
    // sorted ascending: first is the 02:55 baseline InvokeModel
    expect(events[0].eventName).toBe("InvokeModel");
    expect(events[0].eventTime).toBe("2025-01-15T02:55:00Z");
  });

  it("filters by eventName", async () => {
    const events = await backend().searchEvents({ eventName: "CreateAccessKey" });
    expect(events).toHaveLength(1);
    expect(events[0].principal).toContain("ci-deploy-svc");
  });

  it("filters mutatingOnly", async () => {
    const events = await backend().searchEvents({ mutatingOnly: true });
    const names = events.map((e) => e.eventName).sort();
    expect(names).toEqual(["AttachUserPolicy", "CreateAccessKey", "DeleteObject"]);
  });

  it("filters errorsOnly (denied probes)", async () => {
    const events = await backend().searchEvents({ errorsOnly: true });
    expect(events).toHaveLength(1);
    expect(events[0].eventName).toBe("ListAccounts");
    expect(events[0].errorCode).toBe("AccessDenied");
  });

  it("filters by sourceIP", async () => {
    const events = await backend().searchEvents({ sourceIP: "203.0.113.17" });
    expect(events).toHaveLength(1);
    expect(events[0].eventName).toBe("DeleteObject");
  });

  it("free-text contains matches user agent", async () => {
    const events = await backend().searchEvents({ contains: "aiobotocore" });
    expect(events).toHaveLength(1);
    expect(events[0].eventName).toBe("DeleteObject");
  });

  it("filters by time window", async () => {
    const events = await backend().searchEvents({
      since: "2025-01-15T03:00:00Z",
      until: "2025-01-15T03:20:00Z",
    });
    const names = events.map((e) => e.eventName).sort();
    expect(names).toEqual(["GetCallerIdentity", "ListAccounts", "ListUsers"]);
  });

  it("respects limit", async () => {
    const events = await backend().searchEvents({ limit: 2 });
    expect(events).toHaveLength(2);
  });

  it("extracts principal from assumed-role arn", async () => {
    const events = await backend().searchEvents({ eventName: "InvokeModel" });
    expect(events[0].principal).toContain("app-backend-role");
  });
});

describe("LocalBundleBackend.aggregateEvents", () => {
  it("aggregates by sourceIP sorted desc", async () => {
    const buckets = await backend().aggregateEvents("sourceIP", {});
    expect(buckets[0].key).toBe("198.51.100.42");
    // 4 mgmt (GetCallerIdentity, ListUsers, CreateAccessKey, AttachUserPolicy) + 1 data (Retrieve)
    expect(buckets[0].count).toBe(5);
  });

  it("aggregates by eventSource with a filter", async () => {
    const buckets = await backend().aggregateEvents("eventSource", { mutatingOnly: true });
    const iam = buckets.find((b) => b.key === "iam.amazonaws.com");
    expect(iam?.count).toBe(2);
  });
});

describe("LocalBundleBackend.queryState", () => {
  it("lists iam-users", async () => {
    const users = await backend().queryState("iam-users");
    expect(users.map((u) => u.id).sort()).toEqual(["backup-monitor-svc", "ci-deploy-svc"]);
  });

  it("filters iam-users by selector", async () => {
    const users = await backend().queryState("iam-users", "backup-monitor-svc");
    expect(users).toHaveLength(1);
    expect(users[0].attributes.purpose).toBe("attacker-created");
  });

  it("returns [] for unknown kind", async () => {
    expect(await backend().queryState("nope")).toEqual([]);
  });
});

describe("LocalBundleBackend.listFindings", () => {
  it("returns empty array (visibility gap)", async () => {
    expect(await backend().listFindings()).toEqual([]);
  });
});

describe("buildBackendFromEnv", () => {
  it("selects local backend when SEC_BUNDLE is set", () => {
    const cfg = buildBackendFromEnv({ SEC_BUNDLE: BUNDLE } as NodeJS.ProcessEnv);
    expect(cfg.backendKind).toBe("local");
  });

  it("throws when nothing is configured", () => {
    expect(() => buildBackendFromEnv({} as NodeJS.ProcessEnv)).toThrow(/No backend selected/);
  });

  it("throws for aws without region", () => {
    expect(() =>
      buildBackendFromEnv({ SEC_BACKEND: "aws" } as NodeJS.ProcessEnv),
    ).toThrow(/AWS_REGION/);
  });
});

describe("the EKS audit log of a bundle", () => {
  const logging = (enabled: boolean) => ({ clusterLogging: [{ types: ["audit"], enabled }] });
  const cluster = { name: "shop", logging: logging(true), certificateAuthority: { data: "x" }, connectorConfig: { activationCode: "x" } };
  const line = (time: string) => JSON.stringify({ auditID: time, verb: "list", requestURI: "/api", requestReceivedTimestamp: time });
  const change = (eventTime: string, enabled: boolean) =>
    JSON.stringify({ eventTime, eventName: "UpdateClusterConfig", requestParameters: { name: "shop", logging: logging(enabled) } });

  async function withBundle<T>(files: Record<string, string>, use: (b: LocalBundleBackend) => Promise<T>): Promise<T> {
    const dir = mkdtempSync(join(tmpdir(), "bundle-"));
    const all = {
      "eks-audit.jsonl": `${line("2026-09-14T15:00:00Z")}\n${line("2026-09-14T16:00:00Z")}`,
      "account-state.json": JSON.stringify({ "eks-clusters": [cluster] }),
      ...files,
    };
    for (const [name, text] of Object.entries(all)) writeFileSync(join(dir, name), text);
    try {
      return await use(new LocalBundleBackend(dir));
    } finally {
      rmSync(dir, { recursive: true });
    }
  }

  it.each<[string, Record<string, string>, string | undefined]>([
    ["nothing when the log is complete", {}, undefined],
    [
      "that the log is off today",
      { "account-state.json": JSON.stringify({ "eks-clusters": [{ ...cluster, logging: logging(false) }] }) },
      "may have been off",
    ],
    [
      "when the log was off",
      { "cloudtrail-mgmt.jsonl": `${change("2026-09-14T15:20:00Z", false)}\n${change("2026-09-14T15:40:00Z", true)}` },
      "was off from 2026-09-14T15:20:00.000Z to 2026-09-14T15:40:00.000Z",
    ],
    ["how many lines it can't read", { "eks-audit.jsonl": `${line("2026-09-14T15:00:00Z")}\n{"auditID":\nnull\n5` }, "not searched: 3"],
    ["that nothing names the cluster", { "account-state.json": "{}" }, "nothing confirms"],
  ])("says %s", async (_name, files, note) => {
    const r = await withBundle(files, (b) => b.searchEksAudit({ cluster: "shop" }));
    if (note) expect(r?.coverage?.note).toContain(note);
    else expect(r).toMatchObject({ matched: 2 });
    if (!note) expect(r?.coverage).toBeUndefined();
  });
});
