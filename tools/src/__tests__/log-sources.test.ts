import { describe, it, expect } from "vitest";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { LocalBundleBackend } from "../backends/local-bundle.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const SAMPLE = join(HERE, "..", "..", "..", "evidence", "sample-incident");

function backend() {
  return new LocalBundleBackend(SAMPLE);
}

describe("LocalBundleBackend DNS query logs", () => {
  it("finds the C2 test-domain query by name substring", async () => {
    const hits = await backend().searchDnsQueries({ contains: "guarddutyc2activityb" });
    expect(hits.length).toBeGreaterThan(0);
    expect(hits[0].queryName).toContain("guarddutyc2activityb.com");
    expect(hits[0].srcInstance).toBeTruthy();
  });

  it("filters DNS by time window", async () => {
    const none = await backend().searchDnsQueries({ until: "2026-08-27" });
    expect(none).toHaveLength(0);
  });
});

describe("LocalBundleBackend VPC Flow Logs", () => {
  it("returns normalized flows with ISO timestamps", async () => {
    const flows = await backend().searchFlowLogs({ limit: 5 });
    expect(flows.length).toBeGreaterThan(0);
    expect(flows[0].start).toMatch(/^\d{4}-\d{2}-\d{2}T/);
  });

  it("surfaces the runner's outbound connections to the C2 address", async () => {
    const c2 = await backend().searchFlowLogs({ sourceIP: "203.0.113.17", limit: 1000 });
    expect(c2.length).toBeGreaterThan(0);
    expect(c2.every((f) => f.srcAddr === "203.0.113.17" || f.dstAddr === "203.0.113.17")).toBe(true);
    // The attacker's C2 reach-out uses 443 and 4444.
    expect(c2.some((f) => f.dstPort === 443 || f.dstPort === 4444)).toBe(true);
  });

  it("can filter to REJECT flows", async () => {
    const rejects = await backend().searchFlowLogs({ action: "REJECT", limit: 1000 });
    expect(rejects.every((f) => f.action === "REJECT")).toBe(true);
  });
});

describe("LocalBundleBackend S3 access logs", () => {
  it("parses access-log lines into normalized records", async () => {
    const all = await backend().searchS3AccessLogs({ limit: 1000 });
    expect(all.length).toBeGreaterThan(0);
    expect(all[0].time).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(all[0].bucket).not.toMatch(/-$/); // trailing hyphen trimmed
  });
});

describe("LocalBundleBackend findings (raw GuardDuty shape)", () => {
  it("normalizes raw GuardDuty findings and surfaces the C&C DNS finding", async () => {
    const f = await backend().listFindings();
    expect(f.length).toBeGreaterThan(0);
    const cc = f.find((x) => x.type.includes("C&CActivity"));
    expect(cc).toBeTruthy();
    expect(cc!.severity).toBeGreaterThanOrEqual(7);
  });
});

describe("LocalBundleBackend EKS sources", () => {
  const eks = () => new LocalBundleBackend(join(SAMPLE, "..", "eks-incident"));

  it("reports no audit log for a bundle or a cluster without one", async () => {
    expect(await backend().searchEksAudit({ cluster: "shop-prod" })).toBeNull();
    expect(await eks().searchEksAudit({ cluster: "other" })).toBeNull();
  });

  it("says when the bundle covers only part of the window", async () => {
    const search = (since: string, until: string) => eks().searchEksAudit({ cluster: "shop-prod", since, until });
    expect((await search("2026-09-15T09:30:00Z", "2026-09-15T12:20:00Z"))?.coverage).toBeUndefined();
    for (const [since, until] of [["2026-09-01", "2026-09-30"], ["2026-09-01", "2026-09-15T12:20:00Z"], ["2026-09-15T09:30:00Z", "2026-09-30"]]) {
      expect((await search(since, until))?.coverage?.note).toContain("only");
    }
  });

  it("follows the access key of a role binding from the audit log to CloudTrail", async () => {
    const bindings = await eks().searchEksAudit({
      cluster: "shop-prod",
      resource: "clusterrolebindings",
      verb: "create",
    });
    expect(bindings!.events.map((e) => e.name)).toEqual(["node-maint-admin", "tools-default-admin"]);
    const key = bindings!.events[0].accessKeyId!;
    const calls = await eks().searchEvents({ contains: key });
    expect(calls.map((e) => e.eventName)).toContain("CreateAccessEntry");
    // The first one is the AssumeRole call that returned the key.
    expect(calls[0].eventName).toBe("AssumeRole");
    expect(calls[0].accessKeyId).toBe("AKIAEXAMPLE3HD9P2VUG");
  });

  it("lists access entries and pod identity associations by cluster name", async () => {
    const entries = await eks().queryState("eks-access-entries", "shop-prod");
    expect(entries.map((e) => e.id)).toContain("arn:aws:iam::111122223333:role/cluster-backup");
    expect(await eks().queryState("eks-pod-identity-associations", "shop-prod")).not.toHaveLength(0);
    expect(await eks().queryState("eks-pod-identity-associations", "other")).toHaveLength(0);
    expect(await eks().queryState("iam-access-keys", "jordan")).toHaveLength(1);
  });
});
