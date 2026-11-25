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
