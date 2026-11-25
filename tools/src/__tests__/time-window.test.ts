import { describe, it, expect } from "vitest";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { resolveWindow, inWindow } from "../time-window.js";
import { LocalBundleBackend } from "../backends/local-bundle.js";
import { AwsReadOnlyBackend } from "../backends/aws-readonly.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const BUNDLE = join(HERE, "fixtures", "mini-bundle");

describe("resolveWindow / inWindow", () => {
  it("treats a date-only until as the end of that day (inclusive)", () => {
    const w = resolveWindow({ until: "2025-01-15" });
    expect(inWindow("2025-01-15T23:59:59Z", w)).toBe(true);
    expect(inWindow("2025-01-16T00:00:00Z", w)).toBe(false);
  });

  it("treats a date-only since as the start of that day", () => {
    const w = resolveWindow({ since: "2025-01-15" });
    expect(inWindow("2025-01-15T00:00:00Z", w)).toBe(true);
    expect(inWindow("2025-01-14T23:59:59Z", w)).toBe(false);
  });

  it("compares offset timestamps by instant, not by string", () => {
    // 2025-01-15T03:10:00-04:00 is 07:10Z, so a 03:30Z event is before it.
    const w = resolveWindow({ until: "2025-01-15T03:10:00-04:00" });
    expect(inWindow("2025-01-15T03:30:00Z", w)).toBe(true);
    expect(inWindow("2025-01-15T07:10:01Z", w)).toBe(false);
  });

  it("rejects an unparseable bound with a helpful message", () => {
    expect(() => resolveWindow({ since: "yesterday" })).toThrow(/Invalid since/);
  });

  it("rejects since after until", () => {
    expect(() => resolveWindow({ since: "2025-01-16", until: "2025-01-15" })).toThrow(/after/);
  });

  it("is unbounded when no window is given", () => {
    expect(inWindow("anything", resolveWindow({}))).toBe(true);
  });
});

describe("LocalBundleBackend time filtering", () => {
  const b = new LocalBundleBackend(BUNDLE);

  it("includes the final day when until is date-only", async () => {
    // All 8 fixture events are on 2025-01-15.
    expect(await b.searchEvents({ since: "2025-01-15", until: "2025-01-15" })).toHaveLength(8);
  });

  it("still excludes events outside a date-only window", async () => {
    expect(await b.searchEvents({ until: "2025-01-14" })).toHaveLength(0);
  });
});

/** Minimal fake of the CloudTrail client: serves events newest-first, 50 per page. */
function fakeCloudTrail(totalEvents: number) {
  const base = Date.parse("2025-01-01T00:00:00Z");
  const all = Array.from({ length: totalEvents }, (_, i) => {
    const t = new Date(base + (totalEvents - 1 - i) * 60_000).toISOString(); // newest first
    return {
      EventName: "ListUsers",
      EventTime: new Date(t),
      CloudTrailEvent: JSON.stringify({ eventTime: t, eventName: "ListUsers", eventSource: "iam.amazonaws.com" }),
    };
  });
  return {
    send: async (cmd: { input: { NextToken?: string } }) => {
      const start = cmd.input.NextToken ? Number(cmd.input.NextToken) : 0;
      const page = all.slice(start, start + 50);
      const next = start + 50 < all.length ? String(start + 50) : undefined;
      return { Events: page, NextToken: next };
    },
  };
}

function liveBackendWith(totalEvents: number) {
  const b = new AwsReadOnlyBackend({ region: "us-east-1" });
  (b as unknown as { cloudtrail: unknown }).cloudtrail = fakeCloudTrail(totalEvents);
  return b;
}

describe("AwsReadOnlyBackend coverage", () => {
  const q = { since: "2025-01-01", until: "2025-01-31" };

  it("reports complete coverage when the load finishes under the page cap", async () => {
    const b = liveBackendWith(120);
    expect((await b.coverage(q)).complete).toBe(true);
    expect(await b.searchEvents({ ...q, limit: 1000 })).toHaveLength(120);
  });

  it("reports partial coverage, and the missing range, when the page cap is hit", async () => {
    const b = liveBackendWith(10_050); // cap is 200 pages x 50 = 10,000
    const c = await b.coverage(q);
    expect(c.complete).toBe(false);
    // Newest-first loading means the OLDEST events are the ones dropped.
    expect(c.loadedFrom).toBe(new Date(Date.parse("2025-01-01T00:00:00Z") + 50 * 60_000).toISOString());
    expect(c.note).toMatch(/NOT included/);
  });
});
