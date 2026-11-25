import { describe, it, expect, vi, afterEach } from "vitest";
import { AwsReadOnlyBackend } from "../backends/aws-readonly.js";

/** Fake CloudTrail client that counts how many full window loads it serves. */
function countingCloudTrail(events: number) {
  const base = Date.now() - 60 * 60 * 1000; // within the default lookback
  let loads = 0;
  const all = Array.from({ length: events }, (_, i) => {
    const t = new Date(base + i * 1000).toISOString();
    return {
      EventName: "ListUsers",
      EventTime: new Date(t),
      CloudTrailEvent: JSON.stringify({ eventTime: t, eventName: "ListUsers", eventSource: "iam.amazonaws.com" }),
    };
  });
  return {
    loads: () => loads,
    send: async (cmd: { input: { NextToken?: string } }) => {
      if (!cmd.input.NextToken) loads += 1; // first page = a new window load
      const start = cmd.input.NextToken ? Number(cmd.input.NextToken) : 0;
      const next = start + 50 < all.length ? String(start + 50) : undefined;
      return { Events: all.slice(start, start + 50), NextToken: next };
    },
  };
}

function backendWith(ct: ReturnType<typeof countingCloudTrail>) {
  const b = new AwsReadOnlyBackend({ region: "us-east-1" });
  (b as unknown as { cloudtrail: unknown }).cloudtrail = ct;
  return b;
}

afterEach(() => vi.useRealTimers());

describe("AwsReadOnlyBackend window cache", () => {
  it("loads an unscoped window once across searches, aggregates, and coverage checks", async () => {
    const ct = countingCloudTrail(120);
    const b = backendWith(ct);
    await b.searchEvents({});
    await b.coverage({});
    await b.aggregateEvents("eventName", {});
    await b.searchEvents({ eventName: "ListUsers" });
    expect(ct.loads()).toBe(1);
  });

  it("loads an open-ended window (since, no until) once", async () => {
    const ct = countingCloudTrail(120);
    const b = backendWith(ct);
    const q = { since: new Date(Date.now() - 2 * 60 * 60 * 1000).toISOString() };
    await b.searchEvents(q);
    await b.coverage(q);
    expect(ct.loads()).toBe(1);
  });

  it("reloads an open-ended window after the refresh interval", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const ct = countingCloudTrail(10);
    const b = backendWith(ct);
    await b.searchEvents({});
    vi.setSystemTime(Date.now() + 6 * 60 * 1000);
    await b.searchEvents({});
    expect(ct.loads()).toBe(2);
  });

  it("reuses a fixed window regardless of elapsed time", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const ct = countingCloudTrail(10);
    const b = backendWith(ct);
    const q = { since: "2025-01-01T00:00:00Z", until: "2025-01-02T00:00:00Z" };
    await b.searchEvents(q);
    vi.setSystemTime(Date.now() + 60 * 60 * 1000);
    await b.coverage(q);
    await b.searchEvents(q);
    expect(ct.loads()).toBe(1);
  });

  it("loads separately for different fixed windows", async () => {
    const ct = countingCloudTrail(10);
    const b = backendWith(ct);
    await b.searchEvents({ since: "2025-01-01T00:00:00Z", until: "2025-01-02T00:00:00Z" });
    await b.searchEvents({ since: "2025-01-02T00:00:00Z", until: "2025-01-03T00:00:00Z" });
    expect(ct.loads()).toBe(2);
  });
});
