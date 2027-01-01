import { describe, it, expect, vi, afterEach, beforeAll, afterAll } from "vitest";
import { appendFileSync, cpSync, mkdtempSync, rmSync, utimesSync } from "node:fs";
import { tmpdir } from "node:os";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { AwsReadOnlyBackend } from "../backends/aws-readonly.js";
import { LocalBundleBackend } from "../backends/local-bundle.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const SAMPLE = join(HERE, "..", "..", "..", "evidence", "sample-incident");
const HOUR = 60 * 60 * 1000;

/** CloudTrail stub: counts window loads and serves whatever `events` holds now. */
function cloudTrail() {
  const events: { EventName: string; CloudTrailEvent: string }[] = [];
  let loads = 0;
  return {
    events,
    loads: () => loads,
    add(time: number) {
      const eventTime = new Date(time).toISOString();
      events.push({ EventName: "RunInstances", CloudTrailEvent: JSON.stringify({ eventTime, eventName: "RunInstances" }) });
    },
    send: async () => {
      loads += 1;
      return { Events: [...events] };
    },
  };
}

function aws(ct: ReturnType<typeof cloudTrail>) {
  const b = new AwsReadOnlyBackend({ region: "us-east-1" });
  (b as unknown as { cloudtrail: unknown }).cloudtrail = ct;
  return b;
}

afterEach(() => vi.useRealTimers());

describe("AwsReadOnlyBackend cache of recent closed windows", () => {
  const now = Date.parse("2026-09-15T12:00:00Z");
  const recent = { since: new Date(now - 3 * HOUR).toISOString(), until: new Date(now - 10 * 60 * 1000).toISOString() };

  it("reloads a window that ended minutes ago, so late events show up", async () => {
    vi.useFakeTimers({ now, toFake: ["Date"] });
    const ct = cloudTrail();
    ct.add(now - HOUR);
    const b = aws(ct);
    expect(await b.searchEvents(recent)).toHaveLength(1);
    ct.add(now - 2 * HOUR); // delivered late
    vi.setSystemTime(now + 6 * 60 * 1000);
    expect(await b.searchEvents(recent)).toHaveLength(2);
    expect(ct.loads()).toBe(2);
  });

  it("reuses that window within the refresh interval", async () => {
    vi.useFakeTimers({ now, toFake: ["Date"] });
    const ct = cloudTrail();
    const b = aws(ct);
    await b.searchEvents(recent);
    vi.setSystemTime(now + 60 * 1000);
    await b.searchEvents(recent);
    expect(ct.loads()).toBe(1);
  });

  it("fetches a final window once, however often it is searched", async () => {
    vi.useFakeTimers({ now, toFake: ["Date"] });
    const ct = cloudTrail();
    const b = aws(ct);
    const final = { since: new Date(now - 3 * HOUR).toISOString(), until: new Date(now - 20 * 60 * 1000).toISOString() };
    for (let i = 0; i < 5; i++) await b.searchEvents({ ...final, eventName: `Name${i}` });
    await b.aggregateEvents("principal", final);
    await b.coverage(final);
    vi.setSystemTime(now + 10 * HOUR);
    await b.searchEvents(final);
    expect(ct.loads()).toBe(1);
  });
});

describe("LocalBundleBackend reads a changed file again", () => {
  let dir: string;
  beforeAll(() => {
    dir = mkdtempSync(join(tmpdir(), "result-cache-"));
    cpSync(SAMPLE, dir, { recursive: true });
  });
  afterAll(() => rmSync(dir, { recursive: true, force: true }));

  /** Append a line and move the modification time, as a later export would. */
  function append(file: string, record: object) {
    appendFileSync(join(dir, file), JSON.stringify(record) + "\n");
    const t = new Date(Date.now() + 5000);
    utimesSync(join(dir, file), t, t);
  }

  it("CloudTrail events", async () => {
    const b = new LocalBundleBackend(dir);
    const before = (await b.searchEvents({ eventName: "LateEvent" })).length;
    append("cloudtrail-mgmt.jsonl", { eventTime: "2026-08-28T16:30:00Z", eventName: "LateEvent" });
    expect(await b.searchEvents({ eventName: "LateEvent" })).toHaveLength(before + 1);
  });

  it("DNS query logs", async () => {
    const b = new LocalBundleBackend(dir);
    expect(await b.searchDnsQueries({ contains: "late.example.com" })).toHaveLength(0);
    append("dns-queries.jsonl", { query_timestamp: "2026-08-28T16:30:00Z", query_name: "late.example.com." });
    expect(await b.searchDnsQueries({ contains: "late.example.com" })).toHaveLength(1);
  });

  it("keeps the cached copy while the file is unchanged", async () => {
    const b = new LocalBundleBackend(dir);
    const first = await b.searchEvents({});
    expect(await b.searchEvents({})).toEqual(first);
  });
});
