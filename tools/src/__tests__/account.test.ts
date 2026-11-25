import { describe, it, expect } from "vitest";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { LocalBundleBackend } from "../backends/local-bundle.js";
import { AwsReadOnlyBackend } from "../backends/aws-readonly.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const MINI = join(HERE, "fixtures", "mini-bundle");
const SAMPLE = join(HERE, "..", "..", "..", "evidence", "sample-incident");

describe("LocalBundleBackend.account", () => {
  it("reads the account from recipientAccountId in the sample bundle", async () => {
    expect(await new LocalBundleBackend(SAMPLE).account()).toBe("111122223333");
  });

  it("falls back to the caller ARN when events have no account fields", async () => {
    expect(await new LocalBundleBackend(MINI).account()).toBe("111122223333");
  });

  it("returns unknown for a bundle with no events", async () => {
    expect(await new LocalBundleBackend(join(HERE, "does-not-exist")).account()).toBe("unknown");
  });
});

/** Replace the backend's STS client `send` with a stub (no network). */
function withSts(send: () => Promise<unknown>) {
  const b = new AwsReadOnlyBackend({ region: "us-east-1" });
  let calls = 0;
  (b as unknown as { sts: { send: () => Promise<unknown> } }).sts.send = () => {
    calls += 1;
    return send();
  };
  return { b, calls: () => calls };
}

describe("AwsReadOnlyBackend.account", () => {
  it("returns the GetCallerIdentity account and caches it", async () => {
    const { b, calls } = withSts(async () => ({ Account: "123456789012" }));
    expect(await b.account()).toBe("123456789012");
    expect(await b.account()).toBe("123456789012");
    expect(calls()).toBe(1);
  });

  it("returns unknown on error and retries on the next call", async () => {
    let fail = true;
    const { b, calls } = withSts(async () => {
      if (fail) throw new Error("ExpiredToken");
      return { Account: "123456789012" };
    });
    expect(await b.account()).toBe("unknown");
    fail = false;
    expect(await b.account()).toBe("123456789012");
    expect(calls()).toBe(2);
  });
});
