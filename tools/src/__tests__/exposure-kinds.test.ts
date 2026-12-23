import { describe, it, expect } from "vitest";
import { RUNS } from "./exposure-cases.js";
import { ACCOUNTS, ANY, CLOSED, EVERYONE, fail, LISTED, SECRET, stubbed, UNKNOWN, type Answer, type Input } from "./exposure-stubs.js";

describe("exposure_check, kind by kind", () => {
  it.each(RUNS)("$name", async ({ kind, id, answers, verdict, more }) => {
    const { result } = await stubbed(kind, answers, id);
    expect(result.verdict).toBe(verdict);
    if (typeof more === "string") expect(result.access?.who).toBe(more);
    if (Array.isArray(more)) expect(result.accounts).toEqual(more);
    expect(JSON.stringify(result)).not.toContain(SECRET);
  });
});

/** Names of fields with free text, which can hold a secret in any service. */
const FREE_TEXT = {
  ...{ Description: SECRET, Comment: SECRET, Tags: [{ Key: SECRET, Value: SECRET }], UserData: SECRET, MasterUserPassword: SECRET },
  ...{ PendingModifiedValues: { MasterUserPassword: SECRET }, Variables: { [SECRET]: SECRET }, Environment: { Variables: { KEY: SECRET } } },
};
/** Adds these fields to each object of an answer. */
function planted(answer: unknown): unknown {
  if (Array.isArray(answer)) return answer.map(planted);
  if (!answer || Object.getPrototypeOf(answer) !== Object.prototype) return answer;
  const own = Object.entries(answer).map(([k, v]) => [k, planted(v)]);
  return { ...FREE_TEXT, ...Object.fromEntries(own) };
}

describe("a secret in an answer of AWS", () => {
  it.each(RUNS)("stays in the reader: $name", async ({ kind, id, answers, verdict }) => {
    const withSecrets = Object.fromEntries(Object.entries(answers).map(([key, answer]) => [key, (input: Input) => planted((answer as Answer)(input))]));
    const { result } = await stubbed(kind, withSecrets, id);
    expect(result.verdict).toBe(verdict);
    expect(JSON.stringify(result)).not.toContain(SECRET);
  });
});

it.each([...new Map(RUNS.map((r) => [r.kind, r])).values()])("sets a time limit for every call: $kind", async ({ kind, id, answers }) => {
  const { calls } = await stubbed(kind, answers, id);
  expect(calls.filter((c) => !c.hasLimit)).toEqual([]);
});

it("says that the service may be missing in the Region when its endpoint has no address", async () => {
  const failing = async (code: string) => {
    const answers = { DescribeInstances: () => { throw Object.assign(new Error("example"), { code }); } };
    return (await stubbed("ec2-instance", answers, "i-0example")).result.notRead[0].reason;
  };
  expect(await failing("ENOTFOUND")).toBe("the name of the endpoint was not found. The service may not be available in this Region");
  expect(await failing("ECONNREFUSED")).toBe("ECONNREFUSED");
});

describe("a refused read", () => {
  // Each call of each case is refused once. The answer may get worse or unknown, and it names the action.
  it.each(RUNS)("never makes an answer look safe: $name", async ({ kind, id, answers }) => {
    const { result: before, calls } = await stubbed(kind, answers, id);
    for (const key of new Set(calls.map((c) => c.key))) {
      if (!(key in answers)) continue;
      const { result } = await stubbed(kind, { ...answers, [key]: fail("AccessDeniedException") }, id);
      const worst = [ANY, EVERYONE, UNKNOWN, LISTED, ACCOUNTS, CLOSED];
      if (result.verdict !== UNKNOWN) expect(worst.indexOf(result.verdict), key).toBeLessThanOrEqual(worst.indexOf(before.verdict));
      if (before.access?.who !== "nobody") expect(result.access?.who, key).not.toBe("nobody");
      if (result.verdict !== before.verdict || result.access?.who !== before.access?.who) {
        expect(result.notRead, key).toContainEqual(expect.objectContaining({ action: expect.stringMatching(/^[a-z0-9-]+:[A-Z]/), reason: "AccessDeniedException" }));
      }
    }
  });
});
