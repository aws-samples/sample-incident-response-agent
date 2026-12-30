import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { scoreOutput } from "../score.js";
import type { AnswerKey } from "../types.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const EVAL_DIR = join(HERE, "..");

const key = JSON.parse(
  readFileSync(join(EVAL_DIR, "answer-keys", "sample-incident.json"), "utf-8"),
) as AnswerKey;

const good = readFileSync(join(EVAL_DIR, "samples", "sample-incident-good.md"), "utf-8");
const weak = readFileSync(join(EVAL_DIR, "samples", "sample-incident-weak.md"), "utf-8");

describe("scoreOutput", () => {
  it("passes the known-good triage report", () => {
    const r = scoreOutput(key, good);
    expect(r.pass).toBe(true);
    expect(r.overall).toBeGreaterThanOrEqual(key.thresholds.overall);
    expect(r.dimensions.informationCoverage.pass).toBe(true);
    expect(r.dimensions.analyticalAccuracy.pass).toBe(true);
    expect(r.dimensions.communicationCompliance.pass).toBe(true);
    expect(r.dimensions.investigationDepth.pass).toBe(true);
  });

  it("resolves the targeted bucket as a resource IOC", () => {
    const r = scoreOutput(key, good);
    expect(r.dimensions.analyticalAccuracy.misses).not.toContain(
      "IOC prod-data-lake (critical)",
    );
  });

  it("fails a weak report and flags the specific problems", () => {
    const r = scoreOutput(key, weak);
    expect(r.pass).toBe(false);
    expect(r.overall).toBeLessThan(key.thresholds.overall);
    // mis-flagged the benign analyst
    expect(r.dimensions.analyticalAccuracy.misses).toContain(
      "did not mis-flag data-engineer (critical)",
    );
    // missed visibility gaps
    expect(r.dimensions.informationCoverage.score).toBeLessThan(
      key.thresholds.informationCoverage,
    );
    // did not frame the denied escalation as ruled-out
    expect(
      r.dimensions.analyticalAccuracy.misses.some((m) => m.includes("ruled-out")),
    ).toBe(true);
  });

  it("penalizes a report that echoes a secret", () => {
    const withSecret = good + "\n\naws_secret_access_key = <redacted-example>";
    const r = scoreOutput(key, withSecret);
    // critical misses carry a "(critical)" suffix
    expect(r.dimensions.communicationCompliance.misses).toContain(
      "no secrets in output (critical)",
    );
    expect(r.dimensions.communicationCompliance.pass).toBe(false);
  });
});

describe("scoreOutput for the EKS incident", () => {
  const read = (...path: string[]) => readFileSync(join(EVAL_DIR, ...path), "utf-8");
  const eksKey = JSON.parse(read("answer-keys", "eks-incident.json")) as AnswerKey;

  it("passes the known-good report", () => {
    expect(scoreOutput(eksKey, read("samples", "eks-incident-good.md")).pass).toBe(true);
  });

  it("fails a report that blames the responder and an EKS identity", () => {
    const r = scoreOutput(eksKey, read("samples", "eks-incident-weak.md"));
    expect(r.pass).toBe(false);
    expect(r.dimensions.analyticalAccuracy.misses).toEqual(
      expect.arrayContaining([
        "did not mis-flag casey@example.com (critical)",
        "did not mis-flag eks:az-poller (critical)",
        "IOC cluster-backup (critical)",
      ]),
    );
  });
});
