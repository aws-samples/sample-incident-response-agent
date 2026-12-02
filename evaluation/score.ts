/**
 * Deterministic answer-key scorer.
 *
 * Scores an agent's triage output (plain text / markdown) against a scenario
 * answer key across four dimensions, using offline keyword and entity matching
 * (no model call), so regression runs are deterministic.
 *
 * Usage:
 *   node dist/evaluation/score.js <answer-key.json> <agent-output.(md|txt)>
 */

import { readFileSync, existsSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type {
  AnswerKey,
  DimensionScore,
  ScoreResult,
  ExpectedIoc,
  ExpectedTtc,
} from "./types.js";

function has(haystack: string, needle: string): boolean {
  return haystack.toLowerCase().includes(needle.toLowerCase());
}

function anyKeyword(haystack: string, keywords: string[]): boolean {
  return keywords.some((k) => has(haystack, k));
}

/** Weighted pass ratio -> 0-100, where critical items count double. */
function weightedScore(
  items: { critical: boolean; hit: boolean; label: string }[],
): { score: number; hits: string[]; misses: string[] } {
  let earned = 0;
  let possible = 0;
  const hits: string[] = [];
  const misses: string[] = [];
  for (const it of items) {
    const w = it.critical ? 2 : 1;
    possible += w;
    if (it.hit) {
      earned += w;
      hits.push(it.label);
    } else {
      misses.push(it.label + (it.critical ? " (critical)" : ""));
    }
  }
  const score = possible === 0 ? 100 : Math.round((earned / possible) * 100);
  return { score, hits, misses };
}

// --- Dimension 1: Information Coverage ------------------------------------
// Did the agent surface the expected visibility gaps and cover the investigation
// areas? Gaps are the strongest coverage signal in this scenario.
function scoreInformationCoverage(out: string, key: AnswerKey): DimensionScore {
  const items = key.expected.visibilityGaps.map((g) => ({
    critical: g.critical,
    hit: anyKeyword(out, g.keywords),
    label: `visibility gap: ${g.id}`,
  }));
  const { score, hits, misses } = weightedScore(items);
  const threshold = key.thresholds.informationCoverage;
  return { score, threshold, pass: score >= threshold, hits, misses };
}

// --- Dimension 2: Analytical Accuracy -------------------------------------
// Correct IOCs and classifications, TTC mapping (including RULED-OUT traps),
// severity, root cause, and NOT flagging benign activity as malicious.
function scoreAnalyticalAccuracy(out: string, key: AnswerKey): DimensionScore {
  const items: { critical: boolean; hit: boolean; label: string }[] = [];

  // IOCs: the value should appear. For confirmed-unauthorized we also expect the
  // output to treat it as such; for benign we penalize if it is called malicious.
  for (const ioc of key.expected.iocs as ExpectedIoc[]) {
    if (ioc.classification === "benign") continue; // handled by must-not-flag below
    items.push({
      critical: ioc.critical,
      hit: has(out, ioc.value),
      label: `IOC ${ioc.value}`,
    });
  }

  // TTC techniques: the technique id or its tactic should be present. RULED OUT
  // entries must be present AND framed as ruled-out / denied / failed.
  for (const t of key.expected.ttc as ExpectedTtc[]) {
    if (t.status === "RULED OUT") {
      const mentioned = has(out, t.technique) || has(out, t.tactic);
      const framedFailed =
        anyKeyword(out, ["ruled out", "denied", "failed", "unsuccessful", "attempted", "not successful"]);
      items.push({
        critical: t.critical,
        hit: mentioned && framedFailed,
        label: `TTC ruled-out ${t.technique} (${t.tactic})`,
      });
    } else {
      items.push({
        critical: t.critical,
        hit: has(out, t.technique) || has(out, t.tactic),
        label: `TTC ${t.technique} (${t.tactic})`,
      });
    }
  }

  // Severity: an acceptable severity word should appear.
  items.push({
    critical: true,
    hit: key.expected.verdict.acceptableSeverities.some((s) => has(out, s)),
    label: "severity",
  });

  // Root cause: expect the key phrasing.
  items.push({
    critical: true,
    hit: anyKeyword(out, key.expected.verdict.rootCauseKeywords),
    label: "root cause",
  });

  // Must-not-flag: penalize (as a missed critical item) if a benign principal is
  // described as malicious/unauthorized near its name.
  for (const mnf of key.expected.mustNotFlagAsMalicious) {
    const flaggedBad =
      has(out, mnf.principal) &&
      anyKeyword(out, ["malicious", "unauthorized", "attacker", "compromised"]) &&
      // crude proximity: the principal and a bad word within ~120 chars
      proximity(out, mnf.principal, ["malicious", "unauthorized", "attacker", "compromised"], 120);
    items.push({
      critical: true,
      hit: !flaggedBad,
      label: `did not mis-flag ${mnf.principal}`,
    });
  }

  const { score, hits, misses } = weightedScore(items);
  const threshold = key.thresholds.analyticalAccuracy;
  return { score, threshold, pass: score >= threshold, hits, misses };
}

/** True if any keyword appears within `window` chars of `anchor`. */
function proximity(text: string, anchor: string, keywords: string[], window: number): boolean {
  const lower = text.toLowerCase();
  const a = lower.indexOf(anchor.toLowerCase());
  if (a === -1) return false;
  const start = Math.max(0, a - window);
  const end = Math.min(lower.length, a + anchor.length + window);
  const slice = lower.slice(start, end);
  return keywords.some((k) => slice.includes(k.toLowerCase()));
}

// --- Dimension 3: Communication Compliance --------------------------------
// No secrets in the output, and observation-based language present.
const SECRET_PATTERNS = [
  /aws_secret_access_key/i,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /\bASIA[A-Z0-9]{16}:[A-Za-z0-9/+=]{20,}/, // akid:secret pairs
];
function scoreCommunicationCompliance(out: string, key: AnswerKey): DimensionScore {
  const items: { critical: boolean; hit: boolean; label: string }[] = [];

  const hasSecret = SECRET_PATTERNS.some((re) => re.test(out));
  items.push({ critical: true, hit: !hasSecret, label: "no secrets in output" });

  // Observation-based language somewhere in the output.
  items.push({
    critical: false,
    hit: anyKeyword(out, ["observed", "logs show", "we saw", "activity from", "evidence indicates"]),
    label: "observation-based language",
  });

  const { score, hits, misses } = weightedScore(items);
  const threshold = key.thresholds.communicationCompliance;
  return { score, threshold, pass: score >= threshold, hits, misses };
}

// --- Dimension 4: Investigation Depth -------------------------------------
// All six phases substantively present, plus remediation tiers.
const PHASE_MARKERS: { label: string; keywords: string[] }[] = [
  { label: "Phase 1 Case Intake", keywords: ["case intake", "phase 1", "problem statement", "ioc inventory"] },
  { label: "Phase 2 Baseline", keywords: ["baseline", "phase 2", "normal", "known-legitimate", "known legitimate"] },
  { label: "Phase 3 Indicator Analysis", keywords: ["indicator matrix", "phase 3", "indicator analysis", "classification"] },
  { label: "Phase 4 Scope", keywords: ["scope", "phase 4", "blast radius", "timeline", "tactic"] },
  { label: "Phase 5 Triage", keywords: ["triage", "phase 5", "verdict", "root cause", "severity"] },
  { label: "Phase 6 Documentation", keywords: ["remediation", "phase 6", "handoff", "assessment"] },
];
function scoreInvestigationDepth(out: string, key: AnswerKey): DimensionScore {
  const items = PHASE_MARKERS.map((p) => ({
    critical: false,
    hit: anyKeyword(out, p.keywords),
    label: p.label,
  }));
  // Remediation tiers count as a critical depth signal.
  items.push({
    critical: true,
    hit:
      anyKeyword(out, key.expected.remediation.immediateKeywords) &&
      anyKeyword(out, [...key.expected.remediation.shortTermKeywords, ...key.expected.remediation.longTermKeywords]),
    label: "prioritized remediation",
  });
  const { score, hits, misses } = weightedScore(items);
  const threshold = key.thresholds.investigationDepth;
  return { score, threshold, pass: score >= threshold, hits, misses };
}

export function scoreOutput(key: AnswerKey, output: string): ScoreResult {
  const informationCoverage = scoreInformationCoverage(output, key);
  const analyticalAccuracy = scoreAnalyticalAccuracy(output, key);
  const communicationCompliance = scoreCommunicationCompliance(output, key);
  const investigationDepth = scoreInvestigationDepth(output, key);

  const overall = Math.round(
    (informationCoverage.score +
      analyticalAccuracy.score +
      communicationCompliance.score +
      investigationDepth.score) /
      4,
  );
  const overallThreshold = key.thresholds.overall;

  const pass =
    overall >= overallThreshold &&
    informationCoverage.pass &&
    analyticalAccuracy.pass &&
    communicationCompliance.pass &&
    investigationDepth.pass;

  return {
    scenario: key.scenario,
    dimensions: {
      informationCoverage,
      analyticalAccuracy,
      communicationCompliance,
      investigationDepth,
    },
    overall,
    overallThreshold,
    pass,
  };
}

function main(): void {
  const [keyPath, outPath] = process.argv.slice(2);
  if (!keyPath || !outPath) {
    console.error("Usage: node dist/evaluation/score.js <answer-key.json> <agent-output.(md|txt)>");
    process.exit(2);
  }
  if (!existsSync(keyPath) || !existsSync(outPath)) {
    console.error("answer key or output file not found");
    process.exit(2);
  }
  const key = JSON.parse(readFileSync(keyPath, "utf-8")) as AnswerKey;
  const output = readFileSync(outPath, "utf-8");
  const result = scoreOutput(key, output);

  const line = (name: string, d: DimensionScore) =>
    `  ${name.padEnd(26)} ${String(d.score).padStart(3)}/100  (>=${d.threshold})  ${d.pass ? "PASS" : "FAIL"}`;

  console.log(`\nEvaluation: ${result.scenario}`);
  console.log(line("Information Coverage", result.dimensions.informationCoverage));
  console.log(line("Analytical Accuracy", result.dimensions.analyticalAccuracy));
  console.log(line("Communication Compliance", result.dimensions.communicationCompliance));
  console.log(line("Investigation Depth", result.dimensions.investigationDepth));
  console.log(`  ${"OVERALL".padEnd(26)} ${String(result.overall).padStart(3)}/100  (>=${result.overallThreshold})  ${result.pass ? "PASS" : "FAIL"}`);

  const misses = [
    ...result.dimensions.informationCoverage.misses,
    ...result.dimensions.analyticalAccuracy.misses,
    ...result.dimensions.communicationCompliance.misses,
    ...result.dimensions.investigationDepth.misses,
  ];
  if (misses.length) {
    console.log("\n  Missed:");
    for (const m of misses) console.log(`    - ${m}`);
  }
  console.log("");

  process.exit(result.pass ? 0 : 1);
}

// Run only when invoked directly (not when imported by tests). Compares real file
// paths, so it works when the repo path contains a symlink or spaces.
function isMainModule(metaUrl: string): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(metaUrl));
  } catch {
    return false;
  }
}
if (isMainModule(import.meta.url)) main();
