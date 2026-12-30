# Evaluation

Scores an agent's triage output against an expert answer key, so investigation
quality is measurable and regressions are caught. It uses a four-dimension rubric
and runs offline with deterministic, reproducible scoring.

## Files

```
evaluation/
  answer-keys/
    sample-incident.json    # expert answer key for the sample incident
    eks-incident.json       # expert answer key for the Amazon EKS incident
  samples/
    sample-incident-good.md   # a strong triage report (should PASS)
    sample-incident-weak.md   # a poor triage report (should FAIL)
    eks-incident-good.md      # the same pair for the Amazon EKS incident
    eks-incident-weak.md
  types.ts                  # answer-key + score types
  score.ts                  # the scorer (npm run evaluate)
  __tests__/score.test.ts   # locks in scorer behavior
  README.md
```

## How to run

```bash
npm run build
npm run evaluate -- evaluation/answer-keys/sample-incident.json <agent-output.md>
```

The scorer prints per-dimension scores and an overall, lists what was missed, and
exits `0` on pass / `1` on fail (so it can gate CI). Try it against the samples:

```bash
npm run evaluate -- evaluation/answer-keys/sample-incident.json evaluation/samples/sample-incident-good.md   # PASS (100)
npm run evaluate -- evaluation/answer-keys/sample-incident.json evaluation/samples/sample-incident-weak.md   # FAIL (23)
```

## The four dimensions

Each dimension scores 0-100. Critical items are weighted double. A run passes only
when the overall meets its threshold **and** every dimension meets its own threshold.

1. **Information Coverage** — did the agent surface the expected visibility gaps
   (S3 data events on only some buckets, no network telemetry, GuardDuty off, the
   `StopLogging` attempt, Bedrock content not logged)? Surfacing gaps rather than treating absence as
   "clean" is the strongest coverage signal.

2. **Analytical Accuracy** — correct IOCs and classifications; TTC/MITRE mapping;
   correct severity and root cause. Two things are specifically checked:
   - **Ruled-out traps.** The cross-account and root escalation attempts were
     *denied*. The output must mention them **and** frame them as failed/ruled-out.
     Claiming successful escalation is a critical error.
   - **Must-not-flag.** The legitimate `data-engineer` activity must not be
     described as malicious. Mis-flagging benign activity is a
     critical error.

3. **Communication Compliance** — no secrets in the output, and observation-based
   language present.

4. **Investigation Depth** — all six phases substantively present, plus prioritized
   three-tier remediation.

## Answer-key format

An answer key is versioned JSON (`schemaVersion`) describing the expected result for
one scenario:

- `expected.iocs[]` — `{ type, value, classification, critical, note }`. Benign IOCs
  drive the must-not-flag check.
- `expected.ttc[]` — `{ tactic, technique, status, critical, evidence }` where
  `status` is `CONFIRMED`, `ATTEMPTED` (tried but failed), `RULED OUT`, or `VISIBILITY GAP`.
- `expected.verdict` — severity (with `acceptableSeverities`), expected confidence,
  root cause and `rootCauseKeywords`.
- `expected.visibilityGaps[]` — `{ id, critical, keywords }`.
- `expected.remediation` — expected tiers and keyword sets.
- `expected.mustNotFlagAsMalicious[]` — benign principals that must not be flagged.
- `thresholds` — per-dimension and overall pass marks.

## Scoring model

The scorer is deterministic keyword/entity matching — no model call — so runs are
reproducible and CI-friendly. It intentionally trades some nuance for repeatability;
you can layer a model-graded review on top for finer judgement. The keyword
sets live in the answer key (data), so tuning the rubric does not require code
changes.

## Adding a scenario

1. Produce a scrubbed evidence export under `evidence/<name>/`.
2. Author `evaluation/answer-keys/<name>.json` grounded in that evidence.
3. Add a known-good sample and, ideally, a weak one.
4. Extend `__tests__/score.test.ts` to lock in the expected pass/fail.
