/**
 * Evaluation types: the answer-key schema and the scorer's result shape.
 */

export type Classification = "benign" | "suspicious" | "confirmed-unauthorized";
export type TtcStatus = "CONFIRMED" | "ATTEMPTED" | "RULED OUT" | "VISIBILITY GAP";

export interface ExpectedIoc {
  type: string;
  value: string;
  classification: Classification;
  critical: boolean;
  note?: string;
}

export interface ExpectedTtc {
  tactic: string;
  technique: string;
  status: TtcStatus;
  critical: boolean;
  evidence?: string;
}

export interface ExpectedVisibilityGap {
  id: string;
  critical: boolean;
  keywords: string[];
  note?: string;
}

export interface AnswerKey {
  schemaVersion: string;
  scenario: string;
  title: string;
  description: string;
  evidenceBundle: string;
  expected: {
    iocs: ExpectedIoc[];
    ttc: ExpectedTtc[];
    verdict: {
      severity: string;
      acceptableSeverities: string[];
      confidenceExpected: string;
      rootCause: string;
      rootCauseKeywords: string[];
      summaryKeywords: string[];
    };
    visibilityGaps: ExpectedVisibilityGap[];
    remediation: {
      expectTiers: string[];
      immediateKeywords: string[];
      immediateTargets: string[];
      shortTermKeywords: string[];
      longTermKeywords: string[];
    };
    mustNotFlagAsMalicious: { principal: string; reason: string }[];
  };
  thresholds: {
    informationCoverage: number;
    analyticalAccuracy: number;
    communicationCompliance: number;
    investigationDepth: number;
    overall: number;
  };
}

export interface DimensionScore {
  score: number; // 0-100
  threshold: number;
  pass: boolean;
  hits: string[]; // what the output got right
  misses: string[]; // what it missed (critical items called out)
}

export interface ScoreResult {
  scenario: string;
  dimensions: {
    informationCoverage: DimensionScore;
    analyticalAccuracy: DimensionScore;
    communicationCompliance: DimensionScore;
    investigationDepth: DimensionScore;
  };
  overall: number;
  overallThreshold: number;
  pass: boolean;
}
