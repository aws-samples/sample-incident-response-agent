/**
 * Public Threat Technique Catalog (TTC) types.
 *
 * The catalog maps AWS CloudTrail event names to threat techniques and tactics,
 * with detection and mitigation guidance. Two sources feed it:
 *   - "aws-ttc": Threat Technique Catalog for AWS enrichment (public, TLP:CLEAR only)
 *   - "mitre":   public MITRE ATT&CK skeleton for techniques the TTC does not
 *                publish AWS-specific content for
 */

export type CatalogSource = "aws-ttc" | "mitre";

export interface TechniqueTactic {
  /** Tactic short name, e.g. "persistence" */
  shortName: string;
  /** Tactic display name, e.g. "Persistence" */
  name: string;
  /** MITRE tactic id, e.g. "TA0003" */
  id: string;
}

export interface Technique {
  /** Technique id, e.g. "T1098.001" or AWS sub-technique "T1496.A007" */
  id: string;
  /** Technique display name */
  name: string;
  /** One or more tactics this technique belongs to */
  tactics: TechniqueTactic[];
  /** Parent technique id when this is a sub-technique, else null */
  parentId: string | null;
  /** CloudTrail event names in "service:ApiCall" form (may be empty) */
  cloudtrailEvents: string[];
  /** AWS services referenced (may be empty) */
  awsServices: string[];
  /** Plain-text detection guidance (HTML stripped), may be empty */
  detection: string;
  /** Plain-text mitigation guidance (HTML stripped), may be empty */
  mitigation: string;
  /** Short plain-text description (HTML stripped), may be empty */
  description: string;
  /** Public MITRE ATT&CK URL when available */
  mitreUrl: string | null;
  /** Public TTC page URL when available (aws-ttc source only) */
  ttcUrl: string | null;
  /** Where this entry's content came from */
  source: CatalogSource;
}

export interface Catalog {
  metadata: {
    generatedAt: string;
    /** How the aws-ttc entries were derived */
    provenance: string;
    license: string;
    attribution: string;
    counts: {
      total: number;
      awsTtc: number;
      mitre: number;
      withCloudtrailEvents: number;
    };
  };
  techniques: Technique[];
}
