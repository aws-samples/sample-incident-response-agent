# Threat Technique Catalog (public)

Maps AWS CloudTrail event names to threat techniques and tactics, with detection
and mitigation guidance. The investigation tools use this to classify observed
activity, and the evaluation suite uses it to check technique/tactic mapping.

The data file is [`ttc.json`](./ttc.json), a generated snapshot of the public
catalog. Its `metadata` block records when it was generated and its sources.

## Sources and provenance

Each technique entry carries a `source` field:

| source | meaning |
|--------|---------|
| `aws-ttc` | AWS-specific enrichment from the Threat Technique Catalog for AWS, including CloudTrail event mappings and detection/mitigation guidance. |
| `mitre` | A hand-authored skeleton (id, name, tactics, MITRE URL, generic guidance) for techniques the TTC does not publish AWS-specific content for. Contains only public MITRE ATT&CK information. |

`aws-ttc` entries contain only content published in the public
[Threat Technique Catalog for AWS](https://aws-samples.github.io/threat-technique-catalog-for-aws/)
(TLP:CLEAR). Deprecated and candidate techniques are excluded.

## License and attribution

- This catalog is distributed under **MIT-0** (see repository `LICENSE`).
- Derived from the Threat Technique Catalog for AWS:
  https://aws-samples.github.io/threat-technique-catalog-for-aws/
- Includes material from **MITRE ATT&CK®**. © The MITRE Corporation. ATT&CK is a
  registered trademark of The MITRE Corporation.

Each entry links back to its public source page (`ttcUrl` and/or `mitreUrl`).

## Schema

`ttc.json`:

```
{
  "metadata": { generatedAt, provenance, license, attribution, counts },
  "techniques": [ Technique, ... ]
}
```

`Technique` (see [`types.ts`](./types.ts)):

| field | description |
|-------|-------------|
| `id` | Technique id, e.g. `T1098.001` or AWS sub-technique `T1496.A007` |
| `name` | Display name |
| `tactics[]` | `{ shortName, name, id }` — a technique may map to several tactics |
| `parentId` | Parent technique id for sub-techniques, else `null` |
| `cloudtrailEvents[]` | CloudTrail events in `service:ApiCall` form (may be empty) |
| `awsServices[]` | AWS services referenced (may be empty) |
| `detection` | Plain-text detection guidance (HTML stripped) |
| `mitigation` | Plain-text mitigation guidance (HTML stripped) |
| `description` | Short plain-text description |
| `mitreUrl` | Public MITRE ATT&CK URL, if available |
| `ttcUrl` | Public TTC page URL (aws-ttc entries) |
| `source` | `aws-ttc` or `mitre` |

## Usage

```bash
npm run build

# Summary grouped by tactic
npm run catalog:list

# Only techniques with CloudTrail event mappings
npm run catalog:list -- --events

# Look up techniques for a CloudTrail event
npm run catalog:list -- --event iam:CreateAccessKey

# Look up a technique by id (includes detection + mitigation)
npm run catalog:list -- --id T1496.A007
```

Programmatic use:

```ts
import { techniquesForEvent, techniqueById } from "./catalog/load.js";

techniquesForEvent("bedrock:InvokeModel"); // -> [T1496.A007]
techniqueById("T1098.001");                // -> Additional Cloud Credentials
```

## Files

```
catalog/
  ttc.json               # the bundled public catalog
  types.ts               # Technique / Catalog types
  load.ts                # loader + lookup helpers
  list.ts                # catalog:list reader
  README.md
```
