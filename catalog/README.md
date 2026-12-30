# Threat Technique Catalog (public)

Maps AWS CloudTrail events and Kubernetes audit events to threat techniques and tactics,
with detection and mitigation guidance. The investigation tools use this to classify observed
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

## Kubernetes events

[`kubernetes-events.json`](./kubernetes-events.json) maps events of the Kubernetes audit log
to techniques in `ttc.json`. This repository maintains the mapping. Keep the `mitre` entries
that it uses when you replace the snapshot. Each row has these fields:

| field | description |
|-------|-------------|
| `id` | Technique id from `ttc.json`. A technique can have several rows. |
| `events[]` | `verb:resource` or `verb:resource/subresource`, the fields of an `eks_audit_search` event |
| `when` | Short condition, if the events belong to the technique only in some cases (optional) |
| `source` | Public page that names the action or the kind of object |

An event can map to several techniques. The details of the event show which of them apply.

## CloudTrail event names

Each `cloudtrailEvents` entry is `<service prefix>:<eventName>` in the form CloudTrail records
it, so a lookup with the event of a search result finds it. A few entries of the snapshot are
changed from the source to that form; `metadata.provenance` lists them. Keep those changes
when you replace the snapshot. Where CloudTrail's event name differs from the API name, the
CloudTrail name is used (for example `s3:PutBucketLifecycle` for the
`PutBucketLifecycleConfiguration` API). `signin:SwitchRole` maps to both `T1199.A002` and
`T1538`; both are candidates.

The Threat Technique Catalog for AWS still uses `T1562`, `T1562.007`, and `T1562.008`, which
MITRE ATT&CK now lists as `T1685`, `T1686.001`, and `T1685.002`.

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

# Only techniques with event mappings
npm run catalog:list -- --events

# Look up techniques for a CloudTrail event or a Kubernetes audit event
npm run catalog:list -- --event iam:CreateAccessKey
npm run catalog:list -- --event create:clusterrolebindings

# Look up a technique by id (includes detection + mitigation)
npm run catalog:list -- --id T1496.A007
```

Programmatic use:

```ts
import { techniquesForEvent, techniqueById } from "./catalog/load.js";

techniquesForEvent("bedrock:InvokeModel"); // -> [T1496.A007]
techniquesForEvent("get:pods/exec");       // -> [T1609]
techniqueById("T1098.001");                // -> Additional Cloud Credentials
```

## Files

```
catalog/
  ttc.json               # the bundled public catalog
  kubernetes-events.json # Kubernetes audit events and their techniques
  types.ts               # Technique / Catalog types
  load.ts                # loader + lookup helpers
  list.ts                # catalog:list reader
  README.md
```
