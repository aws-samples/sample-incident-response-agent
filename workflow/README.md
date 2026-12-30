# Investigation Workflow

The runtime-neutral specification of how the agent investigates. It defines the
behavior; any agent host (the bundled Kiro Crew or Codex adapter, a custom agent, or
a plain LLM chat with tool access) can consume it.

## Files

```
workflow/
  system-prompt.md            # the six-phase system prompt (the core behavior)
  communication-guidelines.md # analyst vs stakeholder writing rules
  eks-investigation.md        # checks for cases that involve an Amazon EKS cluster
  schemas/
    indicator-matrix.md       # Phase 3 output format
    ttc-coverage.md           # Phase 4 output format
    timeline.md               # Phase 4 output format
    triage-report.md          # Phase 5 / 6 output format
    security-ir-case.md       # Phase 6 output format, on request
```

## The six phases

| Phase | Name | Purpose | Primary tools |
|-------|------|---------|---------------|
| 1 | Case Intake | Capture the report, scope, and IOCs; surface data gaps | (analyst input) |
| 2 | Environment Baseline | Establish what "normal" looks like | `query_state`, `list_findings` |
| 3 | Indicator Analysis | Classify each IOC benign / suspicious / confirmed | `evidence_search`, `dns_search`, `network_search`, `s3_access_search`, `eks_audit_search`, `catalog_lookup` |
| 4 | Scope Determination | Pivot to find all related activity; bound the blast radius | `evidence_search`, `evidence_aggregate`, `exposure_check`, `dns_search`, `network_search`, `s3_access_search`, `eks_audit_search`, `catalog_lookup` |
| 5 | Triage Assessment | Synthesize a verdict, root cause, severity, remediation | `catalog_lookup` |
| 6 | Documentation & Handoff | Produce the analyst report and any stakeholder draft | (drafting) |

Phases run in order; later phases loop back when they surface new identities,
indicators, or unexplained events. See the loop-back rules in `system-prompt.md`.

## How the pieces connect

```
        evidence (evidence/)              catalog (catalog/)
   CloudTrail mgmt + data events        public TTC + MITRE mappings
   account state, findings,                      |
   DNS / flow / S3-access / EKS audit logs       |
              |                                   |
              v                                   v
        tool server (tools/)  ── evidence_search / aggregate / query_state
              |                   list_findings / dns_search / network_search
              |                   s3_access_search / eks_audit_search / exposure_check
              |                   catalog_lookup
              v
     workflow spec (this dir) ── six phases + schemas + comms rules
              |
              v
        agent host (adapters/: Kiro Crew, Codex, or any MCP-capable agent)
```

- **Evidence** comes from either the offline bundle or live read-only AWS, selected
  by the tool server's backend. The workflow does not care which; it just calls the
  tools.
- **The catalog** (`catalog_lookup`) resolves observed CloudTrail and Kubernetes audit
  events to TTC/MITRE techniques with detection and mitigation guidance, feeding Phases 3-5.
- **The schemas** define the structured artifacts each phase produces, so output is
  consistent and checkable (and so the evaluation suite can score it).

## Evidence sources and their limits

The workflow expects the agent to treat missing telemetry as a visibility gap, not
as proof of a clean environment. Known limits the agent should surface:

- CloudTrail management events cover roughly 90 days and are region-scoped via the
  live backend; the offline bundle has whatever was exported.
- CloudTrail **data** events (S3 object-level, Bedrock knowledge base) only exist
  where a trail was configured to capture them. They are not retrievable through the
  live backend's event-history lookup — use the bundle or a log store.
- Network telemetry (VPC Flow Logs) isn't read by the tool server, so network
  activity such as data leaving the account is a visibility gap.
- Amazon EKS writes the Kubernetes audit log of a cluster only while the `audit` log type is
  enabled. Earlier events stay until their retention ends or somebody deletes them. Commands
  typed into a pod session are never in it.
- Automated findings (`list_findings`) may be empty if no detector is enabled.

## Using the prompt

Load `system-prompt.md` as the system prompt for an agent that has the investigation
tool server (`tools/`) attached. The prompt references the schema files by name; include the
`schemas/` directory, `eks-investigation.md`, and `communication-guidelines.md` in the
agent's context (the Kiro Crew adapter does this automatically).


