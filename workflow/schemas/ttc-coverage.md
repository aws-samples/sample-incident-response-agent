# TTC / MITRE Coverage (Phase 4 output)

Records, for each threat tactic, whether it was confirmed, ruled out, or left as a
visibility gap. Negative findings are as important as positive ones: they bound the
blast radius and expose where the evidence cannot answer the question.

## Format

For each tactic observed or considered:

| Tactic | Technique (MITRE id) | Status | Evidence |
|--------|----------------------|--------|----------|

- **Tactic** — an TTC / MITRE ATT&CK tactic (Initial Access, Discovery,
  Persistence, Privilege Escalation, Defense Evasion, Credential Access,
  Collection, Exfiltration, Impact, etc.).
- **Technique (MITRE id)** — resolved via `catalog_lookup`. Include the id even for
  ruled-out tactics.
- **Status** — one of: `CONFIRMED`, `RULED OUT`, `VISIBILITY GAP`.
- **Evidence** —
  - CONFIRMED: the specific events (with times/principals) that establish it.
  - RULED OUT: the exact searches performed and that they returned zero results,
    from an available source, over a window that covers the question, not truncated.
  - VISIBILITY GAP: which log source is missing and what therefore cannot be
    determined.

## Rules

- Every tactic that the scenario could plausibly involve must appear with a status.
  Do not omit a tactic simply because it was not observed — mark it RULED OUT with
  the search, or VISIBILITY GAP with the reason.
- RULED OUT requires a real search. "Persistence RULED OUT — searched CreateUser,
  CreateAccessKey, CreateRole, PutRolePolicy over the whole incident window: 0 results,
  source available, not truncated" is valid; "Persistence RULED OUT" alone is not.
- A 0 from an unavailable source, from a window that does not cover the question, or
  from a truncated result is a VISIBILITY GAP, not RULED OUT.
- Use `catalog_lookup` to resolve events to techniques rather than mapping from memory.

## Example

| Tactic | Technique (MITRE id) | Status | Evidence |
|--------|----------------------|--------|----------|
| Discovery | T1087.004 | CONFIRMED | ListUsers, ListRoles from 198.51.100.42 at 03:13 |
| Persistence | T1136.003 | CONFIRMED | CreateUser backup-monitor-svc at 03:23 |
| Privilege Escalation | T1098.003 | CONFIRMED | AttachUserPolicy AdministratorAccess at 03:24 |
| Lateral Movement | T1021 | RULED OUT | Searched cross-account AssumeRole across regions: only denied attempts, 0 successful |
| Collection | T1530 | VISIBILITY GAP | S3 data events not enabled on 3 of 5 buckets; object-level access there cannot be confirmed |
