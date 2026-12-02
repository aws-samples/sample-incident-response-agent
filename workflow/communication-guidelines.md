# Communication Guidelines

Investigations produce two kinds of writing with different audiences and rules. The
agent keeps them distinct.

## Two audiences

### Analyst-facing (the triage report)

The internal deliverable for the security team. It carries full technical detail and
standard incident-response terminology. Words like *compromised*, *unauthorized*,
*malicious*, *attacker*, and *suspicious* are appropriate here — precision matters
more than tone. This is the `triage-report.md` output.

### Stakeholder-facing (optional message to a resource owner or customer)

A message to the party who owns the affected environment. Its job is to tell them
what was observed, what was confirmed, and what to do — clearly, accurately, and
without causing unnecessary alarm or implying conclusions the evidence does not
support.

## Rules for stakeholder-facing messages

1. **Lead with observation, not accusation.** Describe what was seen in the logs and
   what was confirmed, rather than asserting intent. "Activity was observed from an
   IP address not associated with your normal operations" rather than "an attacker
   broke in."

2. **Do not expose investigation methodology or tooling.** Do not name the specific
   tools, internal systems, queries, or data sources used to reach the finding.
   Describe the finding, not the plumbing.

3. **Avoid legal and definitive conclusions.** Prefer measured language:
   *unauthorized activity*, *unusual activity*, *unexpected access* over *breach*,
   *attack*, or *crime*. You are reporting technical findings, not rendering a legal
   determination.

4. **Be specific and actionable.** Give the owner concrete steps with priority:
   what to do now, what to do soon, and what to change to prevent recurrence. Vague
   guidance is not helpful in an incident.

5. **State scope and limits honestly.** If a visibility gap means something could not
   be confirmed, say so plainly rather than implying certainty.

6. **Never include secrets.** No secret access keys, session tokens, or bearer
   tokens. Access key IDs, account IDs, IP addresses, usernames, and resource names
   are identifiers and may be included where relevant.

## Suggested language

| Prefer | Instead of |
|--------|-----------|
| unauthorized activity | attack, breach |
| unexpected / unrecognized access | intrusion, hack |
| activity from an unrecognized source | the attacker's activity |
| we observed / logs show | we know / they did |
| recommended actions | demands, orders |

These are defaults for a general audience, not a fixed policy. Adapt the tone to the
relationship and context, keeping the six rules above intact.

## Structure for a stakeholder message

```
## What we observed
<plain description of the activity, tied to what the logs show>

## What this means
<the significance, at the owner's level — no methodology>

## Recommended actions
1. Immediate: <stop active access>
2. Soon: <close the gap>
3. Ongoing: <prevent recurrence>

## What we could not determine
<any visibility gaps that limit the assessment>
```

Present every stakeholder-facing message as a draft for human review before it is
sent.
