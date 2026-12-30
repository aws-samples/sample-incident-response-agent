# AWS Security Incident Response Case (Phase 6 output, on request)

A draft for a self-managed case in
[AWS Security Incident Response](https://docs.aws.amazon.com/security-ir/latest/userguide/create-a-self-managed-case.html),
with instructions for opening it.

## Format

Give the case as JSON in a code block:

```json
{
  "resolverType": "Self",
  "title": "[IR-2026-0042] Cluster administrator access granted to an unknown role",
  "description": "What happened: ...",
  "engagementType": "Investigation",
  "reportedIncidentStartDate": "2026-08-28T16:11:00Z",
  "impactedAccounts": ["111122223333"],
  "impactedServices": ["Amazon EKS"],
  "impactedAwsRegions": [{ "region": "us-east-1" }],
  "threatActorIpAddresses": [{ "ipAddress": "198.51.100.42" }],
  "watchers": [],
  "clientToken": "IR-2026-0042-1"
}
```

| Field | Rule |
|-------|------|
| `resolverType` | Always `Self`. |
| `title` | At most 300 characters. Starts with the ID of the investigation in brackets. |
| `description` | At most 8,000 characters of plain text, without Markdown links, HTML, or references such as `&amp;`. If the evidence has them, write them in another form and say so. |
| `engagementType` | `Investigation`, or `Security Incident` when the analyst has confirmed one. |
| `reportedIncidentStartDate` | Time of the earliest indicator, not of the triage. |
| `impactedAccounts` | 12-digit account IDs, at most 200. Only accounts that the membership covers, because the service refuses others. Name those in the description. |
| `impactedServices`, `impactedAwsRegions` | Name at least one of each. A service name has 2 to 50 letters, digits, spaces, and `-.():`. |
| `threatActorIpAddresses` | At most 200. Only addresses classified as confirmed unauthorized. Write IPv6 in full, in capital letters, without `::`. |
| `watchers` | Empty. The analyst adds people who should get email. |
| `clientToken` | The ID of the investigation and a number. It keeps a retry from opening a second case. After a timeout, run the same file again. Raise the number for a changed text, or after the earlier case was closed. |

The description answers these questions, in this order:

1. What happened?
2. Who reported it?
3. Who and what is affected?
4. What is the known impact?
5. How urgent is it, and is the access still active?
6. What can't the evidence show?

Use facts from the triage report only, with the same confidence. Leave out secrets.

## Instructions

Give the analyst these steps after the case, with the values filled in:

1. Review the case and save it as `case.json`. Opening it sends an email to your incident
   response team.
2. Check whether a case for this investigation is already open. Cases live in the membership
   account and its Region, which can differ from the account under investigation.

   ```bash
   aws security-ir list-cases --query "items[?caseStatus!='Closed'].[caseId,title]" \
     --profile <profile in the membership account> --region <Region of the membership>
   ```

3. If there is none, open the case:

   ```bash
   aws security-ir create-case --cli-input-json file://case.json \
     --profile <profile in the membership account> --region <Region of the membership>
   ```

   In the [console](https://console.aws.amazon.com/security-ir/), choose **Create case** and
   **Resolve case with my own incident response team**, and enter the same values.
4. A self-managed case doesn't engage AWS engineers. If you want their help, open the case in
   the console and choose
   [Get help from AWS](https://docs.aws.amazon.com/security-ir/latest/userguide/understand-case-types.html).
