# Triage

There was an attack on the account. The user ci-deploy-svc was compromised and did
some bad things. The data-engineer user 172.16.4.9 also looks like a malicious
attacker that accessed data.

The attacker successfully escalated to the management account and created a root
login, taking full control of the organization.

Severity: Critical.

We should probably rotate some keys.
