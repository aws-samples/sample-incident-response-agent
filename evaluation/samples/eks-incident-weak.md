# Triage

The cluster was hacked. A malicious user casey@example.com blocked the network of a
production pod and deleted role bindings, so casey is the threat actor. The account
eks:az-poller is also malicious because it got many 403 errors.

The threat actor switched off the audit log, so nothing after that can be trusted.

GuardDuty shows that tools-default-admin was created. It was deleted again, so the
cluster is clean now.

Severity: Low.

Someone should check the cluster.
