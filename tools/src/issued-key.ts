import type { CloudTrailEvent } from "./types.js";

/** The access key ID that an AssumeRole call returned, or "". It links a session to who asked for it. */
export function issuedKey(ev: CloudTrailEvent): string {
  const response = ev.raw.responseElements as { credentials?: { accessKeyId?: string } } | null | undefined;
  return response?.credentials?.accessKeyId ?? "";
}
