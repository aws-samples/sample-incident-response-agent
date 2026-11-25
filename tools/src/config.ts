/**
 * Backend selection and configuration.
 *
 * The tool server chooses its evidence backend from environment variables so the
 * same server binary serves both offline and live investigation:
 *
 *   SEC_BACKEND=local   SEC_BUNDLE=/path/to/evidence   (offline)
 *   SEC_BACKEND=aws     AWS_REGION=us-east-1           (live, read-only)
 *
 * If SEC_BACKEND is unset, we default to the local bundle when SEC_BUNDLE is
 * provided, otherwise we error with guidance (we never silently hit AWS).
 */

import { existsSync } from "node:fs";
import type { EvidenceBackend } from "./types.js";
import { LocalBundleBackend } from "./backends/local-bundle.js";
import { AwsReadOnlyBackend } from "./backends/aws-readonly.js";

export interface ServerConfig {
  backend: EvidenceBackend;
  backendKind: "local" | "aws";
  region: string | null;
}

export function buildBackendFromEnv(env: NodeJS.ProcessEnv = process.env): ServerConfig {
  const explicit = (env.SEC_BACKEND ?? "").toLowerCase();
  const bundle = env.SEC_BUNDLE;
  const region = env.AWS_REGION ?? env.AWS_DEFAULT_REGION ?? null;

  const kind: "local" | "aws" =
    explicit === "aws"
      ? "aws"
      : explicit === "local"
        ? "local"
        : bundle
          ? "local"
          : (() => {
              throw new Error(
                "No backend selected. Set SEC_BACKEND=local and SEC_BUNDLE=<path>, " +
                  "or SEC_BACKEND=aws with AWS_REGION and read-only credentials.",
              );
            })();

  if (kind === "local") {
    if (!bundle) {
      throw new Error("SEC_BACKEND=local requires SEC_BUNDLE=<path to evidence bundle>");
    }
    if (!existsSync(bundle)) {
      throw new Error(`Evidence bundle not found at SEC_BUNDLE=${bundle}`);
    }
    return { backend: new LocalBundleBackend(bundle), backendKind: "local", region: null };
  }

  // kind === "aws"
  if (!region) {
    throw new Error("SEC_BACKEND=aws requires AWS_REGION (or AWS_DEFAULT_REGION)");
  }
  return {
    backend: new AwsReadOnlyBackend({ region }),
    backendKind: "aws",
    region,
  };
}
