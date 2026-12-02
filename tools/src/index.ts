#!/usr/bin/env node
/**
 * Incident Response Agent - Tool Server (MCP, stdio).
 *
 * Read-only investigation tools over CloudTrail, IAM, EC2, GuardDuty, S3, and the
 * public TTC catalog. Backend is chosen from the environment:
 *
 *   SEC_BACKEND=local SEC_BUNDLE=/path/to/evidence   (offline)
 *   SEC_BACKEND=aws   AWS_REGION=us-east-1           (live, read-only)
 *
 * Launch (after `npm run build`):
 *   SEC_BACKEND=local SEC_BUNDLE=... node dist/tools/src/index.js
 */

import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { buildBackendFromEnv } from "./config.js";
import { registerTools } from "./tools.js";

export const VERSION = "0.1.0";

export async function main(): Promise<void> {
  let config;
  try {
    config = buildBackendFromEnv();
  } catch (err) {
    console.error(`[tool-server] configuration error: ${(err as Error).message}`);
    process.exit(1);
  }

  const server = new McpServer({
    name: "incident-response-tools",
    version: VERSION,
  });

  registerTools(server, config.backend);

  const transport = new StdioServerTransport();
  await server.connect(transport);

  // stderr is safe for logs; stdout is reserved for the MCP protocol.
  console.error(
    `[tool-server] ready (backend=${config.backendKind}, ${config.backend.name})`,
  );
}

/**
 * True when this file is the script Node was asked to run (not imported by tests).
 * Compares real file paths, so it works when the repo path contains a symlink
 * (macOS /var -> /private/var, a symlinked home or workspace) or spaces.
 */
function isMainModule(metaUrl: string): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(metaUrl));
  } catch {
    return false;
  }
}

if (isMainModule(import.meta.url)) {
  main().catch((err) => {
    console.error(`[tool-server] fatal: ${(err as Error).message}`);
    process.exit(1);
  });
}
