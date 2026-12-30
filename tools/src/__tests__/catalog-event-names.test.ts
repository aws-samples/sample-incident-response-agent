import { describe, it, expect } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { registerTools } from "../tools.js";
import type { EvidenceBackend } from "../types.js";

/** Call catalog_lookup the way a host does. */
async function lookup(event: string) {
  const server = new McpServer({ name: "tools", version: "0" });
  registerTools(server, {} as EvidenceBackend);
  const host = new Client({ name: "host", version: "0" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await Promise.all([server.connect(a), host.connect(b)]);
  const r = await host.callTool({ name: "catalog_lookup", arguments: { event } });
  return (JSON.parse((r.content as { text: string }[])[0].text) as { techniques: { id: string }[] }).techniques.map((t) => t.id);
}

describe("catalog_lookup with the CloudTrail event names", () => {
  it.each([
    ["logs:DeleteLogGroup", "T1562.008"],
    ["logs:DeleteLogStream", "T1562.008"],
    ["logs:PutRetentionPolicy", "T1562.008"],
    ["cognito-idp:SignUp", "T1496.003"],
    ["cognito-idp:ForgotPassword", "T1496.003"],
    ["sso:CreatePermissionSet", "T1098.003"],
    ["signin:SwitchRole", "T1199.A002"],
    ["signin:SwitchRole", "T1538"],
    ["s3:PutBucketLifecycle", "T1485.001"],
    ["rds:CopyDBSnapshot", "T1486.A003"],
    ["rds:CopyDBClusterSnapshot", "T1486.A003"],
  ])("%s finds %s", async (event, id) => {
    expect(await lookup(event)).toContain(id);
  });

  it.each([
    "cloudwatch:DeleteLogGroup",
    "cognito:SignUp",
    "sso-directory:CreatePermissionSet",
    "sts:SwitchRole",
    "s3:PutBucketLifecycleConfiguration",
    "rds:CopySnapshot",
  ])("no longer maps the name CloudTrail does not record, %s", async (event) => {
    expect(await lookup(event)).toEqual([]);
  });

  it("lists signin:SwitchRole once per technique", async () => {
    const ids = await lookup("signin:SwitchRole");
    expect(ids.sort()).toEqual(["T1199.A002", "T1538"]);
  });
});
