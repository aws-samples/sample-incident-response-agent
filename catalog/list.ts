/**
 * catalog:list — human-readable view of the public TTC catalog.
 *
 * Usage:
 *   npm run catalog:list                 # summary + techniques grouped by tactic
 *   npm run catalog:list -- --events     # only techniques that have events
 *   npm run catalog:list -- --event iam:CreateAccessKey   # lookup by event
 *   npm run catalog:list -- --event create:pods/exec      # lookup by Kubernetes audit event
 *   npm run catalog:list -- --id T1496.A007               # lookup by technique id
 */

import { loadCatalog, NO_MAPPING, techniquesForEvent, techniqueById } from "./load.js";
import type { Technique } from "./types.js";

function printTechnique(t: Technique, indent = ""): void {
  const tactics = t.tactics.map((x) => x.name).join(", ") || "(none)";
  console.log(`${indent}${t.id}  ${t.name}  [${t.source}]`);
  console.log(`${indent}  tactics: ${tactics}`);
  if (t.cloudtrailEvents.length) {
    console.log(`${indent}  events:  ${t.cloudtrailEvents.join(", ")}`);
  }
  for (const row of t.kubernetesEvents ?? []) {
    const when = row.when ? ` (when ${row.when})` : "";
    console.log(`${indent}  k8s:     ${row.events.join(", ")}${when}`);
  }
  const url = t.ttcUrl ?? t.mitreUrl;
  if (url) console.log(`${indent}  ref:     ${url}`);
}

function main(): void {
  const args = process.argv.slice(2);

  const eventIdx = args.indexOf("--event");
  if (eventIdx !== -1) {
    const ev = args[eventIdx + 1];
    const matches = techniquesForEvent(ev);
    console.log(`Techniques for event "${ev}": ${matches.length}`);
    for (const t of matches) printTechnique(t, "  ");
    if (!matches.length) console.log(`  ${NO_MAPPING}`);
    return;
  }

  const idIdx = args.indexOf("--id");
  if (idIdx !== -1) {
    const id = args[idIdx + 1];
    const t = techniqueById(id);
    if (!t) {
      console.log(`No technique found with id ${id}`);
      return;
    }
    printTechnique(t);
    if (t.description) console.log(`  description: ${t.description}`);
    if (t.detection) console.log(`  detection:   ${t.detection}`);
    if (t.mitigation) console.log(`  mitigation:  ${t.mitigation}`);
    return;
  }

  const eventsOnly = args.includes("--events");
  const { catalog } = loadCatalog();
  const m = catalog.metadata;

  console.log("Threat Technique Catalog for AWS (public)");
  console.log(`  generated:   ${m.generatedAt}`);
  console.log(`  license:     ${m.license}`);
  console.log(
    `  techniques:  ${m.counts.total} (aws-ttc ${m.counts.awsTtc}, mitre ${m.counts.mitre}, with CloudTrail events ${m.counts.withCloudtrailEvents})`,
  );
  console.log("");

  // Group by tactic (by first tactic listed), stable ordered by tactic id.
  const byTacticName = new Map<string, Technique[]>();
  for (const t of catalog.techniques) {
    if (eventsOnly && !t.cloudtrailEvents.length && !t.kubernetesEvents) continue;
    const tac = t.tactics[0]?.name ?? "(untagged)";
    (byTacticName.get(tac) ?? byTacticName.set(tac, []).get(tac)!).push(t);
  }

  for (const tac of [...byTacticName.keys()].sort()) {
    const list = byTacticName.get(tac)!;
    console.log(`== ${tac} (${list.length}) ==`);
    for (const t of list) printTechnique(t, "  ");
    console.log("");
  }
}

main();
