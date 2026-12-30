/**
 * Catalog loader and lookup helpers.
 *
 * Loads the generated public catalog (catalog/ttc.json) and the mapping of Kubernetes
 * audit events beside it (catalog/kubernetes-events.json). Provides indexed lookups used
 * by the investigation tools: technique-by-id, technique-by-tactic, and event ->
 * technique(s) for CloudTrail and Kubernetes events.
 */

import { readFileSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import type { Catalog, KubernetesEvents, Technique } from "./types.js";

const HERE = dirname(fileURLToPath(import.meta.url));

function resolveCatalogPath(): string {
  // Compiled location is dist/catalog/; the data file lives in the repo catalog/.
  const candidates = [
    join(HERE, "ttc.json"),
    join(HERE, "..", "..", "catalog", "ttc.json"),
    join(process.cwd(), "catalog", "ttc.json"),
  ];
  for (const c of candidates) if (existsSync(c)) return c;
  throw new Error(
    "catalog/ttc.json not found. It ships with the repository; restore it from a fresh clone.",
  );
}

let cached: LoadedCatalog | null = null;

export interface LoadedCatalog {
  catalog: Catalog;
  byId: Map<string, Technique>;
  byEvent: Map<string, Technique[]>;
  byTactic: Map<string, Technique[]>;
}

export function loadCatalog(path?: string): LoadedCatalog {
  if (cached && !path) return cached;
  const p = path ?? resolveCatalogPath();
  const catalog = JSON.parse(readFileSync(p, "utf-8")) as Catalog;

  const byId = new Map<string, Technique>();
  const byEvent = new Map<string, Technique[]>();
  const byTactic = new Map<string, Technique[]>();
  const addEvent = (ev: string, t: Technique) => {
    const key = ev.toLowerCase();
    (byEvent.get(key) ?? byEvent.set(key, []).get(key)!).push(t);
  };

  for (const t of catalog.techniques) {
    byId.set(t.id, t);
    // A copy, so that a lookup by CloudTrail event doesn't return the Kubernetes rows.
    for (const ev of t.cloudtrailEvents) addEvent(ev, { ...t });
    for (const tac of t.tactics) {
      (byTactic.get(tac.id) ?? byTactic.set(tac.id, []).get(tac.id)!).push(t);
    }
  }

  const mapping = join(dirname(p), "kubernetes-events.json");
  const rows = JSON.parse(readFileSync(mapping, "utf-8")) as KubernetesEvents[];
  for (const { id, ...row } of rows) {
    const t = byId.get(id);
    if (!t) throw new Error(`catalog/kubernetes-events.json names ${id}, which is not in catalog/ttc.json.`);
    // A lookup by event returns only the row that matched, so its condition is clear.
    for (const ev of row.events) addEvent(ev, { ...t, kubernetesEvents: [row] });
    t.kubernetesEvents = [...(t.kubernetesEvents ?? []), row];
  }

  const loaded: LoadedCatalog = { catalog, byId, byEvent, byTactic };
  if (!path) cached = loaded;
  return loaded;
}

/** The note that a lookup by event returns when it finds nothing. */
export const NO_MAPPING =
  "The catalog has no mapping for this event. That does not make the event harmless. Check the form: " +
  "service:ApiCall, or verb:resource with the resource in plural and without its API group.";

/**
 * Look up techniques that map to a CloudTrail event ("service:ApiCall") or an event of the
 * Kubernetes audit log ("verb:resource" or "verb:resource/subresource").
 */
export function techniquesForEvent(event: string, path?: string): Technique[] {
  const { byEvent } = loadCatalog(path);
  return byEvent.get(event.trim().toLowerCase()) ?? [];
}

/** Look up a technique by id (e.g. "T1496.A007"). */
export function techniqueById(id: string, path?: string): Technique | undefined {
  return loadCatalog(path).byId.get(id);
}

/** All techniques for a tactic id (e.g. "TA0003"). */
export function techniquesForTactic(tacticId: string, path?: string): Technique[] {
  return loadCatalog(path).byTactic.get(tacticId) ?? [];
}
