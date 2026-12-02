/**
 * Catalog loader and lookup helpers.
 *
 * Loads the generated public catalog (catalog/ttc.json) and provides indexed
 * lookups used by the investigation tools: technique-by-id, technique-by-tactic,
 * and CloudTrail-event -> technique(s).
 */

import { readFileSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import type { Catalog, Technique } from "./types.js";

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

  for (const t of catalog.techniques) {
    byId.set(t.id, t);
    for (const ev of t.cloudtrailEvents) {
      const key = ev.toLowerCase();
      (byEvent.get(key) ?? byEvent.set(key, []).get(key)!).push(t);
    }
    for (const tac of t.tactics) {
      (byTactic.get(tac.id) ?? byTactic.set(tac.id, []).get(tac.id)!).push(t);
    }
  }

  const loaded: LoadedCatalog = { catalog, byId, byEvent, byTactic };
  if (!path) cached = loaded;
  return loaded;
}

/** Look up techniques that map to a given CloudTrail event ("service:ApiCall"). */
export function techniquesForEvent(event: string, path?: string): Technique[] {
  const { byEvent } = loadCatalog(path);
  return byEvent.get(event.toLowerCase()) ?? [];
}

/** Look up a technique by id (e.g. "T1496.A007"). */
export function techniqueById(id: string, path?: string): Technique | undefined {
  return loadCatalog(path).byId.get(id);
}

/** All techniques for a tactic id (e.g. "TA0003"). */
export function techniquesForTactic(tacticId: string, path?: string): Technique[] {
  return loadCatalog(path).byTactic.get(tacticId) ?? [];
}
