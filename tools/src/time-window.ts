/**
 * Time-window parsing shared by every evidence backend.
 *
 * `since` / `until` arrive from the agent as free-form ISO 8601 strings. Comparing
 * them to event times as plain strings is wrong for two common inputs:
 *   - a date-only `until` ("2026-08-28") sorts before every event on that day, so
 *     the whole final day is silently excluded; and
 *   - timestamps with a UTC offset ("…T12:10:35-04:00") do not sort correctly
 *     against "Z" timestamps.
 * This module parses both bounds to instants so filtering is correct, and treats a
 * date-only `until` as the END of that day (inclusive), which is what an analyst
 * asking for "through 2026-08-28" means. A time without a zone is read as UTC, so the
 * answer does not depend on the time zone of the server.
 */

export interface TimeWindow {
  /** Inclusive lower bound, epoch ms; undefined = unbounded. */
  sinceMs?: number;
  /** Inclusive upper bound, epoch ms; undefined = unbounded. */
  untilMs?: number;
}

const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;
const NO_ZONE = /^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)$/;
const DAY_MS = 24 * 60 * 60 * 1000;

function parseBound(value: string, field: "since" | "until"): number {
  const trimmed = value.trim();
  if (DATE_ONLY.test(trimmed)) {
    // Date-only values are interpreted in UTC. `since` starts the day; `until`
    // ends it (inclusive), so "until 2026-08-28" includes events on the 28th.
    const startOfDay = Date.parse(`${trimmed}T00:00:00Z`);
    if (Number.isNaN(startOfDay)) throw invalid(value, field);
    return field === "since" ? startOfDay : startOfDay + DAY_MS - 1;
  }
  // A date and time without a zone ("2026-08-28T10:00" or "2026-08-28 10:00") is UTC,
  // like CloudTrail times. Date.parse would read it in the server's local zone.
  const zoneless = NO_ZONE.exec(trimmed);
  const ms = Date.parse(zoneless ? `${zoneless[1]}T${zoneless[2]}Z` : trimmed);
  if (Number.isNaN(ms)) throw invalid(value, field);
  return ms;
}

/** The bounds of a window as ISO 8601 UTC times; null where it is unbounded. */
export function windowBounds(w: TimeWindow): { start: string | null; end: string | null } {
  const iso = (ms: number | undefined) => (ms === undefined ? null : new Date(ms).toISOString());
  return { start: iso(w.sinceMs), end: iso(w.untilMs) };
}

function invalid(value: string, field: string): Error {
  return new Error(
    `Invalid ${field} "${value}". Use ISO 8601, e.g. 2026-08-28T16:00:00Z or 2026-08-28.`,
  );
}

/** Parse a query's since/until into an inclusive window of instants. */
export function resolveWindow(q: { since?: string; until?: string }): TimeWindow {
  const w: TimeWindow = {};
  if (q.since) w.sinceMs = parseBound(q.since, "since");
  if (q.until) w.untilMs = parseBound(q.until, "until");
  if (w.sinceMs !== undefined && w.untilMs !== undefined && w.sinceMs > w.untilMs) {
    throw new Error(`since (${q.since}) is after until (${q.until}).`);
  }
  return w;
}

/** True when an event time falls inside the window. Unparseable times never match a bounded window. */
export function inWindow(eventTime: string, w: TimeWindow): boolean {
  if (w.sinceMs === undefined && w.untilMs === undefined) return true;
  const t = Date.parse(eventTime);
  if (Number.isNaN(t)) return false;
  if (w.sinceMs !== undefined && t < w.sinceMs) return false;
  if (w.untilMs !== undefined && t > w.untilMs) return false;
  return true;
}
