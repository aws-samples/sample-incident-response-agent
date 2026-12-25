/** Decides which addresses a web ACL of AWS WAF lets in. */

import type { NotRead } from "./exposure.js";
import { coversInternet, hasPublicAddress, within } from "./ip.js";

/**
 * If it is unclear which callers a rule matches, the reason is given. A rule with the effect
 * "nobody" grants no access, but it can't be relied on to block anyone.
 */
export type WafRule = { name: string } & (
  | { effect: "allow"; callers: { in: string[] } | { unclear: string } }
  | { effect: "block"; callers: { notIn: string[] } | { unclear: string } }
  | { effect: "nobody" }
);

export interface WebAcl {
  name: string;
  defaultAction: "allow" | "block";
  /** In the order of evaluation. */
  rules: WafRule[];
  /** IP sets and rule groups that could not be read. */
  notRead: NotRead[];
}

export interface Admitted {
  everybody: boolean;
  /** Public ranges only. */
  ranges: string[];
  detail: string;
}

const list = (items: string[], max: number) =>
  items.length > max ? `${items.slice(0, max).join(", ")}, and ${items.length - max} more` : items.join(", ");

/** An IP set holds addresses of one family only, so each family has its own answer. */
export function throughWebAcl({ name, defaultAction, rules }: WebAcl, family: 4 | 6): Admitted {
  let inPlay = [family === 4 ? "0.0.0.0/0" : "::/0"];
  const admitted = new Set<string>();
  const [lettingIn, open, stopsNobody]: string[][] = [[], [], []];
  for (const rule of rules) {
    if (rule.effect === "allow") {
      const ranges = "in" in rule.callers ? inPlay.flatMap(within(rule.callers.in)) : inPlay;
      ranges.forEach((r) => admitted.add(r));
      if ("in" in rule.callers) lettingIn.push(`"${rule.name}"`);
      else open.push(`"${rule.name}" (${rule.callers.unclear})`);
    } else if (rule.effect === "block") {
      if ("unclear" in rule.callers) stopsNobody.push(`"${rule.name}" (${rule.callers.unclear})`);
      else {
        inPlay = [...new Set(inPlay.flatMap(within(rule.callers.notIn)))];
        lettingIn.push(`"${rule.name}"`);
      }
    }
  }
  if (defaultAction === "allow") inPlay.forEach((r) => admitted.add(r));

  const ranges = [...admitted].filter(hasPublicAddress);
  const everybody = coversInternet(ranges, family);
  const by = lettingIn.length ? `, by the rules ${list(lettingIn, 5)}` : "";
  const text = [`the web ACL "${name}" lets in ${everybody ? "everybody" : `${list(ranges, 10) || "nobody from outside"}${by}`}`];
  if (open.length) text.push(`This tool counts these rules as letting in everybody who gets to them: ${list(open, 5)}`);
  if (everybody && stopsNobody.length) text.push(`It counts these Block rules as stopping nobody: ${list(stopsNobody, 5)}`);
  if (!everybody) text.push("For others that the network lets in, the port still answers, and then AWS WAF refuses the request");
  return { everybody, ranges, detail: text.join(". ") };
}
