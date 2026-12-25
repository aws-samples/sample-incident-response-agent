/** Reads a web ACL. Match strings can hold a secret, so only names, actions, and address ranges leave this file. */

import {
  GetIPSetCommand,
  GetRuleGroupCommand,
  GetWebACLForResourceCommand,
  WAFV2Client,
  type FirewallManagerRuleGroup,
  type Rule,
  type RuleAction,
  type Statement,
} from "@aws-sdk/client-wafv2";
import type { Fact, NotRead } from "../exposure.js";
import type { WafRule, WebAcl } from "../waf.js";
import { read, type Clients } from "./aws-read.js";

type AnyRule = Pick<Rule, "Name" | "Action" | "OverrideAction" | "Statement">;

const EFFECTS: Record<string, WafRule["effect"]> = { Block: "block", Count: "nobody", Captcha: "nobody", Challenge: "nobody" };
/** An action that is new or missing counts as Allow. */
const effectOf = (action: RuleAction = {}) => EFFECTS[Object.keys(action)[0]] ?? "allow";

const byPriority = <T extends { Priority: number | undefined }>(rules: T[] = []) =>
  [...rules].sort((a, b) => (a.Priority ?? 0) - (b.Priority ?? 0));
const ofFirewallManager = (groups?: FirewallManagerRuleGroup[]): AnyRule[] =>
  byPriority(groups).map((g) => ({ Name: g.Name, OverrideAction: g.OverrideAction, Statement: g.FirewallManagerStatement }));

const unclear = (name: string, reason: string, effect: "allow" | "block" = "allow"): WafRule => ({ name, effect, callers: { unclear: reason } });

/** The web ACL of a resource, or null when it has none. */
export async function webAclOf(clients: Clients, ResourceArn: string | undefined): Promise<Fact<WebAcl | null>> {
  const waf = clients.get(WAFV2Client);
  const found = await read("wafv2:GetWebACLForResource", () => waf.send(new GetWebACLForResourceCommand({ ResourceArn })));
  if ("notRead" in found) {
    const call = `${found.notRead.call}, which also needs wafv2:GetWebACL and elasticloadbalancing:GetLoadBalancerWebACL`;
    return { notRead: { ...found.notRead, call } };
  }
  const acl = found.value.WebACL;
  if (!acl) return { value: null };

  const notRead: NotRead[] = [];
  const lists = new Map<string, Promise<unknown[] | undefined>>();
  /** The content of an IP set or a rule group. Undefined when it could not be read. */
  const contentOf = <T>(arn: string, action: string, fn: () => Promise<T[] | undefined>): Promise<T[] | undefined> => {
    const get = async () => {
      const content = await read(action, async () => {
        const items = await fn();
        if (!items) throw Object.assign(new Error("empty answer"), { name: "EmptyAnswer" });
        return items;
      });
      if ("value" in content) return content.value;
      notRead.push({ ...content.notRead, call: `${action} for ${arn.split("/").at(-2)}` });
      return undefined;
    };
    if (!lists.has(arn)) lists.set(arn, get());
    return lists.get(arn) as Promise<T[] | undefined>;
  };
  const addressesOf = (arn = "") =>
    contentOf(arn, "wafv2:GetIPSet", async () => {
      const [Name, Id] = arn.split("/").slice(-2);
      return (await waf.send(new GetIPSetCommand({ Name, Id, Scope: "REGIONAL" }))).IPSet?.Addresses;
    });

  const judge = async (name: string, action: RuleAction | undefined, s: Statement = {}): Promise<WafRule> => {
    const effect = effectOf(action);
    if (effect === "nobody") return { name, effect };
    if (effect === "block" && s.IPSetReferenceStatement) return unclear(name, "it blocks only the addresses of a list", effect);
    if (effect === "allow" && !action?.Allow) return unclear(name, "this tool does not know its action");
    if (s.RateBasedStatement) return unclear(name, "it counts requests", effect);
    if (s.LabelMatchStatement) return unclear(name, "it looks at labels of other rules", effect);
    const set = (effect === "block" ? s.NotStatement?.Statement : s)?.IPSetReferenceStatement;
    if (!set) {
      const nested = s.AndStatement || s.OrStatement || s.NotStatement;
      return unclear(name, nested ? "it combines conditions" : "it does not go by a list of addresses", effect);
    }
    if (set.IPSetForwardedIPConfig) return unclear(name, "it takes the address from a header, which the caller writes", effect);
    const ranges = await addressesOf(set.ARN);
    if (!ranges) return unclear(name, "its IP set could not be read", effect);
    return effect === "allow" ? { name, effect, callers: { in: ranges } } : { name, effect, callers: { notIn: ranges } };
  };

  const expand = async ({ Name: name = "", Action, OverrideAction, Statement: s }: AnyRule): Promise<WafRule[]> => {
    const managed = s?.ManagedRuleGroupStatement;
    const group = managed ?? s?.RuleGroupReferenceStatement;
    if (!group) return [await judge(name, Action, s)];
    if (OverrideAction?.Count) return [{ name, effect: "nobody" }];
    const overrides = new Map(group.RuleActionOverrides?.map((o) => [o.Name, o.ActionToUse]));
    if (managed) {
      if (managed.VendorName !== "AWS") return [unclear(name, "it is a rule group of another vendor")];
      const allows = [...overrides.values()].some((action) => effectOf(action) === "allow");
      return [allows ? unclear(name, "an override in this AWS managed rule group allows requests") : { name, effect: "nobody" }];
    }
    const arn = s?.RuleGroupReferenceStatement?.ARN ?? "";
    const inner = await contentOf(arn, "wafv2:GetRuleGroup", async () => (await waf.send(new GetRuleGroupCommand({ ARN: arn }))).RuleGroup?.Rules);
    if (!inner) return [unclear(name, "its rule group could not be read")];
    const counted = new Set(group.ExcludedRules?.map((r) => r.Name));
    const rules: WafRule[] = [];
    for (const r of byPriority(inner)) {
      const action = overrides.get(r.Name) ?? (counted.has(r.Name) ? { Count: {} } : r.Action);
      rules.push(await judge(`${name}/${r.Name}`, action, r.Statement));
    }
    return rules;
  };

  const rules: WafRule[] = [];
  for (const rule of [
    ...ofFirewallManager(acl.PreProcessFirewallManagerRuleGroups),
    ...byPriority(acl.Rules),
    ...ofFirewallManager(acl.PostProcessFirewallManagerRuleGroups),
  ]) {
    rules.push(...(await expand(rule)));
  }
  return { value: { name: acl.Name ?? "", defaultAction: acl.DefaultAction?.Block ? "block" : "allow", rules, notRead } };
}
