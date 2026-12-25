import { describe, it, expect } from "vitest";
import { throughWebAcl, type WafRule, type WebAcl } from "../waf.js";
import { ANY, CLOSED, fail, LISTED, network, SECRET, stubbed, type Answers } from "./exposure-stubs.js";
import { acl, Allow, CASES, group, groupWith, inSet, None, not, rule } from "./exposure-waf-cases.js";

const OFFICE = "198.51.100.0/24";
const PARTNER = "203.0.113.0/24";
const allow = (...ranges: string[]): WafRule => ({ name: "allow", effect: "allow", callers: { in: ranges } });
const blockOthers = (...ranges: string[]): WafRule => ({ name: "block", effect: "block", callers: { notIn: ranges } });
const unclear = (effect: "allow" | "block"): WafRule => ({ name: "unclear", effect, callers: { unclear: "the reason" } });
const through = (defaultAction: WebAcl["defaultAction"], rules: WafRule[], family: 4 | 6 = 4) =>
  throughWebAcl({ name: "site", defaultAction, rules, notRead: [] }, family);

describe("the addresses that a web ACL lets in", () => {
  it.each<[string, WebAcl["defaultAction"], WafRule[], string[]]>([
    ["only the default action", "allow", [], ["0.0.0.0/0"]],
    ["nobody", "block", [], []],
    ["two lists", "block", [allow(OFFICE), allow(PARTNER)], [OFFICE, PARTNER]],
    ["the smaller of two nested ranges", "allow", [blockOthers(OFFICE), blockOthers("198.51.100.8/29", PARTNER)], ["198.51.100.8/29"]],
    ["only who is still in play", "block", [blockOthers(OFFICE), allow(PARTNER, "198.51.100.7/32")], ["198.51.100.7/32"]],
    ["everybody who gets to an unclear Allow", "block", [blockOthers(OFFICE), unclear("allow")], [OFFICE]],
    ["everybody, when an unclear Allow comes first", "block", [unclear("allow"), blockOthers(OFFICE)], ["0.0.0.0/0"]],
    ["everybody, after an unclear Block", "allow", [unclear("block")], ["0.0.0.0/0"]],
    ["two lists, when one was let in first", "allow", [allow(PARTNER), blockOthers(OFFICE)], [PARTNER, OFFICE]],
    ["a single address that two rules name", "block", [blockOthers("198.51.100.7/32"), allow("198.51.100.7/32")], ["198.51.100.7/32"]],
    ["the upper half of the internet", "block", [allow("128.0.0.0/1")], ["128.0.0.0/1"]],
    ["the lower half of the internet", "block", [allow("0.0.0.0/1")], ["0.0.0.0/1"]],
    ["no private range", "block", [allow("10.0.0.0/8", OFFICE)], [OFFICE]],
  ])("%s", (_name, defaultAction, rules, ranges) => {
    expect(through(defaultAction, rules).ranges).toEqual(ranges);
  });

  it("judges each address family on its own, and two halves as everybody", () => {
    expect(through("block", [allow(OFFICE)], 6)).toMatchObject({ everybody: false, ranges: [] });
    expect(through("allow", [blockOthers("2001:db8::/32")], 6).ranges).toEqual(["2001:db8::/32"]);
    expect(through("allow", [], 6).everybody).toBe(true);
    expect(through("block", [allow("0.0.0.0/1"), allow("128.0.0.0/1")]).everybody).toBe(true);
  });

  it("stays small when many Block rules name ranges inside each other", () => {
    const rules = Array.from({ length: 30 }, (_, i) => blockOthers(`2600::/${16 + 2 * i}`, `2600::/${17 + 2 * i}`));
    expect(through("allow", rules, 6).ranges.length).toBeLessThan(3);
  });

  it("names the rules, and says that the port still answers", () => {
    expect(through("block", [allow(OFFICE)]).detail).toBe(
      `the web ACL "site" lets in ${OFFICE}, by the rules "allow". For others that the network lets in, the port still answers, and then AWS WAF refuses the request`,
    );
    expect(through("block", [unclear("allow")]).detail).toContain('letting in everybody who gets to them: "unclear" (the reason)');
    expect(through("allow", [unclear("block")]).detail).toContain('stopping nobody: "unclear" (the reason)');
  });

  it("judges long lists in a moment", () => {
    const many = Array.from({ length: 10_000 }, (_, i) => `203.${i >> 8}.${i & 255}.1/32`);
    const start = Date.now();
    expect(through("block", [allow(...many)]).ranges).toHaveLength(10_000);
    expect(Date.now() - start).toBeLessThan(5000);
  });
});

describe("AWS WAF in front of an Application Load Balancer", () => {
  const { kind, id, open } = CASES[0];
  const check = (changes: Answers) => stubbed(kind, { ...network, ...open, ...changes }, id);
  const stepOf = ({ result }: Awaited<ReturnType<typeof check>>) => result.paths[0].steps.find((s) => s.step === "AWS WAF")!;

  it("names a Block rule for a list, which it does not count", async () => {
    const { result } = await check(acl("Allow", [rule("blocked", { Action: { Block: {} } }, inSet("office"))]));
    expect(result.verdict).toBe(ANY);
    expect(result.paths[0].steps.at(-1)?.detail).toContain('"blocked" (it blocks only the addresses of a list)');
  });

  it("keeps the ranges that both the network and the web ACL let in", async () => {
    const DescribeSecurityGroups = () => ({
      SecurityGroups: [{ IpPermissions: [{ IpProtocol: "tcp", FromPort: 443, ToPort: 443, IpRanges: [{ CidrIp: "198.51.100.0/28" }, { CidrIp: PARTNER }] }] }],
    });
    const { result } = await check({ ...acl("Block", [rule("office", Allow, inSet("office"))]), DescribeSecurityGroups });
    expect(result.openings).toEqual([{ protocol: "tcp", fromPort: 443, toPort: 443, source: "198.51.100.0/28" }]);
  });

  it("explains a web ACL that lets nobody in", async () => {
    const answer = await check(acl("Block"));
    expect(answer.result).toMatchObject({ verdict: LISTED, openings: [], notRead: [] });
    expect(stepOf(answer).detail).toContain("The port still answers");
    const closed = await check({ ...acl("Block"), DescribeRouteTables: () => ({ RouteTables: [{ Routes: [] }] }) });
    expect(closed.result.verdict).toBe(CLOSED);
    expect(stepOf(closed).detail).not.toContain("The port still answers");
  });

  it("names the action when AWS WAF is refused, and keeps the verdict", async () => {
    const answer = await check({ GetWebACLForResource: fail("AccessDeniedException") });
    expect(stepOf(answer).result).toBe("not read");
    expect(answer.result.verdict).toBe(ANY);
    expect(answer.result.notRead).toMatchObject([{ action: "wafv2:GetWebACLForResource", reason: "AccessDeniedException" }]);
    expect(answer.result.notRead[0].call).toContain("elasticloadbalancing:GetLoadBalancerWebACL");
  });

  it("names the IP set that could not be read, and its rule", async () => {
    const answer = await check({ ...acl("Block", [rule("allow-office", Allow, inSet("office"))]), GetIPSet: fail("AccessDeniedException") });
    expect(answer.result.notRead).toEqual([{ call: "wafv2:GetIPSet for office", action: "wafv2:GetIPSet", reason: "AccessDeniedException" }]);
    expect(stepOf(answer).detail).toContain('"allow-office" (its IP set could not be read)');
  });

  it("reads each IP set and each group once", async () => {
    const rules = [1, 2].flatMap((n) => [rule(`list-${n}`, Allow, inSet("office")), rule(`group-${n}`, None, group())]);
    const { calls } = await check({ ...acl("Block", rules), ...groupWith(rule("inner", Allow, inSet("office"))) });
    const input = (command: string) => calls.filter((c) => c.command === command).map((c) => c.input);
    expect(input("GetIPSet")).toEqual([{ Name: "office", Id: "0example", Scope: "REGIONAL" }]);
    expect(input("GetRuleGroup")).toHaveLength(1);
  });

  it("asks only for an Application Load Balancer", async () => {
    const [lb] = (open.DescribeLoadBalancers({}) as { LoadBalancers: object[] }).LoadBalancers;
    const { calls, result } = await check({ DescribeLoadBalancers: () => ({ LoadBalancers: [{ ...lb, Type: "network" }] }) });
    expect(calls.map((c) => c.service)).not.toContain("WAFV2");
    expect(result.paths[0].steps.map((s) => s.step)).not.toContain("AWS WAF");
  });

  it("returns no match string, header, expression, or response body", async () => {
    const match = { SearchString: new TextEncoder().encode(SECRET), FieldToMatch: { SingleHeader: { Name: SECRET } } };
    const text = { ByteMatchStatement: { ...match, SearchString: SECRET } };
    const all = [
      { ByteMatchStatement: match },
      text,
      { RegexMatchStatement: { RegexString: SECRET } },
      { LabelMatchStatement: { Key: SECRET } },
      { AndStatement: { Statements: [inSet("office"), text] } },
      { RateBasedStatement: { ScopeDownStatement: text } },
      not(text),
      inSet("office", { IPSetForwardedIPConfig: { HeaderName: SECRET } }),
      { ManagedRuleGroupStatement: { VendorName: "Example Corp", Name: "example", ScopeDownStatement: text } },
    ];
    const custom = { CustomResponse: { CustomResponseBodyKey: SECRET, ResponseHeaders: [{ Name: "x-example", Value: SECRET }] } };
    const request = { CustomRequestHandling: { InsertHeaders: [{ Name: "x-example", Value: SECRET }] } };
    const rules = all.flatMap((s, i) => [rule(`allow-${i}`, { Action: { Allow: request } }, s), rule(`block-${i}`, { Action: { Block: custom } }, s)]);
    const bodies = { CustomResponseBodies: { [SECRET]: { Content: SECRET } } };
    for (const action of ["Allow", "Block"] as const) {
      // Each rule gets a response of its own, because a step lists only the first few rules.
      for (const r of rules) {
        const { result } = await check({ ...acl(action, [r, rule("shared", None, group())], bodies), ...groupWith({ ...r, Name: "inner" }) });
        const seen = JSON.stringify(result);
        expect(seen).toContain("the web ACL");
        expect(seen).not.toContain(SECRET);
        expect(seen).not.toContain(JSON.stringify(match.SearchString));
      }
    }
  });
});
