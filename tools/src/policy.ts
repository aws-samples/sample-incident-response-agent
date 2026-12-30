/**
 * Finds out who a resource policy lets in from outside the account. For a bucket, AWS also says
 * whether the policy is public. Every other kind relies on this code alone.
 */

import { coversInternet, familyOf, hasPublicAddress } from "./ip.js";

type Json = Record<string, unknown>;

export interface Grant {
  /** Everybody: no condition limits the statement, or its ranges cover the internet. */
  anyone: boolean;
  /** Address ranges that limit a statement for everybody. */
  ranges: string[];
  /** Account IDs, organizations and canonical user IDs outside the own account. */
  accounts: string[];
  /** Condition keys that limit a statement for everybody, and that this reading does not judge. */
  conditions: string[];
  /** Callers that can act for an account that the policy does not name. */
  unsure: string[];
  /**
   * IDs of the CloudFront origin access identities among the callers in `unsure`. Only the account
   * that owns an identity can list it.
   */
  identities: string[];
  /** IDs of the CloudFront distributions of the own account that a condition names. */
  distributions: string[];
  /** A Deny statement can narrow all of this. One that only asks for TLS doesn't count. */
  denies: boolean;
}

const list = (v: unknown): string[] => (Array.isArray(v) ? v : [v]).filter((x): x is string => typeof x === "string");

/** Keys whose values name who may call. */
export const CALLER_KEYS =
  /^(aws:(principalaccount|principalorgid|principalorgpaths|sourceaccount|sourceorgid|sourceorgpaths|principalarn|sourcearn|sourceowner)|s3:dataaccesspoint(account|arn)|kms:calleraccount)$/i;
const TLS_ONLY = "aws:securetransport";

/** The account, organization or canonical user that a value names. Any other value can be free text. */
export const idOf = (value: string): string | undefined =>
  /^(?:arn:[^:]*:[^:]*:[^:]*:)?(\d{12})(?::|$)/.exec(value)?.[1] ?? /^([\da-f]{64}|o-[a-z\d]+(\/(r|ou)-[a-z\d-]+)*(\/\*?)?)$/.exec(value)?.[0];

/** Anonymous requests have the value "anonymous" as their account. */
const anyAccount = (value: string) => value === "anonymous" || (!idOf(value) && /[*?]/.test(value.startsWith("arn:") ? (value.split(":")[4] ?? value) : value));

/** The name of a key or a service, up to a slash. What follows can be free text. */
export const plainName = (name: string) => /^[\w:.-]{1,50}(?=\/|$)/.exec(name)?.[0] ?? "a name that is not shown";

export const identityName = (id: string) => `the CloudFront origin access identity ${id}`;

const limitsOf = (s: Json) =>
  Object.entries((s.Condition ?? {}) as Record<string, Json>).flatMap(([operator, keys]) =>
    Object.entries(keys).map(([key, value]) => ({ operator, key: key.toLowerCase(), values: list(value) })),
  );

/** AWS documents log delivery to a bucket without a condition for the account. */
const writesLogs = (s: Json) => list(s.Action).length > 0 && list(s.Action).every((a) => /^s3:(PutObject|GetBucketAcl)$/i.test(a));

/** `applies` picks the statements that matter, by action and condition. */
export function grantsOf(policy: string, ownAccount: string, applies: (statement: Json) => boolean = () => true): Grant {
  const grant: Grant = { anyone: false, ranges: [], accounts: [], conditions: [], unsure: [], identities: [], distributions: [], denies: false };
  const statements = (JSON.parse(policy) as Json).Statement;
  for (const s of [statements ?? []].flat() as Json[]) {
    if (!s || !applies(s)) continue;
    const limits = limitsOf(s);
    if (s.Effect === "Deny" && !(limits.length && limits.every((l) => l.key === TLS_ONLY))) grant.denies = true;
    if (s.Effect !== "Allow") continue;
    const { Service, ...others } = (typeof s.Principal === "string" ? { AWS: s.Principal } : (s.Principal ?? {})) as Json;
    const named = Object.values(others).flatMap(list);
    const services = list(Service);
    for (const p of named.filter((p) => p !== "*")) {
      const id = idOf(p);
      const identity = /:user\/CloudFront Origin Access Identity (\w+)$/.exec(p)?.[1];
      if (id) grant.accounts.push(id);
      else if (identity) {
        grant.identities.push(identity);
        grant.unsure.push(identityName(identity));
      }
      // AWS puts such an ID in place of a user or role that was deleted.
      else if (!/^(AIDA|AROA)\w+$/.test(p)) grant.unsure.push("a principal of an unknown form");
    }
    // NotPrincipal with Allow lets in everybody else.
    const everybody = named.includes("*") || !!s.NotPrincipal;
    if (!everybody && !services.length) continue;
    // A negated operator, or one that passes when the key is missing, can't be relied on to limit
    // the callers.
    const sure = limits.filter(
      (l) => l.key !== TLS_ONLY && !/Not|IfExists|Null|ForAllValues/i.test(l.operator) && !l.values.some(CALLER_KEYS.test(l.key) ? anyAccount : (v) => /^[*?:]*$/.test(v)),
    );
    const callers = sure.filter((l) => CALLER_KEYS.test(l.key));
    for (const v of callers.flatMap((l) => l.values)) {
      const [, owner, id] = /^arn:[\w-]+:cloudfront::(\d{12}):distribution\/([\w*]+)$/.exec(v) ?? [];
      if (id && owner === ownAccount) grant.distributions.push(id);
    }
    const known = callers.filter((l) => l.values.length && l.values.every(idOf));
    grant.accounts.push(...(known.length ? known : callers).flatMap((l) => l.values).flatMap((v) => idOf(v) ?? []));
    if (known.length) continue;
    const addresses = sure.filter((l) => l.key === "aws:sourceip").flatMap((l) => l.values.filter(familyOf));
    // This key has the public address of the caller, so a private range lets nobody in.
    const ranges = addresses.filter(hasPublicAddress);
    if (addresses.length && !ranges.length) continue;
    if (!everybody) {
      if (!writesLogs(s)) grant.unsure.push(...services.map((name) => `the service ${plainName(name)}`));
    } else if (ranges.length) grant.ranges.push(...ranges);
    else if (sure.length) grant.conditions.push(...sure.map((l) => plainName(l.key)));
    else grant.anyone = true;
  }
  const distinct = (items: string[]) => [...new Set(items)];
  return {
    ...grant,
    anyone: grant.anyone || coversInternet(grant.ranges, 4) || coversInternet(grant.ranges, 6),
    ranges: distinct(grant.ranges),
    accounts: distinct(grant.accounts.filter((id) => id !== ownAccount)),
    conditions: distinct(grant.conditions),
    unsure: distinct(grant.unsure),
    identities: distinct(grant.identities),
    distributions: distinct(grant.distributions),
  };
}
