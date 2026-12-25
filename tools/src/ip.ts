/** Address checks shared by the tools. */

import { BlockList, isIP } from "node:net";

const NOT_PUBLIC_IPV4 = [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.168.0.0", 16],
  ["224.0.0.0", 3],
] as const;

const NOT_PUBLIC = new BlockList();
for (const [net, prefix] of NOT_PUBLIC_IPV4) NOT_PUBLIC.addSubnet(net, prefix, "ipv4");
for (const [net, prefix] of [["::", 127], ["fc00::", 7], ["fe80::", 10]] as const) {
  NOT_PUBLIC.addSubnet(net, prefix, "ipv6");
}

/** True for an address that is routed on the internet. */
export function isPublicAddress(address: string): boolean {
  const family = isIP(address);
  if (family === 0) return false;
  return !NOT_PUBLIC.check(address, family === 6 ? "ipv6" : "ipv4");
}

type Range = [first: bigint, last: bigint];

function toNumber(address: string, family: 4 | 6): bigint {
  if (family === 4) return address.split(".").reduce((n, part) => n * 256n + BigInt(part), 0n);
  // The last 32 bits can be written as an IPv4 address.
  const v4 = address.slice(address.lastIndexOf(":") + 1);
  if (v4.includes(".")) {
    const n = toNumber(v4, 4);
    return toNumber(address.replace(v4, `${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`), 6);
  }
  const [head, tail] = address.split("::");
  const groups = (part: string | undefined) => (part ? part.split(":") : []);
  const missing = 8 - groups(head).length - groups(tail).length;
  const all = tail === undefined ? groups(head) : [...groups(head), ...Array(missing).fill("0"), ...groups(tail)];
  return all.reduce((n, group) => n * 65536n + BigInt(`0x${group}`), 0n);
}

/** The address family of a CIDR range, or null when it is not one. */
export function familyOf(cidr: string): 4 | 6 | null {
  const [address, prefix = "0"] = cidr.split("/");
  const family = isIP(address);
  if (family !== 4 && family !== 6) return null;
  return /^\d{1,3}$/.test(prefix) && Number(prefix) <= (family === 4 ? 32 : 128) ? family : null;
}

/** A list of AWS WAF can hold 10,000 ranges, and each path is compared with all of them. */
const PARSED = new Map<string, Range>();

function rangeOf(cidr: string): Range {
  const known = PARSED.get(cidr);
  if (known) return known;
  const [address, prefix] = cidr.split("/");
  const family = familyOf(cidr) ?? 4;
  const bits = family === 4 ? 32 : 128;
  const size = 1n << BigInt(bits - Number(prefix ?? bits));
  const first = (toNumber(address, family) / size) * size;
  if (PARSED.size > 50_000) PARSED.clear();
  PARSED.set(cidr, [first, first + size - 1n]);
  return [first, first + size - 1n];
}

/** True when `outer` holds every address of `inner`. Both have the same family. */
export function contains(outer: string, inner: string): boolean {
  const [a, b] = [rangeOf(outer), rangeOf(inner)];
  return a[0] <= b[0] && a[1] >= b[1];
}

export function overlaps(x: string, y: string): boolean {
  const [a, b] = [rangeOf(x), rangeOf(y)];
  return a[0] <= b[1] && b[0] <= a[1];
}

/** Gives the parts of a range that `ranges` hold too. Two CIDR ranges are nested or apart. */
export function within(ranges: string[]): (cidr: string) => string[] {
  const parsed = ranges.map((cidr) => ({ cidr, family: familyOf(cidr), range: rangeOf(cidr) }));
  return (cidr) => {
    const [family, [first, last]] = [familyOf(cidr), rangeOf(cidr)];
    const shared = parsed.filter((p) => p.family === family && p.range[0] <= last && first <= p.range[1]);
    return shared.some((p) => p.range[0] <= first && last <= p.range[1]) ? [cidr] : shared.map((p) => p.cidr);
  };
}

const IPV4_NOT_PUBLIC = NOT_PUBLIC_IPV4.map(([net, prefix]) => rangeOf(`${net}/${prefix}`));
/** The part of IPv6 that is assigned for use on the internet. */
const IPV6_PUBLIC = rangeOf("2000::/3");

/** True when a range holds at least one address that is routed on the internet. */
export function hasPublicAddress(cidr: string): boolean {
  const [first, last] = rangeOf(cidr);
  if (familyOf(cidr) === 6) return first <= IPV6_PUBLIC[1] && IPV6_PUBLIC[0] <= last;
  return !IPV4_NOT_PUBLIC.some(([from, to]) => from <= first && last <= to);
}

/** True when ranges of one family together hold every address of the internet, e.g. two /1. */
export function coversInternet(cidrs: string[], family: 4 | 6): boolean {
  const own = cidrs.filter((c) => familyOf(c) === family);
  const [first, last] = family === 4 ? rangeOf("0.0.0.0/0") : IPV6_PUBLIC;
  const ranges = [...own.map(rangeOf), ...(family === 4 ? IPV4_NOT_PUBLIC : [])];
  let next = first;
  for (const [from, to] of ranges.sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
    if (next > last) break;
    if (from > next) return false;
    if (to >= next) next = to + 1n;
  }
  return next > last;
}
