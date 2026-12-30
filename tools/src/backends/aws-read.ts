/**
 * Reads for exposure_check. A failed read is kept with its IAM action, so that the answer can say
 * what isn't known.
 */

import type { Fact, Finding, NotRead } from "../exposure.js";

export const NOT_FOUND = "not found in this Region. It may be deleted, or be in another Region or account.";

/** A step that we can't judge, although no read failed. */
export const notFollowed = (call: string, reason: string): { notRead: NotRead } => ({ notRead: { call, reason } });

export const map = <T, U>(fact: Fact<T>, fn: (v: T) => U): Fact<U> =>
  "value" in fact ? { value: fn(fact.value) } : fact;

/** Run one read. `absent` names errors that are an answer, such as "no policy". */
export async function read<T>(action: string, fn: () => Promise<T>, absent?: { error: RegExp; value: T }): Promise<Fact<T>> {
  try {
    return { value: await fn() };
  } catch (err) {
    const { name, code } = err as Error & { code?: string };
    if (absent?.error.test(name)) return { value: absent.value };
    if (/NotFound/.test(name)) return notFollowed(action, NOT_FOUND);
    // An endpoint that doesn't exist, or can't be reached, has only a code.
    const noName = "the name of the endpoint was not found. The service may not be available in this Region";
    return { notRead: { call: action, action, reason: code === "ENOTFOUND" ? noName : name === "Error" && code ? code : name } };
  }
}

/** Every subnet has a route table and a network ACL. An empty result means that we could not see them. */
export function notEmpty<T>(items: T[] | undefined): T[] {
  if (!items?.length) throw Object.assign(new Error("empty answer"), { name: "EmptyAnswer" });
  return items;
}

/** The items of all pages of a paginator of the SDK. */
export async function all<P, T>(pages: AsyncIterable<P>, items: (page: P) => T[] | undefined): Promise<T[]> {
  const found: T[] = [];
  for await (const page of pages) found.push(...(items(page) ?? []));
  return found;
}

/** The pages of a call that has no paginator in the SDK. */
export async function* byToken<P>(page: (token?: string) => Promise<P>, next: (page: P) => string | undefined): AsyncGenerator<P> {
  let token: string | undefined;
  do {
    const p = await page(token);
    yield p;
    token = next(p);
  } while (token);
}

export const closed = (step: string, detail: string): Finding => ({ step, verdict: "not exposed", detail });

/** The first ten names, and how many more there are. */
export const firstTen = (names: string[]) => names.slice(0, 10).join(", ") + (names.length > 10 ? `, and ${names.length - 10} more` : "");

/** The address families of a setting such as IPV4 or DUAL. A setting that is missing counts as both. */
export const familiesOf = (type: string | undefined): (4 | 6)[] => (/^ipv4$/i.test(type ?? "") ? [4] : /^ipv6$/i.test(type ?? "") ? [6] : [4, 6]);

/** The Region where a global service takes calls and records events, by partition, as AWS pages name it. */
const GLOBAL_REGIONS: Record<"Amazon CloudFront" | "Amazon Route 53" | "AWS Global Accelerator", { [partition: string]: string | undefined }> = {
  "Amazon CloudFront": { aws: "us-east-1", china: "cn-northwest-1" },
  "Amazon Route 53": { aws: "us-east-1", china: "cn-northwest-1", govCloud: "us-gov-west-1" },
  "AWS Global Accelerator": { aws: "us-west-2" },
};
export function globalRegion(service: keyof typeof GLOBAL_REGIONS, region: string): Fact<string> {
  const partition = /^cn-/.test(region) ? "china" : /^us-gov-/.test(region) ? "govCloud" : /^[a-z]{2}-[a-z]+-\d+$/.test(region) ? "aws" : "";
  const value = GLOBAL_REGIONS[service][partition];
  return value ? { value } : notFollowed(service, `this tool does not know the Region of this service in the partition of ${region}. The service can still exist there`);
}

interface Sender {
  send(command: never, options?: { abortSignal?: AbortSignal }): unknown;
}

/**
 * The AWS SDK clients for one answer. Each client is created when it is first needed, and all calls
 * share one time limit.
 */
export class Clients {
  private readonly made = new Map<unknown, unknown>();
  private readonly answers = new Map<string, unknown>();

  constructor(
    readonly region: string,
    /** The account that the credentials belong to. */
    readonly account: () => Promise<string>,
    private readonly config: object,
    readonly signal: AbortSignal,
  ) {}

  get<C extends Sender>(Client: new (config: never) => C, region = this.region): C {
    const clients = (this.made.get(Client) ?? new Map<string, C>()) as Map<string, C>;
    this.made.set(Client, clients);
    const made = clients.get(region);
    if (made) return made;
    const client = new Client({ ...this.config, region } as never);
    // Checks of a list ask for the same subnets, groups and settings again and again.
    const send = (command: { input?: object }) => {
      const key = JSON.stringify([Client.name, region, command.constructor.name, command.input]);
      const known = this.answers.get(key);
      if (known) return known;
      const answer = client.send(command as never, { abortSignal: this.signal }) as Promise<unknown>;
      this.answers.set(key, answer);
      answer.catch(() => this.answers.delete(key));
      return answer;
    };
    // The paginators check the class, so the wrapper keeps it.
    const wrapped = Object.create(client, { send: { value: send } }) as C;
    clients.set(region, wrapped);
    return wrapped;
  }
}
