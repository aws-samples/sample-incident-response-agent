import { EC2Client } from "@aws-sdk/client-ec2";
import { vi } from "vitest";
import { AwsReadOnlyBackend } from "../backends/aws-readonly.js";
import { judgeExposure, type ExposureKind } from "../exposure.js";

export interface Input {
  Filters?: { Name: string; Values: string[] }[];
  GroupIds?: string[];
  LoadBalancerArns?: string[];
  LoadBalancerNames?: string[];
  ResourceArns?: string[];
  Marker?: string;
  NextToken?: string;
  [field: string]: unknown;
}
export type Answer = (input: Input) => unknown;
/**
 * The keys are command names of the AWS SDK. Two services share some names, so those for Classic
 * Load Balancers have a prefix.
 */
export type Answers = Record<string, Answer>;

/** Makes a call fail with an error of this name. */
export const fail = (name: string): Answer => () => {
  throw Object.assign(new Error("not allowed"), { name });
};

const groupFor = (CidrIp: string): Answers => ({
  DescribeSecurityGroups: () => ({
    SecurityGroups: [{ IpPermissions: [{ IpProtocol: "tcp", FromPort: 443, ToPort: 443, IpRanges: [{ CidrIp }] }] }],
  }),
});

/** A network that lets everybody in on port 443. */
export const network = {
  ...groupFor("0.0.0.0/0"),
  DescribeRouteTables: () => ({ RouteTables: [{ OwnerId: ME, Routes: [{ GatewayId: "igw-0example", DestinationCidrBlock: "0.0.0.0/0", State: "active" }] }] }),
  DescribeVpcBlockPublicAccessOptions: () => ({ VpcBlockPublicAccessOptions: { InternetGatewayBlockMode: "off", AwsAccountId: ME } }),
  DescribeNetworkAcls: () => ({ NetworkAcls: [{ Entries: [{ RuleNumber: 1, RuleAction: "allow", Protocol: "-1", CidrBlock: "0.0.0.0/0", Egress: false }] }] }),
};
/** A security group that lets in only one listed range. */
export const listed = groupFor("198.51.100.0/24");

/** A group whose only rule names a prefix list, and a block with an exclusion for the VPC. */
export const everyRead: Answers = {
  DescribeSecurityGroups: () => ({
    SecurityGroups: [{ IpPermissions: [{ IpProtocol: "-1", PrefixListIds: [{ PrefixListId: "pl-0example" }] }] }],
  }),
  GetManagedPrefixListEntries: () => ({ Entries: [{ Cidr: "198.51.100.0/24" }] }),
  DescribeVpcBlockPublicAccessOptions: () => ({ VpcBlockPublicAccessOptions: { InternetGatewayBlockMode: "block-bidirectional" } }),
  DescribeVpcBlockPublicAccessExclusions: () => ({
    VpcBlockPublicAccessExclusions: [
      { State: "create-complete", InternetGatewayExclusionMode: "allow-bidirectional", ResourceArn: "arn:aws:ec2:us-east-1:111122223333:vpc/vpc-0example" },
    ],
  }),
};

export const ANY = "reachable from any address";
export const EVERYONE = "shared with everyone";
export const LISTED = "reachable from listed ranges";
export const ACCOUNTS = "shared with listed accounts";
export const CLOSED = "not exposed";
export const UNKNOWN = "unknown";
/**
 * The test answers have this value in every field that can hold a secret. No result may contain it.
 */
export const SECRET = "example-secret";
export const ME = "111122223333";
export const OTHER = "444455556666";

export const policy = (...Statement: object[]) => JSON.stringify({ Version: "2012-10-17", Statement });
export const allow = (Principal: unknown, Condition?: object, Action: unknown = "s3:GetObject") => ({
  Effect: "Allow",
  Principal,
  Action,
  ...(Condition ? { Condition } : {}),
});

/**
 * One test case: its name, the API answers that it changes, the expected verdict, and who gets an
 * answer or which accounts have a share.
 */
export type Row = [name: string, changes: Answers, verdict: string, more?: string | string[]];

/** `open` has the answers for an open resource. The network lets everybody in on port 443. */
export interface KindCases {
  kind: ExposureKind;
  id: string;
  open: Answers;
  /**
   * True when the verdict depends on the path through the VPC. One more test case then makes every
   * read of that path.
   */
  inVpc?: true;
  rows: Row[];
}

interface Command {
  constructor: { name: string };
  input: Input;
}

/** All clients of the SDK share this class, so one stub answers for every service. */
const AnyClient = Object.getPrototypeOf(EC2Client.prototype) as { send: (command: Command, options?: object) => unknown };

export interface Call {
  service: string;
  key: string;
  command: string;
  region: string;
  input: Input;
  hasLimit: boolean;
}

/** Runs something on the AWS backend with canned answers. A command without an answer fails the test. */
export async function onStubs<T>(answers: Answers, run: (backend: AwsReadOnlyBackend) => Promise<T>, region = "us-east-1") {
  const calls: Call[] = [];
  const unexpected: string[] = [];
  const stub = vi.spyOn(AnyClient, "send").mockImplementation(async function (this: unknown, c: Command, options?: { abortSignal?: AbortSignal }) {
    const { config } = this as { config: { serviceId: string; region: () => Promise<string> } };
    const command = c.constructor.name.replace(/Command$/, "");
    const key = config.serviceId === "Elastic Load Balancing" ? `Classic${command}` : command;
    calls.push({ service: config.serviceId, key, command, region: await config.region(), input: c.input, hasLimit: !!options?.abortSignal });
    if (command === "GetCallerIdentity") return { Account: ME };
    const answer = answers[key];
    if (!answer) unexpected.push(`${config.serviceId} ${command}`);
    return answer?.(c.input);
  });
  try {
    const value = await run(new AwsReadOnlyBackend({ region }));
    if (unexpected.length) throw new Error(`no stub for ${unexpected.join(", ")}`);
    return { value, calls };
  } finally {
    stub.mockRestore();
  }
}

/** Read and judge one resource. */
export async function stubbed(kind: ExposureKind, answers: Answers, id = "x", region?: string) {
  const { value, calls } = await onStubs(answers, (backend) => backend.exposureFacts(kind, id), region);
  return { result: judgeExposure(value), calls };
}
