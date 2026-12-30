import { describe, it, expect } from "vitest";
import { eni } from "./exposure-database-cases.js";
import { ANY, CLOSED, ME, network, stubbed, type Answer, type Answers } from "./exposure-stubs.js";

/** Lists VPC Block Public Access exclusions, and refuses the call without MaxResults. */
const exclusions = (list: object[] = []): Answer => (input) => {
  if (input.MaxResults === undefined) {
    throw Object.assign(new Error("The request must contain the parameter MaxResults"), { name: "MissingParameter" });
  }
  return { VpcBlockPublicAccessExclusions: list };
};

/** An interface with a public address in a network open on port 443, under block-ingress. */
const blocked: Answers = {
  ...network,
  ...eni(),
  DescribeVpcBlockPublicAccessOptions: () => ({
    VpcBlockPublicAccessOptions: { InternetGatewayBlockMode: "block-ingress", AwsAccountId: ME },
  }),
  DescribeVpcBlockPublicAccessExclusions: exclusions(),
};

describe("VPC Block Public Access exclusions", () => {
  it("are listed with MaxResults, so block-ingress gives a verdict", async () => {
    const { result, calls } = await stubbed("network-interface", blocked, "eni-0example");
    expect(result.verdict).toBe(CLOSED);
    const call = calls.find((c) => c.command === "DescribeVpcBlockPublicAccessExclusions");
    expect(call?.input.MaxResults).toBe(1000);
  });

  it("still find an exclusion for the subnet", async () => {
    const exclusion = {
      State: "create-complete",
      InternetGatewayExclusionMode: "allow-bidirectional",
      ResourceArn: `arn:aws:ec2:us-east-1:${ME}:subnet/subnet-0example`,
    };
    const answers = { ...blocked, DescribeVpcBlockPublicAccessExclusions: exclusions([exclusion]) };
    expect((await stubbed("network-interface", answers, "eni-0example")).result.verdict).toBe(ANY);
  });
});
