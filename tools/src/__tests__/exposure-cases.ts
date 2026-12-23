/** Collects the test cases for every kind of resource. */

import { CASES as FIRST } from "./exposure-first-cases.js";
import { everyRead, LISTED, network, type Row } from "./exposure-stubs.js";

const CASES = [...FIRST];
const ALL_READS: Row = ["open to a prefix list, with an exclusion", everyRead, LISTED];
export const RUNS = CASES.flatMap((c) =>
  [...c.rows, ...(c.inVpc ? [ALL_READS] : [])].map(([name, changes, verdict, more]) => ({ name: `${c.kind}: ${name}`, kind: c.kind, id: c.id, answers: { ...network, ...c.open, ...changes }, verdict, more })),
);
