/** Collects the test cases for every kind of resource. */

import { CASES as DATA } from "./exposure-data-cases.js";
import { CASES as DATABASE } from "./exposure-database-cases.js";
import { CASES as EDGE } from "./exposure-edge-cases.js";
import { CASES as FIRST } from "./exposure-first-cases.js";
import { CASES as SERVICE } from "./exposure-service-cases.js";
import { CASES as WAF } from "./exposure-waf-cases.js";
import { everyRead, LISTED, network, type Row } from "./exposure-stubs.js";

const CASES = [...FIRST, ...DATABASE, ...DATA, ...SERVICE, ...EDGE, ...WAF];
const ALL_READS: Row = ["open to a prefix list, with an exclusion", everyRead, LISTED];
export const RUNS = CASES.flatMap((c) =>
  [...c.rows, ...(c.inVpc ? [ALL_READS] : [])].map(([name, changes, verdict, more]) => ({ name: `${c.kind}: ${name}`, kind: c.kind, id: c.id, answers: { ...network, ...c.open, ...changes }, verdict, more })),
);
