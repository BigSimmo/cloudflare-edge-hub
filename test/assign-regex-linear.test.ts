// Timing regression for the vendored ai-rules secret-assignment rule (ai-rules PR 663).
// The old CORE_ASSIGN_RE backtracked quadratically on long identifier runs: 'Aaa_Bbb-' x 20000 took ~5.5 s and
// caused the live hub rollback. The exact linear rewrite (differential-tested in ai-rules) must keep these < 100 ms.
// Inputs avoid long runs of [a-z0-9.-] without '_': CORE_URL_PASSWORD_RE is separately quadratic on those.

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { checkCorePatientData } from "../src/security.ts";
import { checkPatientData } from "../src/vendor/patient-filter.mjs";

const INPUTS: Record<string, string> = {
  "Aaa_Bbb- x20000": "Aaa_Bbb-".repeat(20000),
  "Aaa_Bbb- x20000 then token=": "Aaa_Bbb-".repeat(20000) + "token=S3cr3tV4lue99",
  "a_ x100000": "a_".repeat(100000),
  "token_ x30000": "token_".repeat(30000),
  "x_secret x30000 =": "x_secret".repeat(30000) + "=",
};

function timed<T>(fn: () => T): [T, number] {
  const t0 = performance.now();
  const out = fn();
  return [out, performance.now() - t0];
}

describe("vendored secret-assignment rule is linear on long identifier runs", () => {
  it("checks each long name run in under 100 ms", () => {
    // Warm up so the first-call compile cost is not counted against one input.
    checkCorePatientData("warm_up_token=abc");
    checkPatientData("warm_up_token=abc");
    for (const [name, text] of Object.entries(INPUTS)) {
      const [, coreMs] = timed(() => checkCorePatientData(text));
      assert.ok(coreMs < 100, `checkCorePatientData ${name}: ${coreMs.toFixed(1)} ms`);
      const [, filterMs] = timed(() => checkPatientData(text));
      assert.ok(filterMs < 100, `checkPatientData ${name}: ${filterMs.toFixed(1)} ms`);
    }
  });

  it("still blocks a secret assigned at the end of a long name run", () => {
    const result = checkCorePatientData(INPUTS["Aaa_Bbb- x20000 then token="]);
    assert.equal(result.blocked, true);
    assert.ok(result.reasons.includes("secret"), `reasons: ${result.reasons.join(", ")}`);
  });
});
