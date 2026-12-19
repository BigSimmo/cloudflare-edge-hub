// Timing regression for the vendored ai-rules secret-assignment, URL-password and DOB-name rules (ai-rules PR 663).
// The old CORE_ASSIGN_RE backtracked quadratically on long identifier runs: 'Aaa_Bbb-' x 20000 took ~5.5 s and
// caused the live hub rollback. The old CORE_URL_PASSWORD_RE took 0.4-9 s on 'secret-' x 30000 + '=', and the old
// DOB-adjacent name regex about 27 s on 'Aa-' x 66667. The exact linear rewrites (differential-tested in ai-rules)
// must keep these < 100 ms.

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
  "secret- x30000 =": "secret-".repeat(30000) + "=",
  "x- x100000": "x-".repeat(100000),
  "a. x100000": "a.".repeat(100000),
  "sk- x70000": "sk-".repeat(70000),
  "a. x100000 then URL password": "a.".repeat(100000) + "://user:S3cr3tV4lue@host",
  "Aa- x66667": "Aa-".repeat(66667),
  "Aa' x66667 DOB": "Aa'".repeat(66667) + " DOB",
};

function timed<T>(fn: () => T): [T, number] {
  const t0 = performance.now();
  const out = fn();
  return [out, performance.now() - t0];
}

describe("vendored secret-assignment, URL-password and DOB-name rules are linear on long runs", () => {
  it("checks each long name run in under 100 ms", () => {
    // Warm up so the first-call compile cost is not counted against one input.
    checkCorePatientData("warm_up_token=abc");
    checkPatientData("warm_up_token=abc");
    for (const [name, text] of Object.entries(INPUTS)) {
      const [, coreMs] = timed(() => checkCorePatientData(text));
      assert.ok(coreMs < 100, `checkCorePatientData ${name}: ${coreMs.toFixed(1)} ms`);
      const [, filterMs] = timed(() => checkPatientData(text));
      assert.ok(filterMs < 100, `checkPatientData ${name}: ${filterMs.toFixed(1)} ms`);
      const [, writeMs] = timed(() => checkPatientData(text, { tier: "paperclip_write" }));
      assert.ok(writeMs < 100, `checkPatientData paperclip_write ${name}: ${writeMs.toFixed(1)} ms`);
    }
  });

  it("still blocks a secret assigned at the end of a long name run", () => {
    const result = checkCorePatientData(INPUTS["Aaa_Bbb- x20000 then token="]);
    assert.equal(result.blocked, true);
    assert.ok(result.reasons.includes("secret"), `reasons: ${result.reasons.join(", ")}`);
  });

  it("still blocks a URL password after a long scheme run", () => {
    const result = checkCorePatientData(INPUTS["a. x100000 then URL password"]);
    assert.equal(result.blocked, true);
    assert.ok(result.reasons.includes("secret"), `reasons: ${result.reasons.join(", ")}`);
  });
});
