// JOSA-1242: the vendored canonical filter must carry the ai-rules JOSA-1138 prose-secret patterns
// (ai-rules main f8cacca). Synthetic data only; every secret-looking value is assembled at run time from parts
// so no scanner sees a whole secret in this file. Same parts as ai-rules fixtures/safety-gate-cases.json.

import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { checkCorePatientData } from "../src/security.ts";

const join = (...parts: string[]) => parts.join("");

const MUST_BLOCK: Array<[string, string]> = [
  ["prose-password-is", join("pass", "word is ", "Hun", "ter2abc")],
  ["prose-password-is-colon", join("Your pass", "word is: ", "Xy7!", "kQ9z")],
  ["prose-passcode", join("Pass", "code: ", "482", "193")],
  ["prose-pin", join("P", "IN: ", "48", "21")],
  ["json-pin", join('{"p', 'in":"48', '21"}')],
  ["json-pin-spaced-upper", join('{"PI', 'N": "48', '21"}')],
  ["json-passcode", join('{"pass', 'code":"99', '11"}')],
  ["json-user-pin", join('{"user_p', 'in":"12', '34"}')],
  ["json-pin-nested", join('{"a":1,"b":{"p', 'in":"48', '21","c":2}}')],
  ["json-pin-escaped-quotes", join('{\\"p', 'in\\":\\"48', '21\\"}')],
  ["json-pin-number", join('{"p', 'in":48', '21}')],
  ["json-pin-number-spaced", join('{"p', 'in": 48', '21 }')],
  ["prose-passcode-brace-inside", join("pass", "code=ab}Cd", "1234")],
  ["prose-passcode-brace-tail", join("pass", "code: hun", "ter2}tail")],
  ["json-password-plain", join('{"pass', 'word":"Made-Up-', 'Value-1"}')],
  ["json-password-escaped", join('{\\"pass', 'word\\":\\"Made-Up-', 'Value-1\\"}')],
  ["json-password-escaped-spaced", join('{\\"pass', 'word\\": \\"Made-Up-', 'Value-1\\", \\"x\\":1}')],
  ["json-prefixed-password-escaped", join('{\\"db_pass', 'word\\":\\"Made-Up-', 'Value-1\\"}')],
  ["json-api-key-escaped", join('{\\"api_', 'key\\":\\"Made-Up-', 'Value-1\\"}')],
  ["json-token-escaped", join('{\\"to', 'ken\\":\\"Made-Up-', 'Value-1\\"}')],
  ["auth-bearer-header", join("Authori", "zation: Bear", "er ", "m7KpQ2vX9", "rL4wN8zB3cF")],
];

const MUST_PASS: Array<[string, string]> = [
  ["prose-password-reset-done", "password reset done"],
  ["prose-password-was-changed", "your password was changed"],
  ["prose-pin-code-sent", "PIN code sent to your phone"],
  ["json-pinned-flag", '{"pinned":true}'],
  ["json-spin-key", '{"spin":"x"}'],
  ["json-pinned-digits", '{"pinned":"1234"}'],
  ["json-pin-null", '{"pin":null}'],
  ["json-password-hint-escaped", join('{\\"pass', 'word_hint\\":\\"Made-Up-', 'Value-1\\"}')],
  ["json-password-hint-plain", join('{"pass', 'word_hint":"Made-Up-', 'Value-1"}')],
  ["json-password-short-escaped", join('{\\"pass', 'word\\":\\"short\\"}')],
  ["json-password-placeholder-escaped", join('{\\"pass', 'word\\":\\"changeme\\"}')],
  ["json-password-redacted-escaped", join('{\\"pass', 'word\\":\\"<redacted>\\"}')],
  ["json-password-null-escaped", join('{\\"pass', 'word\\":null}')],
  ["json-password-empty-escaped", join('{\\"pass', 'word\\":\\"\\"}')],
  ["json-page-token-escaped", join('{\\"next_page_to', 'ken\\":\\"Made-Up-', 'Value-1\\"}')],
];

describe("vendored canonical filter: prose secrets (ai-rules JOSA-1138)", () => {
  for (const [id, text] of MUST_BLOCK) {
    // store_send's own check covers patient details only; secrets are the core check's job.
    it(`core check blocks ${id} as a string and nested in an object`, () => {
      const core = checkCorePatientData(text);
      assert.equal(core.degraded, false, `${id}: bundled spec must not be degraded`);
      assert.equal(core.blocked, true, `${id}: core must block [${core.reasons.join(", ")}]`);
      assert.ok(core.reasons.includes("secret"), `${id}: expected reason secret, got [${core.reasons.join(", ")}]`);
      assert.equal(checkCorePatientData({ note: { text } }).blocked, true, `${id}: nested object must block`);
    });
  }

  for (const [id, text] of MUST_PASS) {
    it(`core check lets ${id} through (no over-blocking)`, () => {
      const core = checkCorePatientData(text);
      assert.equal(core.blocked, false, `${id}: core must pass [${core.reasons.join(", ")}]`);
    });
  }
});
