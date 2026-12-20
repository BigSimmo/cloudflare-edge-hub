import assert from "node:assert/strict";
import test from "node:test";
import { approvalKeyStatus } from "../src/approvals";

test("approvalKeyStatus lists sorted key ids only, no key material", () => {
  const r = approvalKeyStatus({ APPROVAL_PUBLIC_KEYS: JSON.stringify({ b: "SECRETB", a: "SECRETA" }) } as any);
  assert.deepEqual(r, { ids: ["a", "b"], parseError: false });
  assert.ok(!JSON.stringify(r).includes("SECRET"));
});
test("approvalKeyStatus unset is empty without error", () => {
  assert.deepEqual(approvalKeyStatus({} as any), { ids: [], parseError: false });
});
test("approvalKeyStatus flags bad JSON and non-object JSON", () => {
  assert.deepEqual(approvalKeyStatus({ APPROVAL_PUBLIC_KEYS: "{oops" } as any), { ids: [], parseError: true });
  assert.deepEqual(approvalKeyStatus({ APPROVAL_PUBLIC_KEYS: "[1]" } as any), { ids: [], parseError: true });
});
