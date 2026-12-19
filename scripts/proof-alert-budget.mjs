#!/usr/bin/env node
// B11 F22 proof: runs the alert-budget tests and prints one [PROOF] line.
import { spawnSync } from "node:child_process";

const r = spawnSync(
  process.execPath,
  ["--import", "./test/mock-cf-workers.mjs", "--test", "--test-reporter=tap", "test/alertBudget.test.ts"],
  { encoding: "utf8" },
);
const pass = Number(/^# pass (\d+)$/m.exec(r.stdout ?? "")?.[1] ?? 0);
const fail = Number(/^# fail (\d+)$/m.exec(r.stdout ?? "")?.[1] ?? 1);
if (r.status !== 0 || fail !== 0 || pass === 0) {
  console.error(r.stdout || r.stderr || r.error || "No tests passed.");
  console.log(`[PROOF] alert-budget: FAIL (${fail} failing)`);
  process.exit(1);
}
console.log(`[PROOF] alert-budget: ${pass} tests pass`);
