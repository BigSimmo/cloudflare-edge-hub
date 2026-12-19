#!/usr/bin/env node
import { spawnSync } from "node:child_process";

const result = spawnSync(process.execPath, [
  "--import", "./test/mock-cf-workers.mjs", "--test", "--test-reporter=tap", "--test-name-pattern=rules page",
  "test/hub.test.ts", "test/hubPolish.test.ts",
], { encoding: "utf8" });
const passed = Number(/# pass (\d+)/.exec(result.stdout ?? "")?.[1] ?? 0);
if (result.status !== 0 || passed === 0) {
  console.error(result.error ?? (result.stdout + result.stderr));
  process.exit(1);
}
console.log(`[PROOF] rules-page: ${passed} tests pass`);
