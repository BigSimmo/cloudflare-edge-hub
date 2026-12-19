#!/usr/bin/env node
import { spawnSync } from "node:child_process";

const result = spawnSync(process.execPath, ["--import", "./test/mock-cf-workers.mjs", "--test", "--test-reporter=tap", "test/inbox-stuck.test.ts"], {
  encoding: "utf8",
});
const passed = Number(/^# pass (\d+)$/m.exec(result.stdout ?? "")?.[1] ?? 0);
if (result.status !== 0 || passed === 0) {
  console.error(result.stdout || result.stderr || result.error || "No tests passed.");
  process.exit(1);
}
console.log(`[PROOF] inbox-stuck: ${passed} tests pass`);
