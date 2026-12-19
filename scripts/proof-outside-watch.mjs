#!/usr/bin/env node
// B8 F18 proof: runs the outside-watch tests and prints one [PROOF] line.
import { spawnSync } from "node:child_process";

const r = spawnSync(
  process.execPath,
  ["--import", "./test/mock-cf-workers.mjs", "--test", "--test-reporter=tap", "test/outsideWatch.test.ts"],
  { encoding: "utf8" },
);
const pass = Number(/^# pass (\d+)/m.exec(r.stdout)?.[1] ?? 0);
const fail = Number(/^# fail (\d+)/m.exec(r.stdout)?.[1] ?? 1);
const ok = r.status === 0 && fail === 0 && pass > 0;
if (!ok) {
  if (r.stdout) process.stderr.write(r.stdout);
  if (r.stderr) process.stderr.write(r.stderr);
}
console.log(ok ? `[PROOF] outside-watch: ${pass} tests pass` : `[PROOF] outside-watch: FAIL (${fail} failing)`);
process.exit(ok ? 0 : 1);
