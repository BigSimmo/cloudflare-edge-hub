#!/usr/bin/env node
// B8 F21 proof: runs the real-action check tests and prints one [PROOF] line.
import { spawnSync } from "node:child_process";
const r = spawnSync(process.execPath, ["--import", "./test/mock-cf-workers.mjs", "--test", "--test-reporter=tap", "test/realActionCheck.test.ts"], { encoding: "utf8" });
const pass = Number(/# pass (\d+)/.exec(r.stdout)?.[1] ?? 0), fail = Number(/# fail (\d+)/.exec(r.stdout)?.[1] ?? 1);
console.log(fail === 0 && pass > 0 ? `[PROOF] real-action-checks: ${pass} tests pass` : `[PROOF] real-action-checks: FAIL (${fail} failing)`);
process.exit(fail === 0 && pass > 0 ? 0 : 1);
