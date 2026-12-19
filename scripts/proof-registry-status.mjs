#!/usr/bin/env node
// B11 proof: runs the registry-status tests and prints one [PROOF] line.
import { spawnSync } from "node:child_process";
const r = spawnSync(process.execPath, ["--import", "./test/mock-cf-workers.mjs", "--test", "--test-reporter=tap", "test/registryStatus.test.ts"], { encoding: "utf8" });
const pass = Number(/# pass (\d+)/.exec(r.stdout)?.[1] ?? 0), fail = Number(/# fail (\d+)/.exec(r.stdout)?.[1] ?? 1);
console.log(fail === 0 && pass > 0 ? `[PROOF] registry-status: ${pass} tests pass` : `[PROOF] registry-status: FAIL (${fail} failing)`);
process.exit(fail === 0 && pass > 0 ? 0 : 1);
