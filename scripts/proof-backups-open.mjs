#!/usr/bin/env node
// B5/B11 F9 proof: runs the backups-open tests and prints one [PROOF] line.
import { spawnSync } from "node:child_process";
const r = spawnSync(process.execPath, ["--import", "./test/mock-cf-workers.mjs", "--test", "--test-reporter=tap", "test/backupGate.test.ts"], { encoding: "utf8" });
const pass = Number(/# pass (\d+)/.exec(r.stdout)?.[1] ?? 0), fail = Number(/# fail (\d+)/.exec(r.stdout)?.[1] ?? 1);
console.log(fail === 0 && pass > 0 ? `[PROOF] backups-open: ${pass} tests pass` : `[PROOF] backups-open: FAIL (${fail} failing)`);
process.exit(fail === 0 && pass > 0 ? 0 : 1);
