#!/usr/bin/env node
// B8 F78 proof: runs the repair-playbook tests and prints one [PROOF] line.
import { spawnSync } from "node:child_process";
const r = spawnSync(process.execPath, ["--import", "./test/mock-cf-workers.mjs", "--test", "test/repairs.test.ts"], { encoding: "utf8" });
const pass = Number(/# pass (\d+)/.exec(r.stdout)?.[1] ?? 0), fail = Number(/# fail (\d+)/.exec(r.stdout)?.[1] ?? 1);
console.log(fail === 0 && pass > 0 ? `[PROOF] repair-playbooks: ${pass} tests pass` : `[PROOF] repair-playbooks: FAIL (${fail} failing)`);
process.exit(fail === 0 && pass > 0 ? 0 : 1);
