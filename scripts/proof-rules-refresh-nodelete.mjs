#!/usr/bin/env node
// B8 proof (JOSA-1146): runs the non-deleting rules refresh + source check-in incident tests and prints one [PROOF] line.
import { spawnSync } from "node:child_process";
const r = spawnSync(process.execPath, ["--import", "./test/mock-cf-workers.mjs", "--test", "--test-reporter=tap", "test/rulesRefreshNoDelete.test.ts"], { encoding: "utf8" });
const pass = Number(/# pass (\d+)/.exec(r.stdout)?.[1] ?? 0), fail = Number(/# fail (\d+)/.exec(r.stdout)?.[1] ?? 1);
console.log(fail === 0 && pass > 0 ? `[PROOF] rules-refresh-nodelete: ${pass} tests pass` : `[PROOF] rules-refresh-nodelete: FAIL (${fail} failing)`);
process.exit(fail === 0 && pass > 0 ? 0 : 1);
