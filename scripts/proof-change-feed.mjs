import { spawnSync } from "node:child_process";
const r = spawnSync(process.execPath, ["--import", "./test/mock-cf-workers.mjs", "--test", "--test-reporter=tap", "test/hubChanges.test.ts"], { encoding: "utf8" });
const pass = Number(/^# pass (\d+)/m.exec(r.stdout)?.[1] ?? 0);
const fail = Number(/^# fail (\d+)/m.exec(r.stdout)?.[1] ?? 1);
if (r.status !== 0 || fail > 0 || pass === 0) {
  console.error(r.stdout, r.stderr);
  console.error(`[PROOF] change-feed: FAILED (${pass} pass, ${fail} fail)`);
  process.exit(1);
}
console.log(`[PROOF] change-feed: ${pass} tests pass`);
