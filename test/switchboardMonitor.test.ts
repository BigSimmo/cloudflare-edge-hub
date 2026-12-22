import assert from "node:assert/strict";
import test from "node:test";
import { checkSwitchboardHeartbeat, readSwitchboardHeartbeat, recordSwitchboardHeartbeat } from "../src/switchboardMonitor.ts";
import type { Env } from "../src/types.ts";

const KEY = "switchboard/monitor/heartbeat.json";
const START = Date.UTC(2026, 11, 22);
const QUIET = 5 * 60_000;

function fixture() {
  let value: { body: string; etag: string } | null = null;
  let writes = 0;
  const env = {
    BACKUPS_R2: {
      async get(key: string) {
        assert.equal(key, KEY);
        const snapshot = value;
        return snapshot ? { etag: snapshot.etag, json: async () => JSON.parse(snapshot.body) } : null;
      },
      async put(key: string, body: string, { onlyIf }: { onlyIf: { etagMatches?: string; etagDoesNotMatch?: string } }) {
        assert.equal(key, KEY);
        if (value ? onlyIf.etagMatches !== value.etag : onlyIf.etagDoesNotMatch !== "*") return null;
        value = { body, etag: String(++writes) };
        return value;
      },
    },
  } as unknown as Env;
  return { env, writes: () => writes };
}

test("the first heartbeat arms the panel, then five minutes of silence opens one outage", async () => {
  const { env, writes } = fixture();
  assert.equal(await checkSwitchboardHeartbeat(env, START), false);
  assert.equal(await readSwitchboardHeartbeat(env), null);
  assert.equal(writes(), 0);

  await recordSwitchboardHeartbeat(env, START);
  assert.equal(await checkSwitchboardHeartbeat(env, START + QUIET - 1), false);
  assert.equal(await checkSwitchboardHeartbeat(env, START + QUIET), true);
  assert.equal(await checkSwitchboardHeartbeat(env, START + QUIET * 2), false);
  assert.deepEqual(await readSwitchboardHeartbeat(env), {
    lastHeartbeatAt: new Date(START).toISOString(),
    outageOpenedAt: new Date(START + QUIET).toISOString(),
  });
  assert.equal(writes(), 2);
});

test("renewed heartbeats clear outages and delayed or duplicate heartbeats cannot rearm them", async () => {
  const { env } = fixture();
  await recordSwitchboardHeartbeat(env, START);
  await checkSwitchboardHeartbeat(env, START + QUIET);
  await recordSwitchboardHeartbeat(env, START);
  await recordSwitchboardHeartbeat(env, START - 1);
  assert.notEqual((await readSwitchboardHeartbeat(env))?.outageOpenedAt, null);

  const renewed = START + QUIET + 1;
  await recordSwitchboardHeartbeat(env, renewed);
  assert.deepEqual(await readSwitchboardHeartbeat(env), {
    lastHeartbeatAt: new Date(renewed).toISOString(), outageOpenedAt: null,
  });
  assert.equal(await checkSwitchboardHeartbeat(env, renewed + QUIET), true);
});

test("simultaneous checks open a single outage and a concurrent heartbeat survives", async () => {
  const { env, writes } = fixture();
  await recordSwitchboardHeartbeat(env, START);
  assert.deepEqual(await Promise.all([
    checkSwitchboardHeartbeat(env, START + QUIET),
    checkSwitchboardHeartbeat(env, START + QUIET),
  ]), [true, false]);
  assert.equal(writes(), 2);

  const renewed = START + QUIET;
  await recordSwitchboardHeartbeat(env, renewed);
  await Promise.all([
    recordSwitchboardHeartbeat(env, renewed + QUIET),
    checkSwitchboardHeartbeat(env, renewed + QUIET),
  ]);
  assert.deepEqual(await readSwitchboardHeartbeat(env), {
    lastHeartbeatAt: new Date(renewed + QUIET).toISOString(), outageOpenedAt: null,
  });
  assert.equal(writes(), 4);
});
