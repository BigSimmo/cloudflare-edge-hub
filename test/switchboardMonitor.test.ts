import assert from "node:assert/strict";
import test from "node:test";
import { checkSwitchboardHeartbeat, readSwitchboardHeartbeat, readSwitchboardWatch, recordSwitchboardHeartbeat } from "../src/switchboardMonitor.ts";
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

function store() {
  const objects = new Map<string, { body: string; etag: string; customMetadata?: Record<string, string> }>();
  let writes = 0;
  const env = {
    BACKUPS_R2: {
      async get(key: string) {
        const o = objects.get(key);
        return o ? { etag: o.etag, customMetadata: o.customMetadata, json: async () => JSON.parse(o.body) } : null;
      },
      async head(key: string) {
        const o = objects.get(key);
        return o ? { key, etag: o.etag, customMetadata: o.customMetadata ?? {} } : null;
      },
      async put(key: string, body: string, { onlyIf, customMetadata }: {
        onlyIf: { etagMatches?: string; etagDoesNotMatch?: string }; customMetadata?: Record<string, string>;
      }) {
        const o = objects.get(key);
        if (o ? onlyIf.etagMatches !== o.etag : onlyIf.etagDoesNotMatch !== "*") return null;
        objects.set(key, { body, etag: String(++writes), customMetadata });
        return {};
      },
    },
  } as unknown as Env;
  return { env, objects };
}

const HOUR = 3_600_000;
const receiptKey = (ms: number) => `switchboard/receipts/${new Date(ms).toISOString().slice(0, 10)}/${"a".repeat(64)}.json`;
const verifiedKey = (ms: number) => `switchboard/receipts/${new Date(ms).toISOString().slice(0, 10)}.verified`;

test("a missing backup is overdue only more than 48 hours after the first heartbeat", async () => {
  const { env } = store();
  assert.deepEqual(await readSwitchboardWatch(env, START), { heartbeat: null, backupOverdue: false });
  await recordSwitchboardHeartbeat(env, START);
  await checkSwitchboardHeartbeat(env, START + QUIET);
  await recordSwitchboardHeartbeat(env, START + 47 * HOUR);
  assert.equal((await readSwitchboardWatch(env, START + 48 * HOUR)).backupOverdue, false);
  assert.equal((await readSwitchboardWatch(env, START + 48 * HOUR + 1)).backupOverdue, true);
});

test("a backup that exists but never passed readback does not silence the warning", async () => {
  const { env, objects } = store();
  await recordSwitchboardHeartbeat(env, START - 100 * HOUR);
  objects.set(receiptKey(START), { body: "", etag: "r" });
  assert.equal((await readSwitchboardWatch(env, START + HOUR)).backupOverdue, true);
});

test("a verified backup silences the warning until it is older than 48 hours", async () => {
  const { env, objects } = store();
  await recordSwitchboardHeartbeat(env, START - 100 * HOUR);
  objects.set(receiptKey(START), { body: "{}", etag: "r" });
  objects.set(verifiedKey(START), { body: "", etag: "v", customMetadata: { key: receiptKey(START) } });
  assert.equal((await readSwitchboardWatch(env, START + 48 * HOUR - 1)).backupOverdue, false);
  assert.equal((await readSwitchboardWatch(env, START + 48 * HOUR)).backupOverdue, true);
  // A marker whose snapshot is no longer stored does not silence the warning.
  objects.delete(receiptKey(START));
  assert.equal((await readSwitchboardWatch(env, START + 48 * HOUR - 1)).backupOverdue, true);
});

test("a missing binding, read error or corrupt state is an error, and the next pulse repairs corruption", async () => {
  await assert.rejects(readSwitchboardWatch({} as Env, START));
  await assert.rejects(readSwitchboardWatch({
    BACKUPS_R2: { get: async () => { throw new Error("R2"); } },
  } as unknown as Env, START));
  for (const body of ["{", "null", "{}", '{"lastHeartbeatAt":"yesterday"}']) {
    const { env, objects } = store();
    const firstHeartbeatAt = new Date(START - HOUR).toISOString();
    objects.set(KEY, { body, etag: "bad", customMetadata: { firstHeartbeatAt } });
    await assert.rejects(readSwitchboardWatch(env, START), body);
    await assert.rejects(checkSwitchboardHeartbeat(env, START), body);
    await recordSwitchboardHeartbeat(env, START);
    assert.equal((await readSwitchboardHeartbeat(env))?.lastHeartbeatAt, new Date(START).toISOString());
    assert.equal(objects.get(KEY)?.customMetadata?.firstHeartbeatAt, firstHeartbeatAt);
  }
});
