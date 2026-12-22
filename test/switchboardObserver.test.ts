import assert from "node:assert/strict";
import test from "node:test";
import { SwitchboardObserver } from "../src/switchboardObserver.ts";
import type { Env } from "../src/types.ts";

const base = "https://switchboard.internal";
const asOfMs = Date.UTC(2026, 11, 22);
const dayMs = 86_400_000;
const key = "switchboard/receipts/2026-12-22.json";
const verified = "switchboard/receipts/2026-12-22.verified";
const heartbeatKey = "switchboard/monitor/heartbeat.json";
const row = {
  id: "c2af37cb-b2a3-44ad-8a2e-d0c5065dc9b4",
  from: "openclaw-cloud", to: "hermes-local", by: "hermes-local",
  at: asOfMs - 20, startAt: asOfMs - 10, ended: asOfMs - 1, status: "answered",
};

function exported(receipts: unknown[] = [row], date = asOfMs): string {
  return JSON.stringify({ version: 1, asOfMs: date, cutoffMs: date - 90 * dayMs, count: receipts.length, receipts });
}

function fixture() {
  const objects = new Map<string, string>();
  const reads: string[] = [];
  const writes: string[] = [];
  const heads: string[] = [];
  const kvWrites: string[] = [];
  const faults = { badRestore: false, heartbeat: false, head: false };
  let etag = 0;
  const env = {
    OAUTH_KV: { put: async (name: string) => { kvWrites.push(name); } },
    BACKUPS_R2: {
      async put(name: string, body: string, options?: R2PutOptions) {
        if (name === heartbeatKey && faults.heartbeat) throw new Error("Heartbeat write failed");
        const onlyIf = options?.onlyIf as { etagMatches?: string; etagDoesNotMatch?: string } | undefined;
        if (onlyIf === undefined) {
          // Only the verification marker and the repair of an unverified backup write unconditionally.
          assert.ok(name === verified || (name === key && !objects.has(verified)));
        } else if (name === heartbeatKey && objects.has(name)) {
          // Only the mutable heartbeat may be replaced, and only against its current ETag.
          if (onlyIf.etagMatches !== String(etag)) return null;
        } else {
          assert.deepEqual(onlyIf, { etagDoesNotMatch: "*" });
          if (objects.has(name)) return null;
        }
        if (name === heartbeatKey) etag++;
        writes.push(name);
        objects.set(name, body);
        return { key: name };
      },
      async get(name: string) {
        reads.push(name);
        if (name === heartbeatKey) {
          const heartbeat = objects.get(name);
          return heartbeat === undefined ? null : { etag: String(etag), json: async () => JSON.parse(heartbeat) };
        }
        const value = faults.badRestore ? exported([]) : objects.get(name);
        if (value === undefined) return null;
        return { size: new TextEncoder().encode(value).byteLength, body: new Response(value).body };
      },
      async head(name: string) {
        heads.push(name);
        if (faults.head) throw new Error("Backup lookup failed");
        return objects.has(name) ? { key: name } : null;
      },
    },
  } as unknown as Env;
  const observer = new SwitchboardObserver({} as ExecutionContext, env);
  function send(path: string, body?: string, method = "POST") {
    return observer.fetch(new Request(base + path, { method, body }));
  }
  return { env, observer, send, objects, writes, reads, heads, faults, kvWrites };
}

test("observer accepts only its exact private POST routes and rejects heartbeat bodies", async () => {
  const { observer, send, writes, reads, kvWrites } = fixture();
  for (const [path, method] of [["/heartbeat?ignored=1", "POST"], ["/heartbeat", "GET"], ["/backup/", "POST"], ["/status", "POST"]]) {
    assert.equal((await send(path, undefined, method)).status, 404);
  }
  assert.equal((await observer.fetch(new Request("https://other.invalid/backup", { method: "POST" }))).status, 404);
  assert.equal((await send("/heartbeat", "{}")).status, 400);
  assert.deepEqual({ writes, reads, kvWrites }, { writes: [], reads: [], kvWrites: [] });
});

test("heartbeat requests the current UTC backup until it has been verified", async t => {
  t.mock.method(Date, "now", () => asOfMs + dayMs - 10);
  const { send, objects, heads, writes } = fixture();
  objects.set("switchboard/receipts/2026-12-21.json", exported());

  const missing = await send("/heartbeat");
  assert.equal(missing.status, 202);
  assert.equal(missing.body, null);
  // An object that never passed readback is not a backup yet.
  objects.set(key, exported());
  assert.equal((await send("/heartbeat")).status, 202);
  objects.set(verified, "");
  const present = await send("/heartbeat");
  assert.equal(present.status, 204);
  assert.equal(present.body, null);
  assert.deepEqual(heads, [verified, verified, verified]);
  assert.deepEqual(writes, [heartbeatKey]);
});

test("heartbeat returns an empty 503 on recording or backup storage failures", async t => {
  t.mock.method(Date, "now", () => asOfMs + 10);
  const { send, env, faults, heads, writes } = fixture();
  faults.heartbeat = true;
  assert.equal((await send("/heartbeat")).status, 503);
  assert.deepEqual(heads, []);

  faults.heartbeat = false;
  faults.head = true;
  const failedHead = await send("/heartbeat");
  assert.equal(failedHead.status, 503);
  assert.equal(failedHead.body, null);
  assert.deepEqual(writes, [heartbeatKey]);
  assert.deepEqual(heads, [verified]);

  delete env.BACKUPS_R2;
  assert.equal((await send("/heartbeat")).status, 503);
});

test("backup is UTC-dated, create-only and exactly restored, including retries", async t => {
  t.mock.method(Date, "now", () => asOfMs + 10);
  const { send, objects, writes, reads } = fixture();
  for (let i = 0; i < 2; i++) {
    const result = await send("/backup", exported());
    assert.equal(result.status, 200);
    assert.deepEqual(await result.json(), { ok: true, count: 1, asOfMs });
  }
  const conflict = await send("/backup", exported([]));
  assert.equal(conflict.status, 409);
  assert.equal(await conflict.text(), "");
  assert.deepEqual(writes, [key, verified, verified]);
  assert.deepEqual(reads, [key, key, key]);
  assert.equal(objects.get(key), exported());
});

test("an existing backup that never passed readback is replaced and verified, never trusted", async t => {
  t.mock.method(Date, "now", () => asOfMs + 10);
  const { send, objects, writes } = fixture();
  objects.set(key, "");
  assert.equal((await send("/heartbeat")).status, 202);
  const repaired = await send("/backup", exported());
  assert.equal(repaired.status, 200);
  assert.equal(objects.get(key), exported());
  assert.deepEqual(writes, [heartbeatKey, key, verified]);
  assert.equal((await send("/heartbeat")).status, 204);
  // Once verified, a different snapshot can no longer replace it.
  assert.equal((await send("/backup", exported([]))).status, 409);
  assert.equal(objects.get(key), exported());
});

test("bad shape, order, window, size or count never accesses backup storage", async t => {
  t.mock.method(Date, "now", () => asOfMs + 10);
  const { send, writes, reads } = fixture();
  const invalid = [
    "{", "\uFEFF" + exported(), exported().replace('"count":1', '"count":1,"count":1'),
    exported([{ ...row, question: "synthetic fixture" }]), exported([{ ...row, status: "waiting" }]),
    exported([row, row]), exported([row, { ...row, id: "a2af37cb-b2a3-44ad-8a2e-d0c5065dc9b4" }]),
    exported([{ ...row, ended: asOfMs }]), exported([{ ...row, ended: asOfMs - 91 * dayMs }]),
    exported([{ ...row, startAt: row.at - 1 }]), exported([{ ...row, from: row.to }]),
    exported([row], asOfMs - dayMs), exported(new Array(4097).fill(null)), " ".repeat(1024 * 1024 + 1),
  ];
  for (const body of invalid) assert.equal((await send("/backup", body)).status, 400);
  assert.deepEqual({ writes, reads }, { writes: [], reads: [] });
});

test("no success receipt is returned when the isolated restore differs or storage is missing", async t => {
  t.mock.method(Date, "now", () => asOfMs + 10);
  const { send, faults, env, objects } = fixture();
  faults.badRestore = true;
  const badRestore = await send("/backup", exported());
  assert.equal(badRestore.status, 503);
  assert.equal(await badRestore.text(), "");
  assert.equal(objects.has(verified), false);
  delete env.BACKUPS_R2;
  assert.equal((await send("/backup", exported())).status, 503);
});

test("second and third heartbeats replace the stored pulse against its ETag", async t => {
  let now = asOfMs + 10;
  t.mock.method(Date, "now", () => now);
  const { send, objects, writes } = fixture();
  for (let i = 0; i < 3; i++, now += 60_000) {
    assert.equal((await send("/heartbeat")).status, 202);
    assert.equal(JSON.parse(objects.get(heartbeatKey)!).lastHeartbeatAt, new Date(now).toISOString());
  }
  assert.deepEqual(writes, [heartbeatKey, heartbeatKey, heartbeatKey]);
});
