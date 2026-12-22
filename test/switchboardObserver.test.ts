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
  const marks = new Map<string, string | undefined>();
  const reads: string[] = [];
  const writes: string[] = [];
  const heads: string[] = [];
  const kvWrites: string[] = [];
  const faults = { badRestore: false, heartbeat: false, head: false };
  // Runs once, just before the named storage call, to model an overlapping request.
  const overlap: { before?: string; run?: () => void } = {};
  function interleave(step: string) {
    if (overlap.before !== step || !overlap.run) return;
    const run = overlap.run;
    overlap.run = undefined;
    run();
  }
  let etag = 0;
  // Like R2, the version of a stored object follows its content.
  const version = (name: string) => `v:${objects.get(name)}`;
  const env = {
    OAUTH_KV: { put: async (name: string) => { kvWrites.push(name); } },
    BACKUPS_R2: {
      async put(name: string, body: string, options?: R2PutOptions) {
        interleave(`put:${name}`);
        if (name === heartbeatKey && faults.heartbeat) throw new Error("Heartbeat write failed");
        const onlyIf = options?.onlyIf as { etagMatches?: string; etagDoesNotMatch?: string } | undefined;
        if (onlyIf === undefined) {
          // Only the verification marker is written unconditionally, and it must name a version.
          assert.equal(name, verified);
          assert.equal(typeof options?.customMetadata?.etag, "string");
        } else if (name === heartbeatKey && objects.has(name)) {
          // Only the mutable heartbeat may be replaced, and only against its current ETag.
          if (onlyIf.etagMatches !== String(etag)) return null;
        } else if (name === key && onlyIf.etagMatches !== undefined) {
          // A repair replaces exactly the version that was read, never whatever is there now.
          assert.deepEqual(onlyIf, { etagMatches: onlyIf.etagMatches });
          if (!objects.has(name) || version(name) !== onlyIf.etagMatches) return null;
        } else {
          assert.deepEqual(onlyIf, { etagDoesNotMatch: "*" });
          if (objects.has(name)) return null;
        }
        if (name === heartbeatKey) etag++;
        writes.push(name);
        objects.set(name, body);
        marks.set(name, options?.customMetadata?.etag);
        return { key: name };
      },
      async get(name: string) {
        interleave(`get:${name}`);
        reads.push(name);
        if (name === heartbeatKey) {
          const heartbeat = objects.get(name);
          return heartbeat === undefined ? null : { etag: String(etag), json: async () => JSON.parse(heartbeat) };
        }
        if (!objects.has(name)) return null;
        const value = faults.badRestore ? exported([]) : objects.get(name)!;
        return { etag: version(name), size: new TextEncoder().encode(value).byteLength, body: new Response(value).body };
      },
      async head(name: string) {
        interleave(`head:${name}`);
        heads.push(name);
        if (faults.head) throw new Error("Backup lookup failed");
        if (!objects.has(name)) return null;
        const mark = marks.get(name);
        return { key: name, etag: version(name), customMetadata: mark === undefined ? {} : { etag: mark } };
      },
    },
  } as unknown as Env;
  const observer = new SwitchboardObserver({} as ExecutionContext, env);
  function send(path: string, body?: string, method = "POST") {
    return observer.fetch(new Request(base + path, { method, body }));
  }
  // Marks whatever is stored now as read back and matched, as a completed backup would.
  function verify() {
    objects.set(verified, "");
    marks.set(verified, version(key));
  }
  return { env, observer, send, objects, marks, writes, reads, heads, faults, kvWrites, overlap, verify, version };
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
  const { send, objects, heads, writes, verify } = fixture();
  objects.set("switchboard/receipts/2026-12-21.json", exported());

  const missing = await send("/heartbeat");
  assert.equal(missing.status, 202);
  assert.equal(missing.body, null);
  // An object that never passed readback is not a backup yet.
  objects.set(key, exported());
  assert.equal((await send("/heartbeat")).status, 202);
  verify();
  const present = await send("/heartbeat");
  assert.equal(present.status, 204);
  assert.equal(present.body, null);
  // A marker left by an earlier version of the object no longer counts.
  objects.set(key, exported([]));
  assert.equal((await send("/heartbeat")).status, 202);
  assert.deepEqual(heads, [verified, key, verified, key, verified, key, verified, key]);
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
  assert.deepEqual(heads.slice().sort(), [key, verified].sort());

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

test("overlapping backups for one day never count a replaced version as verified", async t => {
  t.mock.method(Date, "now", () => asOfMs + 10);
  const first = exported();
  const second = exported([]);

  // Another request stores and verifies its snapshot between this request's readback and its repair.
  {
    const { send, objects, overlap, verify } = fixture();
    objects.set(key, "");
    overlap.before = `put:${key}`;
    let skipped = false;
    overlap.run = () => {
      if (!skipped) { skipped = true; overlap.run = () => { objects.set(key, second); verify(); }; }
    };
    // The first put is the create-only attempt; the overlap lands before the repair put.
    assert.equal((await send("/backup", first)).status, 409);
    assert.equal(objects.get(key), second);
    assert.equal((await send("/heartbeat")).status, 204);
  }

  // Another request replaces the object after this request read it back, before the marker is written.
  {
    const { send, objects, overlap } = fixture();
    overlap.before = `put:${verified}`;
    overlap.run = () => { objects.set(key, second); };
    const lost = await send("/backup", first);
    assert.equal(lost.status, 503);
    assert.equal(await lost.text(), "");
    // The marker names the replaced version, so nothing is verified and the backup is asked for again.
    assert.equal((await send("/heartbeat")).status, 202);
    // The next request reads the unverified object back and verifies the version that is stored.
    assert.equal((await send("/backup", second)).status, 200);
    assert.equal((await send("/heartbeat")).status, 204);
  }

  // Another request replaces the object and writes its own marker after this request wrote its marker.
  {
    const { send, objects, marks, overlap, version } = fixture();
    overlap.before = `head:${verified}`;
    overlap.run = () => { objects.set(key, second); objects.set(verified, ""); marks.set(verified, version(key)); };
    assert.equal((await send("/backup", first)).status, 503);
    // The other request's version is the verified one; this request's snapshot is refused, not swapped in.
    assert.equal((await send("/heartbeat")).status, 204);
    assert.equal((await send("/backup", first)).status, 409);
    assert.equal(objects.get(key), second);
  }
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
