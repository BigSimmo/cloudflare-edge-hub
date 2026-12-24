import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { afterEach, beforeEach, describe, it } from "node:test";
import { readEstopState, setGlobalEstop } from "../src/estop.ts";
import worker from "../src/index.ts";
import { EdgeHubState } from "../src/state.ts";
import type { Env } from "../src/types.ts";

// The narrow key for controlling Hermes by text. All names, keys and text are made up.
const MAIN = "fixture-main-hub-key-0000000000000001";
const TEXT = "fixture-text-key-0000000000000000001";
const sha = (t: string) => createHash("sha256").update(t).digest("hex");

function setup(extra: Record<string, unknown> = {}) {
  const store = new Map<string, unknown>();
  const kv = new Map<string, string>();
  let state!: EdgeHubState;
  const env = {
    HUB_STATE: { idFromName: () => "primary", get: () => state },
    OAUTH_KV: {
      get: async (k: string) => kv.get(k) ?? null, put: async (k: string, v: string) => void kv.set(k, v), delete: async (k: string) => void kv.delete(k),
      list: async ({ prefix = "" } = {}) => ({ keys: [...kv.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name })), list_complete: true }),
    },
    EDGE_HUB_TOKEN: MAIN, TELEGRAM_BOT_TOKEN: "fixture", TELEGRAM_CHAT_ID: "1", TELEGRAM_APPROVAL_CHAT_ID: "2",
    HUB_TEXT_KEYS: JSON.stringify({ "hermes-cloud": sha(TEXT) }),
    ...extra,
  } as unknown as Env;
  state = new EdgeHubState({
    blockConcurrencyWhile: (fn: () => Promise<void>) => fn(),
    storage: {
      get: async (k: string) => store.get(k), put: async (k: string, v: unknown) => void store.set(k, v),
      sql: { exec: () => ({ toArray: () => [], one: () => ({ n: 0 }) }) }, transactionSync: (fn: () => unknown) => fn(),
    },
  } as unknown as DurableObjectState, env);
  return { env, kv };
}

const realFetch = globalThis.fetch;
let telegrams: string[] = [];
beforeEach(() => {
  telegrams = [];
  globalThis.fetch = (async (url: unknown, init?: RequestInit) => {
    if (String(url).includes("sendMessage")) telegrams.push(String(JSON.parse(String(init?.body)).text));
    return Response.json({ ok: true, result: { message_id: 1 } });
  }) as typeof fetch;
});
afterEach(() => { globalThis.fetch = realFetch; });

async function call(env: Env, method: string, path: string, key: string, body?: unknown, host = "edge.joshsimpson.me") {
  const waits: Promise<unknown>[] = [];
  const res = await worker.fetch(new Request(`https://${host}${path}`, {
    method, headers: { authorization: `Bearer ${key}`, "content-type": "application/json" }, ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  }), env, { waitUntil: (p: Promise<unknown>) => void waits.push(p), passThroughOnException() {} } as unknown as ExecutionContext);
  await Promise.all(waits);
  return { status: res.status, body: (await res.json().catch(() => null)) as any };
}

describe("Hermes text key", () => {
  it("reads the brief", async () => {
    const r = await call(setup().env, "GET", "/api/brief", TEXT);
    assert.equal(r.status, 200);
    assert.equal(typeof r.body.ok, "boolean");
    assert.equal(r.body.estop.stopped, false);
  });

  it("reads open incidents, by name, start and state only", async () => {
    const { env, kv } = setup();
    kv.set("incident:v1:monitor:paperclip-hub", JSON.stringify({ key: "monitor:paperclip-hub", phase: "alerted", opened_at: 0, repair_result: "private detail" }));
    const open = [{ key: "monitor:paperclip-hub", since: "1970-01-01T00:00:00.000Z", state: "alerted" }];
    for (const key of [TEXT, MAIN]) assert.deepEqual(await call(env, "GET", "/api/incidents", key), { status: 200, body: { open } });
  });

  it("an unreadable incident list is an error, never an empty list", async () => {
    const { env } = setup();
    (env.OAUTH_KV as any).list = async () => { throw new Error("down"); };
    assert.deepEqual(await call(env, "GET", "/api/incidents", TEXT), { status: 503, body: { error: "incidents_unavailable" } });
    assert.equal((await call({ ...env, OAUTH_KV: undefined } as unknown as Env, "GET", "/api/incidents", TEXT)).status, 503);
  });

  it("presses a stop with no end, whatever the request asks for, and tells Josh once", async () => {
    const { env } = setup();
    const r = await call(env, "POST", "/api/estop/stop", TEXT, { durationMs: 1000, reason: "made-up words", setBy: "josh" });
    assert.deepEqual([r.status, r.body.ok, r.body.stopped], [200, true, true]);
    const { state, stopped } = await readEstopState(env);
    assert.equal(stopped, true);
    assert.deepEqual([state!.mode, state!.expires_at, state!.reason, state!.set_by], ["until_cleared", null, "Emergency stop sent by text", "text:hermes-cloud"]);
    assert.equal((await call(env, "POST", "/api/estop/stop", TEXT)).body.stopped, true);
    assert.equal(telegrams.length, 1);
    assert.match(telegrams[0], /pressed by text.*\/go/);
  });

  it("turns a standing timed stop into one with no end", async () => {
    const { env } = setup();
    await setGlobalEstop(env, { setBy: "fixture", source: "edge-api", durationMs: 60_000 });
    await call(env, "POST", "/api/estop/stop", TEXT);
    assert.equal((await readEstopState(env)).effective_expiry, null);
  });

  it("never says stopped when the stop could not be saved", async () => {
    const { env } = setup();
    (env.OAUTH_KV as any).put = async () => { throw new Error("write refused"); };
    const r = await call(env, "POST", "/api/estop/stop", TEXT);
    assert.deepEqual([r.status, r.body.ok], [500, false]);
    assert.equal(telegrams.length, 0);
  });

  it("a failed Telegram notice doesn't undo or fail the stop", async () => {
    const { env } = setup();
    globalThis.fetch = (async () => { throw new Error("no network"); }) as typeof fetch;
    assert.equal((await call(env, "POST", "/api/estop/stop", TEXT)).body.stopped, true);
    assert.equal((await readEstopState(env)).stopped, true);
  });

  it("can't lift a stop or open anything else", async () => {
    const { env } = setup();
    await call(env, "POST", "/api/estop/stop", TEXT);
    const refused = [
      "POST /api/estop/go", "POST /api/estop/release", "GET /api/estop/stop", "DELETE /api/estop/stop", "GET /api/estop", "POST /api/estop", "POST /api/brief", "POST /api/incidents",
      "GET /api/brief/", "POST /api/estop/stop/", "GET /API/brief", "POST /mcp", "GET /mcp", "GET /api/status", "GET /api/alert-settings", "POST /api/checkin", "GET /api/checkin", "GET /api/agent/ask",
      "GET /api/approvals", "POST /api/approvals", "GET /api/inbox", "POST /api/inbox/enqueue", "POST /api/voice-note", "GET /api/backups", "POST /api/share", "POST /api/monitor/check",
      "POST /api/rules-refresh", "GET /hub-api/summary", "GET /hub-api/v3", "POST /hub-api/action", "GET /dashboard-api/estop", "POST /dashboard-api/estop/go", "POST /dashboard-api/estop/stop", "GET /dashboard/estop",
    ];
    for (const line of refused) {
      const [method, path] = line.split(" ");
      const r = await call(env, method, path, TEXT, method === "GET" ? undefined : { agent: "hermes-cloud" });
      assert.ok(r.status === 401 || r.status === 403, `${line}: ${r.status}`);
    }
    for (const line of ["GET /api/brief", "GET /api/incidents", "POST /api/estop/stop"]) {
      const [method, path] = line.split(" ");
      assert.notEqual((await call(env, method, path, TEXT, undefined, "hub.joshsimpson.me")).status, 200, `hub host ${line}`);
    }
    assert.equal((await readEstopState(env)).stopped, true);
  });

  it("is off until set, and refuses a wrong key, the main key's twin and a key listed twice", async () => {
    const status = async (HUB_TEXT_KEYS: string | undefined, key: string, more = {}) => (await call(setup({ HUB_TEXT_KEYS, ...more }).env, "GET", "/api/incidents", key)).status;
    const one = JSON.stringify({ "hermes-cloud": sha(TEXT) });
    assert.equal(await status(undefined, TEXT), 401);
    assert.equal(await status("not json", TEXT), 401);
    assert.equal(await status(one, "wrong"), 401);
    assert.equal(await status(JSON.stringify({ a: sha(TEXT), b: sha(TEXT) }), TEXT), 401);
    assert.equal(await status(undefined, TEXT, { HUB_VOICE_KEYS: one, HUB_ASK_KEYS: one, HUB_CHECKIN_KEYS: one }), 401);
    assert.equal(await status(one, TEXT), 200);
  });
});
