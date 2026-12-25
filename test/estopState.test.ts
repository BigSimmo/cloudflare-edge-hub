import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.ts";
import { setGlobalEstop } from "../src/estop.ts";
import type { Env } from "../src/types.ts";

// Made-up fixture values only.
function memKV(over: Partial<KVNamespace> = {}): KVNamespace {
  const store = new Map<string, string>();
  return {
    async get(k: string) { return store.get(k) ?? null; },
    async put(k: string, v: string) { store.set(k, String(v)); },
    async delete(k: string) { store.delete(k); },
    ...over,
  } as unknown as KVNamespace;
}
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const mk = (kv: KVNamespace, recentStop: () => Promise<string | null> = async () => null) => ({
  OAUTH_KV: kv,
  EDGE_HUB_TOKEN: "fixture-main-token",
  HUB_STATE: { idFromName: () => "primary", get: () => ({ recentStop }) },
}) as unknown as Env;
const get = (e: Env, method = "GET", host = "edge.joshsimpson.me") =>
  worker.fetch(new Request(`https://${host}/api/estop/state`, { method, ...(method === "POST" ? { body: "{}" } : {}) }), e, ctx);
const FIELDS = ["corrupt", "effective_expiry", "server_time", "stopped"];

describe("GET /api/estop/state (public, read-only)", () => {
  it("works without auth, exposes exactly four fields, no-store", async () => {
    const res = await get(mk(memKV()));
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("cache-control"), "no-store");
    const j = (await res.json()) as Record<string, unknown>;
    assert.deepEqual(Object.keys(j).sort(), FIELDS);
    assert.equal(j.stopped, false);
    assert.equal(j.corrupt, false);
    assert.equal(j.effective_expiry, null);
    assert.ok(Date.parse(String(j.server_time)) > 0);
  });
  it("reports a stop without leaking reason, state or actor", async () => {
    const e = mk(memKV());
    await setGlobalEstop(e, { reason: "secret-reason-text", setBy: "someone", source: "edge-api" });
    const text = await (await get(e)).text();
    const j = JSON.parse(text) as Record<string, unknown>;
    assert.deepEqual(Object.keys(j).sort(), FIELDS);
    assert.equal(j.stopped, true);
    assert.doesNotMatch(text, /secret-reason-text|someone/);
  });
  it("a stop pressed moments ago, before KV catches up, reads as stopped", async () => {
    const j = (await (await get(mk(memKV(), async () => "fresh-stop-tag"))).json()) as Record<string, unknown>;
    assert.deepEqual(Object.keys(j).sort(), FIELDS);
    assert.equal(j.stopped, true);
  });
  it("a newest stop that cannot be checked reads as stopped", async () => {
    const j = (await (await get(mk(memKV(), async () => { throw new Error("state unavailable"); }))).json()) as Record<string, unknown>;
    assert.equal(j.stopped, true);
  });
  it("refuses non-GET methods with 405", async () => {
    for (const m of ["POST", "PUT", "DELETE"]) assert.equal((await get(mk(memKV()), m)).status, 405, m);
  });
  it("a KV read error fails closed (stopped + corrupt) with 200", async () => {
    const res = await get(mk(memKV({ get: async () => { throw new Error("kv down"); } } as Partial<KVNamespace>)));
    assert.equal(res.status, 200);
    const j = (await res.json()) as Record<string, unknown>;
    assert.deepEqual(Object.keys(j).sort(), FIELDS);
    assert.equal(j.stopped, true);
    assert.equal(j.corrupt, true);
  });
  it("is not served on the hub host, and /api/estop still needs auth", async () => {
    assert.equal((await get(mk(memKV()), "GET", "hub.joshsimpson.me")).status, 404);
    const r = await worker.fetch(new Request("https://edge.joshsimpson.me/api/estop"), mk(memKV()), ctx);
    assert.equal(r.status, 401);
  });
});
