import { it } from "node:test";
import assert from "node:assert/strict";
import { checkEstopReminderAndExpiry, ESTOP_KV_KEY, KILL_SWITCH_KEY, readEstopState, setGlobalEstop } from "../src/estop.ts";
import { EdgeHubState } from "../src/state.ts";
import type { Env } from "../src/types.ts";

const HOUR = 3600_000;

/** Made-up stops only. The KV is a map; the hub's own state is the real class on a map. */
function hub() {
  const kv = new Map<string, string>();
  const store = new Map<string, unknown>();
  const storage = { async get(k: string) { return store.get(k); }, async put(k: string, v: unknown) { store.set(k, v); }, async delete(k: string) { return store.delete(k); } };
  const state = Object.assign(Object.create(EdgeHubState.prototype), { ctx: { storage } }) as EdgeHubState;
  const OAUTH_KV = { async get(k: string) { return kv.get(k) ?? null; }, async put(k: string, v: string) { kv.set(k, v); }, async delete(k: string) { kv.delete(k); } };
  const env = { OAUTH_KV, HUB_STATE: { idFromName: () => "primary", get: () => state } } as unknown as Env;
  const stop = (durationMs?: number, nowMs?: number) => setGlobalEstop(env, { setBy: "test", source: "edge-api", durationMs, nowMs });
  return { env, kv, store, state, stop, bridgeOn: () => JSON.parse(kv.get(KILL_SWITCH_KEY)!).remote_pc_bridge_enabled as boolean };
}

it("a timed stop never shortens a stop with no end", async () => {
  const h = hub();
  const t0 = Date.now();
  await h.stop(undefined, t0);
  await h.stop(1000, t0 + 60_000);
  const later = t0 + 65_000;
  assert.equal((await readEstopState(h.env, later)).stopped, true);
  await checkEstopReminderAndExpiry(h.env, later);
  assert.equal((await readEstopState(h.env, later)).stopped, true);
  assert.equal(h.bridgeOn(), false, "the PC bridge stays off");
});

it("a timed stop never shortens a longer timed stop", async () => {
  const h = hub();
  const t0 = Date.now();
  await h.stop(5 * HOUR, t0);
  await h.stop(1000, t0 + 60_000);
  assert.equal((await readEstopState(h.env, t0 + 4 * HOUR)).stopped, true);
  assert.equal((await readEstopState(h.env, t0 + 5 * HOUR)).stopped, false, "and still ends when the longer one did");
});

it("a longer timed stop still extends a shorter one, and a stop with no end still replaces a timed one", async () => {
  const h = hub();
  const t0 = Date.now();
  await h.stop(HOUR, t0);
  await h.stop(5 * HOUR, t0);
  assert.equal((await readEstopState(h.env, t0 + 4 * HOUR)).stopped, true);
  assert.equal((await readEstopState(h.env, t0 + 5 * HOUR)).stopped, false);
  await h.stop(undefined, t0);
  assert.equal((await readEstopState(h.env, t0 + 100 * 24 * HOUR)).stopped, true);
});

it("a timed stop on its own still ends at its own time", async () => {
  const h = hub();
  const t0 = Date.now();
  const set = await h.stop(HOUR, t0);
  assert.ok(set.ok && set.state.mode === "timed");
  assert.equal((await readEstopState(h.env, t0 + HOUR - 1)).stopped, true);
  assert.equal((await readEstopState(h.env, t0 + HOUR)).stopped, false);
});

it("holds when KV still shows no stop, is unreadable, or the hub's own record can't be read", async () => {
  const stale = hub();
  await stale.stop();
  stale.kv.delete(ESTOP_KV_KEY);
  await stale.stop(1000);
  assert.equal(JSON.parse(stale.kv.get(ESTOP_KV_KEY)!).mode, "until_cleared");

  const corrupt = hub();
  corrupt.kv.set(ESTOP_KV_KEY, "not json");
  await corrupt.stop(1000);
  assert.equal(JSON.parse(corrupt.kv.get(ESTOP_KV_KEY)!).mode, "until_cleared");

  const down = hub();
  down.state.noteStop = async () => { throw new Error("down"); };
  await down.stop(1000);
  assert.equal(JSON.parse(down.kv.get(ESTOP_KV_KEY)!).mode, "until_cleared");
});

it("a stop with no end pressed while a timed one is being written survives it", async () => {
  const h = hub();
  const kv = h.env.OAUTH_KV as unknown as { put(k: string, v: string): Promise<void> };
  const put = kv.put;
  let pressed = false;
  kv.put = async (k, v) => {
    if (k === ESTOP_KV_KEY && !pressed) {
      pressed = true;
      await h.stop();
    }
    await put(k, v);
  };
  await h.stop(1000);
  assert.equal(pressed, true);
  assert.equal(JSON.parse(h.kv.get(ESTOP_KV_KEY)!).mode, "until_cleared");
});

it("holds while the hub's state object is still on the earlier version", async () => {
  const h = hub();
  h.state.noteStop = (async () => undefined) as unknown as typeof h.state.noteStop;
  await h.stop(1000);
  assert.equal(JSON.parse(h.kv.get(ESTOP_KV_KEY)!).mode, "until_cleared");
});
