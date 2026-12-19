import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { runIncidentCycle, loadIncident, createDefaultDeps, type IncidentDeps } from "../src/incidents.ts";
import { REPAIR_PLAYBOOKS, runRepairPlaybook, type RepairPlaybook } from "../src/repairs.ts";
import type { Env } from "../src/types.ts";

function memKV(): KVNamespace {
  const store = new Map<string, string>();
  return {
    async get(k: string) { return store.get(k) ?? null; },
    async put(k: string, v: string) { store.set(k, String(v)); },
    async delete(k: string) { store.delete(k); },
    async list(o?: { prefix?: string }) {
      return { keys: [...store.keys()].filter((k) => k.startsWith(o?.prefix || "")).map((name) => ({ name })), list_complete: true, cursor: "" };
    },
  } as unknown as KVNamespace;
}
const mkEnv = () => ({ OAUTH_KV: memKV() }) as unknown as Env;

/** Engine deps whose repair goes through runRepairPlaybook with the given playbooks; counts alerts. */
function harness(playbooks: Record<string, RepairPlaybook>, timeoutMs = 8000) {
  const c = { alerts: 0, recovered: 0 };
  const env = mkEnv();
  const deps: IncidentDeps = {
    repair: (key) => runRepairPlaybook(env, key, Object.freeze(playbooks), timeoutMs),
    async alert() { c.alerts++; },
    async recovered() { c.recovered++; },
  };
  return { c, env, deps };
}

describe("repair playbooks (B8 F78)", () => {
  it("map is frozen and holds only checkin:paperclip (no ai-rules, no monitor keys)", () => {
    assert.ok(Object.isFrozen(REPAIR_PLAYBOOKS));
    assert.deepEqual(Object.keys(REPAIR_PLAYBOOKS), ["checkin:paperclip"]);
  });

  it("mapped key: exactly one refresh; success -> no alert", async () => {
    let calls = 0;
    const h = harness({ "checkin:x": async () => { calls++; return { result: "refreshed, fresh", ok: true }; } });
    const r = await runIncidentCycle(h.env, [{ key: "checkin:x", ok: false }], h.deps, { nowMs: 1000 });
    assert.equal(calls, 1);
    assert.equal(r.repairs, 1);
    assert.equal(h.c.alerts, 0);
    assert.equal((await loadIncident(h.env, "checkin:x"))?.phase, "closed");
  });

  it("mapped key: failed repair -> exactly one alert, one refresh, never repeated", async () => {
    let calls = 0;
    const h = harness({ "checkin:x": async () => { calls++; return { result: "still stale", ok: false }; } });
    for (let i = 0; i < 4; i++) await runIncidentCycle(h.env, [{ key: "checkin:x", ok: false }], h.deps, { nowMs: 1000 * (i + 1) });
    assert.equal(calls, 1);
    assert.equal(h.c.alerts, 1);
  });

  it("unknown key: no playbook calls, no ok, exactly one alert", async () => {
    let calls = 0;
    const h = harness({ "checkin:x": async () => { calls++; return { result: "r", ok: true }; } });
    assert.deepEqual(await runRepairPlaybook(h.env, "checkin:other", Object.freeze({ "checkin:x": async () => { calls++; return { result: "r", ok: true }; } })), { result: "no in-worker repair for this key" });
    for (let i = 0; i < 4; i++) await runIncidentCycle(h.env, [{ key: "checkin:ai-rules", ok: false }], h.deps, { nowMs: 1000 * (i + 1) });
    assert.equal(calls, 0);
    assert.equal(h.c.alerts, 1);
  });

  it("inherited property names are not playbooks", async () => {
    const out = await runRepairPlaybook(mkEnv(), "toString", Object.freeze({}));
    assert.equal(out.ok, undefined);
  });

  it("throwing repair -> not repaired, one alert, cycle survives", async () => {
    const h = harness({ "checkin:x": async () => { throw new Error("boom"); } });
    const r = await runIncidentCycle(h.env, [{ key: "checkin:x", ok: false }], h.deps, { nowMs: 1000 });
    assert.equal(r.errors, 0);
    assert.equal(h.c.alerts, 1);
    assert.match((await loadIncident(h.env, "checkin:x"))!.repair_result ?? "", /repair error: boom/);
  });

  it("hung repair -> times out, not repaired, one alert, cycle survives", async () => {
    const h = harness({ "checkin:x": () => new Promise<never>(() => {}) }, 20);
    const t0 = Date.now();
    const r = await runIncidentCycle(h.env, [{ key: "checkin:x", ok: false }], h.deps, { nowMs: 1000 });
    assert.ok(Date.now() - t0 < 2000);
    assert.equal(r.errors, 0);
    assert.equal(h.c.alerts, 1);
    assert.match((await loadIncident(h.env, "checkin:x"))!.repair_result ?? "", /timed out/);
  });

  it("real checkin:paperclip playbook with Paperclip unconfigured: no fetch, not repaired", async () => {
    const realFetch = globalThis.fetch;
    let fetched = 0;
    globalThis.fetch = (async () => { fetched++; return new Response("{}"); }) as typeof fetch;
    try {
      const env = mkEnv();
      const deps = createDefaultDeps(env, []);
      const out = await deps.repair("checkin:paperclip");
      assert.equal(out.ok, false);
      assert.equal(fetched, 0);
      assert.deepEqual(await deps.repair("checkin:ai-rules"), { result: "no in-worker repair for this key" });
    } finally {
      globalThis.fetch = realFetch;
    }
  });
});
