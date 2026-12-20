import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import worker from "../src/index.ts";
import { AGENT_STOPS_KV_KEY, isAgentStopped, readAgentStops, setGlobalEstop } from "../src/estop.ts";
import type { Env } from "../src/types.ts";

// Made-up fixture values only.
const MAIN = "fixture-main-token";
const KEY_A = "fixture-key-agent-a";
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

function memKV(): KVNamespace {
  const store = new Map<string, string>();
  return {
    async get(k: string) {
      return store.get(k) ?? null;
    },
    async put(k: string, v: string) {
      store.set(k, String(v));
    },
    async delete(k: string) {
      store.delete(k);
    },
    async list() {
      return { keys: [], list_complete: true, cursor: "" };
    },
  } as unknown as KVNamespace;
}
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
function mkEnv(extra: Record<string, unknown> = {}) {
  return { OAUTH_KV: memKV(), EDGE_HUB_TOKEN: MAIN, ...extra } as unknown as Env;
}
function call(e: Env, path: string, opts: { token?: string | null; method?: string; body?: unknown; host?: string; ct?: string } = {}) {
  const method = opts.method ?? "POST";
  const headers: Record<string, string> = { "content-type": opts.ct ?? "application/json" };
  const token = opts.token === undefined ? MAIN : opts.token;
  if (token !== null) headers.authorization = "Bearer " + token;
  const init: RequestInit = { method, headers };
  if (method !== "GET") init.body = JSON.stringify(opts.body ?? {});
  return worker.fetch(new Request(`https://${opts.host ?? "edge.joshsimpson.me"}${path}`, init), e, ctx);
}
const STOP = "/dashboard-api/estop/agents/stop";
const RESUME = "/dashboard-api/estop/agents/resume";

describe("per-agent stop (F42)", () => {
  it("stops and resumes one agent without touching the global stop", async () => {
    const e = mkEnv();
    const res = await call(e, STOP, { body: { agent: "docs-register", reason: "synthetic test" } });
    assert.equal(res.status, 200);
    const j = (await res.json()) as { ok: boolean; stopped: boolean; changed: boolean };
    assert.deepEqual([j.ok, j.stopped, j.changed], [true, true, true]);
    assert.equal(await isAgentStopped(e, "docs-register"), true);
    assert.equal(await isAgentStopped(e, "other-agent"), false);

    const g = (await (await call(e, "/dashboard-api/estop", { method: "GET" })).json()) as { stopped: boolean; agent_stops: { agents: Array<{ agent: string; set_by: string; created_at: string; reason: string }> } };
    assert.equal(g.stopped, false, "global stop untouched");
    assert.equal(g.agent_stops.agents[0].agent, "docs-register");
    assert.equal(g.agent_stops.agents[0].set_by, "dashboard:token");
    assert.ok(Date.parse(g.agent_stops.agents[0].created_at) > 0);

    const again = (await (await call(e, STOP, { body: { agent: "docs-register" } })).json()) as { changed: boolean };
    assert.equal(again.changed, false, "idempotent");

    const r = await call(e, RESUME, { body: { agent: "docs-register" } });
    assert.equal(r.status, 200);
    assert.equal(await isAgentStopped(e, "docs-register"), false);
  });

  it("never auto-clears: no expiry field and a far-future read still reports it stopped", async () => {
    const e = mkEnv();
    await call(e, STOP, { body: { agent: "a1" } });
    const list = await readAgentStops(e);
    assert.equal(list.agents.length, 1);
    assert.equal("expires_at" in list.agents[0], false);
    assert.equal(await isAgentStopped(e, "a1", Date.now() + 365 * 24 * 3600 * 1000), true);
  });

  it("global stop wins: stopped for every agent, and resuming an agent does not lift it", async () => {
    const e = mkEnv();
    await call(e, STOP, { body: { agent: "a1" } });
    const g = await setGlobalEstop(e, { setBy: "test", source: "edge-api" });
    assert.equal(g.ok, true);
    assert.equal(await isAgentStopped(e, "never-listed"), true);
    await call(e, RESUME, { body: { agent: "a1" } });
    assert.equal(await isAgentStopped(e, "a1"), true, "global still stops a resumed agent");
    const state = (await (await call(e, "/api/estop", { method: "GET" })).json()) as { stopped: boolean };
    assert.equal(state.stopped, true);
  });

  it("refuses bad agent ids", async () => {
    const e = mkEnv();
    for (const bad of ["", " ", "../x", "a b", "-lead", "a".repeat(65), "__proto__", "a/b", "<script>", 5, null, ["a"], { a: 1 }]) {
      for (const path of [STOP, RESUME]) {
        const res = await call(e, path, { body: { agent: bad } });
        assert.equal(res.status, 400, `${path} ${JSON.stringify(bad)}`);
      }
    }
    assert.equal((await call(e, STOP, { body: {} })).status, 400);
    assert.deepEqual((await readAgentStops(e)).agents, []);
  });

  it("refuses unauthenticated and wrong-token requests", async () => {
    const e = mkEnv();
    for (const path of [STOP, RESUME]) {
      assert.equal((await call(e, path, { token: null, body: { agent: "a1" } })).status, 401);
      assert.equal((await call(e, path, { token: "fixture-wrong", body: { agent: "a1" } })).status, 401);
    }
    assert.equal((await call(e, STOP, { body: { agent: "a1" }, ct: "text/plain" })).status, 415);
    assert.deepEqual((await readAgentStops(e)).agents, []);
  });

  it("a per-agent check-in key can neither stop nor lift a stop", async () => {
    const e = mkEnv({ HUB_CHECKIN_KEYS: JSON.stringify({ "agent-a": sha(KEY_A) }) });
    await call(e, STOP, { body: { agent: "agent-a" } });
    for (const path of [STOP, RESUME, "/api/estop/stop", "/api/estop/go", "/dashboard-api/estop/stop"]) {
      const res = await call(e, path, { token: KEY_A, body: { agent: "agent-a" } });
      assert.ok(res.status === 401 || res.status === 403, `${path} -> ${res.status}`);
    }
    // A check-in made with its own key is accepted past auth (not 401/403) but never lifts the stop. (No D1 here, so the write itself may 503.)
    const ci = await call(e, "/api/checkin", { token: KEY_A, body: { agent: "agent-a", status: "ok" } });
    assert.ok(ci.status !== 401 && ci.status !== 403, `check-in -> ${ci.status}`);
    assert.equal(await isAgentStopped(e, "agent-a"), true);
  });

  it("fails closed when the stop list is tampered with, and refuses to rewrite over it", async () => {
    const e = mkEnv();
    await call(e, STOP, { body: { agent: "a1" } });
    const raw = JSON.parse((await e.OAUTH_KV!.get(AGENT_STOPS_KV_KEY))!);
    raw.agents = [];
    await e.OAUTH_KV!.put(AGENT_STOPS_KV_KEY, JSON.stringify(raw));
    assert.equal((await readAgentStops(e)).corrupt, true);
    assert.equal(await isAgentStopped(e, "anyone"), true);
    assert.equal((await call(e, RESUME, { body: { agent: "a1" } })).status, 409);
    assert.equal((await call(e, STOP, { body: { agent: "a2" } })).status, 409);
  });

  it("GET /api/estop keeps every existing field and only adds agent_stops", async () => {
    const e = mkEnv();
    const j = (await (await call(e, "/api/estop", { method: "GET" })).json()) as Record<string, unknown>;
    for (const k of ["ok", "stopped", "corrupt", "expired", "reason", "effective_expiry", "state", "server_time"]) assert.ok(k in j, k);
    assert.equal(j.ok, true);
    assert.equal(j.stopped, false);
    assert.equal(j.corrupt, false);
    assert.equal(j.state, null);
    assert.deepEqual(Object.keys(j).sort(), ["agent_stops", "corrupt", "effective_expiry", "expired", "ok", "reason", "server_time", "state", "stopped"]);
    assert.deepEqual(j.agent_stops, { ok: true, corrupt: false, agents: [] });
  });
});

describe("F131 Stop everything button", () => {
  it("hub host allows only the stop-only write, and it needs sign-in", async () => {
    const e = mkEnv();
    const HUB = { host: "hub.joshsimpson.me" };
    const anon = await call(e, "/dashboard-api/estop/stop", { ...HUB, token: null });
    assert.equal(anon.status, 401);
    const ok = await call(e, "/dashboard-api/estop/stop", { ...HUB, body: { reason: "synthetic" } });
    assert.equal(ok.status, 200);
    assert.equal(((await (await call(e, "/api/estop", { method: "GET" })).json()) as { stopped: boolean }).stopped, true);
    for (const p of [STOP, RESUME, "/dashboard-api/estop/go", "/api/estop/stop"]) {
      assert.equal((await call(e, p, { ...HUB, body: { agent: "a1" } })).status, 404, p);
    }
  });

  it("the hub page has a confirm-then-stop button and the stop page lists per-agent controls", async () => {
    const e = mkEnv();
    const hub = await call(e, "/hub", { host: "hub.joshsimpson.me", method: "GET" });
    const html = await hub.text();
    assert.match(html, /Stop everything/);
    assert.match(html, /Yes, stop everything/);
    assert.match(html, /\/dashboard-api\/estop\/stop/);
    const page = await (await call(e, "/dashboard/estop", { method: "GET" })).text();
    assert.match(page, /estop\/agents/);
    assert.match(page, /Stop this agent/);
    assert.doesNotMatch(page, /estop\/(go|release)/);
  });
});
