import assert from "node:assert/strict";
import { describe, it, afterEach } from "node:test";
import { probeEndpoint } from "../src/monitor.ts";
import { runIncidentCycle, loadIncident, type IncidentDeps } from "../src/incidents.ts";
import type { Env, ProbeTarget } from "../src/types.ts";

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

const target = (over: Partial<ProbeTarget> = {}): ProbeTarget => ({
  name: "demo-mcp",
  url: "https://demo-mcp.example.test/mcp",
  expectedStatuses: [200],
  headers: { authorization: "Bearer from-existing-binding" },
  realAction: {
    method: "POST",
    body: { jsonrpc: "2.0", id: 1, method: "tools/list" },
    jsonPath: "result.tools",
    expect: "non-empty-array",
  },
  ...over,
});

const reply = (body: unknown, status = 200) => async () =>
  new Response(typeof body === "string" ? body : JSON.stringify(body), { status });

function kv(): KVNamespace {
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

describe("real-action check", () => {
  it("200 with the expected shape -> ok, sends the JSON-RPC body and auth", async () => {
    let seen: { method?: string; body?: string; auth?: string | null } = {};
    globalThis.fetch = (async (_u: unknown, init: RequestInit) => {
      seen = { method: init.method, body: String(init.body), auth: new Headers(init.headers).get("authorization") };
      return Response.json({ jsonrpc: "2.0", id: 1, result: { tools: [{ name: "a" }] } });
    }) as typeof fetch;
    const r = await probeEndpoint(target());
    assert.equal(r.ok, true);
    assert.equal(r.status, "up");
    assert.equal(r.error, null);
    assert.equal(seen.method, "POST");
    assert.match(String(seen.body), /tools\/list/);
    assert.equal(seen.auth, "Bearer from-existing-binding");
  });

  it("200 as an event stream (MCP streamable HTTP) -> ok", async () => {
    globalThis.fetch = (async () =>
      new Response(`event: message\ndata: ${JSON.stringify({ result: { tools: [{ name: "a" }] } })}\n\n`, {
        status: 200, headers: { "content-type": "text/event-stream" },
      })) as typeof fetch;
    assert.equal((await probeEndpoint(target())).ok, true);
  });

  it("200 with an empty or wrong shape -> fail (answers but cannot do work)", async () => {
    for (const body of [
      { result: { tools: [] } },
      { result: {} },
      { result: { tools: "nope" } },
      { error: { code: -32603, message: "internal SECRET-LEAK" } },
      "<html>200 OK but not JSON SECRET-LEAK</html>",
    ]) {
      globalThis.fetch = reply(body) as typeof fetch;
      const r = await probeEndpoint(target());
      assert.equal(r.ok, false, JSON.stringify(body));
      assert.equal(r.code, 200);
      assert.match(String(r.error), /^Real action:/);
      assert.ok(!String(r.error).includes("SECRET-LEAK"), "response text must not reach the reason");
    }
  });

  it("'present' accepts any non-null value and a GET works", async () => {
    globalThis.fetch = reply({ data: { n: 0 } }) as typeof fetch;
    const t = target({ realAction: { method: "GET", jsonPath: "data.n", expect: "present" } });
    assert.equal((await probeEndpoint(t)).ok, true);
    globalThis.fetch = reply({ data: {} }) as typeof fetch;
    assert.equal((await probeEndpoint(t)).ok, false);
  });

  it("non-2xx -> fail with the code, no body in the reason", async () => {
    globalThis.fetch = reply("SECRET-LEAK", 503) as typeof fetch;
    const r = await probeEndpoint(target());
    assert.equal(r.ok, false);
    assert.equal(r.code, 503);
    assert.ok(!String(r.error).includes("SECRET-LEAK"));
    globalThis.fetch = reply({ result: { tools: [1] } }, 401) as typeof fetch;
    assert.equal((await probeEndpoint(target())).ok, false);
  });

  it("timeout -> fail without throwing, bounded", async () => {
    globalThis.fetch = ((_u: unknown, init: RequestInit) =>
      new Promise((_res, rej) => {
        init.signal?.addEventListener("abort", () => rej(Object.assign(new Error("aborted"), { name: "AbortError" })));
      })) as typeof fetch;
    const t = target({ realAction: { ...target().realAction!, timeoutMs: 1 } }); // clamped up to 100 ms
    const started = Date.now();
    const r = await probeEndpoint(t);
    assert.equal(r.ok, false);
    assert.equal(r.code, 0);
    assert.match(String(r.error), /timed out/);
    assert.ok(Date.now() - started < 3000);
  });

  it("network error and oversized body -> fail without throwing", async () => {
    globalThis.fetch = (async () => { throw new Error("boom SECRET-LEAK"); }) as typeof fetch;
    const a = await probeEndpoint(target());
    assert.equal(a.ok, false);
    assert.ok(!String(a.error).includes("SECRET-LEAK"));
    globalThis.fetch = reply("x".repeat(600 * 1024)) as typeof fetch;
    const b = await probeEndpoint(target());
    assert.equal(b.ok, false);
    assert.match(String(b.error), /too large/);
  });

  it("plain targets are unchanged (no realAction -> old GET health probe)", async () => {
    let method = "";
    globalThis.fetch = (async (_u: unknown, init: RequestInit) => { method = String(init.method); return new Response("ok", { status: 200 }); }) as typeof fetch;
    const r = await probeEndpoint({ name: "plain", url: "https://plain.example.test", expectedStatuses: [200] });
    assert.equal(r.ok, true);
    assert.equal(method, "GET");
  });
});

describe("real-action failure flows into the incident engine", () => {
  it("200-but-cannot-work: one repair attempt, then exactly one alert; recovery closes it", async () => {
    const env = { OAUTH_KV: kv() } as unknown as Env;
    let healthy = false;
    let calls = 0;
    globalThis.fetch = (async () => {
      calls++;
      return Response.json(healthy ? { result: { tools: [{ name: "a" }] } } : { result: { tools: [] } });
    }) as typeof fetch;
    const t = target();
    const c = { repairs: 0, alerts: 0, recovered: 0 };
    const deps: IncidentDeps = {
      async repair() { c.repairs++; const r = await probeEndpoint(t); return { result: r.ok ? "re-probe ok" : `re-probe failed (code=${r.code})`, ok: r.ok }; },
      async alert() { c.alerts++; },
      async recovered() { c.recovered++; },
    };
    const key = `monitor:${t.name}`;
    let now = 1_000_000;
    for (let i = 0; i < 6; i++) {
      const r = await probeEndpoint(t);
      await runIncidentCycle(env, [{ key, ok: r.ok }], deps, { nowMs: (now += 300_000) });
    }
    assert.equal(c.repairs, 1);
    assert.equal(c.alerts, 1);
    assert.equal(calls, 6 + 1); // 6 cycle probes + one repair re-probe
    assert.equal((await loadIncident(env, key))?.phase, "alerted");
    healthy = true;
    const ok = await probeEndpoint(t);
    await runIncidentCycle(env, [{ key, ok: ok.ok }], deps, { nowMs: (now += 300_000) });
    assert.equal(c.recovered, 1);
    assert.equal(c.alerts, 1);
    assert.equal((await loadIncident(env, key))?.phase, "closed");
  });
});
