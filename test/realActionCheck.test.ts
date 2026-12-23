import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { describe, it, afterEach } from "node:test";
import { buildMonitorTargetsAsync, probeEndpoint, runMonitorCycle } from "../src/monitor.ts";
import { runIncidentCycle, loadIncident, type IncidentDeps } from "../src/incidents.ts";
import { EdgeHubState } from "../src/state.ts";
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

function createCycleFixture() {
  const db = new DatabaseSync(":memory:");
  const oauthKv = kv();
  let state!: EdgeHubState;
  const issues: Array<{ id: string; status: string }> = [];
  const paperclipStats = { creates: 0, patches: [] as Array<{ status?: string; comment?: string }> };

  const env = {
    HUB_STATE: {
      idFromName: () => "primary" as unknown as DurableObjectId,
      get: () => state as unknown as DurableObjectStub,
    },
    OAUTH_KV: oauthKv,
    BACKUPS_KV: kv(),
    EDGE_HUB_TOKEN: "test-edge-hub-token",
    WEBHOOK_SECRET: "test-webhook-secret",
    TELEGRAM_BOT_TOKEN: "123456:TEST_BOT_TOKEN",
    TELEGRAM_CHAT_ID: "-1003978991425",
    PAPERCLIP_API_KEY: "pcp_test_key",
    PAPERCLIP_COMPANY_ID: "comp-1",
    PAPERCLIP_PUBLIC_URL: "https://paperclip-mcp.joshsimpson.me",
    OPENCLAW_PUBLIC_URL: "https://joshsimpson.me",
    MAIL_MCP_URL: "https://mail-mcp.joshsimpson.me",
    CLINICAL_RAG_URL: "https://clinical-rag.joshsimpson.me",
    ZOTERO_MCP_URL: "https://zotero-mcp.joshsimpson.me",
    CF_ACCESS_CLIENT_ID: "access-client-id",
    CF_ACCESS_CLIENT_SECRET: "access-client-secret",
    MAIL_MCP_TOKEN: "mail-mcp-bearer-token",
    ALERTS_TO_PAPERCLIP: "true",
    ACCESS_TEAM_DOMAIN: "young-star-3948.cloudflareaccess.com",
    AI_GATEWAY_ID: "josh-ai-gateway",
    CF_ACCOUNT_ID: "3595a7fd319d3f70688957006273406a",
    PAPERCLIP_SERVICE: {
      async fetch(url: string, init: RequestInit = {}) {
        const path = new URL(url).pathname;
        const method = init.method || "GET";
        if (path === "/api/health") return Response.json({ status: "ok" });
        if (method === "GET" && path.endsWith("/agents")) return Response.json([]);
        if (method === "POST" && path.endsWith("/issues")) {
          paperclipStats.creates++;
          const id = `iss-${issues.length + 1}`;
          issues.push({ id, status: "todo" });
          return Response.json({ id, identifier: `JOSA-${id}` }, { status: 201 });
        }
        if (method === "GET" && path.endsWith("/issues")) return Response.json(issues.map((i) => ({ ...i, description: "" })));
        const one = /\/api\/issues\/([^/]+)$/.exec(path);
        if (one && method === "GET") return Response.json(issues.find((i) => i.id === one[1]) ?? {});
        if (one && method === "PATCH") {
          const body = JSON.parse(String(init.body));
          paperclipStats.patches.push(body);
          const item = issues.find((x) => x.id === one[1]);
          if (item) item.status = body.status;
          return Response.json({ ok: true });
        }
        return Response.json({ ok: true });
      },
    } as unknown as Fetcher,
  } as unknown as Env;

  const kvStorage = new Map<string, unknown>();
  const ctx = {
    blockConcurrencyWhile(fn: () => Promise<void>) { return fn(); },
    storage: {
      async get(key: string) { return kvStorage.get(key); },
      async put(key: string, val: unknown) { kvStorage.set(key, val); },
      async delete(key: string) { kvStorage.delete(key); },
      sql: {
        exec(query: string, ...args: (string | number | null)[]) {
          if (!args.length && /CREATE TABLE/.test(query)) {
            db.exec(query);
            return;
          }
          const rows = db.prepare(query).all(...args);
          return { toArray: () => rows, one: () => rows[0] };
        },
      },
      transactionSync(fn: () => unknown) {
        db.exec("BEGIN");
        try {
          const val = fn();
          db.exec("COMMIT");
          return val;
        } catch (err) {
          db.exec("ROLLBACK");
          throw err;
        }
      },
    },
  } as unknown as DurableObjectState;

  state = new EdgeHubState(ctx, env);
  return { env, state, paperclipStats };
}

describe("real-action monitor targets (JOSA-1068)", () => {
  it("wires mail-mcp-tools on /mcp tools/list with the existing auth; keeps mail-mcp deep check; clinical-rag and zotero-mcp stay plain", async () => {
    const { env } = createCycleFixture();
    const targets = await buildMonitorTargetsAsync(env);
    const mail = targets.find((t) => t.name === "mail-mcp");
    const tools = targets.find((t) => t.name === "mail-mcp-tools");
    const rag = targets.find((t) => t.name === "clinical-rag");
    const zotero = targets.find((t) => t.name === "zotero-mcp");

    assert.equal(mail?.url, "https://mail-mcp.joshsimpson.me/health/deep");
    assert.equal(mail?.expectDeepHealth, true);
    assert.equal(mail?.realAction, undefined);
    assert.equal(tools?.url, "https://mail-mcp.joshsimpson.me/mcp");
    assert.deepEqual(tools?.realAction, {
      method: "POST",
      body: { jsonrpc: "2.0", id: 1, method: "tools/list" },
      jsonPath: "result.tools",
      expect: "non-empty-array",
    });
    assert.deepEqual(tools?.headers, mail?.headers);
    assert.equal(rag?.url, "https://clinical-rag.joshsimpson.me/health");
    assert.equal(rag?.realAction, undefined);
    assert.equal(zotero?.url, "https://zotero-mcp.joshsimpson.me/health");
    assert.equal(zotero?.realAction, undefined);
    assert.deepEqual(targets.filter((t) => t.realAction).map((t) => t.name), ["mail-mcp-tools"]);
  });

  it("runMonitorCycle: wired target answering 200 with empty tools -> down, one repair, exactly one alert; with tools it is up", async () => {
    const { env, paperclipStats } = createCycleFixture();
    const opts = { flushInboxIfHealthy: true, notifyOnTransition: true, repairThenAlert: true };
    let telegram = 0;
    let tools: unknown[] = [];
    let mcpCalls = 0;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url === "https://mail-mcp.joshsimpson.me/mcp") {
        mcpCalls++;
        assert.equal(init?.method, "POST");
        assert.match(String(init?.body), /tools\/list/);
        return Response.json({ jsonrpc: "2.0", id: 1, result: { tools } });
      }
      if (url.includes("api.telegram.org")) { telegram++; return Response.json({ ok: true }); }
      if (url.includes("mail-mcp.joshsimpson.me")) return Response.json({ ok: true, com_ok: true });
      return Response.json({ ok: true, status: "ok", name: "OpenClaw" });
    }) as typeof fetch;

    const first = await runMonitorCycle(env, opts);
    const bad = first.results.find((r) => r.target === "mail-mcp-tools");
    assert.equal(bad?.ok, false);
    assert.equal(bad?.code, 200);
    for (let i = 0; i < 4; i++) await runMonitorCycle(env, opts);
    assert.ok(mcpCalls >= 2, "cycle probes plus one repair re-probe");
    const alertsFor = paperclipStats.creates;
    assert.equal(alertsFor, 1, "exactly one alert task for the empty-tools target");
    assert.equal(telegram, 1, "exactly one Telegram ping");

    tools = [{ name: "outlook_stores" }];
    const healed = await runMonitorCycle(env, opts);
    assert.equal(healed.results.find((r) => r.target === "mail-mcp-tools")?.ok, true);
    assert.equal(paperclipStats.creates, 1);
  });

  it("clinical-rag-tools and zotero-mcp-tools are absent without tokens and keep the plain /health targets", async () => {
    const { env } = createCycleFixture();
    const targets = await buildMonitorTargetsAsync(env);
    assert.equal(targets.find((t) => t.name === "clinical-rag-tools"), undefined);
    assert.equal(targets.find((t) => t.name === "zotero-mcp-tools"), undefined);
    assert.equal(targets.find((t) => t.name === "clinical-rag")?.url, "https://clinical-rag.joshsimpson.me/health");
    assert.equal(targets.find((t) => t.name === "zotero-mcp")?.url, "https://zotero-mcp.joshsimpson.me/health");
    const blank = await buildMonitorTargetsAsync({ ...env, CLINICAL_RAG_TOKEN: "  ", ZOTERO_MCP_TOKEN: "" } as Env);
    assert.deepEqual(blank.filter((t) => t.realAction).map((t) => t.name), ["mail-mcp-tools"]);
  });

  it("clinical-rag-tools and zotero-mcp-tools are present with tokens, tunneled, with Access + their own bearer", async () => {
    const { env } = createCycleFixture();
    const targets = await buildMonitorTargetsAsync({ ...env, CLINICAL_RAG_TOKEN: "rag-bearer", ZOTERO_MCP_TOKEN: "zot-bearer" } as Env);
    const rag = targets.find((t) => t.name === "clinical-rag-tools");
    const zot = targets.find((t) => t.name === "zotero-mcp-tools");
    assert.equal(rag?.url, "https://clinical-rag.joshsimpson.me/mcp");
    assert.equal(zot?.url, "https://zotero-mcp.joshsimpson.me/mcp");
    for (const t of [rag, zot]) {
      assert.equal(t?.tunneled, true);
      assert.equal(t?.headers?.["CF-Access-Client-Id"], "access-client-id");
      assert.equal(t?.headers?.["CF-Access-Client-Secret"], "access-client-secret");
      assert.deepEqual(t?.realAction, {
        method: "POST",
        body: { jsonrpc: "2.0", id: 1, method: "tools/list" },
        jsonPath: "result.tools",
        expect: "non-empty-array",
      });
    }
    assert.equal(rag?.headers?.Authorization, "Bearer rag-bearer");
    assert.equal(zot?.headers?.Authorization, "Bearer zot-bearer");
    assert.notEqual(rag?.headers?.Authorization, targets.find((t) => t.name === "mail-mcp-tools")?.headers?.Authorization);
  });

  it("probe sends bearer, Accept (json + event-stream) and Content-Type; empty tools -> down, tools -> up", async () => {
    const { env } = createCycleFixture();
    const targets = await buildMonitorTargetsAsync({ ...env, CLINICAL_RAG_TOKEN: "rag-bearer", ZOTERO_MCP_TOKEN: "zot-bearer" } as Env);
    const seen: Record<string, Headers> = {};
    let tools: unknown[] = [];
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      seen[url] = new Headers(init?.headers);
      return Response.json({ jsonrpc: "2.0", id: 1, result: { tools } });
    }) as typeof fetch;
    for (const name of ["clinical-rag-tools", "zotero-mcp-tools"]) {
      const target = targets.find((t) => t.name === name)!;
      const down = await probeEndpoint(target, env);
      assert.equal(down.ok, false, `${name} empty tools`);
      assert.equal(down.status, "down");
      const h = seen[target.url];
      assert.equal(h.get("authorization"), name === "clinical-rag-tools" ? "Bearer rag-bearer" : "Bearer zot-bearer");
      assert.equal(h.get("accept"), "application/json, text/event-stream");
      assert.equal(h.get("content-type"), "application/json");
      assert.equal(h.get("cf-access-client-id"), "access-client-id");
    }
    tools = [{ name: "search" }];
    for (const name of ["clinical-rag-tools", "zotero-mcp-tools"]) {
      assert.equal((await probeEndpoint(targets.find((t) => t.name === name)!, env)).ok, true);
    }
  });
});
