import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { describe, it, afterEach } from "node:test";
import { runMonitorCycle } from "../src/monitor.ts";
import { EdgeHubState } from "../src/state.ts";
import { setGlobalEstop } from "../src/estop.ts";
import { buildHubSummary } from "../src/hub.ts";
import { stepIncident, runIncidentCycle, loadIncident, type IncidentDeps, type IncidentState } from "../src/incidents.ts";
import type { Env } from "../src/types.ts";

function createMemoryKV(): KVNamespace {
  const store = new Map<string, string>();
  return {
    async get(key: string) {
      return store.get(key) ?? null;
    },
    async put(key: string, value: string) {
      store.set(key, String(value));
    },
    async delete(key: string) {
      store.delete(key);
    },
    async list(opts?: { prefix?: string; limit?: number }) {
      const prefix = opts?.prefix || "";
      const keys = Array.from(store.keys())
        .filter((k) => k.startsWith(prefix))
        .slice(0, opts?.limit ?? 1000)
        .map((name) => ({ name }));
      return { keys, list_complete: true, cursor: "" };
    },
  } as unknown as KVNamespace;
}

function createRealStateFixture() {
  const db = new DatabaseSync(":memory:");
  const oauthKv = createMemoryKV();
  let state!: EdgeHubState;

  const env = {
    HUB_STATE: {
      idFromName: () => "primary" as unknown as DurableObjectId,
      get: () => state as unknown as DurableObjectStub,
    },
    OAUTH_KV: oauthKv,
    BACKUPS_KV: createMemoryKV(),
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
    ZOTERO_MCP_URL: "https://zotero-mcp.joshsimpson.workers.dev",
    ACCESS_TEAM_DOMAIN: "young-star-3948.cloudflareaccess.com",
    AI_GATEWAY_ID: "josh-ai-gateway",
    CF_ACCOUNT_ID: "3595a7fd319d3f70688957006273406a",
  } as unknown as Env;

  const ctx = {
    blockConcurrencyWhile(fn: () => Promise<void>) {
      return fn();
    },
    storage: {
      sql: {
        exec(query: string, ...args: (string | number | null)[]) {
          if (!args.length && /CREATE TABLE/.test(query)) {
            db.exec(query);
            return;
          }
          const rows = db.prepare(query).all(...args);
          return {
            toArray: () => rows,
            one: () => rows[0],
          };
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

  function setCreatedAt(id: string, iso: string) {
    db.prepare("UPDATE inbox_items SET created_at = ? WHERE id = ?").run(iso, id);
  }

  function getRow(id: string) {
    return db.prepare("SELECT * FROM inbox_items WHERE id = ?").get(id) as
      | { id: string; target: string; status: string; created_at: string; last_error: string | null }
      | undefined;
  }

  const fixture = {
    db, env, oauthKv, state, setCreatedAt, getRow,
    /** Simulates the deploy-time cutover: rows queued so far (with webhook provenance) become durable legacy events. */
    reinit() {
      db.exec("DELETE FROM legacy_cutover");
      state = new EdgeHubState(ctx, env);
      fixture.state = state;
    },
  };
  return fixture;
}

const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

/** Paperclip stand-in on the service binding: health probe (switchable), agents, issues, comments. */
function paperclip(h: { healthy: boolean; probes: number; creates: number; patches: Array<{ status?: string; comment?: string }> }) {
  const issues: Array<{ id: string; status: string }> = [];
  return {
    async fetch(url: string, init: RequestInit = {}) {
      const path = new URL(url).pathname;
      const method = init.method || "GET";
      if (path === "/api/health") {
        h.probes++;
        return h.healthy ? Response.json({ status: "ok" }) : new Response("down", { status: 503 });
      }
      if (method === "GET" && path.endsWith("/agents")) return Response.json([]);
      if (method === "POST" && path.endsWith("/issues")) {
        h.creates++;
        const id = `iss-${issues.length + 1}`;
        issues.push({ id, status: "todo" });
        return Response.json({ id, identifier: `JOSA-${id}` }, { status: 201 });
      }
      if (method === "GET" && path.endsWith("/issues")) return Response.json(issues.map((i) => ({ ...i, description: "" })));
      const one = /\/api\/issues\/([^/]+)$/.exec(path);
      if (one && method === "GET") return Response.json(issues.find((i) => i.id === one[1]) ?? {});
      if (one && method === "PATCH") {
        const b = JSON.parse(String(init.body));
        h.patches.push(b);
        const i = issues.find((x) => x.id === one[1]);
        if (i) i.status = b.status;
        return Response.json({ ok: true });
      }
      return Response.json({ ok: true });
    },
  } as unknown as Fetcher;
}

function setup() {
  const f = createRealStateFixture();
  const h = { healthy: false, probes: 0, creates: 0, patches: [] as Array<{ status?: string; comment?: string }> };
  (f.env as any).ALERTS_TO_PAPERCLIP = "true";
  (f.env as any).PAPERCLIP_SERVICE = paperclip(h);
  globalThis.fetch = (async () => new Response(JSON.stringify({ status: "ok", ok: true, com_ok: true, name: "OpenClaw" }), { status: 200 })) as typeof fetch;
  const cycle = () => runMonitorCycle(f.env, { flushInboxIfHealthy: true, notifyOnTransition: true, repairThenAlert: true });
  return { f, h, cycle };
}

describe("stepIncident (pure)", () => {
  const T = 1_000_000;
  it("fail -> repair; fail again -> alert once; never repeats", () => {
    let r = stepIncident(null, { key: "k", ok: false, at: T });
    assert.deepEqual(r.actions, ["repair"]);
    r = stepIncident(r.next, { key: "k", ok: false, at: T + 1 });
    assert.deepEqual(r.actions, ["alert"]);
    for (let i = 2; i < 20; i++) {
      r = stepIncident(r.next, { key: "k", ok: false, at: T + i });
      assert.deepEqual(r.actions, []);
    }
  });
  it("ok after repair closes quietly and records repaired_at", () => {
    const a = stepIncident(null, { key: "k", ok: false, at: T });
    const b = stepIncident(a.next, { key: "k", ok: true, at: T + 5 });
    assert.deepEqual(b.actions, []);
    assert.equal(b.next?.phase, "closed");
    assert.equal(b.next?.repaired_at, T + 5);
  });
  it("ok after alert -> recovered; ok with no incident -> nothing", () => {
    let r = stepIncident(null, { key: "k", ok: false, at: T });
    r = stepIncident(r.next, { key: "k", ok: false, at: T + 1 });
    r = stepIncident(r.next, { key: "k", ok: true, at: T + 2 });
    assert.deepEqual(r.actions, ["recovered"]);
    assert.deepEqual(stepIncident(null, { key: "k", ok: true, at: T }), { next: null, actions: [] });
  });
  it("flapping cap: 3 alerts per 24h, then one flapping alert, then silence; resets after 24h", () => {
    let st: IncidentState | null = null;
    const acts: string[][] = [];
    let t = T;
    for (let i = 0; i < 6; i++) {
      for (const ok of [false, false, true]) {
        const r = stepIncident(st, { key: "k", ok, at: (t += 1000) });
        st = r.next;
        acts.push(r.actions);
      }
    }
    const flat = acts.flat();
    assert.equal(flat.filter((a) => a === "alert").length, 3);
    assert.equal(flat.filter((a) => a === "flapping").length, 1);
    assert.equal(flat.filter((a) => a === "repair").length, 6);
    // a day later it alerts normally again
    t += 25 * 3600 * 1000;
    let r = stepIncident(st, { key: "k", ok: false, at: t });
    r = stepIncident(r.next, { key: "k", ok: false, at: t + 1 });
    assert.deepEqual(r.actions, ["alert"]);
  });
});

describe("incident engine", () => {
  function fakeKv() { return createRealStateFixture().env; }
  function fakeDeps(over: Partial<IncidentDeps> = {}) {
    const c = { repairs: 0, alerts: new Set<string>(), alertCalls: 0, recovered: 0 };
    const deps: IncidentDeps = {
      async repair() { c.repairs++; return { result: "no in-worker repair for check-ins" }; },
      async alert(inc) { c.alertCalls++; c.alerts.add(`${inc.key}:${inc.opened_at}`); },
      async recovered() { c.recovered++; },
      ...over,
    };
    return { c, deps };
  }

  it("crash between marker and create does not double-alert (retry is idempotent)", async () => {
    const env = fakeKv();
    let first = true;
    const { c, deps } = fakeDeps({
      async alert(inc) {
        c.alertCalls++;
        c.alerts.add(`${inc.key}:${inc.opened_at}`); // task created ...
        if (first) { first = false; throw new Error("crash after create"); } // ... then the worker dies
      },
    });
    let t = 1_000_000;
    for (let i = 0; i < 5; i++) await runIncidentCycle(env, [{ key: "checkin:a", ok: false }], deps, { nowMs: (t += 300_000) });
    assert.equal(c.alerts.size, 1);
    assert.equal(c.repairs, 1);
    assert.equal((await loadIncident(env, "checkin:a"))?.alert_pending, false);
  });

  it("alert marker is persisted before the alert is attempted", async () => {
    const env = fakeKv();
    let seen: IncidentState | null = null;
    const { deps } = fakeDeps({ async alert() { seen = await loadIncident(env, "checkin:a"); } });
    await runIncidentCycle(env, [{ key: "checkin:a", ok: false }], deps, { nowMs: 1000 });
    await runIncidentCycle(env, [{ key: "checkin:a", ok: false }], deps, { nowMs: 2000 });
    assert.equal(seen!.phase, "alerted");
    assert.ok(seen!.alerted_at);
  });

  it("ESTOP on: no repair, no alert, no state", async () => {
    const env = fakeKv();
    const { c, deps } = fakeDeps();
    for (let i = 0; i < 3; i++) await runIncidentCycle(env, [{ key: "checkin:a", ok: false }], deps, { nowMs: 1000 * (i + 1), estopped: true });
    assert.equal(c.repairs + c.alertCalls, 0);
    assert.equal(await loadIncident(env, "checkin:a"), null);
  });

  it("a repair that re-probes ok closes quietly with zero alerts", async () => {
    const env = fakeKv();
    const { c, deps } = fakeDeps({ async repair() { c.repairs++; return { result: "re-probe ok", ok: true }; } });
    await runIncidentCycle(env, [{ key: "monitor:x", ok: false }], deps, { nowMs: 1000 });
    assert.equal(c.repairs, 1);
    assert.equal(c.alertCalls, 0);
    const inc = await loadIncident(env, "monitor:x");
    assert.equal(inc?.phase, "closed");
    assert.ok(inc?.repaired_at);
  });
});

describe("repair then alert in the cron cycle", () => {
  it("gate: a broken connection raises exactly one alert after one automatic repair attempt", async () => {
    const { f, h, cycle } = setup();
    // The Telegram pager route is kept: exactly one RED ping per alert, one OK ping on recovery.
    (f.env as any).TELEGRAM_BOT_TOKEN = "test-token";
    (f.env as any).TELEGRAM_CHAT_ID = "1";
    const pings: string[] = [];
    const base = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.includes("api.telegram.org")) { pings.push(String(JSON.parse(String(init?.body ?? "{}")).text ?? "")); return Response.json({ ok: true, result: { message_id: 1 } }); }
      return base(input, init);
    }) as typeof fetch;
    h.healthy = false;
    for (let i = 0; i < 6; i++) await cycle();
    assert.equal(pings.filter((p) => p.startsWith("RED:")).length, 1);
    // 6 cycles x 1 probe, plus exactly one repair re-probe
    assert.equal(h.probes, 6 + 1);
    assert.equal(h.creates, 1);
    assert.equal(h.patches.length, 0);
    // recovery: one recovered comment on the same task, no new task
    h.healthy = true;
    await cycle();
    await cycle();
    assert.equal(h.creates, 1);
    assert.equal(h.patches.length, 1);
    assert.match(String(h.patches[0].comment), /Recovered/);
    assert.equal(pings.filter((p) => p.startsWith("RED:")).length, 1);
    assert.equal(pings.filter((p) => p.startsWith("OK:")).length, 1);
    assert.equal(pings.length, 2);
  });

  it("a one-cycle outage still closes its task, and a later outage opens a new one", async () => {
    const { h, cycle } = setup();
    h.healthy = false;
    await cycle(); // probe fails, repair re-probe fails -> alert after one cron probe
    assert.equal(h.creates, 1);
    h.healthy = true;
    await cycle();
    await cycle();
    assert.equal(h.patches.length, 1);
    assert.match(String(h.patches[0].comment), /Recovered/);
    h.healthy = false;
    await cycle();
    assert.equal(h.creates, 2);
  });

  it("repair fixes it -> zero alerts and zero tasks", async () => {
    // fail on the cycle probe, healthy by the time of the repair re-probe
    let probe = 0;
    const f = createRealStateFixture();
    const h2 = { healthy: false, probes: 0, creates: 0, patches: [] as Array<{ status?: string; comment?: string }> };
    const inner = paperclip(h2);
    (f.env as any).ALERTS_TO_PAPERCLIP = "true";
    (f.env as any).PAPERCLIP_SERVICE = { fetch: async (u: string, i: RequestInit) => {
      if (new URL(u).pathname === "/api/health") { probe++; return probe === 1 ? new Response("x", { status: 503 }) : Response.json({ status: "ok" }); }
      return (inner as any).fetch(u, i);
    } };
    globalThis.fetch = (async () => new Response(JSON.stringify({ status: "ok", ok: true, com_ok: true, name: "OpenClaw" }), { status: 200 })) as typeof fetch;
    await runMonitorCycle(f.env, { flushInboxIfHealthy: true, notifyOnTransition: true, repairThenAlert: true });
    const inc = await loadIncident(f.env, "monitor:paperclip-hub");
    assert.equal(inc?.phase, "closed");
    assert.ok(inc?.repaired_at);
    await runMonitorCycle(f.env, { flushInboxIfHealthy: true, notifyOnTransition: true, repairThenAlert: true });
    assert.equal(h2.creates, 0);
    assert.equal(h2.patches.length, 0);
  });

  it("ESTOP on: no repair re-probe and no alert", async () => {
    const { f, h, cycle } = setup();
    await setGlobalEstop(f.env, { reason: "freeze", setBy: "josh:cli", source: "cli" });
    (f.env as any).TELEGRAM_BOT_TOKEN = "test-token";
    (f.env as any).TELEGRAM_CHAT_ID = "1";
    const pings: string[] = [];
    const base = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.includes("api.telegram.org")) { pings.push(String(JSON.parse(String(init?.body ?? "{}")).text ?? "")); return Response.json({ ok: true, result: { message_id: 1 } }); }
      return base(input, init);
    }) as typeof fetch;
    for (let i = 0; i < 3; i++) await cycle();
    assert.equal(h.probes, 3); // no repair re-probe under ESTOP
    // ESTOP stops actions, not paging: the old transition alert still reaches the pager.
    assert.equal(pings.filter((p) => p.startsWith("RED:")).length, 1);
    assert.equal(await loadIncident(f.env, "monitor:paperclip-hub"), null);
  });

  it("healthy keys cost no KV writes", async () => {
    const env = createRealStateFixture().env as any;
    let writes = 0;
    const kv = env.OAUTH_KV;
    env.OAUTH_KV = { ...kv, get: kv.get.bind(kv), list: kv.list?.bind(kv), put: async (...a: any[]) => { writes++; return kv.put(...a); }, delete: async (...a: any[]) => { writes++; return kv.delete(...a); } };
    const deps: IncidentDeps = { async repair() { return { result: "x" }; }, async alert() {}, async recovered() {} };
    for (let i = 0; i < 5; i++) await runIncidentCycle(env, [{ key: "monitor:a", ok: true }, { key: "checkin:b", ok: true }], deps, { nowMs: 1000 * (i + 1) });
    assert.equal(writes, 0);
  });

  it("an engine error does not break the cron cycle", async () => {
    const { f, cycle } = setup();
    (f.env as any).OAUTH_KV = { get: async () => { throw new Error("kv down"); }, put: async () => { throw new Error("kv down"); } };
    const r = await cycle();
    assert.ok(Array.isArray(r.results));
  });

  it("the hub summary lists open incidents", async () => {
    const { f, h, cycle } = setup();
    h.healthy = false;
    await cycle();
    const s = await buildHubSummary(f.env);
    const open = (s as any).incidents.open;
    assert.equal(open.length, 1);
    assert.equal(open[0].key, "monitor:paperclip-hub");
    assert.equal(open[0].state, "alerted");
    assert.match(open[0].repair_result, /re-probe failed/);
  });
});
