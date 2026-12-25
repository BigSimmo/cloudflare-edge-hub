import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { bridgeInboxAlerts, clearedAlerts } from "../src/alertBridge.ts";
import worker from "../src/index.ts";
import { EdgeHubState } from "../src/state.ts";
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
      async get() { return undefined; },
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


interface Call { method: string; path: string; body: any }

function paperclipStub(calls: Call[], agents: unknown[] = [], opts: { loseFirstCreateResponse?: boolean; honourIdempotency?: boolean } = {}) {
  const byKey = new Map<string, { id: string; identifier: string }>();
  let n = 0;
  const created: Array<{ id: string; identifier: string; description: string; status: string }> = [];
  return {
    async fetch(url: string, init: RequestInit = {}) {
      const path = new URL(url).pathname;
      const method = init.method || "GET";
      const body = init.body ? JSON.parse(String(init.body)) : null;
      calls.push({ method, path, body });
      if (method === "GET" && path.endsWith("/agents")) return Response.json(agents);
      if (method === "POST" && path.endsWith("/issues")) {
        const key = typeof body?.idempotencyKey === "string" ? body.idempotencyKey : null;
        if (opts.honourIdempotency && key && byKey.has(key)) return Response.json(byKey.get(key), { status: 201 });
        const id = `iss-${++n}`;
        created.push({ id, identifier: `JOSA-${900 + n}`, description: body?.description ?? "", status: "todo" });
        if (key) byKey.set(key, { id, identifier: `JOSA-${900 + n}` });
        if (opts.loseFirstCreateResponse && n === 1) throw new Error("connection reset");
        return Response.json({ id, identifier: `JOSA-${900 + n}` }, { status: 201 });
      }
      if (method === "GET" && path.endsWith("/issues")) return Response.json(created);
      const one = /\/api\/issues\/([^/]+)$/.exec(path);
      if (one && method === "GET") return Response.json(created.find((c) => c.id === one[1]) ?? { status: "todo" });
      if (one && method === "PATCH") {
        const c = created.find((x) => x.id === one[1]);
        if (c) c.status = body?.status;
        return Response.json({ ok: true });
      }
      return Response.json({ ok: true });
    },
  } as unknown as Fetcher;
}

const REPO = { full_name: "BigSimmo/repo-a" };
const wf = (conclusion: string, branch = "main", extra: Record<string, unknown> = {}) => ({
  action: "completed", repository: REPO,
  workflow_run: { id: 77, workflow_id: 5, name: "CI", status: "completed", conclusion, head_branch: branch, ...extra },
});


function setup(on: boolean) {
  const f = createRealStateFixture();
  const issue = { id: "i1", status: "todo", description: "" };
  const patches: { status: string; comment: string }[] = [];
  Object.assign(f.env, {
    ALERTS_TO_PAPERCLIP: "health-only", PAPERCLIP_ALERTS_API_KEY: "dedicated-fixture", ...(on ? { HUB_ALERT_AUTOCLOSE: "on" } : {}),
    PAPERCLIP_SERVICE: { async fetch(url: string, init: RequestInit = {}) {
      const u = String(url);
      if (u.endsWith("/agents")) return Response.json([{ id: "a1", name: "hermes-cloud" }]);
      if (init.method === "POST") { issue.description = JSON.parse(String(init.body)).description; return Response.json({ id: "i1", identifier: "T-1" }); }
      if (init.method === "PATCH") { patches.push(JSON.parse(String(init.body))); return Response.json({}); }
      return u.includes("?q=") ? Response.json([]) : Response.json(issue);
    } },
  });
  let n = 0;
  const event = (key: string, op: "open" | "resolve") => f.state.recordAlertEvent({
    eventId: `e${++n}`, sourceKey: key, op, kind: "health", title: "Monitor down", detail: "The monitor is up again.", priority: "high",
  }, { suppressRepeatOpen: true });
  const age = () => f.db.prepare("UPDATE alert_events SET created_at = ?").run(new Date(Date.now() - 21 * 60_000).toISOString());
  return { ...f, issue, patches, event, age };
}

/** Paperclip as it is: the hub's key may read tasks and make them, and any change to one is refused. */
function cleared(on = false) {
  const f = setup(on);
  const s = { read: 200 }, asked: string[] = [];
  let made = 0;
  const base = f.env.PAPERCLIP_SERVICE as unknown as { fetch(u: string, i?: RequestInit): Promise<Response> };
  (f.env as any).PAPERCLIP_SERVICE = { async fetch(url: string, init: RequestInit = {}) {
    if (init.method && init.method !== "POST") { asked.push(`${init.method} ${url}`); return new Response("no", { status: 403 }); }
    if (init.method === "POST") {
      if (!/\/companies\/[^/]+\/issues$/.test(url)) { asked.push(url); return new Response("no", { status: 403 }); }
      f.issue.id = `i${++made}`; f.issue.status = "todo"; f.issue.description = JSON.parse(String(init.body)).description;
      return Response.json({ id: f.issue.id, identifier: `T-${made}` });
    }
    if (/\/api\/issues\/[^/?]+$/.test(url) && s.read !== 200) return new Response("no", { status: s.read });
    return base.fetch(url, init);
  } };
  return {
    ...f, s, asked, made: () => made,
    list: async () => (await clearedAlerts(f.env)).alerts,
    cycles: async (n = 1) => { for (let i = 0; i < n; i++) await bridgeInboxAlerts(f.env); },
    pending: () => (f.db.prepare("SELECT COUNT(*) AS c FROM alert_events WHERE status = 'pending'").get() as { c: number }).c,
  };
}
const AGENT = "cloud-health:health:silent:hermes-cloud", MONITOR = "cloud-health:monitor:demo";

describe("cleared alerts are listed for the sweeper, and the hub never tries to close a task", () => {
  it("lists a task after 20 clear minutes, with its marker and no alert text, until the task is finished", async () => {
    for (const [key, on] of [[AGENT, false], [MONITOR, true]] as const) {
      const f = cleared(on);
      await f.event(key, "open"); await f.cycles();
      f.age();
      assert.deepEqual(await f.list(), [], "still faulty");
      await f.event(key, "resolve"); await f.cycles(2);
      assert.deepEqual(await f.list(), [], "clear for less than 20 minutes");
      f.age(); await f.cycles(3);
      const [a, ...rest] = await f.list();
      assert.equal(rest.length, 0);
      assert.deepEqual(Object.keys(a).sort(), ["clearedAt", "intentId", "issueId", "sourceKey"]);
      assert.equal(a.issueId, "i1");
      assert.equal(a.sourceKey, key.replace("cloud-health:", ""));
      assert.ok(f.issue.description.includes(`alertbridge-intent: ${a.intentId}`));
      assert.equal(f.pending(), 0);
      f.s.read = 503; f.issue.status = "done"; await f.cycles();
      assert.equal((await f.list()).length, 1, "an unreadable task stays listed");
      f.s.read = 200; await f.cycles();
      assert.deepEqual(await f.list(), []);
      assert.equal((await f.state.getAlertSource(key))?.state, "closed");
      assert.deepEqual(f.asked, []);
      f.db.close();
    }
  });

  it("a fault that comes back leaves the list at once, and uses the same task if it is still open", async () => {
    for (const [key, on] of [[AGENT, false], [MONITOR, true]] as const) {
      for (const finished of [false, true]) {
        const f = cleared(on);
        await f.event(key, "open"); await f.cycles();
        await f.event(key, "resolve"); f.age(); await f.cycles();
        assert.equal((await f.list()).length, 1);
        await f.event(key, "open");
        assert.deepEqual(await f.list(), [], "before the next run");
        if (finished) f.issue.status = "done";
        f.age(); await f.cycles(2);
        assert.deepEqual(await f.list(), []);
        assert.equal(f.made(), finished ? 2 : 1);
        assert.equal((await f.state.getAlertSource(key))?.state, "open");
        f.db.close();
      }
    }
  });

  it("an unreadable task decides nothing, and a task closed by hand is never listed", async () => {
    const f = cleared();
    await f.event(AGENT, "open"); await f.cycles();
    await f.event(AGENT, "resolve"); f.age();
    f.s.read = 500; await f.cycles(4);
    assert.equal(f.pending(), 1);
    assert.deepEqual(await f.list(), []);
    f.s.read = 200; f.issue.status = "done"; await f.cycles();
    assert.equal(f.pending(), 0);
    assert.deepEqual(await f.list(), []);
    assert.equal((await f.state.getAlertSource(AGENT))?.state, "closed");
    f.db.close();
  });

  it("a task that was deleted counts as finished", async () => {
    const f = cleared();
    await f.event(AGENT, "open"); await f.cycles();
    f.s.read = 404; await f.event(AGENT, "resolve"); await f.cycles();
    assert.equal(f.pending(), 0);
    assert.equal((await f.state.getAlertSource(AGENT))?.state, "closed");
    await f.event(AGENT, "open"); await f.cycles(3);
    assert.equal(f.made(), 2, "one new task when the fault comes back");
    assert.equal(f.pending(), 0);
    f.db.close();
  });

  it("leaves alone a parked outage ticket, a queue alert, and outages while switched off", async () => {
    for (const [f, k, parked] of [[cleared(true), MONITOR, true], [cleared(true), "cloud-health:queue", false], [cleared(false), MONITOR, false]] as const) {
      await f.event(k, "open"); await f.cycles();
      if (parked) f.issue.status = "blocked";
      await f.event(k, "resolve"); f.age(); await f.cycles(2);
      assert.deepEqual(await f.list(), []);
      assert.deepEqual(f.asked, []);
      f.db.close();
    }
  });

  it("holds at most 50, oldest first, and a task that no longer exists drops off", async () => {
    const f = cleared();
    for (let i = 0; i < 55; i++) await f.event(`${AGENT}-${i}`, "open");
    await f.cycles(4);
    for (let i = 0; i < 55; i++) await f.event(`${AGENT}-${i}`, "resolve");
    f.db.prepare("UPDATE alert_events SET created_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now', '-' || (200 - seq) || ' minutes')").run();
    await f.cycles(4);
    const list = await f.list();
    assert.equal(list.length, 50);
    assert.deepEqual(list.map((a) => a.clearedAt), list.map((a) => a.clearedAt).sort());
    f.s.read = 404; await f.cycles(6);
    assert.deepEqual(await f.list(), []);
    f.db.close();
  });

  it("only the full hub token can read it", async () => {
    const f = cleared();
    await f.event(AGENT, "open"); await f.cycles();
    await f.event(AGENT, "resolve"); f.age(); await f.cycles();
    const go = (token?: string, method = "GET") => worker.fetch(new Request("https://edge.joshsimpson.me/api/alerts/cleared", {
      method, headers: token ? { authorization: `Bearer ${token}` } : {},
    }), f.env, {} as ExecutionContext);
    const hash = createHash("sha256").update("check-in-key").digest("hex");
    (f.env as any).HUB_CHECKIN_KEYS = JSON.stringify({ "hermes-cloud": hash });
    for (const t of [undefined, "wrong", "check-in-key"]) assert.equal((await go(t)).status, 401);
    const res = await go("test-edge-hub-token");
    assert.equal(res.status, 200);
    assert.equal(res.headers.get("cache-control"), "no-store");
    const body = (await res.json()) as any;
    assert.equal(body.version, 1);
    assert.equal(body.alerts.length, 1);
    assert.notEqual((await go("test-edge-hub-token", "POST")).status, 200);
    (f.state as any).clearedAlertTasks = async () => { throw new Error("store"); };
    assert.equal((await go("test-edge-hub-token")).status, 503, "never an empty list when it can't be read");
    f.db.close();
  });
});

describe("agent alerts: old ones don't become new tasks", () => {
  it("a fault that comes back after someone closed the task by hand raises a new one, and a real repeat doesn't", async () => {
    for (const byHand of [true, false]) {
      const f = cleared();
      await f.event(AGENT, "open"); await f.cycles();
      f.s.read = 503; await f.event(AGENT, "resolve"); await f.cycles();
      if (byHand) f.issue.status = "done";
      await f.event(AGENT, "open"); await f.cycles(2);
      assert.equal(f.made(), 1, "an unreadable task decides nothing");
      assert.equal(f.pending(), 1);
      f.s.read = 200; await f.cycles();
      assert.equal(f.made(), byHand ? 2 : 1);
      assert.equal(f.pending(), 0);
      assert.equal((await f.state.getAlertSource(AGENT))?.state, "open");
      f.db.close();
    }
  });

  it("a backlog raises one task only if it ends in a real fault, and leaves nothing waiting", async () => {
    for (const [ops, made] of [[["open", "resolve", "open", "resolve", "open"], 1], [["open", "resolve", "open", "resolve"], 0]] as const) {
      const f = cleared();
      for (const op of ops) await f.event(AGENT, op);
      const r = await bridgeInboxAlerts(f.env);
      assert.equal(r.unmatched + r.failed, 0);
      await f.cycles(4);
      assert.equal(f.made(), made);
      assert.equal(f.pending(), 0);
      f.db.close();
    }
  });

  it("the queue left on 25 Dec: whether or not the first task is done by hand, nothing new is raised", async () => {
    for (const byHand of [true, false]) {
      const f = cleared();
      await f.event(AGENT, "open"); await f.cycles();
      for (const op of ["resolve", "open", "resolve"] as const) await f.event(AGENT, op);
      if (byHand) f.issue.status = "done";
      f.age(); await f.cycles(5);
      assert.equal(f.made(), 1);
      assert.equal((await f.list()).length, byHand ? 0 : 1);
      assert.equal(f.pending(), 0);
      f.db.close();
    }
  });
});
