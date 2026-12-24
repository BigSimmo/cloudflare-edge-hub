import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { bridgeInboxAlerts } from "../src/alertBridge.ts";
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

describe("hub-opened outage tickets close themselves", () => {
  const key = "cloud-health:monitor:demo";
  const run = async (f: ReturnType<typeof setup>, k = key) => {
    await f.event(k, "open");
    await bridgeInboxAlerts(f.env);
    await f.event(k, "resolve");
    await bridgeInboxAlerts(f.env);
  };

  it("waits for the fault to stay clear, then closes with a note", async () => {
    const f = setup(true);
    await run(f);
    assert.equal(f.patches.length, 0);
    f.age();
    await bridgeInboxAlerts(f.env);
    assert.equal(f.patches[0].status, "done");
    assert.match(f.patches[0].comment, /hub closed this itself/);
  });

  it("keeps the one ticket when the fault comes back first", async () => {
    const f = setup(true);
    await run(f);
    await f.event(key, "open");
    f.age();
    await bridgeInboxAlerts(f.env);
    await bridgeInboxAlerts(f.env);
    assert.equal(f.patches.length, 0);
  });

  it("leaves alone a parked ticket, a queue alert, and everything while switched off", async () => {
    for (const [f, k] of [[setup(true), key], [setup(true), "cloud-health:queue"], [setup(false), key]] as const) {
      if (f.env.HUB_ALERT_AUTOCLOSE && k === key) f.issue.status = "blocked";
      await run(f, k);
      f.age();
      await bridgeInboxAlerts(f.env);
      assert.equal(f.patches.length, 0);
    }
  });
});
