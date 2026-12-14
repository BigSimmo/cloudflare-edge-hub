import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import { drainExpiredInboxItems } from "../src/monitor.ts";
import { bridgeInboxAlerts, classifyInboxAlert } from "../src/alertBridge.ts";
import { collectHealth, evaluateHealthAlerts } from "../src/health.ts";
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
    PAPERCLIP_PUBLIC_URL: "https://paperclip-hub.joshsimpson.workers.dev",
    OPENCLAW_PUBLIC_URL: "https://joshsimpson.me",
    CROSSWALK_RELAY_URL: "https://openclaw-crosswalk-relay.joshsimpson.workers.dev",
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

  return { db, env, oauthKv, state, setCreatedAt, getRow };
}


interface Call { method: string; path: string; body: any }

function paperclipStub(calls: Call[], agents: unknown[] = []) {
  let n = 0;
  return {
    async fetch(url: string, init: RequestInit = {}) {
      const path = new URL(url).pathname;
      const method = init.method || "GET";
      const body = init.body ? JSON.parse(String(init.body)) : null;
      calls.push({ method, path, body });
      if (method === "GET" && path.endsWith("/agents")) return Response.json(agents);
      if (method === "POST" && path.endsWith("/issues")) return Response.json({ id: `iss-${++n}`, identifier: `JOSA-${900 + n}` }, { status: 201 });
      return Response.json({ ok: true });
    },
  } as unknown as Fetcher;
}

const FAIL_TITLE = "[github] workflow_run.failure on BigSimmo/repo-a";
const failBody = (branch = "main") => `CI | branch=${branch} | https://github.com/BigSimmo/repo-a/actions/runs/1`;

describe("JOSA-653 alert classification", () => {
  it("flags main CI failures, security alerts and monitor down; ignores branches, successes and clinical text", () => {
    const base = { target: "inbox" as const };
    const ci = classifyInboxAlert({ ...base, source: "github", title: FAIL_TITLE, body: failBody() });
    assert.equal(ci?.type, "alert");
    assert.equal(classifyInboxAlert({ ...base, source: "github", title: FAIL_TITLE, body: failBody("feature-x") }), null);
    assert.equal(classifyInboxAlert({ ...base, source: "github", title: "[github] workflow_run.success on BigSimmo/repo-a", body: failBody() }), null);
    const sec = classifyInboxAlert({ ...base, source: "github", title: "[github] dependabot_alert.created on BigSimmo/repo-a", body: "alert=#7" });
    assert.equal(sec?.type === "alert" && sec.kind, "security");
    const rec = classifyInboxAlert({ ...base, source: "github", title: "[github] dependabot_alert.fixed on BigSimmo/repo-a", body: "alert=#7" });
    assert.equal(rec?.type, "recovery");
    const mon = classifyInboxAlert({ ...base, source: "monitor", title: "RED: paperclip-hub unreachable from edge", body: "x" });
    assert.equal(mon?.type === "alert" && mon.kind, "monitor_down");
    assert.equal(classifyInboxAlert({ ...base, source: "github", title: FAIL_TITLE, body: "MRN 1234567 patient John Smith" }), null);
    const live = classifyInboxAlert({ ...base, source: "github", title: FAIL_TITLE, body: "AI Triage (normal, m): summary\n\nRoot file size budget | repo=BigSimmo/repo-a | by=x | https://github.com/BigSimmo/repo-a/actions/runs/9" });
    assert.equal(live?.type === "alert" && live.sourceKey, "ci:bigsimmo/repo-a:root file size budget");
    assert.equal(classifyInboxAlert({ target: "paperclip", source: "github", title: FAIL_TITLE, body: failBody() }), null);
  });
});

describe("JOSA-653 inbox -> Paperclip bridge", () => {
  it("is a dry run (no Paperclip calls, nothing acked) when ALERTS_TO_PAPERCLIP is off", async () => {
    const f = createRealStateFixture();
    const calls: Call[] = [];
    (f.env as any).PAPERCLIP_SERVICE = paperclipStub(calls);
    await f.state.enqueueItem({ id: "a1", source: "github", title: FAIL_TITLE, body: failBody(), target: "inbox" });
    const r = await bridgeInboxAlerts(f.env);
    assert.equal(r.dryRun, true);
    assert.equal(r.wouldBridge, 1);
    assert.equal(calls.length, 0);
    assert.equal(f.getRow("a1")?.status, "queued");
  });

  it("creates one issue per source, comments on repeats, closes on recovery, and acks each item", async () => {
    const f = createRealStateFixture();
    const calls: Call[] = [];
    (f.env as any).ALERTS_TO_PAPERCLIP = "true";
    (f.env as any).PAPERCLIP_SERVICE = paperclipStub(calls, [{ id: "agent-hc", name: "hermes-cloud" }]);
    await f.state.enqueueItem({ id: "a1", source: "github", title: FAIL_TITLE, body: failBody(), target: "inbox" });
    await f.state.enqueueItem({ id: "a2", source: "github", title: FAIL_TITLE, body: failBody(), target: "inbox" });
    await f.state.enqueueItem({ id: "sec1", source: "github", title: "[github] dependabot_alert.created on BigSimmo/repo-a", body: "alert=#7", target: "inbox" });
    await f.state.enqueueItem({ id: "noise", source: "github", title: "[github] push on BigSimmo/repo-a", body: "x", target: "inbox" });
    const r = await bridgeInboxAlerts(f.env);
    assert.equal(r.created, 2);
    assert.equal(r.commented, 1);
    assert.equal(r.acked, 3);
    assert.equal(f.getRow("noise")?.status, "queued");
    const creates = calls.filter((c) => c.method === "POST" && c.path.endsWith("/issues"));
    assert.equal(creates.length, 2);
    assert.equal(creates[0].body.assigneeAgentId, "agent-hc");
    assert.ok(!JSON.stringify(creates[0].body).includes("branch=main | https://github.com/BigSimmo/repo-a/actions/runs/1 | secret"));
    assert.equal(calls.filter((c) => c.path.endsWith("/comments")).length, 1);

    await f.state.enqueueItem({ id: "rec", source: "github", title: "[github] dependabot_alert.fixed on BigSimmo/repo-a", body: "alert=#7", target: "inbox" });
    const r2 = await bridgeInboxAlerts(f.env);
    assert.equal(r2.closed, 1);
    const patch = calls.find((c) => c.method === "PATCH");
    assert.equal(patch?.body.status, "done");
    assert.match(patch?.body.comment, /Recovered/);
  });

  it("leaves the item queued when Paperclip rejects the call", async () => {
    const f = createRealStateFixture();
    (f.env as any).ALERTS_TO_PAPERCLIP = "true";
    (f.env as any).PAPERCLIP_SERVICE = { fetch: async () => new Response("nope", { status: 500 }) } as unknown as Fetcher;
    await f.state.enqueueItem({ id: "a1", source: "github", title: FAIL_TITLE, body: failBody(), target: "inbox" });
    const r = await bridgeInboxAlerts(f.env);
    assert.equal(r.failed, 1);
    assert.equal(r.acked, 0);
    assert.equal(f.getRow("a1")?.status, "queued");
  });
});

describe("JOSA-653 48h drain keeps alerts and supports dry run", () => {
  it("never drains old failures/security items and reports a dry-run count without changing anything", async () => {
    const f = createRealStateFixture();
    const old = new Date(Date.now() - 72 * 3600 * 1000).toISOString();
    await f.state.enqueueItem({ id: "old-fail", source: "github", title: FAIL_TITLE, body: failBody(), target: "inbox" });
    await f.state.enqueueItem({ id: "old-sec", source: "github", title: "[github] dependabot_alert.created on BigSimmo/repo-a", body: "alert=#7", target: "inbox" });
    await f.state.enqueueItem({ id: "old-noise", source: "github", title: "[github] push on BigSimmo/repo-a", body: "x", target: "inbox" });
    for (const id of ["old-fail", "old-sec", "old-noise"]) f.setCreatedAt(id, old);
    const dry = await drainExpiredInboxItems(f.env, 48, { dryRun: true });
    assert.deepEqual([dry.drained, dry.protected, dry.dryRun], [1, 2, true]);
    assert.equal(f.getRow("old-noise")?.status, "queued");
    const real = await drainExpiredInboxItems(f.env, 48);
    assert.equal(real.drained, 1);
    assert.equal(f.getRow("old-noise")?.status, "expired_ttl");
    assert.equal(f.getRow("old-fail")?.status, "queued");
    assert.equal(f.getRow("old-sec")?.status, "queued");
  });
});

describe("JOSA-653 health", () => {
  it("reports agent errors, unknown PC, backlog; raises one Paperclip issue after 30 min in error", async () => {
    const f = createRealStateFixture();
    const calls: Call[] = [];
    (f.env as any).ALERTS_TO_PAPERCLIP = "true";
    (f.env as any).PAPERCLIP_SERVICE = paperclipStub(calls, [
      { id: "1", name: "hermes-cloud", status: "idle" },
      { id: "2", name: "claude-local", status: "error" },
    ]);
    const t0 = Date.now();
    const first = await collectHealth(f.env, { nowMs: t0, persist: true });
    assert.equal(first.agents.inError, 1);
    assert.equal(first.pc.status, "unknown");
    assert.equal(first.backup.ageHours, null);
    let run = await evaluateHealthAlerts(f.env, first);
    assert.deepEqual(run.raised, []);
    const later = await collectHealth(f.env, { nowMs: t0 + 31 * 60000, persist: true });
    assert.equal(later.agents.items.find((a) => a.name === "claude-local")?.errorForMinutes, 31);
    run = await evaluateHealthAlerts(f.env, later);
    assert.deepEqual(run.raised, ["health:agent:claude-local"]);
    const again = await evaluateHealthAlerts(f.env, later);
    assert.deepEqual(again.raised, []);
    assert.equal(calls.filter((c) => c.path.endsWith("/issues") && c.method === "POST").length, 1);
  });

  it("flags backlog over 50 and a backup older than 36h", async () => {
    const f = createRealStateFixture();
    (f.env as any).PAPERCLIP_SERVICE = paperclipStub([], []);
    (f.env as any).PAPERCLIP_BACKUPS_R2 = {
      async list() {
        return { objects: [{ key: "daily/a.gz", uploaded: new Date(Date.now() - 40 * 3600 * 1000), size: 100 }], truncated: false };
      },
    };
    for (let i = 0; i < 51; i++) await f.state.enqueueItem({ id: `q${i}`, source: "x", title: "t", body: "b", target: "inbox" });
    const r = await collectHealth(f.env);
    assert.equal(r.inbox.overLimit, true);
    assert.ok((r.backup.ageHours ?? 0) > 36);
    assert.equal(r.ok, false);
    assert.ok(r.problems.some((p) => /backlog/.test(p)) && r.problems.some((p) => /backup/.test(p)));
  });
});
