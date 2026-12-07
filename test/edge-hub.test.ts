import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import worker from "../src/index.ts";
import {
  buildMonitorTargets,
  buildMonitorTargetsAsync,
  flushPcMailCommandQueue,
  getApprovalTelegramChatId,
  getApprovalTelegramToken,
  probeEndpoint,
  sendApprovalTelegramMessage,
  sendTelegramAlert,
} from "../src/monitor.ts";
import { resolveSecret, validatePcMailCommand, validateWorkflowPayload } from "../src/security.ts";
import { handleMcp } from "../src/mcp.ts";
import { handleTelegramWebhook } from "../src/webhooks.ts";
import { EdgeJobWorkflow } from "../src/workflow.ts";
import { runReadOnlyOpsQuery, validateReadOnlySelectSql } from "../src/opsDb.ts";
import { summarizeNonClinicalTriage } from "../src/triage.ts";
import { checkWatchers, listWatchers } from "../src/watchers.ts";
import { createShareLink, revokeShareLink, servePublicShare } from "../src/shares.ts";
import type { Env, InboxItem } from "../src/types.ts";

function createMemoryD1(): D1Database {
  const db = new DatabaseSync(":memory:");
  const makePrepared = (sql: string) => {
    let params: unknown[] = [];
    const stmtObj = {
      bind(...args: unknown[]) {
        params = args;
        return stmtObj;
      },
      async run() {
        const res = db.prepare(sql).run(...(params as []));
        return { success: true, meta: { changes: Number(res.changes) } };
      },
      async all<T = Record<string, unknown>>() {
        const rows = db.prepare(sql).all(...(params as [])) as T[];
        return { success: true, results: rows, meta: {} };
      },
      async first<T = Record<string, unknown>>() {
        const row = db.prepare(sql).get(...(params as [])) as T | undefined;
        return row ?? null;
      },
      async raw() {
        return [];
      },
    };
    return stmtObj;
  };
  return {
    prepare(sql: string) {
      return makePrepared(sql);
    },
    async batch(stmts: Array<{ run(): Promise<unknown> }>) {
      const out = [];
      for (const s of stmts) out.push(await s.run());
      return out;
    },
    async exec(sql: string) {
      db.exec(sql);
      return { count: 1, duration: 1 };
    },
  } as unknown as D1Database;
}

function createMemoryR2(): R2Bucket {
  const store = new Map<string, { data: Uint8Array; httpMetadata?: { contentType?: string } }>();
  return {
    async put(key: string, value: Uint8Array | ArrayBuffer | string, opts?: { httpMetadata?: { contentType?: string } }) {
      const bytes =
        typeof value === "string"
          ? new TextEncoder().encode(value)
          : value instanceof Uint8Array
            ? value
            : new Uint8Array(value);
      store.set(key, { data: bytes, httpMetadata: opts?.httpMetadata });
      return {} as R2Object;
    },
    async get(key: string) {
      const entry = store.get(key);
      if (!entry) return null;
      return {
        body: entry.data,
        httpMetadata: entry.httpMetadata,
        async text() {
          return new TextDecoder().decode(entry.data);
        },
      } as unknown as R2ObjectBody;
    },
    async delete(key: string) {
      store.delete(key);
    },
  } as unknown as R2Bucket;
}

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

function createFakeEnv(overrides: Partial<Env> = {}) {
  const items = new Map<string, InboxItem>();
  const monitors = new Map<string, { target: string; url: string; last_ok: number; last_code: number; last_latency_ms: number; consecutive_failures: number; alerted_down: number; last_checked_at: string; last_error: string | null }>();
  const webhooks: unknown[] = [];
  const sentEvents: Array<{ instanceId: string; type: string; payload: unknown }> = [];
  const createdWorkflows: Array<{ id: string; params: unknown }> = [];
  const queuedIntake: unknown[] = [];

  const stateStub = {
    async enqueueItem(input: Partial<InboxItem> & { id: string; source: string; title: string; body: string }) {
      const target =
        input.target === "paperclip" || input.target === "pc-mail-cmd" ? input.target : "inbox";
      let body = input.body;
      let title = input.title;
      if (target === "pc-mail-cmd") {
        const cmd = validatePcMailCommand(JSON.parse(input.body));
        body = JSON.stringify(cmd);
        title = `pc-cmd: ${cmd.cmd}${cmd.ref ? ` ${cmd.ref}` : ""}`;
      }
      const item: InboxItem = {
        id: input.id,
        created_at: new Date(Date.now() + items.size).toISOString(),
        source: input.source,
        title,
        body,
        priority: input.priority || "normal",
        target,
        status: "queued",
        attempts: 0,
        last_error: null,
        delivered_at: null,
        remote_id: null,
      };
      items.set(item.id, item);
      return item;
    },
    async listItems(status?: string, limit = 25) {
      return Array.from(items.values())
        .filter((i) => !status || status === "all" || i.status === status)
        .reverse()
        .slice(0, limit);
    },
    async markDelivered(id: string, remoteId: string | null = null) {
      const item = items.get(id);
      if (!item) return false;
      item.status = "delivered";
      item.attempts += 1;
      item.remote_id = remoteId;
      item.delivered_at = new Date().toISOString();
      item.last_error = null;
      return true;
    },
    async markAttemptFailed(id: string, errorText: string) {
      const item = items.get(id);
      if (!item) return false;
      item.attempts += 1;
      item.last_error = errorText;
      return true;
    },
    async ackItem(id: string) {
      const item = items.get(id);
      if (!item) return false;
      item.status = "acked";
      return true;
    },
    async recordWebhook(ev: unknown) {
      webhooks.push(ev);
    },
    async getRecentWebhooks() {
      return webhooks;
    },
    async updateMonitorResult(r: { target: string; url: string; ok: boolean; code: number; latencyMs: number; error: string | null }) {
      const prev = monitors.get(r.target);
      const consecutive_failures = r.ok ? 0 : (prev?.consecutive_failures || 0) + 1;
      const row = {
        target: r.target,
        url: r.url,
        last_ok: r.ok ? 1 : 0,
        last_code: r.code,
        last_latency_ms: r.latencyMs,
        consecutive_failures,
        alerted_down: 0,
        last_checked_at: new Date().toISOString(),
        last_error: r.error,
      };
      monitors.set(r.target, row);
      return { row, transition: "none" as const };
    },
    async getSummary() {
      return {
        inboxQueued: Array.from(items.values()).filter((i) => i.status === "queued").length,
        inboxDelivered: Array.from(items.values()).filter((i) => i.status === "delivered").length,
        inboxAcked: Array.from(items.values()).filter((i) => i.status === "acked").length,
        monitors: Array.from(monitors.values()),
        recentWebhooks: webhooks,
        recentEmails: [],
        backupCount: 0,
      };
    },
  };

  const env = {
    HUB_STATE: {
      idFromName: () => "primary" as unknown as DurableObjectId,
      get: () => stateStub as unknown as DurableObjectStub,
    },
    EDGE_WORKFLOW: {
      async create(opts: { id?: string; params: unknown }) {
        const id = opts.id || `wf-test-${createdWorkflows.length + 1}`;
        createdWorkflows.push({ id, params: opts.params });
        return {
          id,
          async status() {
            return { status: "queued" };
          },
          async sendEvent() {},
        };
      },
      async get(instanceId: string) {
        if (instanceId === "missing-wf") {
          throw new Error("Workflow instance not found");
        }
        return {
          id: instanceId,
          async status() {
            return { status: "waiting" };
          },
          async sendEvent(ev: { type: string; payload: unknown }) {
            sentEvents.push({ instanceId, type: ev.type, payload: ev.payload });
          },
        };
      },
    },
    INTAKE_QUEUE: {
      async send(msg: unknown) {
        queuedIntake.push(msg);
      },
    },
    BROWSER: {},
    BACKUPS_KV: {},
    EDGE_HUB_TOKEN: "test-edge-hub-token",
    WEBHOOK_SECRET: "test-webhook-secret",
    TELEGRAM_BOT_TOKEN: "123456:TEST_BOT_TOKEN",
    PAPERCLIP_API_KEY: "pcp_test_key",
    PAPERCLIP_COMPANY_ID: "comp-1",
    CF_ACCESS_CLIENT_ID: "access-id-fallback",
    CF_ACCESS_CLIENT_SECRET: "access-secret-fallback",
    MAIL_MCP_TOKEN: "mail-mcp-bearer",
    TELEGRAM_CHAT_ID: "-1003978991425",
    PAPERCLIP_PUBLIC_URL: "https://paperclip-hub.joshsimpson.workers.dev",
    OPENCLAW_PUBLIC_URL: "https://joshsimpson.me",
    CROSSWALK_RELAY_URL: "https://openclaw-crosswalk-relay.joshsimpson.workers.dev",
    MAIL_MCP_URL: "https://mail-mcp.joshsimpson.me",
    CLINICAL_RAG_URL: "https://clinical-rag.joshsimpson.me",
    ZOTERO_MCP_URL: "https://zotero-mcp.joshsimpson.me",
    ACCESS_TEAM_DOMAIN: "young-star-3948.cloudflareaccess.com",
    AI_GATEWAY_ID: "josh-ai-gateway",
    CF_ACCOUNT_ID: "3595a7fd319d3f70688957006273406a",
    ...overrides,
  } as unknown as Env;

  return { env, items, webhooks, sentEvents, createdWorkflows, queuedIntake };
}

describe("validatePcMailCommand", () => {
  it("accepts all allowlisted non-patient triggers", () => {
    assert.deepEqual(validatePcMailCommand({ cmd: "run_catchup" }), { cmd: "run_catchup" });
    assert.deepEqual(validatePcMailCommand({ cmd: "refresh_brief" }), { cmd: "refresh_brief" });
    assert.deepEqual(validatePcMailCommand({ cmd: "check_shifts" }), { cmd: "check_shifts" });
    assert.deepEqual(validatePcMailCommand({ cmd: "sync_archive" }), { cmd: "sync_archive" });
    assert.deepEqual(validatePcMailCommand({ cmd: "done", ref: "A12" }), { cmd: "done", ref: "A12" });
    assert.deepEqual(validatePcMailCommand({ cmd: "snooze", ref: "B304", when: "tmrw08" }), {
      cmd: "snooze",
      ref: "B304",
      when: "tmrw08",
    });
  });

  it("rejects non-allowlisted commands, bad refs, extra fields, and clinical policy strings", () => {
    assert.throws(() => validatePcMailCommand({ cmd: "send_email" }));
    assert.throws(() => validatePcMailCommand({ cmd: "done", ref: "a12" }));
    assert.throws(() => validatePcMailCommand({ cmd: "done", ref: "A12345" }));
    assert.throws(() => validatePcMailCommand({ cmd: "snooze", ref: "A12", when: "forever" }));
    assert.throws(() => validatePcMailCommand({ cmd: "run_catchup", body: "email text" }));
    assert.throws(() => validatePcMailCommand({ cmd: "done", ref: "UMRN" }));
    assert.throws(() => validatePcMailCommand({ cmd: "run_catchup", ref: "health.wa.gov.au" }));
  });
});

describe("resolveSecret", () => {
  it("prefers Secrets Store binding and falls back to Worker secret", async () => {
    const ss = { async get() { return "  from-secrets-store  "; } };
    assert.equal(await resolveSecret("fallback", ss), "from-secrets-store");

    const brokenSs = { async get() { throw new Error("store unavailable"); } };
    assert.equal(await resolveSecret("fallback-val", brokenSs), "fallback-val");
    assert.equal(await resolveSecret("direct-only"), "direct-only");
  });
});

describe("monitor targets and probes", () => {
  it("builds mail-mcp, clinical-rag, and zotero-mcp targets with Secrets Store auth", async () => {
    const { env } = createFakeEnv({
      SS_CF_ACCESS_CLIENT_ID: { async get() { return "ss-client-id"; } },
      SS_CF_ACCESS_CLIENT_SECRET: { async get() { return "ss-client-secret"; } },
      SS_MAIL_MCP_TOKEN: { async get() { return "ss-mail-token"; } },
    });
    const targets = await buildMonitorTargetsAsync(env);
    const mail = targets.find((t) => t.name === "mail-mcp");
    const rag = targets.find((t) => t.name === "clinical-rag");
    const zotero = targets.find((t) => t.name === "zotero-mcp");

    assert.equal(mail?.url, "https://mail-mcp.joshsimpson.me/health/deep");
    assert.equal(mail?.expectDeepHealth, true);
    assert.equal(mail?.headers?.["CF-Access-Client-Id"], "ss-client-id");
    assert.equal(mail?.headers?.["CF-Access-Client-Secret"], "ss-client-secret");
    assert.equal(mail?.headers?.["Authorization"], "Bearer ss-mail-token");

    assert.equal(rag?.url, "https://clinical-rag.joshsimpson.me/health");
    assert.equal(rag?.expectJsonOk, true);
    assert.equal(rag?.headers?.["CF-Access-Client-Id"], "ss-client-id");

    assert.equal(zotero?.url, "https://zotero-mcp.joshsimpson.me/health");
    assert.equal(zotero?.expectJsonOk, true);
    assert.equal(zotero?.headers?.["CF-Access-Client-Id"], "ss-client-id");
  });

  it("probeEndpoint verifies mail-mcp ok && com_ok", async () => {
    const { env } = createFakeEnv();
    const mailTarget = buildMonitorTargets(env).find((t) => t.name === "mail-mcp")!;
    const origFetch = globalThis.fetch;

    try {
      globalThis.fetch = async () =>
        new Response(JSON.stringify({ ok: true, com_ok: false }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      const failRes = await probeEndpoint(mailTarget, env);
      assert.equal(failRes.ok, false);
      assert.match(failRes.error || "", /com_ok=false/);

      globalThis.fetch = async () =>
        new Response(JSON.stringify({ ok: true, com_ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      const okRes = await probeEndpoint(mailTarget, env);
      assert.equal(okRes.ok, true);
      assert.equal(okRes.error, null);
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe("PC mail command queue flush", () => {
  it("delivers queued pc-mail-cmd items to mail-mcp /api/pc-cmd with Access + Bearer headers", async () => {
    const { env, items } = createFakeEnv();
    const state = env.HUB_STATE.get(env.HUB_STATE.idFromName("primary"));
    await state.enqueueItem({
      id: "cmd-1",
      source: "mcp",
      title: "pc-cmd: done A12",
      body: JSON.stringify({ cmd: "done", ref: "A12" }),
      target: "pc-mail-cmd",
    });

    const requests: Array<{ url: string; headers: Headers; body: string }> = [];
    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = async (input, init) => {
        requests.push({
          url: String(input),
          headers: new Headers(init?.headers),
          body: String(init?.body || ""),
        });
        return new Response(JSON.stringify({ ok: true, cmd: "done" }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      };

      const flush = await flushPcMailCommandQueue(env);
      assert.deepEqual(flush, { checked: 1, delivered: 1, failed: 0 });
      assert.equal(items.get("cmd-1")?.status, "delivered");
      assert.equal(requests.length, 1);
      assert.equal(requests[0].url, "https://mail-mcp.joshsimpson.me/api/pc-cmd");
      assert.equal(requests[0].headers.get("cf-access-client-id"), "access-id-fallback");
      assert.equal(requests[0].headers.get("cf-access-client-secret"), "access-secret-fallback");
      assert.equal(requests[0].headers.get("authorization"), "Bearer mail-mcp-bearer");
      assert.deepEqual(JSON.parse(requests[0].body), { cmd: "done", ref: "A12" });
    } finally {
      globalThis.fetch = origFetch;
    }
  });
});

describe("Telegram webhook + approval workflow", () => {
  it("verifies secret token and exact TELEGRAM_CHAT_ID before sendEvent + answerCallbackQuery", async () => {
    const { env, sentEvents } = createFakeEnv();
    const origFetch = globalThis.fetch;
    const tgCalls: Array<{ url: string; body: unknown }> = [];

    try {
      globalThis.fetch = async (input, init) => {
        tgCalls.push({ url: String(input), body: JSON.parse(String(init?.body || "{}")) });
        return new Response(JSON.stringify({ ok: true, result: true }), { status: 200 });
      };

      // 1. Missing/invalid secret -> 401
      const badSecretResp = await handleTelegramWebhook(
        new Request("https://edge.joshsimpson.me/webhooks/telegram", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-telegram-bot-api-secret-token": "wrong",
          },
          body: JSON.stringify({}),
        }),
        env,
      );
      assert.equal(badSecretResp.status, 401);

      // 2. Wrong chat ID -> 403
      const badChatResp = await handleTelegramWebhook(
        new Request("https://edge.joshsimpson.me/webhooks/telegram", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-telegram-bot-api-secret-token": "test-webhook-secret",
          },
          body: JSON.stringify({
            callback_query: {
              id: "cbq-1",
              from: { id: 999, username: "intruder" },
              message: { message_id: 1, chat: { id: -999999 } },
              data: "wf:approve:wf-test-1",
            },
          }),
        }),
        env,
      );
      assert.equal(badChatResp.status, 403);
      assert.equal(sentEvents.length, 0);

      // 3. Valid signed callback -> sends workflow event, answers callback, and edits message
      const okResp = await handleTelegramWebhook(
        new Request("https://edge.joshsimpson.me/webhooks/telegram", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-telegram-bot-api-secret-token": "test-webhook-secret",
          },
          body: JSON.stringify({
            callback_query: {
              id: "cbq-2",
              from: { id: 7094862245, username: "josh" },
              message: { message_id: 10, text: "Approval requested: test", chat: { id: -1003978991425 } },
              data: "wf:approve:wf-test-1",
            },
          }),
        }),
        env,
      );
      assert.equal(okResp.status, 200);
      const okJson = (await okResp.json()) as {
        eventSent: boolean;
        callbackAnswered: boolean;
        messageEdited: boolean;
        decision: string;
      };
      assert.equal(okJson.eventSent, true);
      assert.equal(okJson.callbackAnswered, true);
      assert.equal(okJson.messageEdited, true);
      assert.equal(okJson.decision, "approve");
      assert.equal(sentEvents.length, 1);
      assert.equal(sentEvents[0].instanceId, "wf-test-1");
      assert.equal(sentEvents[0].type, "telegram-approval");
      assert.equal((sentEvents[0].payload as { decision: string }).decision, "approve");
      assert.equal(tgCalls.length, 2);
      assert.match(tgCalls[0].url, /answerCallbackQuery$/);
      assert.match(tgCalls[1].url, /editMessageText$/);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("prefers SS_TELEGRAM_APPROVAL_BOT_TOKEN and TELEGRAM_APPROVAL_CHAT_ID for approvals while keeping alerts on TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID", async () => {
    const { env } = createFakeEnv({
      TELEGRAM_BOT_TOKEN: "111:OPS_ALERT_TOKEN",
      TELEGRAM_APPROVAL_CHAT_ID: "7094862245",
      SS_TELEGRAM_APPROVAL_BOT_TOKEN: { async get() { return "222:APPROVAL_BOT_TOKEN"; } },
    });
    assert.equal(await getApprovalTelegramToken(env), "222:APPROVAL_BOT_TOKEN");
    assert.equal(getApprovalTelegramChatId(env), "7094862245");

    const calls: Array<{ url: string; chatId: string }> = [];
    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = async (input, init) => {
        const body = JSON.parse(String(init?.body || "{}")) as { chat_id?: string };
        calls.push({ url: String(input), chatId: String(body.chat_id || "") });
        return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 });
      };
      await sendApprovalTelegramMessage(env, "Approve?");
      await sendTelegramAlert(env, "Ops alert");
      assert.match(calls[0].url, /bot222:APPROVAL_BOT_TOKEN\/sendMessage$/);
      assert.equal(calls[0].chatId, "7094862245");
      assert.match(calls[1].url, /bot111:OPS_ALERT_TOKEN\/sendMessage$/);
      assert.equal(calls[1].chatId, "-1003978991425");
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("enforces Josh from.id (7094862245) when TELEGRAM_APPROVAL_CHAT_ID is set", async () => {
    const { env, sentEvents } = createFakeEnv({
      TELEGRAM_APPROVAL_CHAT_ID: "7094862245",
    });
    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = async () =>
        new Response(JSON.stringify({ ok: true, result: true }), { status: 200 });

      const intruderResp = await handleTelegramWebhook(
        new Request("https://edge.joshsimpson.me/webhooks/telegram", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-telegram-bot-api-secret-token": "test-webhook-secret",
          },
          body: JSON.stringify({
            callback_query: {
              id: "cbq-intruder",
              from: { id: 999999, username: "intruder" },
              message: { message_id: 5, text: "Approval requested", chat: { id: 7094862245 } },
              data: "wf:approve:wf-dm-1",
            },
          }),
        }),
        env,
      );
      assert.equal(intruderResp.status, 403);
      assert.equal(sentEvents.length, 0);

      const joshResp = await handleTelegramWebhook(
        new Request("https://edge.joshsimpson.me/webhooks/telegram", {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-telegram-bot-api-secret-token": "test-webhook-secret",
          },
          body: JSON.stringify({
            callback_query: {
              id: "cbq-josh",
              from: { id: 7094862245, username: "JoshuaSimpson99" },
              message: { message_id: 5, text: "Approval requested", chat: { id: 7094862245 } },
              data: "wf:approve:wf-dm-1",
            },
          }),
        }),
        env,
      );
      assert.equal(joshResp.status, 200);
      assert.equal(sentEvents.length, 1);
      assert.equal(sentEvents[0].instanceId, "wf-dm-1");
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("validates approval-gated-job and pc-cmd-deliver workflow payloads", () => {
    assert.deepEqual(validateWorkflowPayload({ kind: "pc-cmd-deliver", maxAttempts: 4 }), {
      kind: "pc-cmd-deliver",
      maxAttempts: 4,
    });
    assert.throws(() =>
      validateWorkflowPayload({
        kind: "approval-gated-job",
        title: "Patient UMRN review",
        action: { kind: "noop" },
      }),
    );
  });
});

describe("MCP tools & tail error endpoint", () => {
  it("exposes edge_pc_cmd_enqueue and edge_approval_workflow_start and executes them", async () => {
    const { env, createdWorkflows } = createFakeEnv();

    const listResp = await handleMcp(
      new Request("https://edge.joshsimpson.me/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer test-edge-hub-token",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      env,
    );
    assert.equal(listResp.status, 200);
    const listData = (await listResp.json()) as { result: { tools: Array<{ name: string }> } };
    const names = listData.result.tools.map((t) => t.name);
    assert.ok(names.includes("edge_pc_cmd_enqueue"));
    assert.ok(names.includes("edge_approval_workflow_start"));

    const cmdResp = await handleMcp(
      new Request("https://edge.joshsimpson.me/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer test-edge-hub-token",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "edge_pc_cmd_enqueue",
            arguments: { cmd: "run_catchup", deliverNow: false },
          },
        }),
      }),
      env,
    );
    const cmdData = (await cmdResp.json()) as { result: { isError?: boolean; content: Array<{ text: string }> } };
    assert.notEqual(cmdData.result.isError, true);

    const wfResp = await handleMcp(
      new Request("https://edge.joshsimpson.me/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer test-edge-hub-token",
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "edge_approval_workflow_start",
            arguments: { title: "Refresh brief check", actionKind: "pc-cmd", cmd: "refresh_brief" },
          },
        }),
      }),
      env,
    );
    const wfData = (await wfResp.json()) as { result: { isError?: boolean } };
    assert.notEqual(wfData.result.isError, true);
    assert.equal(createdWorkflows.length, 1);
    assert.ok(`wf:approve:${createdWorkflows[0].id}`.length <= 64);
  });

  it("gates POST /api/test-tail-error behind Bearer auth and reports crash to TAIL_MONITOR before 500", async () => {
    const tailReports: Array<{ url: string; headers: Headers; body: unknown }> = [];
    const waitPromises: Promise<unknown>[] = [];
    const { env } = createFakeEnv({
      TAIL_MONITOR: {
        async fetch(input: RequestInfo | URL, init?: RequestInit) {
          tailReports.push({
            url: String(input),
            headers: new Headers(init?.headers),
            body: JSON.parse(String(init?.body || "{}")),
          });
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        },
      } as unknown as Fetcher,
    });
    const ctx = {
      waitUntil(p: Promise<unknown>) {
        waitPromises.push(p);
      },
      passThroughOnException() {},
    } as unknown as ExecutionContext;

    const unauth = await worker.fetch(
      new Request("https://edge.joshsimpson.me/api/test-tail-error", { method: "POST" }),
      env,
      ctx,
    );
    assert.equal(unauth.status, 401);

    const errResp = await worker.fetch(
      new Request("https://edge.joshsimpson.me/api/test-tail-error", {
        method: "POST",
        headers: { authorization: "Bearer test-edge-hub-token" },
      }),
      env,
      ctx,
    );
    await Promise.all(waitPromises);
    assert.equal(errResp.status, 500);
    assert.equal(tailReports.length, 1);
    assert.equal(tailReports[0].url, "https://tail-monitor.internal/ingest");
    assert.equal(tailReports[0].headers.get("x-tail-monitor-source"), "josh-edge-hub");
    const payload = tailReports[0].body as { script: string; outcome: string; path: string; status: number };
    assert.equal(payload.script, "josh-edge-hub");
    assert.equal(payload.outcome, "exception");
    assert.equal(payload.path, "/api/test-tail-error");
    assert.equal(payload.status, 500);
  });
});

describe("Wave 3: D1 Ops, Workers AI Triage, Voice, Watchers, and R2 Shares", () => {
  it("enforces strictly read-only bounded SELECT queries in edge_ops_query", async () => {
    const opsDb = createMemoryD1();
    const { env } = createFakeEnv({ OPS_DB: opsDb });

    assert.throws(() => validateReadOnlySelectSql("DELETE FROM share_links"), /Only read-only SELECT/);
    assert.throws(() => validateReadOnlySelectSql("SELECT * FROM share_links; DROP TABLE share_links"), /Multiple statements/);
    assert.throws(() => validateReadOnlySelectSql("SELECT * FROM sqlite_master"), /Write, DDL, PRAGMA/);
    assert.throws(() => validateReadOnlySelectSql("SELECT * FROM share_links -- comment"), /SQL comments/);

    const res = await runReadOnlyOpsQuery(env, "SELECT id, name FROM watcher_snapshots ORDER BY id ASC", 50);
    assert.equal(res.ok, true);
    assert.equal(res.count, 3);
    assert.deepEqual(
      res.rows.map((r) => r.id),
      ["ranzcp-guidelines", "tga-safety-alerts", "wa-mha-2014"],
    );
  });

  it("runs Workers AI triage with clinical guard and deterministic fallback", async () => {
    const { env } = createFakeEnv({
      AI: {
        async run() {
          return {
            choices: [
              { message: { content: '{"urgency":"high","summary":"Deploy failed on main workflow"}' } },
            ],
          };
        },
      } as unknown as Ai,
    });
    const ok = await summarizeNonClinicalTriage(env, {
      source: "github",
      title: "workflow_run failure",
      text: "Build failed on step test",
    });
    assert.equal(ok.urgency, "high");
    assert.equal(ok.summary, "Deploy failed on main workflow");
    assert.equal(ok.model, "@cf/ibm-granite/granite-4.0-h-micro");

    await assert.rejects(
      () =>
        summarizeNonClinicalTriage(env, {
          source: "email",
          title: "Patient UMRN 1234",
          text: "health.wa.gov.au clinical note",
        }),
      /clinical privacy policy/,
    );
  });

  it("handles POST /api/voice-note Whisper transcription, clinical block, and task enqueue", async () => {
    let lastTranscript = "Remind me to review Cloudflare D1 metrics tomorrow morning";
    const { env, items } = createFakeEnv({
      AI: {
        async run(model: string) {
          if (model.includes("whisper")) {
            return { text: lastTranscript };
          }
          return {
            response: '{"title":"Review Cloudflare D1 metrics","body":"Check D1 table sizes tomorrow","priority":"normal"}',
          };
        },
      } as unknown as Ai,
    });

    const okResp = await worker.fetch(
      new Request("https://edge.joshsimpson.me/api/voice-note", {
        method: "POST",
        headers: {
          authorization: "Bearer test-edge-hub-token",
          "content-type": "application/json",
        },
        body: JSON.stringify({ audio_base64: btoa("fake-m4a-bytes"), target: "inbox" }),
      }),
      env,
      {} as ExecutionContext,
    );
    assert.equal(okResp.status, 202);
    const okJson = (await okResp.json()) as { ok: boolean; structured: { title: string } };
    assert.equal(okJson.ok, true);
    assert.equal(okJson.structured.title, "Review Cloudflare D1 metrics");
    assert.equal(items.size, 1);

    lastTranscript = "Dictating patient UMRN 998877 discharge note for health.wa.gov.au";
    const blockedResp = await worker.fetch(
      new Request("https://edge.joshsimpson.me/api/voice-note", {
        method: "POST",
        headers: {
          authorization: "Bearer test-edge-hub-token",
          "content-type": "application/json",
        },
        body: JSON.stringify({ audio_base64: btoa("fake-m4a-bytes") }),
      }),
      env,
      {} as ExecutionContext,
    );
    assert.equal(blockedResp.status, 400);
    const blockedJson = (await blockedResp.json()) as { error: string };
    assert.equal(blockedJson.error, "blocked_clinical_policy");
    assert.equal(items.size, 1);
  });

  it("checks public guideline watchers baseline then alerts Telegram only on content change", async () => {
    const opsDb = createMemoryD1();
    const { env } = createFakeEnv({ OPS_DB: opsDb });
    const origFetch = globalThis.fetch;
    let pageVersion = 1;
    const tgAlerts: string[] = [];

    try {
      globalThis.fetch = async (input, init) => {
        const u = String(input);
        if (u.includes("api.telegram.org")) {
          const body = JSON.parse(String(init?.body || "{}")) as { text: string };
          tgAlerts.push(body.text);
          return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 });
        }
        const pad = "Public psychiatry guideline content ".repeat(12);
        return new Response(`<html><body><h1>Guideline v${pageVersion}</h1><p>${pad}</p></body></html>`, {
          status: 200,
          headers: { "content-type": "text/html" },
        });
      };

      const seeded = await listWatchers(env);
      assert.equal(seeded.length, 3);

      // Baseline run -> 0 alerts
      const base = await checkWatchers(env, { ids: ["tga-safety-alerts"], notify: true });
      assert.equal(base.checked, 1);
      assert.equal(base.changed, 0);
      assert.equal(base.results[0].baseline, true);
      assert.equal(tgAlerts.length, 0);

      // Unchanged re-check -> 0 alerts
      const same = await checkWatchers(env, { ids: ["tga-safety-alerts"], notify: true });
      assert.equal(same.changed, 0);
      assert.equal(tgAlerts.length, 0);

      // Content changed -> alerts Telegram once
      pageVersion = 2;
      const changed = await checkWatchers(env, { ids: ["tga-safety-alerts"], notify: true });
      assert.equal(changed.changed, 1);
      assert.equal(changed.results[0].changed, true);
      assert.equal(tgAlerts.length, 1);
      assert.match(tgAlerts[0], /TGA Safety Alerts/);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("creates, serves, blocks clinical, and revokes R2 expiring share links", async () => {
    const opsDb = createMemoryD1();
    const r2 = createMemoryR2();
    const { env } = createFakeEnv({ OPS_DB: opsDb, BACKUPS_R2: r2 });

    await assert.rejects(
      () => createShareLink(env, { filename: "patient_summary.txt", content: "UMRN 12345 WA Health" }),
      /clinical privacy policy/,
    );
    await assert.rejects(
      () => createShareLink(env, { filename: "WA_Health_patient_UMRN_note.txt", content: "harmless text" }),
      /clinical privacy policy/,
    );
    await assert.rejects(
      () => createShareLink(env, { filename: "clinical-discharge-draft.md", content: "harmless text" }),
      /clinical privacy policy/,
    );

    const created = await createShareLink(env, {
      filename: "ops-checklist.txt",
      content: "Non-clinical checklist v1",
      ttlHours: 2,
    });
    assert.equal(created.ok, true);
    assert.match(created.url, /^https:\/\/edge\.joshsimpson\.me\/s\//);

    const dlResp = await servePublicShare(env, created.token);
    assert.equal(dlResp.status, 200);
    assert.match(dlResp.headers.get("content-disposition") || "", /attachment; filename="ops-checklist\.txt"/);
    assert.match(dlResp.headers.get("cache-control") || "", /no-store/);
    assert.equal(await dlResp.text(), "Non-clinical checklist v1");

    const rev = await revokeShareLink(env, created.token);
    assert.equal(rev.revoked, true);

    const goneResp = await servePublicShare(env, created.token);
    assert.equal(goneResp.status, 410);
  });

  it("exposes Wave 3 MCP tools in tools/list", async () => {
    const { env } = createFakeEnv({ OPS_DB: createMemoryD1(), BACKUPS_R2: createMemoryR2() });
    const listResp = await handleMcp(
      new Request("https://edge.joshsimpson.me/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: "Bearer test-edge-hub-token",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 9, method: "tools/list" }),
      }),
      env,
    );
    const listData = (await listResp.json()) as { result: { tools: Array<{ name: string }> } };
    const names = listData.result.tools.map((t) => t.name);
    for (const expected of [
      "edge_ops_query",
      "edge_watcher_list",
      "edge_watcher_check",
      "edge_share_create",
      "edge_share_revoke",
    ]) {
      assert.ok(names.includes(expected), `Missing MCP tool ${expected}`);
    }
  });
});

describe("Telegram Bot Commands & Voice Notes (DM-locked)", () => {
  const tgReq = (body: unknown) =>
    new Request("https://edge.joshsimpson.me/webhooks/telegram", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-telegram-bot-api-secret-token": "test-webhook-secret",
      },
      body: JSON.stringify(body),
    });

  it("enforces strict DM lock (chat.id=7094862245 and from.id=7094862245) with zero replies on reject", async () => {
    const { env, webhooks } = createFakeEnv({ TELEGRAM_APPROVAL_CHAT_ID: "7094862245" });
    const tgCalls: string[] = [];
    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = async (input) => {
        tgCalls.push(String(input));
        return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 });
      };

      const badChatMsg = await handleTelegramWebhook(
        tgReq({ message: { message_id: 1, chat: { id: -1003978991425 }, from: { id: 7094862245 }, text: "/status" } }),
        env,
      );
      assert.equal(badChatMsg.status, 403);

      const badUserMsg = await handleTelegramWebhook(
        tgReq({ message: { message_id: 2, chat: { id: 7094862245 }, from: { id: 999999 }, text: "/kill" } }),
        env,
      );
      assert.equal(badUserMsg.status, 403);

      const badUserCb = await handleTelegramWebhook(
        tgReq({
          callback_query: {
            id: "cb-bad",
            from: { id: 999999 },
            message: { message_id: 3, chat: { id: 7094862245 } },
            data: "bot:kill:confirm",
          },
        }),
        env,
      );
      assert.equal(badUserCb.status, 403);
      assert.equal(tgCalls.length, 0);
      assert.equal(webhooks.length, 3);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("handles /help, /status, and bot:status:recheck with DO, OAUTH_KV, and D1 24h counts", async () => {
    const oauthKv = createMemoryKV();
    const opsDb = createMemoryD1();
    const { env } = createFakeEnv({
      TELEGRAM_APPROVAL_CHAT_ID: "7094862245",
      OAUTH_KV: oauthKv,
      OPS_DB: opsDb,
      SS_TELEGRAM_APPROVAL_BOT_TOKEN: { async get() { return "222:APPROVAL_BOT"; } },
    });

    const tgCalls: Array<{ url: string; body: Record<string, unknown> }> = [];
    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = async (input, init) => {
        const u = String(input);
        if (u.includes("api.telegram.org")) {
          tgCalls.push({ url: u, body: JSON.parse(String(init?.body || "{}")) as Record<string, unknown> });
          return new Response(JSON.stringify({ ok: true, result: { message_id: 42 } }), { status: 200 });
        }
        return new Response(JSON.stringify({ ok: true, status: "ok", com_ok: true }), { status: 200 });
      };

      const helpResp = await handleTelegramWebhook(
        tgReq({ message: { message_id: 1, chat: { id: 7094862245 }, from: { id: 7094862245 }, text: "/help" } }),
        env,
      );
      assert.equal(helpResp.status, 200);
      assert.match(String(tgCalls[0].body.text), /\/status/);
      assert.match(String(tgCalls[0].body.text), /Voice tip:/);

      const statusResp = await handleTelegramWebhook(
        tgReq({ message: { message_id: 2, chat: { id: 7094862245 }, from: { id: 7094862245 }, text: "/status" } }),
        env,
      );
      assert.equal(statusResp.status, 200);
      assert.match(String(tgCalls[1].body.text), /Remote PC Bridge: ENABLED/);
      assert.match(String(tgCalls[1].body.text), /D1 24h Crashes\/Failures:/);

      const recheckResp = await handleTelegramWebhook(
        tgReq({
          callback_query: {
            id: "cb-recheck",
            from: { id: 7094862245, username: "JoshuaSimpson99" },
            message: { message_id: 42, chat: { id: 7094862245 } },
            data: "bot:status:recheck",
          },
        }),
        env,
      );
      assert.equal(recheckResp.status, 200);
      const editCall = tgCalls.find((c) => c.url.endsWith("/editMessageText"));
      assert.ok(editCall);
      assert.match(String(editCall.body.text), /live re-check/);
      assert.match(String(editCall.body.text), /paperclip-hub: OK/);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("handles /kill and /restore confirmations updating OAUTH_KV and 6-field audit entry", async () => {
    const oauthKv = createMemoryKV();
    const { env } = createFakeEnv({
      TELEGRAM_APPROVAL_CHAT_ID: "7094862245",
      OAUTH_KV: oauthKv,
      SS_TELEGRAM_APPROVAL_BOT_TOKEN: { async get() { return "222:APPROVAL_BOT"; } },
    });
    const tgCalls: Array<{ url: string; body: Record<string, unknown> }> = [];
    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = async (input, init) => {
        tgCalls.push({ url: String(input), body: JSON.parse(String(init?.body || "{}")) as Record<string, unknown> });
        return new Response(JSON.stringify({ ok: true, result: { message_id: 50 } }), { status: 200 });
      };

      const killPrompt = await handleTelegramWebhook(
        tgReq({ message: { message_id: 1, chat: { id: 7094862245 }, from: { id: 7094862245 }, text: "/kill" } }),
        env,
      );
      assert.equal(killPrompt.status, 200);
      assert.match(JSON.stringify(tgCalls[0].body.reply_markup), /bot:kill:confirm/);

      const killConfirm = await handleTelegramWebhook(
        tgReq({
          callback_query: {
            id: "cb-kill",
            from: { id: 7094862245, username: "JoshuaSimpson99" },
            message: { message_id: 50, chat: { id: 7094862245 } },
            data: "bot:kill:confirm",
          },
        }),
        env,
      );
      assert.equal(killConfirm.status, 200);
      const rawKilled = await oauthKv.get("config:remote_pc_bridge_enabled");
      assert.ok(rawKilled);
      assert.equal(JSON.parse(rawKilled).remote_pc_bridge_enabled, false);
      assert.equal(JSON.parse(rawKilled).updated_by, "telegram:7094862245");

      const restoreConfirm = await handleTelegramWebhook(
        tgReq({
          callback_query: {
            id: "cb-restore",
            from: { id: 7094862245, username: "JoshuaSimpson99" },
            message: { message_id: 50, chat: { id: 7094862245 } },
            data: "bot:restore:confirm",
          },
        }),
        env,
      );
      assert.equal(restoreConfirm.status, 200);
      const rawRestored = await oauthKv.get("config:remote_pc_bridge_enabled");
      assert.equal(JSON.parse(rawRestored!).remote_pc_bridge_enabled, true);

      const audits = await oauthKv.list({ prefix: "audit:" });
      assert.equal(audits.keys.length, 2);
      const firstAudit = JSON.parse((await oauthKv.get(audits.keys[0].name))!);
      assert.deepEqual(Object.keys(firstAudit).sort(), ["latency_ms", "scope", "status", "target", "timestamp", "tool_name"]);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("handles /rag with clinical policy block before AI Search and strict PHI-only output check", async () => {
    let ragCalled = 0;
    let mockAnswer =
      "Check serum lithium 12h post-dose after 5-7 days and document in the electronic patient record (see Mental Health Act guidance).";
    const { env } = createFakeEnv({
      TELEGRAM_APPROVAL_CHAT_ID: "7094862245",
      PUBLIC_RAG_SEARCH: {
        async chatCompletions() {
          ragCalled += 1;
          return {
            choices: [{ message: { content: mockAnswer } }],
            chunks: [{ item: { key: "Bipolar_disorder_in_adults_2299ed0f.md", metadata: { title: "BMJ Bipolar Disorder" } }, text: "..." }],
          };
        },
        async search() {
          ragCalled += 1;
          return { chunks: [] };
        },
        async info() {
          return { paused: false };
        },
        async stats() {
          return { completed: 62 };
        },
      },
    });
    const tgTexts: string[] = [];
    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = async (_input, init) => {
        const body = JSON.parse(String(init?.body || "{}")) as { text?: string };
        if (body.text) tgTexts.push(body.text);
        return new Response(JSON.stringify({ ok: true, result: { message_id: 60 } }), { status: 200 });
      };

      const blockedResp = await handleTelegramWebhook(
        tgReq({ message: { message_id: 1, chat: { id: 7094862245 }, from: { id: 7094862245 }, text: "/rag patient record UMRN 12345" } }),
        env,
      );
      assert.equal(blockedResp.status, 200);
      assert.equal(((await blockedResp.json()) as { blocked?: boolean }).blocked, true);
      assert.equal(ragCalled, 0);
      assert.match(tgTexts[0], /Blocked:/);

      const okResp = await handleTelegramWebhook(
        tgReq({ message: { message_id: 2, chat: { id: 7094862245 }, from: { id: 7094862245 }, text: "/rag lithium monitoring guideline" } }),
        env,
      );
      assert.equal(okResp.status, 200);
      assert.equal(((await okResp.json()) as { blocked?: boolean }).blocked, false);
      assert.equal(ragCalled, 1);
      assert.match(tgTexts[1], /electronic patient record/);
      assert.match(tgTexts[1], /BMJ Bipolar Disorder/);

      mockAnswer = "Leaked UMRN 123456 from wa health";
      const strictBlockedResp = await handleTelegramWebhook(
        tgReq({ message: { message_id: 3, chat: { id: 7094862245 }, from: { id: 7094862245 }, text: "/rag lithium monitoring" } }),
        env,
      );
      assert.equal(strictBlockedResp.status, 200);
      assert.equal(((await strictBlockedResp.json()) as { blocked?: boolean }).blocked, true);
      assert.match(tgTexts[2], /Blocked:/);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("handles /pc menu and Draft-Only trigger delivery with offline queue fallback", async () => {
    const { env, items, queuedIntake } = createFakeEnv({
      TELEGRAM_APPROVAL_CHAT_ID: "7094862245",
      SS_TELEGRAM_APPROVAL_BOT_TOKEN: { async get() { return "222:APPROVAL_BOT"; } },
    });
    const tgCalls: Array<{ url: string; body: Record<string, unknown> }> = [];
    let pcOnline = true;
    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = async (input, init) => {
        const u = String(input);
        if (u.includes("api.telegram.org")) {
          tgCalls.push({ url: u, body: JSON.parse(String(init?.body || "{}")) as Record<string, unknown> });
          return new Response(JSON.stringify({ ok: true, result: { message_id: 70 } }), { status: 200 });
        }
        if (u.includes("/api/pc-cmd")) {
          if (!pcOnline) return new Response("tunnel down", { status: 502 });
          return new Response(JSON.stringify({ ok: true, id: "cmd-123" }), { status: 200 });
        }
        return new Response("not found", { status: 404 });
      };

      const menuResp = await handleTelegramWebhook(
        tgReq({ message: { message_id: 1, chat: { id: 7094862245 }, from: { id: 7094862245 }, text: "/pc" } }),
        env,
      );
      assert.equal(menuResp.status, 200);
      assert.match(JSON.stringify(tgCalls[0].body.reply_markup), /bot:pc:run_catchup/);

      const onlineTap = await handleTelegramWebhook(
        tgReq({
          callback_query: {
            id: "cb-pc-1",
            from: { id: 7094862245 },
            message: { message_id: 70, chat: { id: 7094862245 } },
            data: "bot:pc:run_catchup",
          },
        }),
        env,
      );
      assert.equal(onlineTap.status, 200);
      assert.equal(items.size, 1);
      assert.equal(Array.from(items.values())[0].status, "delivered");

      pcOnline = false;
      const offlineTap = await handleTelegramWebhook(
        tgReq({
          callback_query: {
            id: "cb-pc-2",
            from: { id: 7094862245 },
            message: { message_id: 70, chat: { id: 7094862245 } },
            data: "bot:pc:refresh_brief",
          },
        }),
        env,
      );
      assert.equal(offlineTap.status, 200);
      assert.equal(queuedIntake.length, 1);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("handles Telegram voice notes: clinical block, single-use Paperclip, Inbox, and Discard", async () => {
    const backupsKv = createMemoryKV();
    let transcriptToReturn = "Patient UMRN 99999 WA Health consult note";
    const { env, items, webhooks } = createFakeEnv({
      TELEGRAM_APPROVAL_CHAT_ID: "7094862245",
      BACKUPS_KV: backupsKv,
      SS_TELEGRAM_APPROVAL_BOT_TOKEN: { async get() { return "222:APPROVAL_BOT"; } },
      AI: {
        async run(model: string) {
          if (model.includes("whisper")) return { text: transcriptToReturn };
          return { response: JSON.stringify({ title: "Review edge worker logs", body: "Check queue metrics", priority: "high" }) };
        },
      } as unknown as Ai,
    });

    const tgCalls: Array<{ url: string; body?: Record<string, unknown> }> = [];
    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = async (input, init) => {
        const u = String(input);
        if (u.includes("/getFile")) {
          return new Response(JSON.stringify({ ok: true, result: { file_path: "voice/file_1.oga", file_size: 12 } }), { status: 200 });
        }
        if (u.includes("/file/bot")) {
          return new Response(new Uint8Array([1, 2, 3, 4]), { status: 200 });
        }
        if (u.includes("api.telegram.org")) {
          tgCalls.push({ url: u, body: JSON.parse(String(init?.body || "{}")) as Record<string, unknown> });
          return new Response(JSON.stringify({ ok: true, result: { message_id: 80 } }), { status: 200 });
        }
        if (u.includes("/issues")) {
          return new Response(JSON.stringify({ id: "iss-1", identifier: "PAP-99" }), { status: 201 });
        }
        return new Response("not found", { status: 404 });
      };

      // 1. Clinical voice note -> blocked, zero KV draft, metadata-only audit without transcript text
      const clinicalResp = await handleTelegramWebhook(
        tgReq({ message: { message_id: 1, chat: { id: 7094862245 }, from: { id: 7094862245 }, voice: { file_id: "f1", file_size: 12 } } }),
        env,
      );
      assert.equal(clinicalResp.status, 200);
      assert.equal((await backupsKv.list({ prefix: "tg_voice_draft:" })).keys.length, 0);
      assert.doesNotMatch(JSON.stringify(webhooks), /99999/);

      // 2. Non-clinical voice note -> KV draft + Paperclip delivery (single-use deletes draft)
      transcriptToReturn = "Remind me to review edge worker logs tomorrow";
      const okVoice = await handleTelegramWebhook(
        tgReq({ message: { message_id: 2, chat: { id: 7094862245 }, from: { id: 7094862245 }, voice: { file_id: "f2", file_size: 12 } } }),
        env,
      );
      assert.equal(okVoice.status, 200);
      const { draftId } = (await okVoice.json()) as { draftId: string };
      assert.ok(await backupsKv.get(`tg_voice_draft:${draftId}`));

      const pcpTap = await handleTelegramWebhook(
        tgReq({
          callback_query: {
            id: "cb-v-pcp",
            from: { id: 7094862245 },
            message: { message_id: 80, chat: { id: 7094862245 } },
            data: `bot:voice:paperclip:${draftId}`,
          },
        }),
        env,
      );
      assert.equal(pcpTap.status, 200);
      assert.equal(await backupsKv.get(`tg_voice_draft:${draftId}`), null);
      assert.equal(items.get(`tgvoice_${draftId}`)?.status, "delivered");
      assert.equal(items.get(`tgvoice_${draftId}`)?.remote_id, "PAP-99");

      // 3. Second voice note -> Inbox, third -> Discard
      const vInbox = await handleTelegramWebhook(
        tgReq({ message: { message_id: 3, chat: { id: 7094862245 }, from: { id: 7094862245 }, voice: { file_id: "f3", file_size: 12 } } }),
        env,
      );
      const { draftId: inboxDraftId } = (await vInbox.json()) as { draftId: string };
      const inboxTap = await handleTelegramWebhook(
        tgReq({
          callback_query: {
            id: "cb-v-in",
            from: { id: 7094862245 },
            message: { message_id: 80, chat: { id: 7094862245 } },
            data: `bot:voice:inbox:${inboxDraftId}`,
          },
        }),
        env,
      );
      assert.equal(inboxTap.status, 200);
      assert.equal(items.get(`tgvoice_${inboxDraftId}`)?.target, "inbox");

      const vDiscard = await handleTelegramWebhook(
        tgReq({ message: { message_id: 4, chat: { id: 7094862245 }, from: { id: 7094862245 }, voice: { file_id: "f4", file_size: 12 } } }),
        env,
      );
      const { draftId: discardDraftId } = (await vDiscard.json()) as { draftId: string };
      const discardTap = await handleTelegramWebhook(
        tgReq({
          callback_query: {
            id: "cb-v-del",
            from: { id: 7094862245 },
            message: { message_id: 80, chat: { id: 7094862245 } },
            data: `bot:voice:discard:${discardDraftId}`,
          },
        }),
        env,
      );
      assert.equal(discardTap.status, 200);
      assert.equal(await backupsKv.get(`tg_voice_draft:${discardDraftId}`), null);
      assert.equal(items.has(`tgvoice_${discardDraftId}`), false);
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("includes 24/7 Cloud Dashboard fallback URL button in EdgeJobWorkflow approval cards", async () => {
    const { env } = createFakeEnv({
      TELEGRAM_APPROVAL_CHAT_ID: "7094862245",
      SS_TELEGRAM_APPROVAL_BOT_TOKEN: { async get() { return "222:APPROVAL_BOT"; } },
    });
    const sentPayloads: Array<Record<string, unknown>> = [];
    const origFetch = globalThis.fetch;
    try {
      globalThis.fetch = async (input, init) => {
        if (String(input).includes("api.telegram.org")) {
          sentPayloads.push(JSON.parse(String(init?.body || "{}")) as Record<string, unknown>);
          return new Response(JSON.stringify({ ok: true, result: { message_id: 99 } }), { status: 200 });
        }
        return new Response("not found", { status: 404 });
      };

      const wf = new (EdgeJobWorkflow as unknown as new (ctx: unknown, e: Env) => {
        run: (ev: unknown, step: unknown) => Promise<unknown>;
      })({}, env);

      const step = {
        async do(_name: string, ...args: unknown[]) {
          const fn = args[args.length - 1] as () => Promise<unknown>;
          return await fn();
        },
        async waitForEvent() {
          return { payload: { decision: "approve", by: "josh" } };
        },
        async sleep() {},
      };

      const res = (await wf.run(
        {
          instanceId: "wf-cloud-btn-123",
          payload: {
            kind: "approval-gated-job",
            title: "Test cloud fallback button",
            action: { kind: "noop", note: "ok" },
            notify: true,
          },
        },
        step,
      )) as { status: string };

      assert.equal(res.status, "approved");
      assert.ok(sentPayloads.length >= 1);
      const firstKeyboard = (
        sentPayloads[0].reply_markup as { inline_keyboard: Array<Array<{ text: string; callback_data?: string; url?: string }>> }
      ).inline_keyboard;
      assert.equal(firstKeyboard.length, 2);
      assert.equal(firstKeyboard[0][0].callback_data, "wf:approve:wf-cloud-btn-123");
      assert.equal(firstKeyboard[0][1].callback_data, "wf:reject:wf-cloud-btn-123");
      assert.equal(firstKeyboard[1][0].url, "https://edge.joshsimpson.me/dashboard?wf=wf-cloud-btn-123");
    } finally {
      globalThis.fetch = origFetch;
    }
  });

  it("handles dashboard HTML workflow buttons and POST /dashboard-api/workflow/<id>/decision", async () => {
    const opsDb = createMemoryD1();
    const { env, sentEvents, webhooks } = createFakeEnv({ OPS_DB: opsDb });

    // Unauthenticated decision -> 401
    const unauth = await worker.fetch(
      new Request("https://edge.joshsimpson.me/dashboard-api/workflow/wf-1234/decision", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ decision: "approve" }),
      }),
      env,
      {} as ExecutionContext,
    );
    assert.equal(unauth.status, 401);

    // Authenticated GET /dashboard contains approve/reject buttons + ?wf= auto-polling
    const dashResp = await worker.fetch(
      new Request("https://edge.joshsimpson.me/dashboard", {
        method: "GET",
        headers: { authorization: "Bearer test-edge-hub-token" },
      }),
      env,
      {} as ExecutionContext,
    );
    assert.equal(dashResp.status, 200);
    const dashHtml = await dashResp.text();
    assert.match(dashHtml, /id="btn-wf-approve"/);
    assert.match(dashHtml, /id="btn-wf-reject"/);
    assert.match(dashHtml, /URLSearchParams\(location\.search\)\.get\("wf"\)/);

    // Invalid decision -> 400
    const badDecision = await worker.fetch(
      new Request("https://edge.joshsimpson.me/dashboard-api/workflow/wf-1234/decision", {
        method: "POST",
        headers: {
          authorization: "Bearer test-edge-hub-token",
          "content-type": "application/json",
        },
        body: JSON.stringify({ decision: "maybe" }),
      }),
      env,
      {} as ExecutionContext,
    );
    assert.equal(badDecision.status, 400);

    // Missing workflow -> 404
    const missingWf = await worker.fetch(
      new Request("https://edge.joshsimpson.me/dashboard-api/workflow/missing-wf/decision", {
        method: "POST",
        headers: {
          authorization: "Bearer test-edge-hub-token",
          "content-type": "application/json",
        },
        body: JSON.stringify({ decision: "approve" }),
      }),
      env,
      {} as ExecutionContext,
    );
    assert.equal(missingWf.status, 404);

    // Valid approve & reject decisions -> 200 + sendEvent + audit
    for (const dec of ["approve", "reject"] as const) {
      const okResp = await worker.fetch(
        new Request("https://edge.joshsimpson.me/dashboard-api/workflow/wf-valid-99/decision", {
          method: "POST",
          headers: {
            authorization: "Bearer test-edge-hub-token",
            "content-type": "application/json",
          },
          body: JSON.stringify({ decision: dec }),
        }),
        env,
        {} as ExecutionContext,
      );
      assert.equal(okResp.status, 200);
      const okJson = (await okResp.json()) as { ok: boolean; decision: string; eventSent: boolean };
      assert.equal(okJson.ok, true);
      assert.equal(okJson.decision, dec);
      assert.equal(okJson.eventSent, true);
    }

    assert.equal(sentEvents.length, 2);
    assert.equal(sentEvents[0].type, "telegram-approval");
    assert.equal((sentEvents[0].payload as { decision: string }).decision, "approve");
    assert.equal((sentEvents[1].payload as { decision: string }).decision, "reject");
    assert.equal(webhooks.length, 2);
  });
});
