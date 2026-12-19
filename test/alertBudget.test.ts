import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { describe, it, afterEach } from "node:test";
import worker from "../src/index.ts";
import {
  ALERT_DIGEST_KV_KEY,
  classifyAlert,
  dispatchTelegramAlert,
  flushAlertDigest,
  readAlertDigestState,
  type InstantAlertType,
} from "../src/alertBudget.ts";
import { DEADMAN_KV_KEY, sendTelegramAlert, evaluateCloudDeadManAlarm } from "../src/monitor.ts";
import { createDefaultDeps, runIncidentCycle } from "../src/incidents.ts";
import { bridgeInboxAlerts } from "../src/alertBridge.ts";
import { setGlobalEstop, ESTOP_KV_KEY } from "../src/estop.ts";
import { EdgeHubState } from "../src/state.ts";
import { ingestStructuredEmail } from "../src/email.ts";
import { checkPaperclipBackupFreshness } from "../src/paperclipBackups.ts";
import type { Env } from "../src/types.ts";

function createMemoryKV() {
  const store = new Map<string, string>();
  let writes = 0;
  const kv = {
    async get(key: string) {
      return store.get(key) ?? null;
    },
    async put(key: string, value: string) {
      writes++;
      store.set(key, String(value));
    },
    async delete(key: string) {
      writes++;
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
  return {
    kv,
    store,
    getWrites: () => writes,
    resetWrites: () => {
      writes = 0;
    },
  };
}

function createFixture(overrides: Partial<Env> = {}) {
  const db = new DatabaseSync(":memory:");
  const kvBox = createMemoryKV();
  const paperclipCreates: Array<{ title: string; description: string; priority: string }> = [];
  const telegramPings: string[] = [];
  let telegramOk = true;
  let state!: EdgeHubState;

  const paperclipBinding = {
    async fetch(url: string, init: RequestInit = {}) {
      const path = new URL(url).pathname;
      const method = init.method || "GET";
      if (path === "/api/health") return Response.json({ status: "ok" });
      if (method === "GET" && path.endsWith("/agents")) return Response.json([]);
      if (method === "POST" && path.endsWith("/issues")) {
        const body = JSON.parse(String(init.body || "{}")) as {
          title: string;
          description: string;
          priority: string;
        };
        paperclipCreates.push(body);
        return Response.json(
          { id: `iss-${paperclipCreates.length}`, identifier: `JOSA-D${paperclipCreates.length}` },
          { status: 201 },
        );
      }
      if (method === "GET" && path.endsWith("/issues")) return Response.json([]);
      return Response.json({ ok: true });
    },
  } as unknown as Fetcher;

  const env = {
    HUB_STATE: {
      idFromName: () => "primary" as unknown as DurableObjectId,
      get: () => state as unknown as DurableObjectStub,
    },
    OAUTH_KV: kvBox.kv,
    INTAKE_QUEUE: { async send() {} },
    PAPERCLIP_SERVICE: paperclipBinding,
    ALERTS_TO_PAPERCLIP: "true",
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
    ACCESS_TEAM_DOMAIN: "young-star-3948.cloudflareaccess.com",
    AI_GATEWAY_ID: "josh-ai-gateway",
    CF_ACCOUNT_ID: "3595a7fd319d3f70688957006273406a",
    ...overrides,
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

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url.includes("api.telegram.org")) {
      const body = JSON.parse(String(init?.body || "{}")) as { text?: string };
      if (!telegramOk) {
        return new Response("telegram error", { status: 500 });
      }
      telegramPings.push(String(body.text ?? ""));
      return Response.json({ ok: true, result: { message_id: telegramPings.length } });
    }
    return Response.json({ ok: true, status: "ok", com_ok: true, name: "OpenClaw" }, { status: 200 });
  }) as typeof fetch;

  return {
    env,
    db,
    state,
    kvBox,
    telegramPings,
    paperclipCreates,
    setTelegramOk(ok: boolean) {
      telegramOk = ok;
    },
  };
}

const origFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = origFetch;
});

describe("alert budget classification", () => {
  it("classifies outages, every safety type, and unclear types as INSTANT", () => {
    const instantTypes: Array<InstantAlertType | string | undefined> = [
      "outage",
      "estop",
      "guard_trip",
      "phi_stop",
      "secret_leak",
      "failed_backup",
      "failed_restore",
      "unknown",
      "",
      undefined,
      "some_new_unclear_type",
    ];
    for (const t of instantTypes) {
      assert.equal(classifyAlert(t), "INSTANT", `expected ${String(t)} to be INSTANT`);
    }
  });

  it("classifies routine types as ROUTINE", () => {
    for (const t of ["guideline_update", "health_audit", "url_research", "email_notice", "routine_notice"]) {
      assert.equal(classifyAlert(t), "ROUTINE", `expected ${t} to be ROUTINE`);
    }
  });
});

describe("alert budget delivery rules", () => {
  it("an outage still sends immediately (incident engine down/flapping and dead-man)", async () => {
    const f = createFixture();
    const deps = createDefaultDeps(f.env, []);
    let t = Date.parse("2026-12-19T10:00:00Z");

    // First failure repairs, second failure raises instant outage alert.
    await runIncidentCycle(f.env, [{ key: "checkin:hermes-cloud", ok: false }], deps, { nowMs: (t += 1000) });
    await runIncidentCycle(f.env, [{ key: "checkin:hermes-cloud", ok: false }], deps, { nowMs: (t += 1000) });

    assert.equal(f.telegramPings.length, 1);
    assert.match(f.telegramPings[0], /^RED: Connection down after one repair attempt: checkin:hermes-cloud/);
    assert.equal(await f.kvBox.kv.get(ALERT_DIGEST_KV_KEY), null);

    // Dead-man alarm also sends immediately.
    await f.kvBox.kv.put(
      DEADMAN_KV_KEY,
      JSON.stringify({
        last_seen_ms: t - 3600 * 1000,
        last_seen_at: new Date(t - 3600 * 1000).toISOString(),
        source: "monitor-cycle",
        alerted: false,
      }),
    );
    const dm = await evaluateCloudDeadManAlarm(f.env, { nowMs: t, notify: true });
    assert.equal(dm.alerted, true);
    assert.equal(f.telegramPings.length, 2);
    assert.match(f.telegramPings[1], /^RED: Cloud dead-man alarm triggered/);

    // Flapping outage (4th incident within 24h) also sends immediately.
    await runIncidentCycle(f.env, [{ key: "checkin:hermes-cloud", ok: true }], deps, { nowMs: (t += 1000) });
    for (let i = 0; i < 2; i++) {
      await runIncidentCycle(f.env, [{ key: "checkin:hermes-cloud", ok: false }], deps, { nowMs: (t += 1000) });
      await runIncidentCycle(f.env, [{ key: "checkin:hermes-cloud", ok: false }], deps, { nowMs: (t += 1000) });
      await runIncidentCycle(f.env, [{ key: "checkin:hermes-cloud", ok: true }], deps, { nowMs: (t += 1000) });
    }
    await runIncidentCycle(f.env, [{ key: "checkin:hermes-cloud", ok: false }], deps, { nowMs: (t += 1000) });
    await runIncidentCycle(f.env, [{ key: "checkin:hermes-cloud", ok: false }], deps, { nowMs: (t += 1000) });
    assert.ok(f.telegramPings.some((p) => p.startsWith("RED: Connection flapping: checkin:hermes-cloud")));
    assert.equal(await f.kvBox.kv.get(ALERT_DIGEST_KV_KEY), null);
  });

  it("each safety type and any unclear type still sends immediately", async () => {
    const f = createFixture();
    const cases: Array<{ category?: string; text: string }> = [
      { category: "estop", text: "ESTOP engaged by josh" },
      { category: "guard_trip", text: "Guard tripped on protected path" },
      { category: "phi_stop", text: "PHI stop: clinical details blocked" },
      { category: "secret_leak", text: "Secret scanning alert on repo" },
      { category: "failed_backup", text: "RED: Backup upload missed" },
      { category: "failed_restore", text: "RED: Backup restore verification failed" },
      { category: undefined, text: "Unclear alert defaults to instant" },
      { category: "unclassified_custom", text: "Unknown alert type defaults to instant" },
    ];

    for (const c of cases) {
      const res = await dispatchTelegramAlert(f.env, c.text, { category: c.category });
      assert.equal(res.urgency, "INSTANT");
      assert.equal(res.sent, true);
      assert.equal(res.queued, false);
      assert.equal(res.action, "sent_instant");
    }

    assert.equal(f.telegramPings.length, cases.length);
    assert.equal(await f.kvBox.kv.get(ALERT_DIGEST_KV_KEY), null);

    // Real failed-backup check path sends immediately too.
    const backupRes = await checkPaperclipBackupFreshness(f.env, { nowMs: Date.parse("2026-12-19T12:00:00Z") });
    assert.equal(backupRes.problem, "binding_missing");
    assert.equal(backupRes.alertSent, true);
    assert.equal(f.telegramPings.length, cases.length + 1);
  });

  it("a routine item sends nothing immediately and appears in the 07:30 AWST digest exactly once", async () => {
    const f = createFixture();
    // 2026-12-19 22:00 AWST = 2026-12-19T14:00:00Z (before 2026-12-20 07:30 AWST)
    const queuedAt = Date.parse("2026-12-19T14:00:00Z");

    const r1 = await dispatchTelegramAlert(
      f.env,
      "Guideline update detected: TGA Safety Alerts\nURL: https://www.tga.gov.au/safety\nPayload: full text",
      {
        category: "guideline_update",
        digestText: "Guideline update: TGA Safety Alerts",
        nowMs: queuedAt,
      },
    );
    assert.equal(r1.urgency, "ROUTINE");
    assert.equal(r1.sent, false);
    assert.equal(r1.queued, true);
    assert.equal(r1.action, "queued_digest");
    assert.equal(f.telegramPings.length, 0);

    // Inbound high-priority email also queues short fixed text with NO subject/body payload.
    const emailRes = await ingestStructuredEmail(f.env, {
      from: "sender@example.com",
      to: "hub@joshsimpson.me",
      subject: "Urgent invoice notice",
      text: "Sensitive email payload that must never reach the digest KV store",
    });
    assert.equal(emailRes.ok, true);
    assert.equal(emailRes.alertSent, false);
    assert.equal(f.telegramPings.length, 0);

    // Stored KV text contains only short fixed lines and zero raw payloads.
    const stored = await readAlertDigestState(f.env);
    assert.ok(stored);
    assert.equal(stored.items.length, 2);
    const rawKv = (await f.kvBox.kv.get(ALERT_DIGEST_KV_KEY)) || "";
    assert.doesNotMatch(rawKv, /Sensitive email payload/);
    assert.doesNotMatch(rawKv, /Urgent invoice notice/);
    assert.doesNotMatch(rawKv, /https:\/\/www\.tga\.gov\.au/);

    // Before 07:30 AWST (07:25 AWST = 2026-12-19T23:25:00Z): nothing sent.
    const beforeDigest = await flushAlertDigest(f.env, Date.parse("2026-12-19T23:25:00Z"));
    assert.equal(beforeDigest.sent, false);
    assert.equal(f.telegramPings.length, 0);
    assert.equal(f.paperclipCreates.length, 0);

    // At 07:30 AWST (2026-12-19T23:30:00Z): one Telegram digest + one Paperclip task through alert bridge, then cleared.
    const atDigest = await flushAlertDigest(f.env, Date.parse("2026-12-19T23:30:00Z"));
    assert.equal(atDigest.sent, true);
    assert.equal(atDigest.telegramSent, true);
    assert.equal(atDigest.paperclipRecorded, true);
    assert.equal(atDigest.awstDate, "2026-12-20");
    assert.equal(f.telegramPings.length, 1);
    assert.match(f.telegramPings[0], /Daily Edge Hub digest \(2026-12-20 07:30 AWST/);
    assert.match(f.telegramPings[0], /Guideline update: TGA Safety Alerts/);

    // Drain alert bridge -> exactly one Paperclip task created.
    const bridged = await bridgeInboxAlerts(f.env);
    assert.equal(bridged.created, 1);
    assert.equal(f.paperclipCreates.length, 1);
    assert.match(f.paperclipCreates[0].title, /Daily Edge Hub alert digest \(2026-12-20\)/);
    assert.match(f.paperclipCreates[0].description, /Guideline update: TGA Safety Alerts/);

    // Stored items from before the 07:30 cutoff are cleared after digest.
    const afterState = await readAlertDigestState(f.env);
    assert.equal(afterState?.items.some((i) => i.text.includes("TGA Safety Alerts")), false);
    assert.equal(afterState?.last_sent_date, "2026-12-20");

    // Re-running flush at 07:35 AWST sends nothing again.
    const repeat = await flushAlertDigest(f.env, Date.parse("2026-12-19T23:35:00Z"));
    assert.equal(repeat.sent, false);
    assert.equal(f.telegramPings.length, 1);
    assert.equal(f.paperclipCreates.length, 1);
  });

  it("an empty day sends no digest and costs zero KV writes", async () => {
    const f = createFixture();
    f.kvBox.resetWrites();

    const res = await flushAlertDigest(f.env, Date.parse("2026-12-19T23:30:00Z"));
    assert.equal(res.sent, false);
    assert.equal(res.itemCount, 0);
    assert.equal(f.telegramPings.length, 0);
    assert.equal(f.paperclipCreates.length, 0);
    assert.equal(f.kvBox.getWrites(), 0);
  });

  it("routine items queued after 07:30 AWST wait until the next day's 07:30 AWST digest", async () => {
    const f = createFixture();
    // 2026-12-20 10:00 AWST = 2026-12-20T02:00:00Z
    const midMorning = Date.parse("2026-12-20T02:00:00Z");
    await sendTelegramAlert(f.env, "Health audit: 4/4 healthy", {
      category: "health_audit",
      digestText: "Health audit: 4/4 healthy",
      nowMs: midMorning,
    });
    assert.equal(f.telegramPings.length, 0);

    // 5 minutes later (10:05 AWST): must NOT flush today.
    const sameDay = await flushAlertDigest(f.env, midMorning + 5 * 60_000);
    assert.equal(sameDay.sent, false);
    assert.equal(f.telegramPings.length, 0);

    // Next morning at 07:30 AWST (2026-12-20T23:30:00Z -> 2026-12-21 AWST): flushes once.
    const nextMorning = await flushAlertDigest(f.env, Date.parse("2026-12-20T23:30:00Z"));
    assert.equal(nextMorning.sent, true);
    assert.equal(nextMorning.awstDate, "2026-12-21");
    assert.equal(f.telegramPings.length, 1);
    assert.match(f.telegramPings[0], /Health audit: 4\/4 healthy/);
  });

  it("ESTOP active (or corrupt ESTOP state) keeps today's behaviour and sends routine alerts immediately", async () => {
    const f = createFixture();
    const now = Date.parse("2026-12-19T14:00:00Z");
    await setGlobalEstop(f.env, { reason: "owner freeze", setBy: "josh:cli", source: "cli", nowMs: now });

    const res = await dispatchTelegramAlert(f.env, "Guideline update detected: RANZCP", {
      category: "guideline_update",
      digestText: "Guideline update: RANZCP",
      nowMs: now,
    });
    assert.equal(res.urgency, "ROUTINE");
    assert.equal(res.action, "sent_estop");
    assert.equal(res.sent, true);
    assert.equal(res.queued, false);
    assert.equal(f.telegramPings.length, 1);
    assert.equal(await f.kvBox.kv.get(ALERT_DIGEST_KV_KEY), null);

    // Corrupt ESTOP state (fail-closed) also sends immediately.
    await f.kvBox.kv.put(ESTOP_KV_KEY, "{corrupt json");
    const corruptRes = await dispatchTelegramAlert(f.env, "URL research ready", {
      category: "url_research",
      digestText: "URL research ready (1 page)",
      nowMs: now,
    });
    assert.equal(corruptRes.action, "sent_estop");
    assert.equal(corruptRes.sent, true);
    assert.equal(f.telegramPings.length, 2);
  });

  it("retries cleanly if Telegram fails at 07:30 AWST without duplicating the Paperclip task", async () => {
    const f = createFixture();
    await dispatchTelegramAlert(f.env, "URL research ready", {
      category: "url_research",
      digestText: "URL research ready (2 pages)",
      nowMs: Date.parse("2026-12-19T15:00:00Z"),
    });

    // First attempt fails on Telegram -> items remain stored for retry.
    f.setTelegramOk(false);
    const failed = await flushAlertDigest(f.env, Date.parse("2026-12-19T23:30:00Z"));
    assert.equal(failed.sent, false);
    assert.equal(failed.telegramSent, false);
    assert.equal((await readAlertDigestState(f.env))?.items.length, 1);

    // Next 5-minute tick succeeds -> one Telegram message, still one Paperclip task, items cleared.
    f.setTelegramOk(true);
    const retry = await flushAlertDigest(f.env, Date.parse("2026-12-19T23:35:00Z"));
    assert.equal(retry.sent, true);
    assert.equal(f.telegramPings.length, 1);
    assert.equal((await readAlertDigestState(f.env))?.items.length, 0);

    const bridged = await bridgeInboxAlerts(f.env);
    assert.equal(bridged.created, 1);
    assert.equal(f.paperclipCreates.length, 1);
  });

  it("redacts secrets and withholds patient-like text if passed into a routine digest item", async () => {
    const f = createFixture();
    await dispatchTelegramAlert(f.env, "Routine note", {
      category: "routine_notice",
      digestText: "Patient John Citizen UMRN A1234567 sk-1234567890abcdefghijklmnop",
      nowMs: Date.parse("2026-12-19T15:00:00Z"),
    });
    const rawKv = (await f.kvBox.kv.get(ALERT_DIGEST_KV_KEY)) || "";
    assert.doesNotMatch(rawKv, /Citizen|A1234567|sk-1234567890/);
    assert.match(rawKv, /details withheld/i);
  });

  it("existing 5-minute scheduled cron flushes the 07:30 AWST digest and bridges to Paperclip", async () => {
    const f = createFixture();
    await dispatchTelegramAlert(f.env, "Guideline update detected: NMBA", {
      category: "guideline_update",
      digestText: "Guideline update: NMBA",
      nowMs: Date.parse("2026-12-19T16:00:00Z"),
    });
    assert.equal(f.telegramPings.length, 0);

    const promises: Promise<unknown>[] = [];
    const ctx = {
      waitUntil(p: Promise<unknown>) {
        promises.push(p);
      },
    } as unknown as ExecutionContext;

    await worker.scheduled(
      { cron: "*/5 * * * *", scheduledTime: Date.parse("2026-12-19T23:30:00Z") } as ScheduledController,
      f.env,
      ctx,
    );
    await Promise.all(promises);

    assert.equal(f.telegramPings.length, 1);
    assert.match(f.telegramPings[0], /Guideline update: NMBA/);
    assert.equal(f.paperclipCreates.length, 1);
    assert.match(f.paperclipCreates[0].title, /Daily Edge Hub alert digest \(2026-12-20\)/);
  });
});
