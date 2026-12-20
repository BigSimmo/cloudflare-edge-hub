import { it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { buildHubSummary, handleHubRoute } from "../src/hub.ts";
import { MONEY_REFRESH_MS, moneyForHub, refreshMoneyIfDue } from "../src/hubMoney.ts";
import { PAPERCLIP_AUTH_ERROR, PAPERCLIP_KEY_REJECTED } from "../src/paperclipAuth.ts";
import { PAPERCLIP_CACHE_REFRESH_MS, refreshPaperclipIssueCacheIfDue } from "../src/paperclipIssueCache.ts";
import { EdgeHubState } from "../src/state.ts";
import type { Env } from "../src/types.ts";

const start = Date.parse("2026-12-20T00:00:00Z");
const feedUrl = new URL("https://hub.example/hub-api/agent-talk");
type Result = "ok" | "timeout" | 401 | 403;

function fixture() {
  const db = new DatabaseSync(":memory:");
  const kv = new Map<string, string>();
  const responses: Record<string, Result> = { spend: "ok", costs: "ok", tasks: "ok", feed: "ok", comments: "ok" };
  const env = {
    PAPERCLIP_PUBLIC_URL: "https://paperclip.example",
    PAPERCLIP_COMPANY_ID: "synthetic-company",
    PAPERCLIP_SPEND_HUB_ISSUE_ID: "synthetic-spend",
    PAPERCLIP_API_KEY: "synthetic-board-key",
    PAPERCLIP_FEED_READ_KEY: "synthetic-feed-key",
    TELEGRAM_BOT_TOKEN: "synthetic-telegram",
    TELEGRAM_CHAT_ID: "synthetic-chat",
    OAUTH_KV: { get: async (key: string) => kv.get(key) ?? null, put: async (key: string, val: string) => { kv.set(key, val); } },
    HUB_STATE: { idFromName: () => "primary", get: () => state },
    PAPERCLIP_SERVICE: {
      async fetch(input: string, init: RequestInit) {
        const url = new URL(input);
        const feed = new Headers(init.headers).get("authorization") === "Bearer synthetic-feed-key";
        const source = url.pathname.includes("/documents/") ? "spend"
          : url.pathname.endsWith("/costs/by-agent") ? "costs"
          : url.pathname.endsWith("/comments") ? "comments" : feed ? "feed" : "tasks";
        const result = responses[source];
        if (result === "timeout") throw new DOMException("simulated timeout", "TimeoutError");
        if (result !== "ok") return new Response("private upstream error", { status: result });
        if (source === "spend") return Response.json({ key: url.pathname.split("/").at(-1), body: "# Meter\n\nSpent AUD 1 / AUD 60" });
        if (source === "costs" || source === "comments") return Response.json([]);
        if (feed && url.searchParams.has("q")) return Response.json([]);
        if (!feed && (!url.pathname.endsWith("/issues") || url.searchParams.get("offset") !== "0")) return Response.json([]);
        return Response.json([{ id: "54838172-6262-4ada-b684-bc0c0e589aec", identifier: "JOSA-1", title: "Synthetic", visibility: "open", status: "todo" }]);
      },
    },
  } as unknown as Env;
  const state = new EdgeHubState({
    blockConcurrencyWhile: (fn: () => unknown) => fn(),
    storage: {
      sql: {
        exec(query: string, ...args: (string | number)[]) {
          if (!args.length && query.includes("CREATE TABLE")) return db.exec(query);
          const rows = db.prepare(query).all(...args);
          return { toArray: () => rows, one: () => rows[0] };
        },
      },
      transactionSync(fn: () => unknown) {
        db.exec("BEGIN");
        try {
          const value = fn();
          db.exec("COMMIT");
          return value;
        } catch (error) {
          db.exec("ROLLBACK");
          throw error;
        }
      },
    },
  } as unknown as DurableObjectState, env);
  const feed = () => handleHubRoute(new Request(feedUrl), env, feedUrl, { ok: true } as never);
  return { env, responses, state, feed, close: () => db.close() };
}

for (const code of [401, 403] as const) {
  it(`shows HTTP ${code} on Money, counts and feed and alerts once across concurrent fetch paths`, async (t) => {
    const f = fixture();
    t.after(f.close);
    const telegram = t.mock.method(globalThis, "fetch", async (input: string, init: RequestInit) => {
      assert.equal(new URL(input).hostname, "api.telegram.org");
      assert.equal(JSON.parse(String(init.body)).text, PAPERCLIP_KEY_REJECTED);
      return Response.json({ ok: true, result: { message_id: 1 } });
    });
    await Promise.all([refreshMoneyIfDue(f.env, start), refreshPaperclipIssueCacheIfDue(f.env, start)]);
    assert.equal((await f.feed()).status, 200);
    Object.assign(f.responses, { spend: code, costs: code, tasks: code, comments: code });
    const later = start + MONEY_REFRESH_MS;
    const [, , feed] = await Promise.all([
      refreshMoneyIfDue(f.env, later),
      assert.rejects(refreshPaperclipIssueCacheIfDue(f.env, later), { message: PAPERCLIP_KEY_REJECTED }),
      f.feed(),
    ]);
    assert.equal(feed.status, 503);
    assert.deepEqual(await feed.json(), { error: PAPERCLIP_AUTH_ERROR });
    assert.equal(telegram.mock.callCount(), 1);
    const money = await moneyForHub(f.env, later);
    for (const tile of [money.spend, money.agents]) {
      assert.ok(tile.connected);
      assert.equal(tile.as_of, start);
      assert.equal(tile.last_error?.reason, PAPERCLIP_KEY_REJECTED);
    }
    const counts = (await buildHubSummary(f.env, later)).tiles.paperclip;
    assert.deepEqual([counts.ok, counts.total, counts.error, counts.error_code], [false, 1, PAPERCLIP_KEY_REJECTED, PAPERCLIP_AUTH_ERROR]);
    await assert.rejects(refreshPaperclipIssueCacheIfDue(f.env, later + PAPERCLIP_CACHE_REFRESH_MS), { message: PAPERCLIP_KEY_REJECTED });
    assert.equal(telegram.mock.callCount(), 1);
    Object.assign(f.responses, { spend: "ok", costs: "ok", tasks: "ok", comments: "ok" });
    const recovery = later + MONEY_REFRESH_MS;
    await Promise.all([refreshMoneyIfDue(f.env, recovery), refreshPaperclipIssueCacheIfDue(f.env, recovery)]);
    assert.equal((await f.feed()).status, 200);
    const recovered = await buildHubSummary(f.env, recovery);
    assert.equal(recovered.tiles.paperclip.error_code, undefined);
    assert.ok(recovered.money?.spend.connected);
    assert.equal(recovered.money.spend.last_error, undefined);
    f.responses.tasks = code;
    await assert.rejects(refreshPaperclipIssueCacheIfDue(f.env, recovery + PAPERCLIP_CACHE_REFRESH_MS));
    assert.equal(telegram.mock.callCount(), 2);
  });
}

it("keeps timeouts distinct from a rejected key and from a successful refresh", async (t) => {
  const f = fixture();
  t.after(f.close);
  const telegram = t.mock.method(globalThis, "fetch", async () => { throw new Error("unexpected network request"); });
  Object.assign(f.responses, { spend: "timeout", costs: "timeout", tasks: "timeout", feed: "timeout" });
  await refreshMoneyIfDue(f.env, start);
  await assert.rejects(refreshPaperclipIssueCacheIfDue(f.env, start), { name: "TimeoutError" });
  assert.deepEqual(await (await f.feed()).json(), { error: "agent_talk_unavailable" });
  const failed = await buildHubSummary(f.env, start);
  assert.equal(failed.tiles.paperclip.error, "cache_empty");
  assert.deepEqual(failed.money?.spend, { connected: false, reason: "spend meter read failed" });
  const later = start + MONEY_REFRESH_MS;
  Object.assign(f.responses, { spend: "ok", costs: "ok", tasks: "ok", feed: "ok" });
  await refreshMoneyIfDue(f.env, later);
  await refreshPaperclipIssueCacheIfDue(f.env, later);
  assert.equal((await f.feed()).status, 200);
  assert.equal((await buildHubSummary(f.env, later)).tiles.paperclip.ok, true);
  assert.equal(telegram.mock.callCount(), 0);
});

it("claims one alert in each two-way race and ignores older results", async (t) => {
  const f = fixture();
  t.after(f.close);
  for (let run = 1; run <= 20; run++) {
    const now = run * 10;
    const claims = await Promise.all([
      f.state.recordPaperclipAuth("spend", true, now),
      f.state.recordPaperclipAuth("tasks", true, now),
    ]);
    assert.equal(claims.filter(Boolean).length, 1);
    assert.equal(await f.state.recordPaperclipAuth("tasks", false, now - 1), false);
    assert.equal(await f.state.paperclipKeyRejected("tasks"), true);
    await f.state.recordPaperclipAuth("tasks", false, now + 1);
    await f.state.recordPaperclipAuth("spend", false, now + 1);
    assert.equal(await f.state.recordPaperclipAuth("spend", true, now), false);
  }
});
