import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { agentWindow, buildMoney, parseAgentCosts, parseSpendDoc, parseWeeklyWarn, perthDate, refreshMoneyIfDue, readMoneyCache, moneyForHub, MONEY_MAX_BODY_BYTES, DEFAULT_WARN } from "../src/hubMoney.ts";
import type { Env } from "../src/types.ts";

const D = "2026-12-19";
const doc = (lines: string[], key = `spend-meter-${D}`) => ({ key, body: lines.join("\n") });
const SUMMARY = "Month to date AUD 24.10 / AUD 60.00 (40%)";
const head = ["# Spend meter", "", SUMMARY];

describe("spend meter parsing", () => {
  it("reads forecast and cap markers", () => {
    const t = parseSpendDoc(doc([...head, "<!-- spend-forecast-aud=30 -->", "<!-- spend-cap-aud=60 -->"]), D);
    assert.ok(t.connected);
    assert.equal(t.forecast_aud, 30); assert.equal(t.cap_aud, 60); assert.equal(t.pct, 50); assert.equal(t.level, "ok");
    assert.equal(t.summary, SUMMARY); assert.equal(t.date, D);
    assert.match(t.note, /Josh's typed OK/);
  });
  it("takes the cap from the summary when the marker is absent", () => {
    const t = parseSpendDoc(doc([...head, "<!-- spend-forecast-aud=45 -->"]), D);
    assert.ok(t.connected); assert.equal(t.cap_aud, 60); assert.equal(t.pct, 75);
  });
  it("cap unknown when neither source has it", () => {
    const t = parseSpendDoc(doc(["# x", "", "Month to date AUD 24.10", "<!-- spend-forecast-aud=45 -->"]), D);
    assert.ok(t.connected); assert.equal(t.cap_aud, null); assert.equal(t.pct, null); assert.equal(t.level, "unknown");
  });
  it("forecast unknown keeps the tile connected with unknown level", () => {
    const t = parseSpendDoc(doc([...head, "<!-- spend-forecast-aud=unknown -->", "<!-- spend-cap-aud=60 -->"]), D);
    assert.ok(t.connected); assert.equal(t.forecast_aud, null); assert.equal(t.level, "unknown");
  });
  it("amber at 80% and red at 100%", () => {
    const lvl = (f: number) => { const t = parseSpendDoc(doc([...head, `<!-- spend-forecast-aud=${f} -->`, "<!-- spend-cap-aud=60 -->"]), D); assert.ok(t.connected); return t.level; };
    assert.equal(lvl(47.9), "ok"); assert.equal(lvl(48), "warn"); assert.equal(lvl(59.99), "warn"); assert.equal(lvl(60), "bad"); assert.equal(lvl(90), "bad");
  });
  it("wrong key or garbled body is not connected", () => {
    assert.equal(parseSpendDoc(doc(head, "spend-meter-2026-12-18"), D).connected, false);
    assert.equal(parseSpendDoc({ key: `spend-meter-${D}`, body: "nonsense" }, D).connected, false);
    assert.equal(parseSpendDoc({ key: `spend-meter-${D}`, body: 5 }, D).connected, false);
    assert.equal(parseSpendDoc("x", D).connected, false);
    assert.equal(parseSpendDoc(null, D).connected, false);
  });
  it("strips markdown bold markers from the summary line", () => {
    const t = parseSpendDoc(doc(["# Spend meter", "", "**Month to date** AUD 24.10 / AUD 60.00 (**40%**)"]), D);
    assert.ok(t.connected);
    assert.equal(t.summary, "Month to date AUD 24.10 / AUD 60.00 (40%)");
    assert.equal(t.cap_aud, 60);
  });
  it("redacts secrets in the summary and truncates it", () => {
    const t = parseSpendDoc(doc(["#", "", "AUD 1 / AUD 60 " + "x".repeat(500) + " Bearer abcdefghijklmnopqrstuvwxyz012345"]), D);
    assert.ok(t.connected); assert.ok(t.summary.length <= 200);
  });
  it("uses the Perth date (UTC+8)", () => {
    assert.equal(perthDate(Date.parse("2026-12-19T17:00:00Z")), "2026-12-20");
    assert.equal(perthDate(Date.parse("2026-12-19T15:59:00Z")), "2026-12-19");
  });
});

const W = { from: "a", to: "b" };
describe("per-agent cost parsing", () => {
  it("parses string cents, tokens and the null-agent row", () => {
    const t = parseAgentCosts([
      { agentId: "abcdef123456", agentName: "codex", costCents: "250", inputTokens: 100, cachedInputTokens: 50, outputTokens: 25, eventCount: 3 },
      { agentId: null, spendCents: 40, inputTokens: 10, outputTokens: 5 },
    ], undefined, W);
    assert.ok(t.connected);
    const codex = t.rows.find((r) => r.agent === "codex")!;
    assert.equal(codex.tokens, 175); assert.equal(codex.cost_usd, 2.5); assert.equal(codex.events, 3); assert.equal(codex.over, false);
    const svc = t.rows.find((r) => r.agent === "Paperclip services")!;
    assert.equal(svc.tokens, 15); assert.equal(svc.cost_usd, 0.4);
  });
  it("accepts a wrapped array and an empty list", () => {
    assert.ok(parseAgentCosts({ rows: [{ agentName: "a", inputTokens: 1 }] }, undefined, W).connected);
    const e = parseAgentCosts([], undefined, W); assert.ok(e.connected); assert.equal(e.rows.length, 0);
  });
  it("note says Antigravity reports no tokens yet, so its zero is not read as idle (JOSA-1286)", () => {
    const t = parseAgentCosts([{ agentName: "antigravity", inputTokens: 0 }], undefined, { from: "a", to: "b" });
    assert.ok(t.connected);
    assert.match(t.note, /Antigravity has reported no tokens/);
    assert.match(t.note, /subscription runs show tokens with no dollar cost/);
  });
  it("note omits the Antigravity caveat once Antigravity reports usage, and keeps it when absent", () => {
    const used = parseAgentCosts([{ agentName: "antigravity", inputTokens: 500 }], undefined, W);
    assert.ok(used.connected);
    assert.doesNotMatch(used.note, /Antigravity/);
    const cost = parseAgentCosts([{ agentName: "Antigravity", costCents: 10 }], undefined, W);
    assert.ok(cost.connected);
    assert.doesNotMatch(cost.note, /Antigravity/);
    const absent = parseAgentCosts([{ agentName: "codex", inputTokens: 5 }], undefined, W);
    assert.ok(absent.connected);
    assert.match(absent.note, /Antigravity has reported no tokens/);
  });
  it("unknown shape is not connected", () => {
    for (const bad of [{}, "x", 5, null, { rows: "no" }, [1, 2], { totalCents: 5 }]) assert.equal(parseAgentCosts(bad, undefined, W).connected, false);
  });
  it("parses weekly warn config and goes amber over budget", () => {
    const warn = JSON.stringify({ default: { tokens: 1000, usd: 1 }, codex: { tokens: 50, usd: 100 } });
    const t = parseAgentCosts([
      { agentName: "codex", inputTokens: 60 }, { agentName: "other", inputTokens: 60 }, { agentName: "pricey", costCents: 150 }, { agentName: "big", inputTokens: 1001 },
    ], warn, W);
    assert.ok(t.connected);
    const over = Object.fromEntries(t.rows.map((r) => [r.agent, r.over]));
    assert.deepEqual(over, { codex: true, other: false, pricey: true, big: true });
  });
  it("invalid or missing warn config uses the default", () => {
    assert.deepEqual(parseWeeklyWarn(undefined).fallback, DEFAULT_WARN);
    assert.deepEqual(parseWeeklyWarn("{not json").fallback, DEFAULT_WARN);
    assert.deepEqual(parseWeeklyWarn('{"default":{"tokens":"x","usd":-1}}').fallback, DEFAULT_WARN);
    assert.deepEqual(parseWeeklyWarn('{"default":{"tokens":7}}').fallback, { tokens: 7, usd: 5 });
  });
  it("payload carries only counts, names and the allowed fields", () => {
    const t = parseAgentCosts([{ agentId: "x1", agentName: "codex", costCents: 1, inputTokens: 1, email: "a@b.c", prompt: "secret text", apiKey: "k" }], undefined, W);
    assert.ok(t.connected);
    assert.deepEqual(Object.keys(t.rows[0]).sort(), ["agent", "cost_usd", "events", "over", "tokens"]);
    assert.doesNotMatch(JSON.stringify(t), /secret text|a@b\.c|apiKey/);
  });
});

function env(extra: Partial<Env> = {}, store = new Map<string, string>()): Env {
  return {
    PAPERCLIP_PUBLIC_URL: "https://pc.example", PAPERCLIP_COMPANY_ID: "co", PAPERCLIP_API_KEY: "k", PAPERCLIP_SPEND_HUB_ISSUE_ID: "issue-1",
    OAUTH_KV: { get: async (k: string) => store.get(k) ?? null, put: async (k: string, v: string) => { store.set(k, v); } },
    ...extra,
  } as unknown as Env;
}

describe("money refresh", () => {
  it("makes no fetch when config is missing", async (t) => {
    const f = t.mock.method(globalThis, "fetch", async () => { throw new Error("no fetch expected"); });
    assert.equal(await refreshMoneyIfDue(env({ PAPERCLIP_PUBLIC_URL: "" })), "skipped");
    const m = await buildMoney(env({ PAPERCLIP_API_KEY: "" }));
    assert.equal(m.spend.connected, false); assert.equal(m.agents.connected, false);
    const noIssue = await buildMoney(env({ PAPERCLIP_SPEND_HUB_ISSUE_ID: "" }), Date.now());
    assert.equal(noIssue.spend.connected, false);
    assert.equal(f.mock.callCount() <= 1, true); // only the costs read in the no-issue case
  });
  it("tries today then yesterday, caches, and respects the 30 minute interval", async (t) => {
    const now = Date.parse("2026-12-19T01:00:00Z"); // Perth 09:00 on the 19th
    const urls: string[] = [];
    t.mock.method(globalThis, "fetch", async (input: unknown) => {
      const u = String(input); urls.push(u);
      if (u.includes("spend-meter-2026-12-19")) return new Response("{}", { status: 404 });
      if (u.includes("spend-meter-2026-12-18")) return Response.json(doc([...head, "<!-- spend-forecast-aud=50 -->"], "spend-meter-2026-12-18"));
      if (u.includes("by-agent")) return Response.json([{ agentName: "codex", inputTokens: 5 }]);
      return new Response("no", { status: 500 });
    });
    const store = new Map<string, string>();
    const e = env({}, store);
    assert.equal(await refreshMoneyIfDue(e, now), "refreshed");
    const cached = await readMoneyCache(e);
    assert.ok(cached && cached.spend.connected && cached.spend.date === "2026-12-18" && cached.spend.level === "warn");
    assert.ok(cached.agents.connected);
    assert.ok(urls.some((u) => u.includes("/api/issues/issue-1/documents/spend-meter-2026-12-19")));
    assert.ok(urls.some((u) => u.includes("/api/companies/co/costs/by-agent?from=")));
    const calls = urls.length;
    assert.equal(await refreshMoneyIfDue(e, now + 29 * 60_000), "fresh");
    assert.equal(urls.length, calls);
    assert.equal(await refreshMoneyIfDue(e, now + 31 * 60_000), "refreshed");
  });
  it("keeps the HTTP reason for ordinary upstream failures", async (t) => {
    t.mock.method(globalThis, "fetch", async () => new Response("no", { status: 500 }));
    const m = await buildMoney(env());
    assert.ok(!m.spend.connected && /HTTP 500/.test(m.spend.reason));
    assert.ok(!m.agents.connected && /HTTP 500/.test(m.agents.reason));
  });
});

describe("money refresh keeps good data (review fixes)", () => {
  const T0 = Date.parse("2026-12-19T01:00:00Z");
  const good = (u: string) => {
    if (u.includes("spend-meter-2026-12-19")) return Response.json(doc([...head, "<!-- spend-forecast-aud=30 -->"]));
    if (u.includes("by-agent")) return Response.json([{ agentName: "codex", inputTokens: 5 }]);
    return new Response("no", { status: 404 });
  };
  it("a failing refresh keeps the cached tiles, records the reason and keeps each tile's own as_of", async (t) => {
    const store = new Map<string, string>(); const e = env({}, store);
    const m = t.mock.method(globalThis, "fetch", async (i: unknown) => good(String(i)));
    assert.equal(await refreshMoneyIfDue(e, T0), "refreshed");
    m.mock.restore();
    t.mock.method(globalThis, "fetch", async () => new Response("no", { status: 503 }));
    assert.equal(await refreshMoneyIfDue(e, T0 + 31 * 60_000), "refreshed");
    const c = await readMoneyCache(e);
    assert.ok(c && c.spend.connected && c.agents.connected);
    assert.equal(c.spend.as_of, T0); assert.equal(c.agents.as_of, T0);
    assert.match(c.spend.last_error!.reason, /HTTP 503|not found/); assert.equal(c.spend.last_error!.at, T0 + 31 * 60_000);
    assert.match(c.agents.last_error!.reason, /HTTP 503/);
    assert.equal(c.built_at, T0 + 31 * 60_000);
  });
  it("a later good read clears the error and renews as_of", async (t) => {
    const store = new Map<string, string>(); const e = env({}, store);
    let ok = true;
    t.mock.method(globalThis, "fetch", async (i: unknown) => (ok ? good(String(i)) : new Response("no", { status: 503 })));
    await refreshMoneyIfDue(e, T0); ok = false; await refreshMoneyIfDue(e, T0 + 31 * 60_000); ok = true;
    await refreshMoneyIfDue(e, T0 + 62 * 60_000);
    const c = await readMoneyCache(e);
    assert.ok(c && c.spend.connected && c.spend.last_error === undefined && c.spend.as_of === T0 + 62 * 60_000);
  });
  it("a tile is marked stale once its own as_of is older than the max age", async (t) => {
    const store = new Map<string, string>(); const e = env({}, store);
    const m = t.mock.method(globalThis, "fetch", async (i: unknown) => good(String(i)));
    await refreshMoneyIfDue(e, T0); m.mock.restore();
    t.mock.method(globalThis, "fetch", async () => new Response("no", { status: 503 }));
    for (let k = 1; k <= 13; k++) await refreshMoneyIfDue(e, T0 + k * 31 * 60_000); // built_at keeps renewing
    const late = T0 + 13 * 31 * 60_000;
    const v = await moneyForHub(e, late);
    assert.ok(v.spend.connected && v.spend.stale === true && v.agents.connected && v.agents.stale === true && v.stale === true);
    const early = await moneyForHub(e, T0 + 60_000);
    assert.ok(early.spend.connected && early.spend.stale === false && early.stale === undefined);
  });
  it("an oversize response is treated as not connected", async (t) => {
    t.mock.method(globalThis, "fetch", async () => new Response("x".repeat(MONEY_MAX_BODY_BYTES + 10), { status: 200 }));
    const m = await buildMoney(env(), T0);
    assert.ok(!m.spend.connected && /too large/.test(m.spend.reason));
    assert.ok(!m.agents.connected && /too large/.test(m.agents.reason));
  });
});

describe("per-agent window floor (AGENT_USAGE_SINCE, JOSA-1286)", () => {
  const NOW = Date.parse("2026-12-21T00:00:00Z");
  const WEEK_AGO = "2026-12-14T00:00:00.000Z";
  it("no floor, a bad value, a future time or one older than 7 days keeps the plain 7-day window", () => {
    for (const v of [undefined, "", "  ", "not a date", "2026-12-22T00:00:00Z", "2026-12-01T00:00:00Z"]) {
      const w = agentWindow(NOW, v);
      assert.equal(w.from, WEEK_AGO, String(v)); assert.equal(w.to, "2026-12-21T00:00:00.000Z"); assert.equal(w.floored, false);
    }
  });
  it("a floor inside the window moves its start", () => {
    const w = agentWindow(NOW, " 2026-12-20T01:44:00Z ");
    assert.deepEqual(w, { from: "2026-12-20T01:44:00.000Z", to: "2026-12-21T00:00:00.000Z", floored: true });
  });
  it("buildMoney asks Paperclip for costs from the floor and says so in the tile note", async (t) => {
    const urls: string[] = [];
    t.mock.method(globalThis, "fetch", async (input: unknown) => {
      const u = String(input); urls.push(u);
      if (u.includes("by-agent")) return Response.json([{ agentName: "codex", inputTokens: 5 }]);
      return new Response("{}", { status: 404 });
    });
    const m = await buildMoney(env({ AGENT_USAGE_SINCE: "2026-12-20T01:44:00Z" }), NOW);
    const costs = urls.find((u) => u.includes("by-agent"))!;
    assert.equal(new URL(costs).searchParams.get("from"), "2026-12-20T01:44:00.000Z");
    assert.ok(m.agents.connected);
    assert.equal(m.agents.from, "2026-12-20T01:44:00.000Z");
    assert.match(m.agents.note, /Reports before 2026-12-20 01:44 UTC are left out\.$/);
    const plain = await buildMoney(env(), NOW);
    assert.ok(plain.agents.connected);
    assert.equal(plain.agents.from, WEEK_AGO);
    assert.doesNotMatch(plain.agents.note, /left out/);
  });
});
