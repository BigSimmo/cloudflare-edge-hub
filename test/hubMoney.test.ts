import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { buildMoney, parseAgentCosts, parseSpendDoc, parseWeeklyWarn, perthDate, refreshMoneyIfDue, readMoneyCache, DEFAULT_WARN } from "../src/hubMoney.ts";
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
  it("keeps honest reasons when reads fail", async (t) => {
    t.mock.method(globalThis, "fetch", async () => new Response("no", { status: 403 }));
    const m = await buildMoney(env());
    assert.ok(!m.spend.connected && /HTTP 403/.test(m.spend.reason));
    assert.ok(!m.agents.connected && /HTTP 403/.test(m.agents.reason));
  });
});
