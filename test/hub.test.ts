import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import {
  RULES_SOURCE_ID,
  compareRules,
  hubHostRouteAllowed,
  listCheckins,
  observeCheckin,
  recordCheckin,
  renderHubHtml,
  validateCheckin,
} from "../src/hub.ts";
import type { Env } from "../src/types.ts";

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


const env = () => ({ OPS_DB: createMemoryD1() }) as unknown as Env;

describe("hub check-ins", () => {
  it("validates and normalises a check-in", () => {
    const c = validateCheckin({ agent: "Hermes-Cloud", status: "ok", interval_min: 15, rules: { "b.md": "ABCDEF1", "a.md": "1234567" } });
    assert.equal(c.agent, "hermes-cloud");
    assert.equal(c.kind, "agent");
    assert.equal(c.lane, "system");
    assert.equal(c.rules_json, '{"a.md":"1234567","b.md":"abcdef1"}');
  });

  it("refuses bad fields", () => {
    for (const bad of [
      { agent: "" },
      { agent: "x y" },
      { agent: "a", status: "great" },
      { agent: "a", kind: "robot" },
      { agent: "a", lane: "secret" },
      { agent: "a", interval_min: 0 },
      { agent: "a", interval_min: 2.5 },
      { agent: "a", host: "<script>" },
      { agent: "a", rules: { "x.md": "not-a-hash" } },
      { agent: "a", rules: ["x"] },
      { agent: "a", note: 5 },
    ]) {
      assert.throws(() => validateCheckin(bad as Record<string, unknown>), /invalid_/);
    }
  });

  it("refuses a patient number next to a name in the note", () => {
    assert.throws(() => validateCheckin({ agent: "a", note: "Jane Citizen UMRN A1234567" }), /patient_data_refused/);
  });

  it("upserts one row per agent and keeps first_seen_at", async () => {
    const e = env();
    const t0 = Date.parse("2026-12-19T00:00:00Z");
    const first = await recordCheckin(e, validateCheckin({ agent: "codex" }), t0);
    const second = await recordCheckin(e, validateCheckin({ agent: "codex", status: "warn" }), t0 + 60000);
    assert.equal(second.first_seen_at, first.first_seen_at);
    const rows = await listCheckins(e, t0 + 60000);
    assert.equal(rows?.length, 1);
    assert.equal(rows?.[0].status, "warn");
  });

  it("marks a check-in stale after twice its interval", () => {
    const row = { ...validateCheckin({ agent: "a", interval_min: 10 }), first_seen_at: "2026-12-19T00:00:00Z", last_seen_at: "2026-12-19T00:00:00Z" };
    const t = Date.parse("2026-12-19T00:00:00Z");
    assert.equal(observeCheckin(row, t + 19 * 60000).observed, "ok");
    assert.equal(observeCheckin(row, t + 21 * 60000).observed, "stale");
  });
});

describe("rules alignment", () => {
  const now = Date.parse("2026-12-19T00:00:00Z");
  const view = (body: Record<string, unknown>) =>
    observeCheckin({ ...validateCheckin(body), first_seen_at: "2026-12-19T00:00:00Z", last_seen_at: "2026-12-19T00:00:00Z" }, now);

  it("reports aligned, drift, missing and unreported", () => {
    const rows = [
      view({ agent: RULES_SOURCE_ID, kind: "source", rules: { "global-rules.md": "aaaaaaa", "SOUL.md": "bbbbbbb" } }),
      view({ agent: "hermes-cloud", rules: { "global-rules.md": "aaaaaaa", "SOUL.md": "bbbbbbb" } }),
      view({ agent: "openclaw-cloud", rules: { "global-rules.md": "ccccccc" } }),
      view({ agent: "codex" }),
    ];
    const r = compareRules(rows, "x");
    const by = Object.fromEntries(r.items.map((i) => [i.agent, i]));
    assert.equal(by["hermes-cloud"].state, "aligned");
    assert.equal(by["openclaw-cloud"].state, "drift");
    assert.deepEqual(by["openclaw-cloud"].drift, ["global-rules.md"]);
    assert.deepEqual(by["openclaw-cloud"].missing, ["SOUL.md"]);
    assert.equal(by["codex"].state, "unreported");
    assert.equal(r.ok, false);
  });

  it("is not ok without a canonical source", () => {
    const r = compareRules([view({ agent: "a", rules: { "x.md": "aaaaaaa" } })], "x");
    assert.equal(r.ok, false);
    assert.equal(r.items[0].state, "no_source");
  });
});

describe("hub host", () => {
  it("serves only the hub routes", () => {
    assert.equal(hubHostRouteAllowed("GET", "/"), true);
    assert.equal(hubHostRouteAllowed("GET", "/hub-api/summary"), true);
    assert.equal(hubHostRouteAllowed("GET", "/mcp"), false);
    assert.equal(hubHostRouteAllowed("GET", "/dashboard"), false);
    assert.equal(hubHostRouteAllowed("POST", "/api/checkin"), false);
    assert.equal(hubHostRouteAllowed("POST", "/hub"), false);
  });

  it("renders with a strict CSP and escapes the user label", async () => {
    const res = renderHubHtml("n0nce", { ok: true, via: "access", user: "</script><b>x" });
    const csp = res.headers.get("content-security-policy") || "";
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /frame-ancestors 'none'/);
    const html = await res.text();
    assert.ok(!html.includes("</script><b>x"));
  });
});
