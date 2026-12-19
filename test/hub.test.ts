import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import {
  RULES_SOURCE_ID,
  buildHubSummary,
  compareRules,
  hubHostRouteAllowed,
  listCheckins,
  observeCheckin,
  recordCheckin,
  renderHubHtml,
  validateCheckin,
} from "../src/hub.ts";
import { HUB_PUBLIC_ASSET_PATHS, HUB_SW_JS, hubManifest, servePwaAsset } from "../src/hubPwa.ts";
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

describe("hub summary heartbeat windows", () => {
  it("lists parked workers in the registry without counting old check-ins as faults", async () => {
    const e = env();
    const now = Date.parse("2026-12-19T10:00:00Z");
    await recordCheckin(e, validateCheckin({ agent: "grokbot", status: "fail", interval_min: 5 }), now - 3_600_000);
    await recordCheckin(e, validateCheckin({
      agent: RULES_SOURCE_ID, kind: "source", rules: { "core.md": "abcdef1" },
    }), now);
    await recordCheckin(e, validateCheckin({ agent: "codex", rules: { "core.md": "abcdef1" } }), now);
    const summary = await buildHubSummary(e, now);
    assert.deepEqual(summary.registry.agents.filter((agent) => agent.status === "parked").map(({ id }) => id),
      ["antigravity", "grokbot"]);
    assert.deepEqual(summary.tiles.agents.items.map(({ agent }) => agent), [RULES_SOURCE_ID, "codex"]);
    assert.equal(summary.tiles.agents.stale, 0);
    assert.equal(summary.tiles.agents.failing, 0);
    assert.deepEqual(summary.tiles.rules.items.map(({ agent }) => agent), ["codex"]);
    assert.ok(!summary.problems.includes("agents") && !summary.problems.includes("rules"));
  });
  it("includes never-seen configured monitors and preserves the status of fresh and stale heartbeats", async () => {
    const now = Date.parse("2026-12-19T20:30:00Z");
    const e = Object.assign(env(), {
      PAPERCLIP_PUBLIC_URL: "https://paperclip.example",
      OPENCLAW_PUBLIC_URL: "https://openclaw.example",
      HUB_STATE: {
        idFromName: () => "primary",
        get: () => ({
          getSummary: async () => ({
            monitors: [
              { target: "paperclip-hub", last_ok: 1, last_checked_at: new Date(now - 900_001).toISOString() },
              { target: "openclaw-cloud", last_ok: 1, last_checked_at: new Date(now - 900_000).toISOString() },
            ],
          }),
        }),
      },
    }) as Env;
    await recordCheckin(e, validateCheckin({ agent: "codex", interval_min: 30 }), now - 3_600_001);
    const summary = await buildHubSummary(e, now);
    assert.equal(summary.tiles.agents.items[0].observed, "stale");
    assert.equal(summary.tiles.agents.items[0].heartbeat_expires_at, now - 1);
    const publisher = summary.tiles.agents.items.find(item => item.agent === RULES_SOURCE_ID);
    assert.equal(publisher?.observed, "stale");
    assert.equal(publisher?.heartbeat_expires_at, null);
    const connections = new Map(summary.tiles.connections.items.map(item => [item.name, item]));
    assert.equal(connections.get("paperclip-hub")?.status, "stale");
    assert.equal(connections.get("openclaw-cloud")?.heartbeat_expires_at, now);
    assert.equal(connections.get("openclaw-cloud")?.status, "ok");
    assert.equal(connections.get("bedchart")?.status, "stale");
    assert.equal(connections.get("bedchart")?.as_of, null);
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
  it("includes the generated registry in the summary without the work mailbox", async () => {
    const summary = await buildHubSummary({} as Env);
    assert.ok(summary.registry.agents.some((agent) => agent.id === "codex"));
    assert.ok(!summary.registry.mailboxes.some((mailbox) => mailbox.id === "wa-health"));
    assert.equal(summary.tiles.agents.ok, false);
  });

  it("serves only the hub routes", () => {
    assert.equal(hubHostRouteAllowed("GET", "/"), true);
    assert.equal(hubHostRouteAllowed("GET", "/hub-api/summary"), true);
    assert.equal(hubHostRouteAllowed("GET", "/mcp"), false);
    assert.equal(hubHostRouteAllowed("GET", "/dashboard"), false);
    assert.equal(hubHostRouteAllowed("POST", "/api/checkin"), false);
    assert.equal(hubHostRouteAllowed("POST", "/hub"), false);
    for (const p of ["/manifest.webmanifest", "/sw.js", "/icon.svg", "/apple-touch-icon.png"]) {
      assert.equal(hubHostRouteAllowed("GET", p), true, p);
      assert.equal(hubHostRouteAllowed("POST", p), false, p);
    }
    assert.equal(hubHostRouteAllowed("GET", "/sw.js.map"), false);
  });

  it("renders with a strict CSP and escapes the user label", async () => {
    const res = renderHubHtml("n0nce", { ok: true, via: "access", user: "</script><b>x" });
    const csp = res.headers.get("content-security-policy") || "";
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /frame-ancestors 'none'/);
    const html = await res.text();
    assert.ok(!html.includes("</script><b>x"));
  });

  it("allows only Google Fonts externally and no inline style attrs or SAMPLE data", async () => {
    const res = renderHubHtml("n0nce", { ok: true, via: "access", user: "josh@example.com" });
    const csp = res.headers.get("content-security-policy") || "";
    assert.match(csp, /style-src 'nonce-n0nce' https:\/\/fonts\.googleapis\.com(;|$)/);
    assert.match(csp, /font-src https:\/\/fonts\.gstatic\.com(;|$)/);
    assert.match(csp, /connect-src 'self'/);
    assert.match(csp, /manifest-src 'self'/);
    assert.match(csp, /worker-src 'self'/);
    assert.match(csp, /base-uri 'none'/);
    assert.match(csp, /form-action 'none'/);
    const hosts = csp.match(/https?:\/\/[^\s;]+/g) || [];
    assert.deepEqual([...new Set(hosts)].sort(), ["https://fonts.googleapis.com", "https://fonts.gstatic.com"]);
    assert.ok(!/unsafe-inline|unsafe-eval/.test(csp));
    const html = await res.text();
    assert.ok(!/SAMPLE/.test(html));
    assert.ok(html.includes('<style nonce="n0nce">') && html.includes('<script nonce="n0nce">'));
    assert.match(html, /apple-mobile-web-app-capable/);
    assert.match(html, /black-translucent/);
    assert.match(html, /viewport-fit=cover/);
    assert.match(html, /rel="manifest"/);
    assert.match(html, /\/sw\.js/);
    assert.match(html, /data-who="josh@example\.com"/);
  });

  it("serves a valid manifest and public icons", async () => {
    const m = servePwaAsset("/manifest.webmanifest", "hub.joshsimpson.me", "GET")!;
    assert.match(m.headers.get("content-type") || "", /manifest\+json/);
    const j = JSON.parse(await m.text());
    assert.equal(j.name, "Josh's hub");
    assert.equal(j.short_name, "Hub");
    assert.equal(j.display, "standalone");
    assert.equal(j.start_url, "/");
    assert.equal(hubManifest("edge.joshsimpson.me").start_url, "/hub");
    assert.ok(Array.isArray(j.icons) && j.icons.length >= 2);
    const png = servePwaAsset("/apple-touch-icon.png", "hub.joshsimpson.me", "GET")!;
    const bytes = new Uint8Array(await png.arrayBuffer());
    assert.deepEqual([...bytes.slice(0, 4)], [0x89, 0x50, 0x4e, 0x47]);
    assert.match((servePwaAsset("/icon.svg", "x", "GET")!.headers.get("content-type")) || "", /svg/);
    assert.deepEqual([...HUB_PUBLIC_ASSET_PATHS].sort(), ["/apple-touch-icon.png", "/icon.svg", "/manifest.webmanifest"]);
    assert.equal(servePwaAsset("/hub", "x", "GET"), null);
  });

  it("service worker never caches /hub-api and versions its cache", () => {
    assert.match(HUB_SW_JS, /hub-shell-v\d+/);
    assert.match(HUB_SW_JS, /skipWaiting/);
    assert.match(HUB_SW_JS, /clients\.claim/);
    assert.match(HUB_SW_JS, /startsWith\("\/hub-api\/"\)\) return;/);
    assert.ok(!/cache\.add|c\.add\(.*hub-api/.test(HUB_SW_JS));
    assert.ok(!HUB_SW_JS.includes('"/hub-api/summary"'));
  });
});
