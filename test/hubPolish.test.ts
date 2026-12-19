import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { HUB_CSS, HUB_JS, HUB_LOGIC_JS } from "../src/hubPage.ts";
import { renderHubHtml } from "../src/hub.ts";

type Logic = {
  STALE_MIN: number;
  ageOf: (iso: string, ref: number) => number;
  isStaleAge: (age: number, elapsed: number, status: string) => boolean;
  sevRank: (s: string) => number;
  normalizeSummary: (d: unknown) => { tiles: Record<string, any>; missing: string[]; problems: string[] };
  summarySentence: (o: Record<string, unknown>) => string;
};
const L = new Function(`${HUB_LOGIC_JS}; return {STALE_MIN,ageOf,isStaleAge,sevRank,normalizeSummary,summarySentence};`)() as Logic;

describe("hub polish: staleness", () => {
  it("is stale after 15 minutes, counting time since the last fetch", () => {
    assert.equal(L.isStaleAge(0, 0, "ok"), false);
    assert.equal(L.isStaleAge(10, 5, "ok"), false);
    assert.equal(L.isStaleAge(10, 6, "ok"), true);
    assert.equal(L.isStaleAge(9999, 0, "ok"), true);
  });
  it("never greys out not-connected (off) items, and always greys server-stale ones", () => {
    assert.equal(L.isStaleAge(9999, 0, "off"), false);
    assert.equal(L.isStaleAge(0, 0, "stale"), true);
  });
  it("turns bad timestamps into the no-data age", () => {
    assert.equal(L.ageOf("nonsense", Date.now()), 9999);
    assert.equal(L.ageOf(new Date(Date.now() - 3 * 60000).toISOString(), Date.now()), 3);
  });
  it("orders problems first", () => {
    const order = ["ok", "stale", "bad", "warn", "off"].sort((a, b) => L.sevRank(a) - L.sevRank(b));
    assert.deepEqual(order, ["bad", "warn", "stale", "off", "ok"]);
  });
});

describe("hub polish: summary sentence", () => {
  it("says all good, singular and plural problems", () => {
    assert.match(L.summarySentence({ loaded: true, problems: 0, total: 7 }), /^All good: 7 systems checked\.$/);
    assert.equal(L.summarySentence({ loaded: true, problems: 1, total: 7 }), "1 problem needs a look.");
    assert.equal(L.summarySentence({ loaded: true, problems: 3, total: 7 }), "3 problems need a look.");
  });
  it("shows unavailable when nothing ever loaded, and notes a failed refresh over old data", () => {
    assert.match(L.summarySentence({ loaded: false, error: "HTTP 503" }), /unavailable/i);
    assert.equal(L.summarySentence({ loaded: false }), "Loading status…");
    assert.match(L.summarySentence({ loaded: true, problems: 0, total: 2, error: "x", lastMin: 4 }), /Last refresh failed.*4 min ago/);
  });
});

describe("hub polish: partial and error summaries", () => {
  it("fills missing tiles with an unavailable placeholder instead of throwing", () => {
    const n = L.normalizeSummary({ generated_at: "2026-12-19T00:00:00Z", tiles: { estop: { ok: true, as_of: "x", stopped: false } } });
    assert.ok(n.missing.includes("agents") && n.missing.includes("backups"));
    assert.equal(n.tiles.estop.missing, undefined);
    assert.equal(n.tiles.agents.ok, false);
    assert.deepEqual(n.tiles.agents.items, []);
    assert.deepEqual(n.tiles.paperclip.by_status, {});
  });
  it("copes with garbage and rule items lacking arrays", () => {
    assert.equal(L.normalizeSummary(null).missing.length, 8);
    const n = L.normalizeSummary({ tiles: { rules: { items: [{ agent: "a", state: "drift" }] } } });
    assert.deepEqual(n.tiles.rules.items[0].drift, []);
  });
});

describe("hub polish: page wiring", () => {
  it("parses and pauses auto refresh while hidden, with a timeout and no overlapping fetch", () => {
    assert.doesNotThrow(() => new Function(HUB_JS));
    assert.match(HUB_JS, /document\.hidden/);
    assert.match(HUB_JS, /visibilitychange/);
    assert.match(HUB_JS, /AbortController/);
    assert.match(HUB_JS, /if\(BUSY\)return/);
  });
  it("keeps font-display swap, reduced motion and a skip link plus live region", async () => {
    const html = await renderHubHtml("n0nce", { ok: true, via: "access", user: "a@b.c" }).text();
    assert.match(html, /display=swap/);
    assert.match(html, /class="skip"/);
    assert.match(html, /id="live"[^>]*aria-live="polite"/);
    assert.match(HUB_CSS, /prefers-reduced-motion:reduce/);
  });
  it("keeps the strict CSP and a single nonce'd script", () => {
    const res = renderHubHtml("n0nce", { ok: true, via: "access", user: "a@b.c" });
    const csp = res.headers.get("content-security-policy") ?? "";
    assert.match(csp, /default-src 'none'/);
    assert.match(csp, /script-src 'nonce-n0nce'/);
    assert.ok(!/unsafe-/.test(csp));
  });
  it("has no innerHTML for data (only the static icon and ring markup)", () => {
    assert.equal((HUB_JS.match(/innerHTML/g) ?? []).length, 2);
  });
});

describe("refresh countdown", () => {
  it("counts from the last attempt, so a failed refresh retries once a minute, not every second", () => {
    assert.match(HUB_JS, /BUSY=true;Ttry=Date\.now\(\)/);
    assert.match(HUB_JS, /Q\.refresh_s-Math\.floor\(\(Date\.now\(\)-Ttry\)/);
    assert.doesNotMatch(HUB_JS, /Q\.refresh_s-Math\.floor\(\(Date\.now\(\)-Tref\)/);
  });
});

describe("hub host auth (own Access app)", () => {
  it("refuses Bearer and bad or missing assertion when HUB_ACCESS_AUD is set", async () => {
    const { verifyHubAuth } = await import("../src/dashboard.ts");
    const env = { ACCESS_TEAM_DOMAIN: "example.cloudflareaccess.com", HUB_ACCESS_AUD: "hub-aud", EDGE_HUB_TOKEN: "tok" } as any;
    for (const headers of [{ authorization: "Bearer tok" }, {}, { "cf-access-jwt-assertion": "a.b.c" }]) {
      const r = await verifyHubAuth(new Request("https://hub.joshsimpson.me/", { headers }), env);
      assert.ok(r instanceof Response);
      assert.equal((r as Response).status, 401);
    }
  });
  it("falls back to dashboard auth (Bearer) when HUB_ACCESS_AUD is unset", async () => {
    const { verifyHubAuth } = await import("../src/dashboard.ts");
    const env = { ACCESS_TEAM_DOMAIN: "example.cloudflareaccess.com", EDGE_HUB_TOKEN: "tok" } as any;
    const r = await verifyHubAuth(new Request("https://hub.joshsimpson.me/", { headers: { authorization: "Bearer tok" } }), env);
    assert.ok(!(r instanceof Response));
  });
});
