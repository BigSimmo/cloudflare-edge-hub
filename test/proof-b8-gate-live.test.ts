import assert from "node:assert/strict";
import { describe, it } from "node:test";
// @ts-ignore plain .mjs script, no types
import { runProof, parseArgs } from "../scripts/proof-b8-gate-live.mjs";

const SECRET = "tok-made-up-secret-value";
const ID = "b8-gate-test";

type Summary = { status?: string; incidents?: Array<{ key: string; state: string }> };

/** Fake world: a manual clock, a fetch that serves a summary chosen by the test, no real network. */
function world(summaryAt: (elapsedMs: number) => Summary | number | "throw") {
  let t = 1_000_000;
  const start = t;
  const calls: Array<{ method: string; path: string; auth: string | null }> = [];
  const fetchFn = async (url: string, init: RequestInit = {}) => {
    const u = new URL(url);
    const method = init.method || "GET";
    const auth = (init.headers as Record<string, string> | undefined)?.authorization ?? null;
    calls.push({ method, path: u.pathname, auth });
    if (method === "POST" && u.pathname === "/api/checkin") {
      return new Response(JSON.stringify({ ok: true, agent: ID, last_seen_at: "x" }), { status: 200 });
    }
    const s = summaryAt(t - start);
    if (s === "throw") throw new Error("network down SECRETBODY");
    if (typeof s === "number") return new Response("SECRETBODY", { status: s });
    const body = {
      tiles: { connections: { items: [{ name: ID, source: "checkin", status: s.status ?? "ok" }, { name: "other", status: "ok" }] } },
      incidents: { open: s.incidents ?? [] },
    };
    return new Response(JSON.stringify(body), { status: 200 });
  };
  return {
    calls,
    opts: {
      baseUrl: "https://edge.example.test",
      token: SECRET,
      fetch: fetchFn,
      now: () => t,
      sleep: async (ms: number) => { t += ms; },
      timeoutMin: 20,
      pollSec: 30,
      log: (_: string) => {},
    },
  };
}

const MIN = 60_000;
const red = { status: "stale", incidents: [{ key: `checkin:${ID}`, state: "alerted" }] };

describe("proof-b8-gate-live", () => {
  it("passes when check-in goes stale and exactly one alerted incident appears", async () => {
    const w = world((el) => (el < 10 * MIN ? { status: "ok" } : el < 15 * MIN ? { status: "stale", incidents: [{ key: `checkin:${ID}`, state: "repairing" }] } : red));
    const r = await runProof(w.opts);
    assert.equal(r.pass, true);
    assert.match(r.line, /^\[PROOF\] b8-gate-live: PASS /);
    assert.equal(w.calls.filter((c) => c.method === "POST").length, 1);
    assert.ok(w.calls.every((c) => c.auth === `Bearer ${SECRET}`));
    assert.ok(!w.calls.some((c) => c.path === "/hub" ), "never the owner-only hub route");
  });

  it("does not assert before 2x the interval has passed", async () => {
    const w = world(() => red); // red immediately: still must wait out 10 min
    const start = w.opts.now();
    const r = await runProof(w.opts);
    assert.equal(r.pass, true);
    assert.ok(w.opts.now() - start >= 10 * MIN);
  });

  it("fails when the check-in is stale but no incident alert exists", async () => {
    const w = world(() => ({ status: "stale", incidents: [] }));
    const r = await runProof(w.opts);
    assert.equal(r.pass, false);
    assert.match(r.line, /^\[PROOF\] b8-gate-live: FAIL /);
  });

  it("fails when more than one incident matches", async () => {
    const dup = { key: `checkin:${ID}`, state: "alerted" };
    const w = world(() => ({ status: "stale", incidents: [dup, dup] }));
    const r = await runProof(w.opts);
    assert.equal(r.pass, false);
    assert.match(r.line, /FAIL .*exactly one/);
  });

  it("fails when the check-in never goes stale (gate stays green)", async () => {
    const w = world(() => ({ status: "ok" }));
    const r = await runProof(w.opts);
    assert.equal(r.pass, false);
    assert.match(r.line, /FAIL .*stale/);
  });

  it("times out when the alert never arrives and says so", async () => {
    const w = world(() => ({ status: "stale", incidents: [{ key: `checkin:${ID}`, state: "repairing" }] }));
    const r = await runProof({ ...w.opts, timeoutMin: 12 });
    assert.equal(r.pass, false);
    assert.match(r.line, /FAIL .*timeout/);
  });

  it("fails fast with no token and makes no calls", async () => {
    const w = world(() => red);
    const r = await runProof({ ...w.opts, token: "" });
    assert.equal(r.pass, false);
    assert.match(r.line, /FAIL .*EDGE_HUB_TOKEN/);
    assert.equal(w.calls.length, 0);
  });

  it("fails when the check-in post is rejected", async () => {
    const w = world(() => red);
    const r = await runProof({ ...w.opts, fetch: async () => new Response("SECRETBODY", { status: 401 }) });
    assert.equal(r.pass, false);
    assert.match(r.line, /FAIL .*401/);
  });

  it("--dry-run makes no calls and needs no token", async () => {
    const w = world(() => red);
    const r = await runProof({ ...w.opts, token: "", dryRun: true });
    assert.equal(r.pass, true);
    assert.match(r.line, /PASS .*dry-run/);
    assert.equal(w.calls.length, 0);
  });

  it("never prints the token or response bodies", async () => {
    const out: string[] = [];
    for (const summary of [() => 500 as number, () => "throw" as const, () => red]) {
      const w = world(summary);
      const r = await runProof({ ...w.opts, timeoutMin: 11, log: (s: string) => out.push(s) });
      out.push(r.line);
    }
    const all = out.join("\n");
    assert.ok(!all.includes(SECRET));
    assert.ok(!all.includes("SECRETBODY"));
  });

  it("parseArgs applies defaults and flags", () => {
    const d = parseArgs([]);
    assert.equal(d.baseUrl, "https://edge.joshsimpson.me");
    assert.equal(d.timeoutMin, 20);
    assert.equal(d.dryRun, false);
    const p = parseArgs(["--base-url", "https://x.test/", "--dry-run", "--timeout-min", "5"]);
    assert.equal(p.baseUrl, "https://x.test");
    assert.equal(p.dryRun, true);
    assert.equal(p.timeoutMin, 5);
  });
});
