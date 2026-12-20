import assert from "node:assert/strict";
import { describe, it } from "node:test";
// @ts-ignore plain .mjs script, no type declarations
import { runProof, parseArgs, planCalls, TEST_ID, INTERVAL_MIN } from "../scripts/proof-b8-gate-live.mjs";

const TOKEN = "tok_SECRET_value_12345";
const KEY = `checkin:${TEST_ID}`;
const SEEN_AT = new Date(1_000_000).toISOString();

type Call = { method: string; url: string; auth: string | null; body: string | null };

/** Virtual clock: sleep advances time, so a 20 min proof runs instantly. */
function clock() {
  let t = 1_000_000;
  return { now: () => t, sleep: async (ms: number) => { t += ms; }, start: () => t };
}

function harness(
  summary: (elapsedMin: number, n: number) => Response | Promise<Response>,
  opts: { checkin?: Response; retirement?: Response } = {},
) {
  const c = clock();
  const t0 = c.start();
  const calls: Call[] = [];
  let polls = 0;
  const fetchImpl = async (url: string, init: RequestInit = {}) => {
    const h = new Headers(init.headers);
    calls.push({ method: init.method ?? "GET", url, auth: h.get("authorization"), body: (init.body as string) ?? null });
    if (init.method === "POST") {
      if (JSON.parse(String(init.body)).status === "retired") return opts.retirement ?? new Response(null, { status: 200 });
      return opts.checkin ?? Response.json({ ok: true, agent: TEST_ID, last_seen_at: SEEN_AT });
    }
    polls++;
    return summary((c.now() - t0) / 60000, polls);
  };
  const out: string[] = [];
  return { c, calls, out, run: (extra: Record<string, unknown> = {}) => runProof({ baseUrl: "https://edge.example.test", token: TOKEN, timeoutMin: 20, fetchImpl, now: c.now, sleep: c.sleep, pollMs: 30_000, log: (l: string) => out.push(l), ...extra }) };
}

const summaryBody = (status: string | null, incidents: Array<Record<string, unknown>>) =>
  new Response(JSON.stringify({
    tiles: { connections: { items: status === null ? [] : [{ name: TEST_ID, source: "checkin", status, as_of: SEEN_AT }] } },
    incidents: { open: incidents },
  }), { status: 200 });

describe("proof-b8-gate-live", () => {
  it("PASS: stale after 2x interval and exactly one alerted incident", async () => {
    const h = harness((min) => min < 2 * INTERVAL_MIN ? summaryBody("ok", []) : min < 12 ? summaryBody("stale", [{ key: KEY, state: "repairing" }]) : summaryBody("stale", [{ key: KEY, state: "alerted" }]));
    const r = await h.run();
    assert.equal(r.pass, true);
    assert.match(r.line, /^\[PROOF\] b8-gate-live: PASS /);
    const post = h.calls.filter((c) => c.method === "POST");
    assert.equal(post.length, 2, "one heartbeat and one retirement");
    assert.ok(post[0].url.endsWith("/api/checkin"));
    assert.deepEqual(JSON.parse(post[0].body!), { agent: TEST_ID, kind: "connection", interval_min: INTERVAL_MIN, status: "ok" });
    assert.equal(h.calls.at(-1), post[1], "retirement follows the last poll");
    assert.deepEqual(JSON.parse(post[1].body!), { agent: TEST_ID, status: "retired", last_seen_at: SEEN_AT });
    assert.ok(h.calls.every((c) => c.auth === `Bearer ${TOKEN}`));
    assert.ok(h.calls.filter((c) => c.method === "GET").every((c) => c.url.endsWith("/hub-api/summary")));
  });

  it("does not call a stale tile a fault before 2x the interval", async () => {
    const h = harness((min) => summaryBody("stale", [{ key: KEY, state: "alerted" }]));
    const r = await h.run();
    // stale+alerted is only believed once elapsed > 2x interval
    assert.equal(r.pass, true);
    assert.ok(r.elapsedMin > 2 * INTERVAL_MIN);
  });

  it("FAIL: retirement failure is reported without claiming a pass", async () => {
    const h = harness(() => summaryBody("stale", [{ key: KEY, state: "alerted" }]), { retirement: new Response("private error", { status: 503 }) });
    const r = await h.run();
    assert.equal(r.pass, false);
    assert.match(r.line, /FAIL .*retirement failed \(HTTP 503\)/);
    assert.ok(!r.line.includes("private error"));
  });

  it("FAIL: duplicate incidents for the key", async () => {
    const h = harness((min) => min < 11 ? summaryBody("ok", []) : summaryBody("stale", [{ key: KEY, state: "alerted" }, { key: KEY, state: "alerted" }]));
    const r = await h.run();
    assert.equal(r.pass, false);
    assert.match(r.line, /^\[PROOF\] b8-gate-live: FAIL .*2 incidents/);
  });

  it("FAIL: stale but no alerted incident before the timeout", async () => {
    const h = harness((min) => summaryBody("stale", [{ key: KEY, state: "repairing" }]));
    const r = await h.run({ timeoutMin: 15 });
    assert.equal(r.pass, false);
    assert.match(r.line, /^\[PROOF\] b8-gate-live: FAIL .*timeout/);
    assert.equal(JSON.parse(h.calls.at(-1)!.body!).status, "retired");
  });

  it("FAIL on timeout when the id never shows as a fault", async () => {
    const h = harness(() => summaryBody("ok", []));
    const r = await h.run({ timeoutMin: 12 });
    assert.equal(r.pass, false);
    assert.match(r.line, /FAIL .*timeout.*status ok/);
  });

  it("FAIL: no token makes no network call", async () => {
    const h = harness(() => summaryBody("ok", []));
    const r = await h.run({ token: "" });
    assert.equal(r.pass, false);
    assert.equal(h.calls.length, 0);
    assert.match(r.line, /^\[PROOF\] b8-gate-live: FAIL .*EDGE_HUB_TOKEN/);
  });

  it("FAIL: check-in rejected, stops without polling", async () => {
    const h = harness(() => summaryBody("ok", []), { checkin: new Response("{}", { status: 401 }) });
    const r = await h.run();
    assert.equal(r.pass, false);
    assert.match(r.line, /FAIL .*check-in rejected \(HTTP 401\)/);
    assert.equal(h.calls.length, 1);
  });

  it("FAIL: read route rejects the token (401)", async () => {
    const h = harness(() => new Response("{}", { status: 401 }));
    const r = await h.run();
    assert.equal(r.pass, false);
    assert.match(r.line, /FAIL .*HTTP 401/);
  });

  it("tolerates a transient network error while polling", async () => {
    let n = 0;
    const h = harness((min) => { if (++n === 2) throw new Error("boom"); return min < 11 ? summaryBody("ok", []) : summaryBody("stale", [{ key: KEY, state: "alerted" }]); });
    const r = await h.run();
    assert.equal(r.pass, true);
  });

  it("never prints the token or response bodies", async () => {
    const h = harness(() => new Response(`leak ${TOKEN}`, { status: 500 }));
    const r = await h.run({ timeoutMin: 12 });
    const all = [...h.out, r.line, r.detail].join("\n");
    assert.ok(!all.includes(TOKEN));
    assert.ok(!all.includes("leak"));
  });

  it("parseArgs defaults and flags; dry-run plan masks the token and posts nothing", () => {
    assert.deepEqual(parseArgs([]), { baseUrl: "https://edge.joshsimpson.me", dryRun: false, timeoutMin: 20 });
    assert.deepEqual(parseArgs(["--base-url", "https://x.test/", "--dry-run", "--timeout-min", "5"]), { baseUrl: "https://x.test", dryRun: true, timeoutMin: 5 });
    assert.throws(() => parseArgs(["--timeout-min", "0"]));
    const plan = planCalls("https://x.test").join("\n");
    assert.match(plan, /POST\s+https:\/\/x\.test\/api\/checkin/);
    assert.match(plan, /GET\s+https:\/\/x\.test\/hub-api\/summary/);
    assert.ok(!plan.includes(TOKEN));
  });
});
