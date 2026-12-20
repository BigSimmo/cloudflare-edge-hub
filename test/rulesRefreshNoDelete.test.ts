import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { refreshRulesSource, rulesDb, loadRulesReport, reconcileRuleDrift, readSourceMeta } from "../src/hubRules.ts";
import { recordCheckin, validateCheckin, listCheckins } from "../src/hub.ts";
import { collectCheckinObservations, runIncidentCycle, loadIncident, type IncidentDeps } from "../src/incidents.ts";
import { RULES_SOURCE_ID } from "../src/rulesCheckin.ts";
import type { Env } from "../src/types.ts";

function createMemoryD1(sqlite = new DatabaseSync(":memory:")): D1Database {
  const makePrepared = (sql: string) => {
    let params: unknown[] = [];
    const s = {
      bind(...a: unknown[]) { params = a; return s; },
      async run() { const r = sqlite.prepare(sql).run(...(params as [])); return { success: true, meta: { changes: Number(r.changes) } }; },
      async all<T = Record<string, unknown>>() { return { success: true, results: sqlite.prepare(sql).all(...(params as [])) as T[], meta: {} }; },
      async first<T = Record<string, unknown>>() { return (sqlite.prepare(sql).get(...(params as [])) as T | undefined) ?? null; },
    };
    return s;
  };
  return {
    prepare: makePrepared,
    async batch(stmts: Array<{ run(): Promise<unknown> }>) { const out = []; for (const s of stmts) out.push(await s.run()); return out; },
    async exec(sql: string) { sqlite.exec(sql); return { count: 1, duration: 1 }; },
  } as unknown as D1Database;
}
function kv() {
  const m = new Map<string, string>();
  return { get: async (k: string) => m.get(k) ?? null, put: async (k: string, v: string) => void m.set(k, v), delete: async (k: string) => void m.delete(k), list: async () => ({ keys: [], list_complete: true, cursor: "" }), m } as unknown as KVNamespace;
}
const mkEnv = (db = createMemoryD1()) => ({ OPS_DB: db, OAUTH_KV: kv(), GITHUB_RULES_READ_TOKEN: "tok" }) as unknown as Env;
const sha = (c: string) => c.repeat(40);
const NOW = Date.parse("2026-12-19T08:00:00Z");
const fetchFor = (paths: Array<[string, string]>) =>
  (async (url: string) =>
    String(url).includes("/commits/")
      ? new Response("1234567890abcdef1234567890abcdef12345678")
      : Response.json({ tree: paths.map(([path, s]) => ({ path, type: "blob", sha: s })) })) as unknown as typeof fetch;

describe("rules refresh never deletes", () => {
  it("never issues DELETE against rule_source", async () => {
    const env = mkEnv();
    const sqls: string[] = [];
    const db = env.OPS_DB as unknown as { prepare(s: string): unknown };
    const orig = db.prepare.bind(db);
    db.prepare = (s: string) => { sqls.push(s); return orig(s); };
    await refreshRulesSource(env, { force: true, nowMs: NOW, fetchImpl: fetchFor([["core.md", sha("a")]]) });
    await refreshRulesSource(env, { force: true, nowMs: NOW + 1, fetchImpl: fetchFor([["core.md", sha("b")]]) });
    assert.ok(sqls.some((s) => /INSERT INTO rule_source /.test(s) && /ON CONFLICT/.test(s)));
    assert.ok(!sqls.some((s) => /DELETE\s+FROM\s+rule_source\b/i.test(s)));
  });

  it("keeps rows missing from a new snapshot, marked stale, and updates changed shas", async () => {
    const env = mkEnv();
    await refreshRulesSource(env, { force: true, nowMs: NOW, fetchImpl: fetchFor([["core.md", sha("a")], ["hardstops.mjs", sha("b")]]) });
    await refreshRulesSource(env, { force: true, nowMs: NOW + 1000, fetchImpl: fetchFor([["core.md", sha("c")]]) });
    const db = (await rulesDb(env))!;
    const rows = (await db.prepare("SELECT path, sha, stale FROM rule_source ORDER BY path").all<{ path: string; sha: string; stale: number }>()).results;
    assert.equal(rows.length, 2);
    assert.deepEqual(rows.map((r) => [r.path, r.sha, r.stale]), [["core.md", sha("c"), 0], ["hardstops.mjs", sha("b"), 1]]);
  });

  it("a stale row comes back to life when it returns to the source", async () => {
    const env = mkEnv();
    await refreshRulesSource(env, { force: true, nowMs: NOW, fetchImpl: fetchFor([["core.md", sha("a")], ["hardstops.mjs", sha("b")]]) });
    await refreshRulesSource(env, { force: true, nowMs: NOW + 1000, fetchImpl: fetchFor([["core.md", sha("a")]]) });
    await refreshRulesSource(env, { force: true, nowMs: NOW + 2000, fetchImpl: fetchFor([["core.md", sha("a")], ["hardstops.mjs", sha("b")]]) });
    const rows = (await (await rulesDb(env))!.prepare("SELECT stale FROM rule_source").all<{ stale: number }>()).results;
    assert.deepEqual(rows.map((r) => r.stale), [0, 0]);
  });

  it("readers ignore stale rows (report and drift)", async () => {
    const env = mkEnv();
    await refreshRulesSource(env, { force: true, nowMs: NOW, fetchImpl: fetchFor([["core.md", sha("a")], ["hardstops.mjs", sha("b")]]) });
    await refreshRulesSource(env, { force: true, nowMs: NOW + 1000, fetchImpl: fetchFor([["core.md", sha("a")]]) });
    const src = await readSourceMeta(env);
    const report = await loadRulesReport(env, [], new Map(), NOW + 2000);
    const paths = report.families.flatMap((f) => f.files.map((x) => x.path));
    assert.deepEqual(paths, ["core.md"]);
    assert.equal(src.state, "ok");
    const ci = [{ ...validateCheckin({ agent: "a1", kind: "agent", rules: { "core.md": "aaaaaaa" } }), first_seen_at: "", last_seen_at: "", observed: "ok", age_min: 0, heartbeat_expires_at: null }] as never;
    const d = await reconcileRuleDrift(env, ci, NOW + 3000);
    assert.equal(d.differing, 0);
    const drift = (await (await rulesDb(env))!.prepare("SELECT file FROM rule_drift").all<{ file: string }>()).results;
    assert.equal(drift.length, 0);
  });

  it("adds the stale column safely to an existing rule_source table, twice over", async () => {
    const sqlite = new DatabaseSync(":memory:");
    sqlite.exec("CREATE TABLE rule_source (path TEXT PRIMARY KEY, sha TEXT NOT NULL, family TEXT NOT NULL)");
    sqlite.exec("INSERT INTO rule_source (path, sha, family) VALUES ('core.md', 'aaaaaaa', 'core')");
    const env = mkEnv(createMemoryD1(sqlite));
    await rulesDb(env);
    const cols = (sqlite.prepare("PRAGMA table_info(rule_source)").all() as Array<{ name: string }>).map((c) => c.name);
    assert.ok(cols.includes("stale"));
    const row = sqlite.prepare("SELECT stale FROM rule_source").get() as { stale: number };
    assert.equal(row.stale, 0);
    // a fresh env on the same table (cold start) must tolerate the column already existing
    await rulesDb(mkEnv(createMemoryD1(sqlite)));
  });
});

describe("source check-in alert", () => {
  const deps = () => {
    const c = { repairs: 0, alerts: 0, recovered: 0 };
    const d: IncidentDeps = {
      async repair() { c.repairs++; return { result: "no in-worker repair for check-ins" }; },
      async alert() { c.alerts++; },
      async recovered() { c.recovered++; },
    };
    return { c, d };
  };
  it("collector includes kind source, keyed checkin:ai-rules", async () => {
    const env = mkEnv();
    await recordCheckin(env, validateCheckin({ agent: RULES_SOURCE_ID, kind: "source" }), NOW);
    const obs = await collectCheckinObservations(env, NOW + 60_000);
    assert.deepEqual(obs, [{ key: "checkin:ai-rules", ok: true }]);
    assert.equal((await listCheckins(env, NOW))!.length, 1);
  });
  it("phase-N gate check-ins (also kind source) never become incidents", async () => {
    const env = mkEnv();
    await recordCheckin(env, validateCheckin({ agent: "phase-1", kind: "source" }), NOW);
    const obs = await collectCheckinObservations(env, NOW + 30 * 24 * 3600 * 1000);
    assert.deepEqual(obs, []);
  });
  it("a stale source check-in raises one repair then exactly one alert", async () => {
    const env = mkEnv();
    await recordCheckin(env, validateCheckin({ agent: RULES_SOURCE_ID, kind: "source" }), NOW);
    const { c, d } = deps();
    let t = NOW + 30 * 24 * 3600 * 1000;
    for (let i = 0; i < 5; i++) {
      const obs = await collectCheckinObservations(env, (t += 300_000));
      assert.deepEqual(obs, [{ key: "checkin:ai-rules", ok: false }]);
      await runIncidentCycle(env, obs, d, { nowMs: t });
    }
    assert.equal(c.repairs, 1);
    assert.equal(c.alerts, 1);
    assert.equal((await loadIncident(env, "checkin:ai-rules"))?.phase, "alerted");
  });
});

describe("pulled GitHub tree stands in as the ai-rules source check-in", () => {
  const sha = (c: string) => c.repeat(40);
  const NOW = Date.parse("2026-12-19T08:00:00Z");
  const fetchOne = (async (url: string) =>
    String(url).includes("/commits/")
      ? new Response("1234567890abcdef1234567890abcdef12345678")
      : Response.json({ tree: [{ path: "global-rules.md", type: "blob", sha: sha("a") }] })) as unknown as typeof fetch;

  it("writes a fresh source row, goes stale when the pull stops, never overwrites a newer push", async () => {
    const { publishPulledSourceCheckin, compareRules } = await import("../src/hub.ts");
    const env = mkEnv();
    const meta = await refreshRulesSource(env, { force: true, nowMs: NOW, fetchImpl: fetchOne });
    assert.equal(await publishPulledSourceCheckin(env, meta, NOW + 1000), true);
    let rows = (await listCheckins(env, NOW + 2000))!;
    const row = rows.find((r) => r.agent === RULES_SOURCE_ID)!;
    assert.equal(row.kind, "source");
    assert.equal(row.observed, "ok");
    assert.equal(compareRules(rows, new Date(NOW).toISOString()).source_files, 1);
    // pull stops: row ages out (2 x 30 min) so the existing heartbeat incident still fires
    rows = (await listCheckins(env, NOW + 61 * 60_000))!;
    assert.equal(rows.find((r) => r.agent === RULES_SOURCE_ID)!.observed, "stale");
    // a stale pull is not published
    assert.equal(await publishPulledSourceCheckin(env, meta, NOW + 2 * 3600_000), false);
    // waiting (no token) is not published
    assert.equal(await publishPulledSourceCheckin(env, { state: "waiting", version: null, fetched_at: null }, NOW), false);
    // a newer pushed check-in is kept
    await recordCheckin(env, validateCheckin({ agent: RULES_SOURCE_ID, kind: "source", rules: { "x.md": "abcdef1234" } }), NOW + 10 * 60_000);
    await publishPulledSourceCheckin(env, meta, NOW + 20 * 60_000);
    const kept = (await listCheckins(env, NOW + 20 * 60_000))!.find((r) => r.agent === RULES_SOURCE_ID)!;
    assert.match(kept.rules_json ?? "", /x\.md/);
  });
});
