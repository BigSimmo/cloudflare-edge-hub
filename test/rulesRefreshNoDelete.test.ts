import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { refreshRulesSource, rulesDb, loadRulesReport, reconcileRuleDrift } from "../src/hubRules.ts";
import { ensureOpsSchema } from "../src/opsDb.ts";
import { recordCheckin, validateCheckin } from "../src/hub.ts";
import { collectCheckinObservations, runIncidentCycle, loadIncident, type IncidentDeps } from "../src/incidents.ts";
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




function kv() {
  const m = new Map<string, string>();
  return { get: async (k: string) => m.get(k) ?? null, put: async (k: string, v: string) => void m.set(k, v), delete: async (k: string) => void m.delete(k), list: async () => ({ keys: [], list_complete: true, cursor: "" }), m } as unknown as KVNamespace;
}
const mkEnv = (extra: Record<string, unknown> = {}) => ({ OPS_DB: createMemoryD1(), OAUTH_KV: kv(), ...extra }) as unknown as Env;
const NOW = Date.parse("2026-12-19T08:00:00Z");
const SHA = (c: string) => c.repeat(40);
const HEAD = "1234567890abcdef1234567890abcdef12345678";

function fetchTree(files: Array<[string, string]>) {
  return (async (url: string) => {
    if (String(url).includes("/commits/")) return new Response(HEAD);
    return Response.json({ tree: files.map(([path, sha]) => ({ path, type: "blob", sha })) });
  }) as unknown as typeof fetch;
}
const dbOf = async (e: Env) => (await rulesDb(e))!;

describe("non-deleting rules-source refresh", () => {
  it("refresh never issues DELETE against rule_source", async () => {
    const e = mkEnv({ GITHUB_RULES_READ_TOKEN: "tok" });
    const db = await dbOf(e);
    const seen: string[] = [];
    const orig = db.prepare.bind(db);
    (db as any).prepare = (sql: string) => { seen.push(sql); return orig(sql); };
    await refreshRulesSource(e, { force: true, fetchImpl: fetchTree([["core.md", SHA("a")], ["hardstops.mjs", SHA("b")]]), nowMs: NOW });
    await refreshRulesSource(e, { force: true, fetchImpl: fetchTree([["core.md", SHA("c")]]), nowMs: NOW + 1000 });
    assert.ok(seen.some((s) => /INSERT INTO rule_source /i.test(s) && /ON CONFLICT/i.test(s)));
    assert.equal(seen.filter((s) => /DELETE\s+FROM\s+rule_source\b/i.test(s)).length, 0);
  });

  it("rows missing from the new snapshot are marked stale, not deleted", async () => {
    const e = mkEnv({ GITHUB_RULES_READ_TOKEN: "tok" });
    await refreshRulesSource(e, { force: true, fetchImpl: fetchTree([["core.md", SHA("a")], ["hardstops.mjs", SHA("b")]]), nowMs: NOW });
    await refreshRulesSource(e, { force: true, fetchImpl: fetchTree([["core.md", SHA("c")]]), nowMs: NOW + 1000 });
    const db = await dbOf(e);
    const all = (await db.prepare("SELECT path, sha, stale_at FROM rule_source ORDER BY path").all<{ path: string; sha: string; stale_at: string | null }>()).results;
    assert.equal(all.length, 2);
    assert.equal(all.find((r) => r.path === "core.md")!.sha, SHA("c"));
    assert.equal(all.find((r) => r.path === "core.md")!.stale_at, null);
    assert.ok(all.find((r) => r.path === "hardstops.mjs")!.stale_at);
  });

  it("a file that comes back is revived", async () => {
    const e = mkEnv({ GITHUB_RULES_READ_TOKEN: "tok" });
    await refreshRulesSource(e, { force: true, fetchImpl: fetchTree([["core.md", SHA("a")], ["hardstops.mjs", SHA("b")]]), nowMs: NOW });
    await refreshRulesSource(e, { force: true, fetchImpl: fetchTree([["core.md", SHA("a")]]), nowMs: NOW + 1000 });
    await refreshRulesSource(e, { force: true, fetchImpl: fetchTree([["core.md", SHA("a")], ["hardstops.mjs", SHA("b")]]), nowMs: NOW + 2000 });
    const rows = (await (await dbOf(e)).prepare("SELECT stale_at FROM rule_source WHERE path = 'hardstops.mjs'").all<{ stale_at: string | null }>()).results;
    assert.equal(rows[0].stale_at, null);
  });

  it("stale rows are hidden from the report and from drift", async () => {
    const e = mkEnv({ GITHUB_RULES_READ_TOKEN: "tok" });
    await refreshRulesSource(e, { force: true, fetchImpl: fetchTree([["core.md", SHA("a")], ["hardstops.mjs", SHA("b")]]), nowMs: NOW });
    await refreshRulesSource(e, { force: true, fetchImpl: fetchTree([["core.md", SHA("a")]]), nowMs: NOW + 1000 });
    const report = await loadRulesReport(e, [], new Map(), NOW + 2000);
    const paths = report.families.flatMap((f) => f.files.map((x) => x.path));
    assert.deepEqual(paths, ["core.md"]);
    const agent = { ...validateCheckin({ agent: "pc", rules: { "core.md": "aaaaaaa" } }), first_seen_at: "x", last_seen_at: "x", observed: "ok" as const, age_min: 0, heartbeat_expires_at: null };
    await reconcileRuleDrift(e, [agent as never], NOW + 2000);
    const drift = (await (await dbOf(e)).prepare("SELECT file FROM rule_drift").all<{ file: string }>()).results;
    assert.equal(drift.length, 0);
  });

  it("adding the stale column to an existing old-shape table is safe and repeatable", async () => {
    const e = mkEnv();
    const raw = e.OPS_DB!;
    await raw.prepare("CREATE TABLE rule_source (path TEXT PRIMARY KEY, sha TEXT NOT NULL, family TEXT NOT NULL)").run();
    await raw.prepare("INSERT INTO rule_source (path, sha, family) VALUES ('core.md', ?, 'core')").bind(SHA("a")).run();
    await ensureOpsSchema(e);
    const cols = (await raw.prepare("PRAGMA table_info(rule_source)").all<{ name: string }>()).results.map((c) => c.name);
    assert.ok(cols.includes("stale_at"));
    const rows = (await raw.prepare("SELECT path, stale_at FROM rule_source").all<{ path: string; stale_at: string | null }>()).results;
    assert.equal(rows.length, 1);
    assert.equal(rows[0].path, "core.md");
    assert.equal(rows[0].stale_at, null);
    // a second isolate (fresh wrapper, same database) re-running the schema must not throw
    const again = { prepare: (q: string) => raw.prepare(q), batch: (s: never) => raw.batch(s), exec: (q: string) => raw.exec(q) } as unknown as D1Database;
    await assert.doesNotReject(ensureOpsSchema({ ...e, OPS_DB: again } as Env));
  });
});

describe("source check-ins raise incidents", () => {
  it("collector includes kind=source and keys it checkin:<agent>", async () => {
    const e = mkEnv();
    await recordCheckin(e, validateCheckin({ agent: "ai-rules", kind: "source", status: "fail", interval_min: 60 }), NOW);
    await recordCheckin(e, validateCheckin({ agent: "pc-agent", kind: "agent", status: "fail" }), NOW);
    const obs = await collectCheckinObservations(e, NOW + 1000);
    assert.deepEqual(obs, [{ key: "checkin:ai-rules", ok: false }]);
  });

  it("a stale source check-in raises exactly one alert after one repair", async () => {
    const e = mkEnv();
    await recordCheckin(e, validateCheckin({ agent: "ai-rules", kind: "source", status: "ok", interval_min: 10 }), NOW);
    let repairs = 0, alerts = 0;
    const deps: IncidentDeps = {
      async repair() { repairs++; return { result: "no in-worker repair for check-ins" }; },
      async alert() { alerts++; },
      async recovered() {},
    };
    let t = NOW + 3 * 3600_000; // well past 2x interval: stale
    for (let i = 0; i < 6; i++) {
      await runIncidentCycle(e, await collectCheckinObservations(e, t), deps, { nowMs: t });
      t += 300_000;
    }
    assert.equal(repairs, 1);
    assert.equal(alerts, 1);
    assert.equal((await loadIncident(e, "checkin:ai-rules"))?.phase, "alerted");
  });
});
