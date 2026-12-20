import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { HUB_JS } from "../src/hubPage.ts";
import { listCheckins, recordCheckin, validateCheckin } from "../src/hub.ts";
import { cpuLevel, diskLevel, pcHealth } from "../src/hubInsights.ts";
import { METRICS_MAX_AGE_MS, parseMetrics, validateMetrics } from "../src/pcMetrics.ts";
import type { Env } from "../src/types.ts";

function createMemoryD1(db: DatabaseSync = new DatabaseSync(":memory:")): D1Database {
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



const T0 = Date.parse("2026-12-20T02:00:00Z");
const good = { disk_free_pct: 42.26, disk_free_gb: 180.04, cpu_pct: 12, sleep_state: "awake", uptime_hours: 52.5, helpers: { node: "v22.1.0", git: "2.47.0" } };
const view = (o: Record<string, unknown>) => ({ agent: "pc-health", kind: "host", host: "paperclip-pc", version: null, observed: "ok", last_seen_at: "2026-12-20T02:00:00Z", metrics: null, ...o }) as never;

describe("F175 metrics validation", () => {
  it("accepts a full body, rounds to 1 decimal and sorts helpers", () => {
    assert.deepEqual(validateMetrics(good), { disk_free_pct: 42.3, disk_free_gb: 180, cpu_pct: 12, sleep_state: "awake", uptime_hours: 52.5, helpers: { git: "2.47.0", node: "v22.1.0" } });
  });
  it("treats absent or empty as null and drops unknown keys", () => {
    assert.equal(validateMetrics(undefined), null);
    assert.equal(validateMetrics({}), null);
    assert.equal(validateMetrics({ username: "someone", path: "C:/x" }), null);
    assert.deepEqual(validateMetrics({ cpu_pct: 5, username: "someone" }), { cpu_pct: 5 });
  });
  it("clamps ranges", () => {
    assert.deepEqual(validateMetrics({ disk_free_pct: 140, cpu_pct: -3, disk_free_gb: -1, uptime_hours: -5 }), { disk_free_pct: 100, cpu_pct: 0, disk_free_gb: 0, uptime_hours: 0 });
  });
  it("rejects wrong types and bad values", () => {
    for (const bad of [
      "x", [], 5, { cpu_pct: "12" }, { cpu_pct: NaN }, { cpu_pct: Infinity }, { disk_free_pct: {} }, { sleep_state: "napping" }, { sleep_state: 1 },
      { helpers: [] }, { helpers: { node: 22 } }, { helpers: { "bad name": "1" } }, { helpers: { node: "x".repeat(41) } }, { helpers: { node: "<script>" } },
      { helpers: { node: "" } }, { helpers: Object.fromEntries(Array.from({ length: 21 }, (_, i) => ["h" + i, "1"])) },
    ]) assert.throws(() => validateMetrics(bad), /invalid_metrics/, JSON.stringify(bad));
  });
  it("allows exactly 20 helpers", () => {
    const helpers = Object.fromEntries(Array.from({ length: 20 }, (_, i) => ["h" + i, "1." + i]));
    assert.equal(Object.keys(validateMetrics({ helpers })!.helpers!).length, 20);
  });
  it("validateCheckin carries metrics and drops bad ones but keeps the heartbeat", () => {
    assert.equal(JSON.parse(validateCheckin({ agent: "a", metrics: { cpu_pct: 3 } }).metrics_json!).cpu_pct, 3);
    assert.equal(validateCheckin({ agent: "a", metrics: { cpu_pct: "x" } }).metrics_json, null);
    assert.equal(validateCheckin({ agent: "a" }).metrics_json, null);
  });
  it("parseMetrics survives garbage", () => {
    assert.equal(parseMetrics("{not json"), null);
    assert.equal(parseMetrics(null), null);
    assert.equal(parseMetrics('{"cpu_pct":"x"}'), null);
  });
});

describe("F175 storage round trip", () => {
  it("stores metrics with a server receive time and exposes them on the view", async () => {
    const e = { OPS_DB: createMemoryD1() } as unknown as Env;
    await recordCheckin(e, validateCheckin({ agent: "pc-health", kind: "host", host: "paperclip-pc", metrics: { ...good, at: "1999-01-01T00:00:00Z" } }), T0);
    const rows = await listCheckins(e, T0 + 60_000);
    assert.equal(rows?.length, 1);
    assert.equal(rows![0].metrics?.cpu_pct, 12);
    assert.equal(rows![0].metrics?.at, new Date(T0).toISOString());
    assert.deepEqual(rows![0].metrics?.helpers, { git: "2.47.0", node: "v22.1.0" });
  });
  it("back-compat: a check-in with no metrics works and a later one does not erase earlier metrics", async () => {
    const e = { OPS_DB: createMemoryD1() } as unknown as Env;
    await recordCheckin(e, validateCheckin({ agent: "old" }), T0);
    assert.equal((await listCheckins(e, T0))![0].metrics, null);
    await recordCheckin(e, validateCheckin({ agent: "pc-health", metrics: { cpu_pct: 7 } }), T0);
    await recordCheckin(e, validateCheckin({ agent: "pc-health" }), T0 + 60_000);
    const row = (await listCheckins(e, T0 + 60_000))!.find((r) => r.agent === "pc-health")!;
    assert.equal(row.metrics?.cpu_pct, 7);
  });
  it("adds the column to a table created before F175", async () => {
    const raw = new DatabaseSync(":memory:");
    raw.exec(`CREATE TABLE agent_checkins (agent TEXT PRIMARY KEY, kind TEXT NOT NULL, host TEXT, version TEXT, rules_version TEXT, status TEXT NOT NULL, note TEXT, interval_min INTEGER NOT NULL, lane TEXT NOT NULL DEFAULT 'system', rules_json TEXT, first_seen_at TEXT NOT NULL, last_seen_at TEXT NOT NULL)`);
    raw.exec(`INSERT INTO agent_checkins VALUES ('legacy','agent',NULL,NULL,NULL,'ok',NULL,30,'system',NULL,'2026-12-20T01:00:00Z','2026-12-20T01:00:00Z')`);
    const e = { OPS_DB: createMemoryD1(raw) } as unknown as Env;
    assert.equal((await listCheckins(e, T0))![0].metrics, null);
    await recordCheckin(e, validateCheckin({ agent: "legacy", metrics: { disk_free_pct: 50 } }), T0);
    assert.equal((await listCheckins(e, T0))![0].metrics?.disk_free_pct, 50);
  });
});

describe("F175 pcHealth thresholds", () => {
  it("disk and cpu levels", () => {
    assert.equal(diskLevel(4.9, 500), "bad");
    assert.equal(diskLevel(5, 500), "warn");
    assert.equal(diskLevel(9.9, 500), "warn");
    assert.equal(diskLevel(10, 19.9), "warn");
    assert.equal(diskLevel(undefined, 19.9), "warn");
    assert.equal(diskLevel(10, 20), "ok");
    assert.equal(cpuLevel(90), "ok");
    assert.equal(cpuLevel(90.1), "warn");
  });
  it("fills disk, cpu, sleep and helpers from the newest fresh PC check-in with metrics", () => {
    const m = (o: object, at = new Date(T0).toISOString()) => ({ ...o, at });
    const p = pcHealth([
      view({ agent: "pc-health", metrics: m(good) }),
      view({ agent: "node", version: "v20.0.0" }),
      view({ agent: "cloud", host: "nous-fly", metrics: m({ cpu_pct: 99 }) }),
    ], T0 + 60_000);
    assert.deepEqual(p.fields.map((f) => [f.key, f.value]), [
      ["heartbeat", "2026-12-20T02:00:00Z"], ["disk", "42.3% free · 180 GB free"], ["cpu", "12% recent average"], ["sleep", "Awake"],
    ]);
    assert.deepEqual(p.not_reported, []);
    assert.equal(p.level, "ok");
    assert.equal(p.uptime_hours, 52.5);
    // reported helper versions merge in; a check-in's own version wins
    assert.deepEqual(p.helpers.map((h) => [h.agent, h.version]), [["git", "2.47.0"], ["node", "v20.0.0"], ["pc-health", null]]);
  });
  it("flags warn and bad", () => {
    const at = new Date(T0).toISOString();
    assert.equal(pcHealth([view({ metrics: { disk_free_pct: 8, at } })], T0).level, "warn");
    assert.equal(pcHealth([view({ metrics: { disk_free_pct: 3, disk_free_gb: 50, at } })], T0).level, "bad");
    assert.equal(pcHealth([view({ metrics: { cpu_pct: 95, at } })], T0).level, "warn");
    assert.equal(pcHealth([view({ metrics: { disk_free_gb: 15, at } })], T0).fields[1].level, "warn");
  });
  it("shrinks not_reported to what is missing; unknown sleep still counts as reported", () => {
    const at = new Date(T0).toISOString();
    assert.deepEqual(pcHealth([view({ metrics: { cpu_pct: 1, sleep_state: "unknown", at } })], T0).not_reported, ["disk"]);
    assert.equal(pcHealth([view({ metrics: { sleep_state: "sleep_blocked", at } })], T0).fields[3].value, "Sleep blocked by a running task");
  });
  it("ignores metrics that are too old or from the future, and keeps the old behaviour without metrics", () => {
    const old = new Date(T0 - METRICS_MAX_AGE_MS - 1000).toISOString();
    assert.deepEqual(pcHealth([view({ metrics: { cpu_pct: 1, at: old } })], T0).not_reported, ["disk", "cpu", "sleep"]);
    assert.deepEqual(pcHealth([view({ metrics: { cpu_pct: 1, at: new Date(T0 + 3_600_000).toISOString() } })], T0).not_reported, ["disk", "cpu", "sleep"]);
    const p = pcHealth([view({ agent: "pc-agent", version: "1.2" })], T0);
    assert.deepEqual(p.not_reported, ["disk", "cpu", "sleep"]);
    assert.equal(p.level, null);
  });
  it("picks the newest metrics when two PC check-ins carry them", () => {
    const a = view({ agent: "a", metrics: { cpu_pct: 10, at: new Date(T0 - 60_000).toISOString() } });
    const b = view({ agent: "b", metrics: { cpu_pct: 20, at: new Date(T0).toISOString() } });
    assert.equal(pcHealth([a, b], T0).fields[2].value, "20% recent average");
  });
});

describe("F175 page block", () => {
  it("renders metrics text only through h()", () => {
    assert.match(HUB_JS, /Numbers received/);
    assert.doesNotMatch(HUB_JS, /innerHTML\s*=\s*[^;]*p\.fields/);
  });

  it("refuses helper names and versions that fail the patient-data filter; heartbeat still records", () => {
    const bad = "Jane Citizen UMRN A1234567";
    assert.throws(() => validateMetrics({ helpers: { node: bad } }), /invalid_metrics/);
    assert.throws(() => validateMetrics({ helpers: { Jane: "Citizen UMRN A1234567" } }), /invalid_metrics/);
    const c = validateCheckin({ agent: "a", status: "ok", metrics: { cpu_pct: 3, helpers: { node: bad } } });
    assert.equal(c.metrics_json, null, "whole metrics object dropped");
    assert.equal(c.agent, "a", "check-in itself is kept");
    assert.ok(!JSON.stringify(c).includes("A1234567"));
    assert.deepEqual(validateMetrics({ helpers: { node: "v22.1.0" } }), { helpers: { node: "v22.1.0" } });
    assert.equal(parseMetrics(JSON.stringify({ helpers: { node: bad } })), null, "stored bad data reads as null");
  });
});
