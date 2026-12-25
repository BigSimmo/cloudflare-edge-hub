import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, describe, it } from "node:test";
import { recordCheckin, validateCheckin } from "../src/hub.ts";
import { runRepairThenAlert } from "../src/incidents.ts";
import { ensureOpsSchema } from "../src/opsDb.ts";
import { PC_LINK_TARGETS } from "../src/pcLink.ts";
import { perthClock } from "../src/pcAlerts.ts";
import type { Env, ProbeResult } from "../src/types.ts";

function memoryD1(): D1Database {
  const db = new DatabaseSync(":memory:");
  const prepare = (sql: string) => {
    let params: unknown[] = [];
    const st = {
      bind(...a: unknown[]) { params = a; return st; },
      async run() { return { success: true, meta: { changes: Number(db.prepare(sql).run(...(params as [])).changes) } }; },
      async all() { return { success: true, results: db.prepare(sql).all(...(params as [])), meta: {} }; },
      async first() { return db.prepare(sql).get(...(params as [])) ?? null; },
      async raw() { return []; },
    };
    return st;
  };
  return {
    prepare,
    async batch(stmts: Array<{ run(): Promise<unknown> }>) { const out = []; for (const s of stmts) out.push(await s.run()); return out; },
    async exec(sql: string) { db.exec(sql); return { count: 1, duration: 1 }; },
  } as unknown as D1Database;
}

function memoryKV(): KVNamespace {
  const m = new Map<string, string>();
  return {
    async get(k: string) { return m.get(k) ?? null; },
    async put(k: string, v: string) { m.set(k, String(v)); },
    async delete(k: string) { m.delete(k); },
    async list({ prefix = "" } = {}) { return { keys: [...m.keys()].filter((k) => k.startsWith(prefix)).map((name) => ({ name })), list_complete: true, cursor: "" }; },
  } as unknown as KVNamespace;
}

const MIN = 60_000;
const NOON = Date.parse("2026-12-26T04:00:30Z"); // 12:00 Perth
const realFetch = globalThis.fetch;

/** A made-up PC seen through the hub's own 5-minute cycle. `sent` holds every Telegram message. */
class Rig {
  env = {
    OPS_DB: memoryD1(), OAUTH_KV: memoryKV(), HUB_STATE: { idFromName: () => "primary", get: () => ({ recentStop: async () => null }) },
    TELEGRAM_BOT_TOKEN: "123456:TEST_BOT_TOKEN", TELEGRAM_CHAT_ID: "-100123",
  } as unknown as Env;
  now = NOON;
  pcOn = true;
  reporting = true;
  drives: string[] | undefined = [];
  uptime = 100;
  sent: string[] = [];
  private lastReport = -Infinity;

  async cycle(): Promise<string[]> {
    const before = this.sent.length;
    if (this.pcOn && this.reporting && this.now - this.lastReport >= 15 * MIN) {
      this.lastReport = this.now;
      await recordCheckin(this.env, validateCheckin({
        agent: "pc-health-metrics", kind: "host", status: "ok", interval_min: 15, host: "paperclip-pc",
        metrics: { cpu_pct: 5, uptime_hours: this.uptime, ...(this.drives ? { missing_drives: this.drives } : {}) },
      }), this.now);
    }
    const probes = [...PC_LINK_TARGETS].map((target) => ({ target, url: "https://x.invalid", ok: this.pcOn, code: this.pcOn ? 200 : 530, latencyMs: 1 })) as unknown as ProbeResult[];
    const db = (await ensureOpsSchema(this.env))!;
    for (const p of probes) {
      await db.prepare("INSERT INTO monitor_history (checked_at, target, url, ok, code, latency_ms, error) VALUES (?,?,?,?,?,?,?)")
        .bind(new Date(this.now).toISOString(), p.target, p.url, p.ok ? 1 : 0, p.code, 1, null).run();
    }
    // The PC being off has its own alert, tested elsewhere; only these two are under test here.
    const all = new Set(probes.map((p) => p.target));
    const run = await runRepairThenAlert(this.env, probes, this.now, all);
    assert.deepEqual([run?.skipped, run?.errors], [null, 0]);
    this.now += 5 * MIN;
    return this.sent.slice(before);
  }
  async minutes(n: number): Promise<string[]> {
    const out: string[] = [];
    for (let i = 0; i < n / 5; i++) out.push(...await this.cycle());
    return out;
  }
}

describe("PC alerts", () => {
  let rig: Rig;
  beforeEach(() => {
    rig = new Rig();
    globalThis.fetch = (async (_url: unknown, init?: { body?: string }) => {
      const body = JSON.parse(init?.body ?? "{}") as { text?: string };
      if (body.text) rig.sent.push(body.text);
      return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 });
    }) as typeof fetch;
  });
  afterEach(() => { globalThis.fetch = realFetch; });

  it("a healthy PC, and one that is off or asleep for hours, say nothing", async () => {
    assert.deepEqual(await rig.minutes(120), []);
    rig.pcOn = false;
    assert.deepEqual(await rig.minutes(10 * 60), []);
    // Back on, but the report job needs a while to start: 40 minutes is still quiet.
    rig.pcOn = true;
    rig.reporting = false;
    assert.deepEqual(await rig.minutes(40), []);
    rig.reporting = true;
    assert.deepEqual(await rig.minutes(120), []);
  });

  it("D: missing gives one alert however long it lasts, then one message when it is back", async () => {
    await rig.minutes(30);
    rig.drives = ["D"];
    const down = await rig.minutes(6 * 60);
    assert.equal(down.length, 1);
    assert.deepEqual(down, ["RED: The PC can't see its D: drive. Noticed at 12:45 pm Perth. What it means: Agent work folders on D: can't be used, and jobs that need them fail."]);
    rig.drives = [];
    assert.deepEqual(await rig.minutes(6 * 60), ["OK: the PC can see its D: drive again."]);
  });

  it("D: isn't reported just after start-up, from an old report, or from a sender that doesn't look", async () => {
    rig.drives = ["D"];
    rig.uptime = 0.1;
    assert.deepEqual(await rig.minutes(15), []);
    rig.drives = undefined;
    assert.deepEqual(await rig.minutes(60), []);
    // The hub keeps the newest metrics it was given, here a missing drive, while later reports carry none.
    rig.drives = ["D"];
    rig.uptime = 100;
    await rig.cycle();
    rig.pcOn = false;
    assert.deepEqual(await rig.minutes(300), []);
  });

  it("one bad reading just after waking is not a missing drive, even hours apart", async () => {
    await rig.minutes(30);
    for (let night = 0; night < 3; night++) {
      rig.pcOn = false;
      assert.deepEqual(await rig.minutes(8 * 60), []);
      rig.pcOn = true;
      rig.drives = ["D"];
      assert.deepEqual(await rig.minutes(15), []);
      if (night < 2) rig.drives = [];
      else rig.pcOn = false;
      assert.deepEqual(await rig.minutes(60), []);
    }
  });

  it("says which day when a fault was first noticed on another day", () => {
    assert.equal(perthClock(NOON, NOON + 60 * MIN), "12:00 pm Perth");
    assert.equal(perthClock(NOON, NOON + 24 * 60 * MIN), "12:00 pm on 26 Dec Perth");
  });

  it("another missing letter is not D:", async () => {
    rig.drives = ["E"];
    assert.deepEqual(await rig.minutes(60), []);
  });

  it("an open D: alert stays open while the PC is off, and isn't repeated when it returns still missing", async () => {
    rig.drives = ["D"];
    assert.equal((await rig.minutes(30)).length, 1);
    rig.pcOn = false;
    assert.deepEqual(await rig.minutes(180), []);
    rig.pcOn = true;
    assert.deepEqual(await rig.minutes(180), []);
  });

  it("reports stopping while the PC is on give one alert after about 50 minutes, then one when they return", async () => {
    await rig.minutes(60);
    rig.reporting = false;
    assert.deepEqual(await rig.minutes(35), []);
    const down = await rig.minutes(10 * 60);
    assert.equal(down.length, 1);
    assert.match(down[0], /^RED: The PC is on but its health reports have stopped\./);
    rig.reporting = true;
    assert.deepEqual(await rig.minutes(60), ["OK: the PC's health reports are working again."]);
  });

  it("reports that stopped before the PC slept count only from when it is back on", async () => {
    await rig.minutes(30);
    rig.reporting = false;
    await rig.minutes(20);
    rig.pcOn = false;
    assert.deepEqual(await rig.minutes(8 * 60), []);
    rig.pcOn = true;
    assert.deepEqual(await rig.minutes(35), []);
    assert.equal((await rig.minutes(60)).length, 1);
  });

  it("a PC that keeps dropping off isn't called on", async () => {
    await rig.minutes(30);
    rig.reporting = false;
    for (let i = 0; i < 40; i++) {
      rig.pcOn = i % 4 !== 0;
      assert.deepEqual(await rig.cycle(), []);
    }
  });

  it("refuses anything but single drive letters", () => {
    const metrics = (missing_drives: unknown) => validateCheckin({ agent: "pc-health-metrics", kind: "host", metrics: { cpu_pct: 1, missing_drives } }).metrics_json;
    assert.equal(metrics(["D", "D"]), '{"cpu_pct":1,"missing_drives":["D"]}');
    for (const bad of ["D", ["d"], ["D:\\"], ["DE"], [1], ["A", "B", "C", "D", "E", "F"]]) assert.equal(metrics(bad), null);
  });
});
