import { describe, it, mock } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import worker from "../src/index.ts";
import { collectCheckinObservations } from "../src/incidents.ts";
import { buildHubSummary, listCheckins, recordCheckin, validateCheckin } from "../src/hub.ts";
import { buildDocsRegisterView, docsRegisterLight, parseDocsRegisterNote } from "../src/docsRegister.ts";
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
const NOW = Date.parse("2026-12-21T06:00:00Z");
const counts = { missing: 0, gap: 4, behind: 9, "broken-links": 0, "review-due": 10, unchecked: 0, ok: 0 };
const mkNote = (over: Record<string, unknown> = {}) => JSON.stringify({ asOf: "2026-12-21", areas: 23, ...counts, ...over });
const SAMPLE = '{"asOf":"2026-12-21","areas":23,"missing":0,"gap":4,"behind":9,"broken-links":0,"review-due":10,"unchecked":0,"ok":0}';
const post = (e: Env, body: object) => worker.fetch(new Request("https://edge.example/api/checkin", {
  method: "POST", headers: { authorization: "Bearer tok" }, body: JSON.stringify(body),
}), { ...e, EDGE_HUB_TOKEN: "tok" } as Env, {} as ExecutionContext);
const view = (note: string | null, seenMs = NOW - 3600_000) =>
  buildDocsRegisterView({ note, version: "abc1234", last_seen_at: new Date(seenMs).toISOString() }, NOW);

describe("docs register", () => {
  it("parses the exact agent-estate note", () => {
    const p = parseDocsRegisterNote(SAMPLE);
    assert.equal(p?.as_of, "2026-12-21");
    assert.equal(p?.areas, 23);
    assert.equal(p?.counts.behind, 9);
  });

  it("rejects malformed notes without throwing or echoing content", () => {
    for (const bad of [null, "", "not json", "[]", "null", '{"asOf":"x"}', mkNote({ areas: 22 }), mkNote({ gap: -1, areas: 21 }),
      mkNote({ gap: "4" }), mkNote({ asOf: "2026-13-45" }), mkNote({ ok: undefined }), "<img src=x onerror=alert(1)>", "x".repeat(500)]) {
      assert.equal(parseDocsRegisterNote(bad as string | null), null, String(bad).slice(0, 30));
    }
    const v = view("<script>alert(1)</script>");
    assert.equal(v.state, "unreadable");
    assert.equal(v.light, "grey");
    assert.doesNotMatch(JSON.stringify(v), /script/);
  });

  it("applies the light rules", () => {
    assert.equal(view(mkNote()).light, "amber");
    assert.equal(view(mkNote({ missing: 1, gap: 3 })).light, "red");
    assert.equal(docsRegisterLight({ ...counts, gap: 0, behind: 0, "review-due": 0, ok: 23 }, 23), "green");
    assert.equal(view(mkNote({ gap: 0, behind: 0, "review-due": 0, ok: 23 })).light, "green");
    for (const k of ["gap", "behind", "broken-links", "review-due", "unchecked"]) {
      assert.equal(view(mkNote({ gap: 0, behind: 0, "review-due": 0, ok: 22, [k]: 1 })).light, "amber", k);
    }
    // Not green unless every area is ok.
    assert.equal(view(mkNote({ gap: 0, behind: 0, "review-due": 0, ok: 0, unchecked: 0, areas: 0 })).light, "amber");
  });

  it("shows plain-English counts and the as-of date", () => {
    const v = view(mkNote());
    assert.equal(v.summary, "4 gaps · 9 behind · 10 due for review");
    assert.equal(v.as_of, "2026-12-21");
    assert.equal(view(mkNote({ gap: 0, behind: 0, "review-due": 0, "broken-links": 1, unchecked: 2, ok: 20 })).summary, "1 broken link · 2 unchecked");
    assert.equal(view(mkNote({ gap: 0, behind: 0, "review-due": 0, ok: 23 })).summary, "All areas up to date");
  });

  it("goes grey when stale (over 8 days) or never connected", () => {
    assert.equal(view(mkNote(), NOW - 7 * 86400_000).state, "connected");
    const stale = view(mkNote(), NOW - 9 * 86400_000);
    assert.equal(stale.state, "stale");
    assert.equal(stale.light, "grey");
    const none = buildDocsRegisterView(null, NOW);
    assert.equal(none.light, "grey");
    assert.equal(none.summary, "Not connected yet");
  });

  it("is stored by /api/checkin with its note, and excluded from agents, rules and alerts", async () => {
    const e = env();
    const res = await post(e, { agent: "docs-register", kind: "source", version: "abc1234", note: SAMPLE });
    assert.equal(res.status, 200);
    await recordCheckin(e, validateCheckin({ agent: "other-agent", kind: "agent" }), NOW);
    const rows = await listCheckins(e, NOW);
    assert.equal(rows?.find((r) => r.agent === "docs-register")?.note, SAMPLE);
    const s = await buildHubSummary(e, Date.now());
    assert.equal(s.docs_register.state, "connected");
    assert.equal(s.docs_register.light, "amber");
    assert.ok(!s.tiles.agents.items.some((a) => a.agent === "docs-register"));
    assert.ok(s.tiles.agents.items.some((a) => a.agent === "ai-rules"));
    assert.ok(!s.tiles.rules.items.some((a) => a.agent === "docs-register"));
    assert.ok(!s.problems.includes("docs_register"));
    assert.ok(!(await collectCheckinObservations(e, Date.now())).some((o) => o.key.includes("docs-register")));
    assert.ok(!s.needs_you.items.some((i) => JSON.stringify(i).includes("docs-register")));
  });

  it("does not stand in for the ai-rules source", async () => {
    const e = env();
    await post(e, { agent: "docs-register", kind: "source", version: "abc1234", note: SAMPLE });
    const s = await buildHubSummary(e, Date.now());
    assert.equal(s.tiles.rules.source_files, 0);
    assert.equal(s.tiles.agents.items.find((a) => a.agent === "ai-rules")?.observed, "stale");
  });

  it("stores a malformed note safely and shows it as unreadable", async () => {
    const e = env();
    const res = await post(e, { agent: "docs-register", kind: "source", version: "abc1234", note: "<b>{oops" });
    assert.equal(res.status, 200);
    const s = await buildHubSummary(e, Date.now());
    assert.equal(s.docs_register.state, "unreadable");
    assert.equal(s.docs_register.light, "grey");
  });
});
