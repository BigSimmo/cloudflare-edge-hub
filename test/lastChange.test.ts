import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import { recordChange } from "../src/hubChanges.ts";
import { lastChangeLine } from "../src/lastChange.ts";
import { hasProtectedWording } from "../src/alertSettings.ts";
import { composeAlertDetail } from "../src/incidents.ts";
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

const NOW = Date.parse("2026-12-24T10:00:00Z");
const mkEnv = () => ({ OPS_DB: createMemoryD1() }) as unknown as Env;
const merge = (n: number, title: string, at: string, repo = "BigSimmo/mcp-servers") =>
  ({ id: `merge:${repo}#${n}`, kind: "merge" as const, repo, ref: "main", title, at });

describe("last change line on an alert", () => {
  it("names the newest change before the outage, in Perth time, with one undo step", async () => {
    const env = mkEnv();
    await recordChange(env, merge(1, "Older", "2026-12-23T01:00:00Z"), NOW);
    await recordChange(env, merge(2, "Tidy mail search", "2026-12-24T04:05:00Z"), NOW);
    await recordChange(env, merge(3, "After it broke", "2026-12-24T09:30:00Z"), NOW);
    const line = await lastChangeLine(env, "monitor:mail-mcp-tools", Date.parse("2026-12-24T09:00:00Z"), NOW);
    assert.match(line, /^Last change: merged "Tidy mail search" \(mcp-servers 2\), 24 Dec, 12:05 Perth, may not be live\. To undo: .+\.$/);
  });
  it("ignores a staging deploy and says when nothing is recorded", async () => {
    const env = mkEnv();
    await recordChange(env, { id: "deploy:BigSimmo/Ward-Flow:1", kind: "deploy", repo: "BigSimmo/Ward-Flow", ref: "live", title: "staging", env: "staging", at: "2026-12-24T04:00:00Z" }, NOW);
    assert.equal(await lastChangeLine(env, "monitor:ward-flow-backend", NOW, NOW), "Last change: none recorded in the past 7 days.");
  });
  it("never trips the protected-wording check, so alert settings still apply", async () => {
    const env = mkEnv();
    await recordChange(env, merge(9, "Tidy the guard and backups", "2026-12-24T04:00:00Z"), NOW);
    const line = await lastChangeLine(env, "monitor:mail-mcp", NOW, NOW);
    assert.match(line, /merged a change \(mcp-servers 9\)/);
    assert.equal(hasProtectedWording(line), false);
  });
  it("gives up on a hanging database", async () => {
    assert.equal(await lastChangeLine({ OPS_DB: { prepare: () => ({ run: () => new Promise(() => {}) }), exec: () => new Promise(() => {}) } } as unknown as Env, "monitor:mail-mcp", NOW, NOW), "");
  });
  it("adds nothing for a check with no known source, no database, or a database fault", async () => {
    assert.equal(await lastChangeLine(mkEnv(), "monitor:psychiatry-tools", NOW, NOW), "");
    assert.equal(await lastChangeLine(mkEnv(), "monitor:constructor", NOW, NOW), "");
    assert.equal(await lastChangeLine({} as Env, "monitor:mail-mcp", NOW, NOW), "");
    assert.equal(await lastChangeLine({ OPS_DB: { prepare() { throw new Error("down"); } } } as unknown as Env, "monitor:mail-mcp", NOW, NOW), "");
  });
  it("the change line never pushes out the next steps", () => {
    const tail = `Last change: x. To undo: y. ${"step ".repeat(60)}END`;
    assert.match(composeAlertDetail("head", "impact ".repeat(200), tail, 1000), /END$/);
  });
});
