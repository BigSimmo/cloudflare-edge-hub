import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { changeFromGithubEvent, recordChange, listChanges } from "../src/hubChanges.ts";
import { buildHubSummary } from "../src/hub.ts";
import { HUB_JS } from "../src/hubPage.ts";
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




const NOW = Date.parse("2026-12-19T12:00:00Z");
const mkEnv = () => ({ OPS_DB: createMemoryD1() }) as unknown as Env;
const repository = { full_name: "BigSimmo/agent-estate" };
const mergedPr = (over: Record<string, unknown> = {}) => ({
  action: "closed", repository,
  pull_request: { number: 7, title: "Add change feed", merged: true, merged_at: "2026-12-19T11:00:00Z", base: { ref: "review-base" }, ...over },
});

describe("changeFromGithubEvent", () => {
  it("records a merged PR", () => {
    const r = changeFromGithubEvent("pull_request", mergedPr())!;
    assert.deepEqual(r, { id: "merge:BigSimmo/agent-estate#7", kind: "merge", repo: "BigSimmo/agent-estate", ref: "review-base", title: "Add change feed", at: "2026-12-19T11:00:00.000Z" });
  });
  it("ignores closed-not-merged and other actions", () => {
    assert.equal(changeFromGithubEvent("pull_request", mergedPr({ merged: false })), null);
    assert.equal(changeFromGithubEvent("pull_request", { ...mergedPr(), action: "opened" }), null);
  });
  it("records a successful deploy workflow, ignores non-deploy and failed", () => {
    const wf = (name: string, conclusion: string) => ({ action: "completed", repository, workflow_run: { id: 99, name, conclusion, updated_at: "2026-12-19T10:00:00Z" } });
    const ok = changeFromGithubEvent("workflow_run", wf("Deploy to prod", "success"))!;
    assert.equal(ok.kind, "deploy");
    assert.equal(ok.id, "deploy:BigSimmo/agent-estate:99");
    assert.equal(ok.title, "Deploy to prod");
    assert.equal(changeFromGithubEvent("workflow_run", wf("CI tests", "success")), null);
    assert.equal(changeFromGithubEvent("workflow_run", wf("Deploy to prod", "failure")), null);
  });
  it("records a successful deployment_status only", () => {
    const ds = (state: string) => ({ repository, deployment_status: { state, created_at: "2026-12-19T09:00:00Z" }, deployment: { id: 5, environment: "production" } });
    const r = changeFromGithubEvent("deployment_status", ds("success"))!;
    assert.equal(r.id, "deploy:BigSimmo/agent-estate:5");
    assert.equal(r.title, "production");
    assert.equal(changeFromGithubEvent("deployment_status", ds("failure")), null);
  });
  it("redacts secrets in the title", () => {
    const r = changeFromGithubEvent("pull_request", mergedPr({ title: "rotate key ghp_abcdefghijklmnopqrstuvwxyz0123456789 now" }))!;
    assert.ok(!r.title.includes("ghp_abcdefghijkl"), r.title);
  });
  it("replaces a patient-looking title with PR #n", () => {
    const r = changeFromGithubEvent("pull_request", mergedPr({ title: "Fix for patient John Smith DOB 01/02/1980 MRN 1234567" }))!;
    assert.equal(r.title, "PR #7");
  });
  it("truncates to 100 chars", () => {
    assert.equal(changeFromGithubEvent("pull_request", mergedPr({ title: "x".repeat(300) }))!.title.length, 100);
  });
});

describe("change feed storage", () => {
  it("does not duplicate a redelivered webhook", async () => {
    const env = mkEnv();
    const row = changeFromGithubEvent("pull_request", mergedPr())!;
    await recordChange(env, row, NOW);
    await recordChange(env, row, NOW);
    assert.equal((await listChanges(env, NOW)).items.length, 1);
  });
  it("excludes items older than 24 h and lists newest first", async () => {
    const env = mkEnv();
    const mk = (n: number, at: string) => ({ id: `merge:r#${n}`, kind: "merge" as const, repo: "r", ref: "main", title: `t${n}`, at });
    await recordChange(env, mk(1, "2026-12-18T11:00:00Z"), NOW); // 25 h old
    await recordChange(env, mk(2, "2026-12-19T01:00:00Z"), NOW);
    await recordChange(env, mk(3, "2026-12-19T09:00:00Z"), NOW);
    const out = await listChanges(env, NOW);
    assert.deepEqual(out.items.map((i) => i.title), ["t3", "t2"]);
    assert.equal(out.as_of, new Date(NOW).toISOString());
  });
  it("prunes rows older than 7 days on insert", async () => {
    const env = mkEnv();
    await recordChange(env, { id: "merge:r#1", kind: "merge", repo: "r", ref: "m", title: "old", at: "2026-12-01T00:00:00Z" }, NOW);
    await recordChange(env, { id: "merge:r#2", kind: "merge", repo: "r", ref: "m", title: "new", at: "2026-12-19T10:00:00Z" }, NOW);
    const n = await env.OPS_DB!.prepare("SELECT COUNT(*) AS n FROM change_feed").first<{ n: number }>();
    assert.equal(n!.n, 1);
  });
});

describe("summary integration", () => {
  it("includes changes and still builds when D1 throws", async () => {
    const env = mkEnv();
    await recordChange(env, changeFromGithubEvent("pull_request", mergedPr())!, NOW);
    const s = await buildHubSummary(env, NOW);
    assert.equal((s as any).changes.items.length, 1);
    const bad = { OPS_DB: { prepare() { throw new Error("d1 down"); }, async exec() { throw new Error("d1 down"); } } } as unknown as Env;
    const s2 = await buildHubSummary(bad, NOW);
    assert.deepEqual((s2 as any).changes.items, []);
    assert.ok((s2 as any).changes.error);
  });
  it("page script has the change panel", () => {
    assert.ok(HUB_JS.includes("What changed (24 h)") && HUB_JS.includes("No merges or deploys in the last 24 h"));
  });
});
