import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import worker from "../src/index.ts";
import { listCheckins } from "../src/hub.ts";
import { parseCheckinKeys } from "../src/checkinKeys.ts";
import type { Env } from "../src/types.ts";

// Made-up fixture values only.
const MAIN = "fixture-main-token";
const KEY_A = "fixture-key-docs-register";
const KEY_B = "fixture-key-other";
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const KEYS = JSON.stringify({ "docs-register": sha(KEY_A), other: sha(KEY_B) });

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

function mkEnv(extra: Record<string, unknown> = {}) {
  return { OPS_DB: createMemoryD1(), EDGE_HUB_TOKEN: MAIN, ...extra } as unknown as Env;
}
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;

function call(e: Env, path: string, token: string | null, body: unknown = { agent: "docs-register", status: "ok" }, method = "POST") {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (token !== null) headers.authorization = "Bearer " + token;
  const init: RequestInit = { method, headers };
  if (method !== "GET") init.body = JSON.stringify(body);
  return worker.fetch(new Request("https://edge.joshsimpson.me" + path, init), e, ctx);
}

describe("per-consumer check-in keys (HUB_CHECKIN_KEYS)", () => {
  it("accepts the right key for its own agent and records the check-in", async () => {
    const e = mkEnv({ HUB_CHECKIN_KEYS: KEYS });
    const res = await call(e, "/api/checkin", KEY_A);
    assert.equal(res.status, 200);
    const rows = (await listCheckins(e, Date.now())) ?? [];
    assert.ok(rows.some((r) => r.agent === "docs-register"));
  });

  it("rejects the right key when body.agent is a different agent", async () => {
    const e = mkEnv({ HUB_CHECKIN_KEYS: KEYS });
    assert.equal((await call(e, "/api/checkin", KEY_A, { agent: "other", status: "ok" })).status, 401);
    assert.equal((await call(e, "/api/checkin", KEY_A, { agent: "unlisted", status: "ok" })).status, 401);
    assert.equal((await call(e, "/api/checkin", KEY_B, { agent: "docs-register", status: "ok" })).status, 401);
    assert.equal((await call(e, "/api/checkin", "fixture-wrong", {agent: "docs-register"})).status, 401);
  });

  it("answers 401, never 500, for a non-object or malformed body", async () => {
    const e = mkEnv({ HUB_CHECKIN_KEYS: KEYS });
    for (const raw of ["not json", "[1]", "null"]) {
      const res = await worker.fetch(
        new Request("https://edge.joshsimpson.me/api/checkin", { method: "POST", headers: { authorization: `Bearer ${KEY_A}`, "content-type": "application/json" }, body: raw }),
        e,
        { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext,
      );
      assert.equal(res.status, 401, raw);
    }
  });

  it("is rejected exactly like an unknown key on every other route", async () => {
    const e = mkEnv({ HUB_CHECKIN_KEYS: KEYS });
    for (const [path, method] of [
      ["/api/estop/stop", "POST"],
      ["/api/estop", "GET"],
      ["/api/status", "GET"],
      ["/api/approvals", "GET"],
      ["/api/checkin", "GET"],
      ["/api/docs", "POST"],
      ["/api/backup-gate", "POST"],
      ["/hub-api/summary", "GET"],
      ["/hub-api/v3", "GET"],
      ["/mcp", "POST"],
    ] as const) {
      const keyed = await call(e, path, KEY_A, { agent: "docs-register" }, method);
      const unknown = await call(e, path, "fixture-unknown", { agent: "docs-register" }, method);
      assert.equal(keyed.status, unknown.status, `${method} ${path}`);
      assert.ok(keyed.status === 401 || keyed.status === 403, `${method} ${path} -> ${keyed.status}`);
      assert.equal(await keyed.text(), await unknown.text(), `${method} ${path} body`);
    }
  });

  it("does not let a key submit admin-audit, rules fingerprints or retirement", async () => {
    const e = mkEnv({ HUB_CHECKIN_KEYS: KEYS });
    assert.equal((await call(e, "/api/checkin", KEY_A, { agent: "docs-register", kind: "admin-audit" })).status, 401);
    assert.equal((await call(e, "/api/checkin", KEY_A, { agent: "docs-register", status: "retired" })).status, 401);
  });

  it("malformed or missing config turns the feature off", async () => {
    for (const bad of [undefined, "", "not json", "[]", "null", '{"docs-register":"nothex"}', JSON.stringify({ "docs-register": KEY_A })]) {
      const e = mkEnv(bad === undefined ? {} : { HUB_CHECKIN_KEYS: bad });
      assert.equal((await call(e, "/api/checkin", KEY_A)).status, 401, String(bad));
      assert.equal((await call(e, "/api/checkin", MAIN)).status, 200, "main token unaffected: " + String(bad));
    }
    assert.equal(parseCheckinKeys("{bad"), null);
    assert.equal(parseCheckinKeys(KEYS)?.size, 2);
  });

  it("leaves the main token working exactly as before", async () => {
    const e = mkEnv({ HUB_CHECKIN_KEYS: KEYS });
    assert.equal((await call(e, "/api/checkin", MAIN, { agent: "anything", status: "ok" })).status, 200);
    assert.equal((await call(e, "/api/estop", MAIN, {}, "GET")).status, 200);
    assert.equal((await call(e, "/api/checkin", null)).status, 401);
  });

  it("never logs the key", async () => {
    const e = mkEnv({ HUB_CHECKIN_KEYS: KEYS });
    const logs: string[] = [];
    const orig = console.log;
    console.log = (...a: unknown[]) => { logs.push(a.map(String).join(" ")); };
    try { await call(e, "/api/checkin", KEY_A); } finally { console.log = orig; }
    const joined = logs.join("\n");
    assert.ok(joined.includes("docs-register"));
    assert.ok(!joined.includes(KEY_A) && !joined.includes(sha(KEY_A)));
  });
});
