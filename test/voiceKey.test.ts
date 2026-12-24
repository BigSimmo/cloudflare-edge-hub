import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import worker from "../src/index.ts";
import { EdgeHubState } from "../src/state.ts";
import type { Env, InboxItem } from "../src/types.ts";

// The iPhone shortcut's voice-only key. All names, keys and text are made up.
const SHARED = "fixture-main-hub-key-0000000000000001";
const VOICE = "fixture-voice-only-key-000000000001";
const sha = (t: string) => createHash("sha256").update(t).digest("hex");
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;

function memKV(): KVNamespace {
  const m = new Map<string, string>();
  return {
    async get(k: string) { return m.get(k) ?? null; }, async put(k: string, v: string) { m.set(k, v); }, async delete(k: string) { m.delete(k); },
    async list() { return { keys: [...m.keys()].map((name) => ({ name })), list_complete: true, cursor: "" }; },
  } as unknown as KVNamespace;
}
function memD1(): D1Database {
  const db = new DatabaseSync(":memory:");
  const stmt = (sql: string, args: any[] = []): any => ({
    bind: (...a: any[]) => stmt(sql, a),
    run: async () => { if (!args.length && /;\s*\S/.test(sql)) { db.exec(sql); return { success: true, meta: { changes: 0 } }; } const r = db.prepare(sql).run(...args); return { success: true, meta: { changes: Number(r.changes) } }; },
    first: async () => db.prepare(sql).get(...args) ?? null,
    all: async () => ({ success: true, results: db.prepare(sql).all(...args), meta: {} }),
  });
  return { prepare: (sql: string) => stmt(sql), batch: async (list: any[]) => Promise.all(list.map((s) => s.run())), exec: async (sql: string) => { db.exec(sql); } } as unknown as D1Database;
}

function setup(extra: Record<string, unknown> = {}) {
  const db = new DatabaseSync(":memory:");
  let state!: EdgeHubState;
  const env = {
    HUB_STATE: { idFromName: () => "primary", get: () => state },
    OAUTH_KV: memKV(), OPS_DB: memD1(), INTAKE_QUEUE: { async send() {} },
    EDGE_HUB_TOKEN: SHARED, MAIL_MCP_TOKEN: "fixture", MAIL_MCP_URL: "https://mail-mcp.example.test",
    TELEGRAM_BOT_TOKEN: "fixture", TELEGRAM_CHAT_ID: "fixture",
    HUB_VOICE_KEYS: JSON.stringify({ phone: sha(VOICE) }),
    ...extra,
  } as unknown as Env;
  state = new EdgeHubState({
    blockConcurrencyWhile: (fn: () => Promise<void>) => fn(),
    storage: {
      async get() { return undefined; }, async put() {},
      sql: { exec(q: string, ...a: any[]) { if (!a.length && /CREATE TABLE/.test(q)) return void db.exec(q); const rows = db.prepare(q).all(...a); return { toArray: () => rows, one: () => rows[0] }; } },
      transactionSync: (fn: () => unknown) => fn(),
    },
  } as unknown as DurableObjectState, env);
  const rows = () => db.prepare("SELECT * FROM inbox_items ORDER BY rowid").all() as unknown as InboxItem[];
  return { env, state, rows };
}
async function post(env: Env, path: string, key: string, body: unknown, headers: Record<string, string> = {}, method = "POST") {
  const res = await worker.fetch(new Request(`https://edge.joshsimpson.me${path}`, {
    method, headers: { authorization: `Bearer ${key}`, "content-type": "application/json", ...headers }, ...(method === "GET" ? {} : { body: JSON.stringify(body) }),
  }), env, ctx);
  return { status: res.status, body: (await res.json().catch(() => null)) as any };
}

describe("voice-only key", () => {
  const AI = { run: async (model: string) => (model.includes("whisper") ? { text: "Buy a new kettle" } : { response: "" }) };
  const note = { audio_base64: "AAAA" };
  it("saves a voice note and opens nothing else", async () => {
    const { env, rows } = setup({ AI });
    assert.equal((await post(env, "/api/voice-note", VOICE, note)).status, 202);
    assert.equal(rows().length, 1);
    for (const [path, method] of [["/api/voice-note", "GET"], ["/mcp", "POST"], ["/api/status", "GET"], ["/api/inbox", "GET"], ["/api/inbox/enqueue", "POST"], ["/api/approvals", "GET"],
      ["/api/backups", "GET"], ["/api/share", "POST"], ["/api/estop", "GET"], ["/api/estop", "POST"], ["/api/checkin", "POST"], ["/api/agent/ask", "GET"], ["/hub-api/summary", "GET"], ["/dashboard-api/estop", "GET"]]) {
      assert.equal((await post(env, path, VOICE, note, {}, method)).status, 401, `${method} ${path}`);
    }
  });
  it("refuses a wrong key, no setting, and a key listed twice; the main key still works", async () => {
    const off = (HUB_VOICE_KEYS: string | undefined) => setup({ AI, HUB_VOICE_KEYS }).env;
    assert.equal((await post(setup({ AI }).env, "/api/voice-note", "wrong", note)).status, 401);
    assert.equal((await post(off(undefined), "/api/voice-note", VOICE, note)).status, 401);
    assert.equal((await post(off("not json"), "/api/voice-note", VOICE, note)).status, 401);
    assert.equal((await post(off(JSON.stringify({ a: sha(VOICE), b: sha(VOICE) })), "/api/voice-note", VOICE, note)).status, 401);
    assert.equal((await post(off(undefined), "/api/voice-note", SHARED, note)).status, 202);
  });
});
