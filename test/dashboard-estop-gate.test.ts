import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.ts";
import type { Env } from "../src/types.ts";

// Made-up fixture values only.
const TOKEN = "fixture-main-token";
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;

/** `touched` records any state object, workflow, queue or browser use: a refused request must not reach them. */
function mkEnv(kv: Record<string, string> = {}, unreadable = false, recentStop: string | null | undefined = undefined) {
  const store = new Map(Object.entries(kv));
  const touched: string[] = [];
  const spy = (name: string) => new Proxy({}, { get: (_t, p) => (touched.push(`${name}.${String(p)}`), () => { throw new Error("fixture: not available"); }) });
  const env = {
    OAUTH_KV: {
      async get(k: string) {
        if (unreadable) throw new Error("fixture: KV down");
        return store.get(k) ?? null;
      },
      async put(k: string, v: string) { store.set(k, v); },
      async delete(k: string) { store.delete(k); },
      async list() { return { keys: [], list_complete: true }; },
    },
    EDGE_HUB_TOKEN: TOKEN,
    HUB_STATE: recentStop === undefined ? spy("HUB_STATE") : { idFromName: () => "p", get: () => ({ async recentStop() { return recentStop; } }) },
    EDGE_WORKFLOW: spy("EDGE_WORKFLOW"),
    INTAKE_QUEUE: spy("INTAKE_QUEUE"),
    BROWSER: spy("BROWSER"),
  } as unknown as Env;
  return { env, touched };
}
const call = (env: Env, path: string, body: unknown = {}, method = "POST") =>
  worker.fetch(
    new Request("https://edge.joshsimpson.me" + path, {
      method,
      headers: { authorization: "Bearer " + TOKEN, "content-type": "application/json" },
      ...(method === "GET" ? {} : { body: JSON.stringify(body) }),
    }),
    env,
    ctx,
  );
const STOPPED = {
  "estop:global": JSON.stringify({ stopped: true, reason: "synthetic", setAt: new Date().toISOString(), until_cleared: true }),
};
const WRITES: Array<[string, unknown]> = [
  ["/dashboard-api/monitor/check", {}],
  ["/dashboard-api/inbox/enqueue", { title: "t", body: "b", target: "paperclip" }],
  ["/dashboard-api/inbox/flush", {}],
  ["/dashboard-api/inbox/fixture-1/ack", {}],
  ["/dashboard-api/browser/markdown", { url: "https://example.com/" }],
  ["/dashboard-api/workflow/run", { kind: "ping" }],
  ["/dashboard-api/email/test", { from: "a@example.test", subject: "s", dryRun: false }],
  ["/dashboard-api/some-future-route", {}],
  ["/api/browser/markdown", { url: "https://example.com/" }],
  ["/api/share/create", { filename: "a.txt", content: "x" }],
];

describe("hub writes during an emergency stop", () => {
  it("refuses every dashboard write while stopped, before any work starts", async () => {
    for (const [path, body] of WRITES) {
      const { env, touched } = mkEnv(STOPPED);
      assert.equal((await call(env, path, body)).status, 423, path);
      assert.deepEqual(touched, [], path);
    }
  });

  it("refuses them when the stop state cannot be read", async () => {
    for (const [path, body] of WRITES) {
      const { env, touched } = mkEnv({}, true);
      assert.equal((await call(env, path, body)).status, 423, path);
      assert.deepEqual(touched, [], path);
    }
  });

  it("lets them through when there is no stop", async () => {
    for (const [path, body] of WRITES) {
      const status = await call(mkEnv({}, false, null).env, path, body).then((r) => r.status, () => 500);
      assert.notEqual(status, 423, path);
    }
  });

  it("refuses them when a stop was just pressed and KV does not show it yet", async () => {
    for (const [path, body] of [...WRITES, ["/api/pc-cmd/flush", {}], ["/api/inbox/flush", {}], ["/api/workflows/run", { kind: "ping" }]] as typeof WRITES) {
      const { env, touched } = mkEnv({}, false, "newer-stop");
      assert.equal((await call(env, path, body)).status, 423, path);
      assert.deepEqual(touched, [], path);
    }
  });

  it("keeps the stop buttons and the status page working during a stop", async () => {
    const { env } = mkEnv(STOPPED);
    assert.equal((await call(env, "/dashboard-api/estop", {}, "GET")).status, 200);
    assert.notEqual((await call(env, "/dashboard-api/estop/stop", { reason: "synthetic" })).status, 423);
    assert.equal((await call(env, "/dashboard-api/estop/agents/stop", { agent: "fixture-agent" })).status, 200);
  });
});
