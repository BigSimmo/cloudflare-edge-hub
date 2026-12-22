import assert from "node:assert/strict";
import test from "node:test";
import * as hub from "../src/index.ts";
import * as entry from "../src/entry.ts";
import { AGENT_STOP_KEY_PREFIX, ESTOP_KV_KEY, setGlobalEstop, stopAgent } from "../src/estop.ts";
import type { Env } from "../src/types.ts";

const url = "https://switchboard.internal/status";

function fixture() {
  const values = new Map<string, string>();
  const env = {
    OAUTH_KV: {
      get: async (k: string) => values.get(k) ?? null,
      put: async (k: string, v: string) => values.set(k, v),
      list: async ({prefix}: {prefix: string}) => ({
        keys: [...values.keys()].filter(k => k.startsWith(prefix)).map(name => ({ name })),
        list_complete: true,
      }),
    },
  } as unknown as Env;
  return { env, values };
}

async function status(env: Env) {
  const before = Date.now();
  const res = await new entry.SwitchboardStops({} as ExecutionContext, env).fetch(new Request(url));
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("cache-control"), "no-store");
  const { at, ...flags } = await res.json() as Record<string, unknown>;
  assert.ok(typeof at === "number" && at >= before && at <= Date.now());
  assert.deepEqual(Object.keys(flags).sort(), ["global", "hermes", "openclaw"]);
  return flags;
}

test("entry keeps public handlers and classes, adding only private stops, observer and scheduled check", async () => {
  const { SwitchboardStops, SwitchboardObserver, ...exports } = entry;
  assert.equal(typeof SwitchboardObserver, "function");
  assert.deepEqual(exports, { ...hub, default: { ...hub.default, scheduled: entry.default.scheduled } });
  const reader = new SwitchboardStops({} as ExecutionContext, {} as Env);
  for (const req of [new Request(url + "?extra"), new Request("https://other.invalid/status"),
    new Request(url + "/"), new Request(url, { method: "POST" })]) {
    assert.ok((await reader.fetch(req)).status >= 400);
  }
});

test("only the five-minute tick adds a watchdog check and all ticks reach the hub", async t => {
  const original = t.mock.method(hub.default, "scheduled", async () => {});
  const pending: Promise<unknown>[] = [];
  const ctx = { waitUntil: (work: Promise<unknown>) => pending.push(work) } as unknown as ExecutionContext;
  for (const cron of ["0 1 * * *", "*/5 * * * *"]) {
    const tick = { cron, scheduledTime: Date.now() } as ScheduledController;
    const env = {} as Env;
    await entry.default.scheduled(tick, env, ctx);
    assert.deepEqual(original.mock.calls.at(-1)?.arguments, [tick, env, ctx]);
    assert.equal(pending.length, cron.startsWith("*/5") ? 1 : 0);
  }
  assert.equal(original.mock.callCount(), 2);
  await Promise.all(pending);
});

test("private stop response is read-only, scoped and free of agent metadata", async () => {
  for (const agent of ["pc", "codex", "switchboard", "switchboard-pc", "OpenClaw", "openclaw-cloud",
    "Hermes", "hermes-local", "hermes-cloud", "openclaw-local", "unrelated"]) {
    const { env, values } = fixture();
    assert.ok((await stopAgent(env, { agent, reason: "internal fixture", setBy: "test" })).ok, agent);
    const original = new Map(values);
    assert.deepEqual(await status(env), {
      global: ["pc", "codex", "switchboard", "switchboard-pc"].includes(agent),
      openclaw: ["OpenClaw", "openclaw-cloud"].includes(agent),
      hermes: ["Hermes", "hermes-local"].includes(agent),
    }, agent);
    assert.deepEqual(values, original);
  }
});

test("global stop, corrupt record, broken listing or unavailable storage all stop the pair", async () => {
  const { env, values } = fixture();
  assert.deepEqual(await status(env), { global: false, openclaw: false, hermes: false });
  await setGlobalEstop(env, { reason: "internal fixture", setBy: "test", source: "edge-api" });
  assert.equal((await status(env)).global, true);
  values.set(ESTOP_KV_KEY, "{");
  assert.equal((await status(env)).global, true);
  const other = fixture();
  other.values.set(AGENT_STOP_KEY_PREFIX + "hermes-local", "{");
  assert.equal((await status(other.env)).global, true);
  assert.equal((await status({} as Env)).global, true);
  const broken = { OAUTH_KV: { get: async () => null, list: async () => { throw Error(); } } };
  assert.equal((await status(broken as unknown as Env)).global, true);
});

test("a failed watchdog check reaches the crash reporter", async t => {
  t.mock.method(hub.default, "scheduled", async () => {});
  const reports: string[] = [];
  const env = {
    BACKUPS_R2: { get: async () => { throw new Error("synthetic R2 failure"); } },
    TAIL_MONITOR: { fetch: async (_url: string, init: { body: string }) => { reports.push(init.body); return new Response(); } },
  } as unknown as Env;
  const pending: Promise<unknown>[] = [];
  const ctx = { waitUntil: (work: Promise<unknown>) => pending.push(work) } as unknown as ExecutionContext;
  await entry.default.scheduled({ cron: "*/5 * * * *", scheduledTime: Date.now() } as ScheduledController, env, ctx);
  await assert.rejects(Promise.all(pending));
  assert.equal(reports.length, 1);
  assert.equal(JSON.parse(reports[0]).path, "scheduled:switchboard_watchdog");
});
