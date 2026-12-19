import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { expiryTasks, perthDay, readHubDailyReport, runHubDailyChecks, versionReport } from "../src/hubDaily.ts";
import { observeCheckin, validateCheckin } from "../src/hub.ts";
import type { Env } from "../src/types.ts";

const now = Date.parse("2026-12-19T01:00:00Z");
const checkin = (seen: number) => observeCheckin({
  ...validateCheckin({ agent: "example", version: "1.0", interval_min: 15 }),
  first_seen_at: new Date(seen).toISOString(),
  last_seen_at: new Date(seen).toISOString(),
}, now);

describe("Hub daily checks", () => {
  it("uses Perth dates and gives the same renewal distinct 30- and 14-day task keys", () => {
    assert.equal(perthDay(Date.parse("2026-12-19T16:00:00Z")), "2026-12-20");
    const expiry = [{ id: "renewals:test-card", expiresOn: "2027-01-18" }];
    assert.equal(expiryTasks(expiry, "2026-12-18").length, 0);
    assert.equal(expiryTasks(expiry, "2026-12-19")[0].key, "expiry:renewals:test-card:2027-01-18:30");
    assert.equal(expiryTasks(expiry, "2027-01-04")[0].key, "expiry:renewals:test-card:2027-01-18:14");
  });

  it("compares the expected version only with fresh check-ins", () => {
    const registry = [{ id: "example", expectedVersion: "2.0" }];
    assert.equal(versionReport(registry, [checkin(now)])[0].state, "drift");
    assert.equal(versionReport(registry, [checkin(now - 31 * 60_000)])[0].state, "unreported");
  });

  it("checks Outlook with a store-list tool call and treats an MCP error as a failed read", async (t) => {
    const config = {
      HUB_REGISTRY_CHECKS: JSON.stringify({ agents: [], connections: ["outlook-local"], expiries: [] }),
      OAUTH_KV: { get: () => null, put: t.mock.fn() },
      MAIL_MCP_URL: "https://mail.example.test",
      MAIL_MCP_TOKEN: "fixture",
      CF_ACCESS_CLIENT_ID: "fixture",
      CF_ACCESS_CLIENT_SECRET: "fixture",
    };
    const remote = t.mock.method(globalThis, "fetch", async (input, init) => {
      assert.equal(input, "https://mail.example.test/mcp");
      assert.equal(init?.redirect, "manual");
      assert.deepEqual(JSON.parse(String(init?.body)).params, { name: "outlook_stores", arguments: {} });
      return Response.json({ id: 1, result: { content: [{ type: "text", text: "private fixture" }] } });
    });

    const env = config as unknown as Env;
    await runHubDailyChecks(env, async () => [], now);
    const report = () => JSON.parse(config.OAUTH_KV.put.mock.calls.at(-1)!.arguments[1]);
    assert.deepEqual(report().connections, [{ id: "outlook-local", state: "ok" }]);
    assert.equal(JSON.stringify(report()).includes("private fixture"), false);

    remote.mock.mockImplementation(async () => Response.json({ id: 1, result: { isError: true } }));
    await runHubDailyChecks(env, async () => [], now + 86_400_000);
    assert.deepEqual(report().connections, [{ id: "outlook-local", state: "failed" }]);
    assert.equal(report().taskErrors, 1);
  });

  it("performs real read-only probe calls through the bound clients and reuses task keys", async () => {
    const stored = new Map<string, string>();
    const requests: { route: string; method: string; key?: string }[] = [];
    let failResponse = true;
    const env = {
      HUB_REGISTRY_CHECKS: JSON.stringify({
        agents: [{ id: "example", expectedVersion: "2.0" }],
        connections: ["paperclip", "clinical-rag", "unconfigured-example"],
        expiries: [{ id: "renewals:test-card", expiresOn: "2027-01-18" }],
      }),
      OAUTH_KV: {
        get(key: string, type?: string) {
          const value = stored.get(key);
          return value && type === "json" ? JSON.parse(value) : value ?? null;
        },
        put(key: string, value: string) { stored.set(key, value); },
      },
      PAPERCLIP_API_KEY: "shared-fixture",
      PAPERCLIP_ALERTS_API_KEY: "dedicated-fixture",
      PAPERCLIP_PUBLIC_URL: "https://paperclip.example.test",
      PAPERCLIP_COMPANY_ID: "test",
      PAPERCLIP_SERVICE: { fetch(url: string, init: RequestInit) {
        const route = new URL(url).pathname;
        const body = init.body ? JSON.parse(String(init.body)) : null;
        assert.equal(new Headers(init.headers).get("authorization"), "Bearer dedicated-fixture");
        requests.push({ route, method: init.method ?? "GET", key: body?.idempotencyKey });
        if (route.endsWith("/agents")) return new Response("unavailable", { status: 503 });
        if (failResponse && body.title.startsWith("Reconnect")) {
          failResponse = false;
          throw new Error("reply lost after issue create");
        }
        return Response.json({ id: body.idempotencyKey });
      } },
      PUBLIC_RAG_SEARCH: { search() {
        requests.push({ route: "public-library", method: "read" });
        return { chunks: [] };
      } },
    } as unknown as Env;
    const rows = () => Promise.resolve([checkin(now)]);
    await runHubDailyChecks(env, rows, now);
    await runHubDailyChecks(env, rows, now);
    const report = await readHubDailyReport(env) as { taskErrors: number; connections: unknown[] };
    assert.equal(report.taskErrors, 0);
    assert.deepEqual(report.connections, [
      { id: "paperclip", state: "failed" },
      { id: "clinical-rag", state: "ok" },
      { id: "unconfigured-example", state: "unconfigured" },
    ]);
    const creates = requests.filter((entry) => entry.method === "POST");
    assert.deepEqual(creates.map((entry) => entry.key), [
      "josa-951:expiry:renewals:test-card:2027-01-18:30", "josa-951:version:example",
      "josa-951:reconnect:paperclip", "josa-951:reconnect:paperclip",
    ]);
    assert.equal(requests.filter((entry) => entry.method === "GET").length, 2);
    assert.equal(requests.filter((entry) => entry.method === "read").length, 2);
    const count = requests.length;
    await runHubDailyChecks(env, rows, now);
    assert.equal(requests.length, count);
    stored.set("estop:global", "corrupt");
    await runHubDailyChecks(env, rows, now + 86_400_000);
    assert.equal(requests.length, count);
  });

  it("puts an overdue registry item on the radar, assigns its owner once, and flags deployed drift", async () => {
    const owner = "a53bcbbb-cc3a-4adf-90ff-c0f055fb53e1";
    const stored = new Map<string, string>();
    const tasks: Record<string, string>[] = [];
    const env = {
      HUB_REGISTRY_CHECKS: JSON.stringify({
        agents: [{ id: "example", expectedVersion: "2.0" }],
        connections: [],
        expiries: [{ id: "renewals:fixture", expiresOn: "2026-12-18", ownerAgentId: owner }],
      }),
      OAUTH_KV: {
        get(key: string, type?: string) {
          const value = stored.get(key);
          return value && type === "json" ? JSON.parse(value) : value ?? null;
        },
        put(key: string, value: string) { stored.set(key, value); },
      },
      PAPERCLIP_API_KEY: "shared-fixture",
      PAPERCLIP_ALERTS_API_KEY: "dedicated-fixture",
      PAPERCLIP_PUBLIC_URL: "https://paperclip.example.test",
      PAPERCLIP_COMPANY_ID: "test",
      PAPERCLIP_SERVICE: { fetch(_url: string, init: RequestInit) {
        assert.equal(init.method, "POST");
        tasks.push(JSON.parse(String(init.body)));
        return Response.json({ id: String(tasks.length) });
      } },
    } as unknown as Env;
    await runHubDailyChecks(env, async () => [checkin(now)], now);
    await runHubDailyChecks(env, async () => [checkin(now + 86_400_000)], now + 86_400_000);
    const report = await readHubDailyReport(env) as {
      expiryRadar: { id: string; days: number; state: string }[];
      versions: { id: string; state: string }[];
      taskErrors: number;
    };
    assert.equal(report.taskErrors, 0);
    assert.deepEqual(report.expiryRadar, [{ id: "renewals:fixture", days: -2, state: "expired" }]);
    assert.equal(report.versions.find((row) => row.id === "example")?.state, "drift");
    const notices = tasks.filter((task) => task.idempotencyKey.includes(":expiry:"));
    assert.equal(notices.length, 1);
    assert.equal(notices[0].assigneeAgentId, owner);
    assert.match(notices[0].title, /expired/i);
  });
});
