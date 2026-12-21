// F10: per-agent search bearers (EDGE_CLIENT_TOKENS). All values below are made-up fixtures.
import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.ts";
import { authenticateSearchToken } from "../src/clientPolicy.ts";

const SHARED = "fixture-shared-hub-token";
const HERMES = "fixture-hermes-search-token-0123456789abcdef";
const DOT = "fixture-dot-search-token-0123456789abcdef0000";

function env(tokens?: unknown, extra: Record<string, unknown> = {}) {
  return {
    EDGE_HUB_TOKEN: SHARED,
    WEBHOOK_SECRET: "fixture-webhook",
    TELEGRAM_BOT_TOKEN: "fixture",
    TELEGRAM_CHAT_ID: "fixture",
    ...(tokens === undefined ? {} : { EDGE_CLIENT_TOKENS: typeof tokens === "string" ? tokens : JSON.stringify(tokens) }),
    ...extra,
  } as any;
}
const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
const GOOD = { "hermes-cloud-search": HERMES, "dot-search": DOT };

async function mcp(e: any, token: string, method: string, params?: unknown, client?: string) {
  const headers: Record<string, string> = { authorization: "Bearer " + token, "content-type": "application/json" };
  if (client) headers["x-edge-client-id"] = client;
  const res = await worker.fetch(
    new Request("https://edge.joshsimpson.me/mcp", { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) }),
    e,
    ctx,
  );
  return { status: res.status, body: res.status === 200 ? ((await res.json()) as any) : null };
}

describe("F10 search bearers", () => {
  it("a search bearer lists only search_everywhere", async () => {
    for (const tok of [HERMES, DOT]) {
      const r = await mcp(env(GOOD), tok, "tools/list");
      assert.equal(r.status, 200);
      assert.deepEqual(r.body.result.tools.map((t: { name: string }) => t.name), ["search_everywhere"]);
    }
  });

  it("a search bearer cannot call any other tool", async () => {
    const r = await mcp(env(GOOD), HERMES, "tools/call", { name: "edge_status", arguments: {} });
    assert.equal(r.status, 200);
    assert.equal(r.body.error.code, -32003);
  });

  it("x-edge-client-id cannot widen a search bearer", async () => {
    for (const client of ["pc-operator", "hermes-cloud", "openclaw"]) {
      const r = await mcp(env(GOOD), HERMES, "tools/list", undefined, client);
      assert.deepEqual(r.body.result.tools.map((t: { name: string }) => t.name), ["search_everywhere"], client);
    }
  });

  it("search bearers are refused off /mcp", async () => {
    for (const path of ["/api/status", "/api/checkin", "/dashboard-api/health"]) {
      const res = await worker.fetch(new Request("https://edge.joshsimpson.me" + path, { headers: { authorization: "Bearer " + HERMES } }), env(GOOD), ctx);
      assert.equal(res.status, 401, path);
    }
  });

  it("unknown or wrong bearers stay 401", async () => {
    assert.equal((await mcp(env(GOOD), "fixture-wrong-token-0123456789abcdefghij", "tools/list")).status, 401);
    assert.equal((await mcp(env(), HERMES, "tools/list")).status, 401);
  });

  it("malformed config fails closed for every bearer", async () => {
    const bad: unknown[] = [
      "not json",
      "[]",
      { "hermes-cloud-search": HERMES, "pc-operator": DOT }, // unknown profile
      { "hermes-cloud-search": HERMES, "dot-search": "short" }, // too short
      { "hermes-cloud-search": HERMES, "dot-search": HERMES }, // duplicate
      { "hermes-cloud-search": HERMES, "dot-search": 42 }, // non-string
      { "hermes-cloud-search": HERMES, "dot-search": "fixture with space 0123456789abcdef" }, // non-printable/space
    ];
    for (const cfg of bad) {
      assert.equal((await mcp(env(cfg), HERMES, "tools/list")).status, 401, JSON.stringify(cfg));
    }
  });

  it("a search token equal to the shared or next hub token disables search bearers", async () => {
    const longShared = "fixture-long-shared-hub-token-0123456789";
    const e1 = env({ "hermes-cloud-search": longShared, "dot-search": DOT }, { EDGE_HUB_TOKEN: longShared });
    assert.equal(await authenticateSearchToken(new Request("https://x/", { headers: { authorization: "Bearer " + DOT } }), e1), null);
    const e2 = env({ "hermes-cloud-search": HERMES, "dot-search": DOT }, { EDGE_HUB_TOKEN_NEXT: DOT });
    assert.equal(await authenticateSearchToken(new Request("https://x/", { headers: { authorization: "Bearer " + HERMES } }), e2), null);
  });

  it("the shared hub token keeps its full tool list (unchanged behaviour)", async () => {
    const withTokens = await mcp(env(GOOD), SHARED, "tools/list");
    const without = await mcp(env(), SHARED, "tools/list");
    assert.equal(withTokens.status, 200);
    assert.deepEqual(withTokens.body.result.tools.map((t: { name: string }) => t.name), without.body.result.tools.map((t: { name: string }) => t.name));
    assert.ok(withTokens.body.result.tools.length > 1);
  });
});
