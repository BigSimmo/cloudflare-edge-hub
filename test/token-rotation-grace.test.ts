import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.ts";
import { requireBearerAuth } from "../src/security.ts";

// Made-up fixture values only.
const CURRENT = "fixture-current-token";
const NEXT = "fixture-next-token";

function env(extra: Record<string, unknown> = {}) {
  return {
    EDGE_HUB_TOKEN: CURRENT,
    WEBHOOK_SECRET: "fixture-webhook",
    TELEGRAM_BOT_TOKEN: "fixture",
    TELEGRAM_CHAT_ID: "fixture",
    ...extra,
  } as any;
}

const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;

async function status(path: string, token: string | null, e: any): Promise<number> {
  const headers: Record<string, string> = {};
  if (token !== null) headers.authorization = "Bearer " + token;
  const res = await worker.fetch(new Request("https://edge.joshsimpson.me" + path, { headers }), e, ctx);
  return res.status;
}

describe("EDGE_HUB_TOKEN_NEXT rotation grace", () => {
  it("unset: only the current token is accepted (unchanged behaviour)", async () => {
    const e = env();
    assert.notEqual(await status("/api/status", CURRENT, e), 401);
    assert.equal(await status("/api/status", NEXT, e), 401);
    assert.equal(await status("/api/status", null, e), 401);
  });

  it("blank NEXT never authorizes", async () => {
    const e = env({ EDGE_HUB_TOKEN_NEXT: "   " });
    assert.notEqual(await status("/api/status", CURRENT, e), 401);
    assert.equal(await status("/api/status", "   ", e), 401);
    const res = requireBearerAuth(new Request("https://x/", { headers: { authorization: "Bearer x" } }), CURRENT, "   ");
    assert.equal(res?.status, 401);
  });

  it("set: both current and next tokens are accepted on HTTP routes", async () => {
    const e = env({ EDGE_HUB_TOKEN_NEXT: NEXT });
    assert.notEqual(await status("/api/status", CURRENT, e), 401);
    assert.notEqual(await status("/api/status", NEXT, e), 401);
    assert.equal(await status("/api/status", "fixture-wrong-token", e), 401);
  });

  it("set: both tokens are accepted on /mcp", async () => {
    const e = env({ EDGE_HUB_TOKEN_NEXT: NEXT });
    for (const [tok, want] of [[CURRENT, 200], [NEXT, 200], ["fixture-wrong-token", 401]] as const) {
      const res = await worker.fetch(
        new Request("https://edge.joshsimpson.me/mcp", {
          method: "POST",
          headers: { authorization: "Bearer " + tok, "content-type": "application/json" },
          body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
        }),
        e,
        ctx,
      );
      assert.equal(res.status, want, "token case " + want);
    }
  });

  it("set: dashboard bearer fallback accepts both tokens", async () => {
    const e = env({ EDGE_HUB_TOKEN_NEXT: NEXT });
    const cur = await status("/dashboard-api/health", CURRENT, e);
    const nxt = await status("/dashboard-api/health", NEXT, e);
    const bad = await status("/dashboard-api/health", "fixture-wrong-token", e);
    assert.notEqual(cur, 401);
    assert.equal(nxt, cur);
    assert.notEqual(bad, cur);
  });
});
