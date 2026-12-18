import { describe, it } from "node:test";
import assert from "node:assert/strict";
import worker from "../src/index.ts";
import { requireBearerAuth } from "../src/security.ts";

// Made-up fixture values only.
const CURRENT = "fixture-current-token";
const NEXT = "fixture-next-token";
const SCOPED = "fixture-search-client-token";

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
    assert.equal(await status("/api/estop", CURRENT, e), 200);
    assert.equal(await status("/api/estop", NEXT, e), 401);
    assert.equal(await status("/api/estop", null, e), 401);
  });

  it("blank NEXT never authorizes", async () => {
    const e = env({ EDGE_HUB_TOKEN_NEXT: "   " });
    assert.equal(await status("/api/estop", CURRENT, e), 200);
    assert.equal(await status("/api/estop", "   ", e), 401);
    const res = requireBearerAuth(new Request("https://x/", { headers: { authorization: "Bearer x" } }), CURRENT, "   ");
    assert.equal(res?.status, 401);
  });

  it("set: both current and next tokens are accepted on HTTP routes", async () => {
    const e = env({ EDGE_HUB_TOKEN_NEXT: NEXT });
    assert.equal(await status("/api/estop", CURRENT, e), 200);
    assert.equal(await status("/api/estop", NEXT, e), 200);
    assert.equal(await status("/api/estop", "fixture-wrong-token", e), 401);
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
    assert.equal(await status("/dashboard", CURRENT, e), 200);
    assert.equal(await status("/dashboard", NEXT, e), 200);
    assert.equal(await status("/dashboard", "fixture-wrong-token", e), 401);
  });

  it("gives both shared bearers the same tools without granting a header-selected profile", async () => {
    const e = env({
      EDGE_HUB_TOKEN_NEXT: NEXT,
      EDGE_CLIENT_TOKENS: JSON.stringify({ "openclaw-search": SCOPED }),
    });
    const tools = async (bearer: string) => {
      const response = await worker.fetch(new Request("https://edge.invalid/mcp", {
        method: "POST",
        headers: { authorization: `Bearer ${bearer}`, "x-edge-client-id": "pc-operator" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }), e, ctx);
      assert.equal(response.status, 200);
      const body = await response.json() as { result: { tools: { name: string }[] } };
      return body.result.tools.map(tool => tool.name);
    };

    const currentTools = await tools(CURRENT);
    assert.deepEqual(await tools(NEXT), currentTools);
    assert.ok(!currentTools.includes("search_everywhere"));
    assert.ok(!currentTools.includes("edge_pc_cmd_enqueue"));
    const scopedTools = await tools(SCOPED);
    assert.ok(scopedTools.includes("search_everywhere"));
    assert.ok(!scopedTools.includes("edge_pc_cmd_enqueue"));
    assert.equal(await status("/dashboard", SCOPED, e), 401);
  });

  it("rejects a scoped credential map that reuses the next shared token", async () => {
    const e = env({
      EDGE_HUB_TOKEN_NEXT: NEXT,
      EDGE_CLIENT_TOKENS: JSON.stringify({ "openclaw-search": NEXT, "grok-search": SCOPED }),
    });
    assert.equal(await status("/api/estop", SCOPED, e), 500);
  });

  it("requires the primary credential while the secondary one is staged", async () => {
    const e = env({ EDGE_HUB_TOKEN: "", EDGE_HUB_TOKEN_NEXT: NEXT });
    assert.equal(await status("/api/estop", NEXT, e), 500);
    assert.equal(await status("/dashboard", NEXT, e), 401);
  });
});
