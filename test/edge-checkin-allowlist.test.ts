import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { handleMcp } from "../src/mcp.ts";
import { isToolAllowedForClient } from "../src/clientPolicy.ts";
import type { ClientProfileId, Env } from "../src/types.ts";

const HUB_TOKEN = "fixture-hub-token-17a";
const SEARCH_TOKEN = "fixture-hermes-search-token-0123456789abcdef";

function makeEnv(): Env {
  return {
    EDGE_HUB_TOKEN: HUB_TOKEN,
    EDGE_CLIENT_TOKENS: JSON.stringify({ "hermes-cloud-search": SEARCH_TOKEN }),
    WEBHOOK_SECRET: "fixture-webhook",
    TELEGRAM_BOT_TOKEN: "fixture",
    TELEGRAM_CHAT_ID: "fixture",
    OAUTH_KV: {
      async get() { return null; },
      async put() {},
      async delete() {},
    },
  } as unknown as Env;
}

const HEARTBEAT_PROFILES: ClientProfileId[] = [
  "dot",
  "hermes-cloud",
  "openclaw",
  "grok",
  "pc-operator",
  "hermes-local",
  "antigravity-local",
  "claude-local",
  "codex-local",
];

const DENIED_PROFILES: ClientProfileId[] = [
  "anonymous",
  "hermes-cloud-search",
  "openclaw-search",
  "grok-search",
  "dot-search",
];

describe("Privacy 17a: edge_checkin allowlist", () => {
  it("allows edge_checkin only for named signed-in agent profiles", () => {
    const env = makeEnv();
    for (const profile of HEARTBEAT_PROFILES) {
      assert.equal(isToolAllowedForClient(profile, "edge_checkin", env), true, `${profile} should allow edge_checkin`);
    }
    for (const profile of DENIED_PROFILES) {
      assert.equal(isToolAllowedForClient(profile, "edge_checkin", env), false, `${profile} must deny edge_checkin`);
    }
  });

  it("lists edge_checkin for hermes-cloud and refuses anonymous and search bearer on /mcp", async () => {
    const env = makeEnv();

    const listAllowed = await handleMcp(
      new Request("https://edge.joshsimpson.me/mcp", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          authorization: `Bearer ${HUB_TOKEN}`,
          "x-edge-client-id": "hermes-cloud",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      }),
      env,
    );
    assert.equal(listAllowed.status, 200);
    const allowedNames = ((await listAllowed.json()) as { result: { tools: Array<{ name: string }> } }).result.tools.map((t) => t.name);
    assert.equal(allowedNames.includes("edge_checkin"), true);

    for (const [label, token, client] of [
      ["anonymous-no-header", HUB_TOKEN, undefined],
      ["anonymous-explicit", HUB_TOKEN, "anonymous"],
      ["search-bearer", SEARCH_TOKEN, undefined],
      ["search-bearer-spoof-header", SEARCH_TOKEN, "hermes-cloud"],
      ["search-profile-header", HUB_TOKEN, "hermes-cloud-search"],
    ] as const) {
      const headers: Record<string, string> = {
        "content-type": "application/json",
        authorization: `Bearer ${token}`,
      };
      if (client) headers["x-edge-client-id"] = client;

      const listResp = await handleMcp(
        new Request("https://edge.joshsimpson.me/mcp", {
          method: "POST",
          headers,
          body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
        }),
        env,
      );
      const listNames = ((await listResp.json()) as { result: { tools: Array<{ name: string }> } }).result.tools.map((t) => t.name);
      assert.equal(listNames.includes("edge_checkin"), false, `${label} must not list edge_checkin`);

      const callResp = await handleMcp(
        new Request("https://edge.joshsimpson.me/mcp", {
          method: "POST",
          headers,
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 3,
            method: "tools/call",
            params: { name: "edge_checkin", arguments: { agent: "hermes-cloud", status: "ok" } },
          }),
        }),
        env,
      );
      const callBody = (await callResp.json()) as { error?: { code: number; message: string } };
      assert.equal(callBody.error?.code, -32003, `${label} must be denied`);
      assert.match(callBody.error?.message || "", /client_tool_denied/, `${label} error message`);
    }
  });
});
