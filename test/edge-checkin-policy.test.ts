import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { describe, it } from "node:test";
import {
  CLIENT_TOOL_ALLOWLISTS,
  isToolAllowedForClient,
} from "../src/clientPolicy.ts";
import { handleMcp } from "../src/mcp.ts";
import type { ClientProfileId, Env } from "../src/types.ts";

const HEARTBEAT_PROFILES: ClientProfileId[] = [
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
  "dot",
  "hermes-cloud-search",
  "openclaw-search",
  "grok-search",
  "dot-search",
];

function createCheckinEnv(): Env {
  const sqlite = new DatabaseSync(":memory:");
  const db = {
    prepare(sql: string) {
      const make = (bound: unknown[]) => ({
        async first() {
          return sqlite.prepare(sql).get(...bound) ?? null;
        },
        async all() {
          return { results: sqlite.prepare(sql).all(...bound) };
        },
        async run() {
          const res = sqlite.prepare(sql).run(...bound);
          return { meta: { changes: Number(res.changes ?? 0) } };
        },
      });
      return {
        bind(...args: unknown[]) {
          return make(args);
        },
        async first() {
          return make([]).first();
        },
        async all() {
          return make([]).all();
        },
        async run() {
          return make([]).run();
        },
      };
    },
    async batch(stmts: Array<{ run: () => Promise<unknown> }>) {
      const out = [];
      for (const s of stmts) out.push(await s.run());
      return out;
    },
    async exec(sql: string) {
      sqlite.exec(sql);
      return { count: 0, duration: 0 };
    },
  };
  return {
    EDGE_HUB_TOKEN: "test-hub-token",
    EDGE_CLIENT_TOKENS: JSON.stringify({
      "hermes-cloud-search": "s".repeat(36),
    }),
    OPS_DB: db,
  } as unknown as Env;
}

async function callMcp(
  env: Env,
  token: string,
  clientHeader: string | undefined,
  method: string,
  params?: Record<string, unknown>,
) {
  const headers: Record<string, string> = {
    "content-type": "application/json",
    authorization: `Bearer ${token}`,
  };
  if (clientHeader !== undefined) headers["x-edge-client-id"] = clientHeader;
  const resp = await handleMcp(
    new Request("https://edge.example.test/mcp", {
      method: "POST",
      headers,
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    }),
    env,
  );
  return {
    status: resp.status,
    json: (await resp.json()) as {
      result?: {
        tools?: Array<{ name: string }>;
        content?: Array<{ text: string }>;
        isError?: boolean;
      };
      error?: { code: number; message: string };
    },
  };
}

describe("edge_checkin client allowlist", () => {
  it("allows edge_checkin only for signed-in heartbeat agent profiles", () => {
    for (const profile of HEARTBEAT_PROFILES) {
      assert.equal(
        isToolAllowedForClient(profile, "edge_checkin"),
        true,
        `${profile} should be allowed edge_checkin`,
      );
      assert.equal(CLIENT_TOOL_ALLOWLISTS[profile].has("edge_checkin"), true, profile);
    }
    for (const profile of DENIED_PROFILES) {
      assert.equal(
        isToolAllowedForClient(profile, "edge_checkin"),
        false,
        `${profile} must be denied edge_checkin`,
      );
      assert.equal(CLIENT_TOOL_ALLOWLISTS[profile].has("edge_checkin"), false, profile);
    }
  });

  it("allows hermes-cloud via MCP and refuses anonymous, unknown/public header, and search-only profile", async () => {
    const env = createCheckinEnv();
    const args = { name: "edge_checkin", arguments: { agent: "hermes-cloud", status: "ok", interval_min: 15 } };

    const okList = await callMcp(env, "test-hub-token", "hermes-cloud", "tools/list");
    assert.ok(okList.json.result?.tools?.some((t) => t.name === "edge_checkin"));

    const okCall = await callMcp(env, "test-hub-token", "hermes-cloud", "tools/call", args);
    assert.equal(okCall.json.error, undefined);
    assert.notEqual(okCall.json.result?.isError, true);
    const parsed = JSON.parse(okCall.json.result!.content![0].text) as { ok: boolean; agent: string };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.agent, "hermes-cloud");

    for (const denied of [undefined, "anonymous", "public-unlisted", "hermes-cloud-search"]) {
      const list = await callMcp(env, "test-hub-token", denied, "tools/list");
      assert.equal(list.json.result?.tools?.some((t) => t.name === "edge_checkin"), false, String(denied));
      const call = await callMcp(env, "test-hub-token", denied, "tools/call", args);
      assert.equal(call.json.error?.code, -32003, String(denied));
      assert.match(call.json.error?.message ?? "", /client_tool_denied/, String(denied));
    }

    // Even if a search-only bearer supplies a spoofed heartbeat header, it is refused.
    const spoofed = await callMcp(env, "s".repeat(36), "hermes-cloud", "tools/call", args);
    assert.equal(spoofed.json.error?.code, -32003);
    assert.match(spoofed.json.error?.message ?? "", /client_tool_denied/);
  });
});
