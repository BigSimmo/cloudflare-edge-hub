import type { Env } from "./types.ts";
import { NO_STORE_HEADERS, PayloadTooLargeError, jsonResponse, redactSecrets, reportWorkerCrash } from "./security.ts";
import {
  handleAuthorizationServerMetadata,
  handleAuthorize,
  handleDynamicClientRegistration,
  handleProtectedResourceMetadata,
  handleRevoke,
  handleToken,
  PROTECTED_RESOURCE_METADATA_PATH,
  RAG_MCP_PATH,
  PRIVATE_RAG_MCP_PATH,
} from "./oauth.ts";
import { getKillSwitchState, handleAuditList, handleKillSwitch, handleServiceTokens } from "./admin.ts";
import { handleMcp } from "./mcp.ts";

function handleOptions(): Response {
  return new Response(null, {
    status: 204,
    headers: {
      ...NO_STORE_HEADERS,
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, DELETE, OPTIONS",
      "access-control-allow-headers": "Authorization, Content-Type, Accept, Mcp-Session-Id",
      "access-control-max-age": "86400",
    },
  });
}

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();

    try {

      if (method === "OPTIONS") {
        return handleOptions();
      }

      if (method === "GET" && path === "/health") {
        const killSwitch = await getKillSwitchState(env);
        return jsonResponse({
          ok: true,
          service: "josh-mcp-gateway",
          remote_pc_bridge_enabled: killSwitch.remote_pc_bridge_enabled,
        });
      }

      // OAuth 2.1 Discovery (RFC 9728 & RFC 8414)
      if (method === "GET" && path === PROTECTED_RESOURCE_METADATA_PATH + RAG_MCP_PATH) {
        return handleProtectedResourceMetadata(request, env, "rag-read");
      }
      if (method === "GET" && path === PROTECTED_RESOURCE_METADATA_PATH + PRIVATE_RAG_MCP_PATH) {
        return handleProtectedResourceMetadata(request, env, "rag-private-read");
      }
      if (method === "GET" && (path === PROTECTED_RESOURCE_METADATA_PATH || path === PROTECTED_RESOURCE_METADATA_PATH + "/mcp")) {
        return handleProtectedResourceMetadata(request, env);
      }
      if (
        method === "GET" &&
        (path === "/.well-known/oauth-authorization-server" || path === "/.well-known/openid-configuration")
      ) {
        return handleAuthorizationServerMetadata(request, env);
      }

      // Dynamic Client Registration, Authorization, Token, Revocation
      if (path === "/register") {
        return await handleDynamicClientRegistration(request, env);
      }
      if (path === "/authorize") {
        return await handleAuthorize(request, env);
      }
      if (path === "/token") {
        return await handleToken(request, env);
      }
      if (path === "/revoke") {
        return await handleRevoke(request, env);
      }

      // Admin endpoints (Cloudflare Access JWT protected)
      if (path === "/admin/kill-switch") {
        return await handleKillSwitch(request, env);
      }
      if (path === "/admin/audit") {
        return await handleAuditList(request, env);
      }
      if (path === "/admin/service-tokens") {
        return await handleServiceTokens(request, env);
      }

      // Unified Scoped MCP Router
      if (path === PRIVATE_RAG_MCP_PATH) {
        return await handleMcp(request, env, "rag-private-read");
      }
      if (path === "/mcp" || path === RAG_MCP_PATH) {
        return await handleMcp(request, env, path === RAG_MCP_PATH ? "rag-read" : undefined);
      }

      return jsonResponse({ error: "not_found" }, 404);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return jsonResponse({ error: "payload_too_large", detail: err.message }, 413);
      }
      const reportPromise = reportWorkerCrash(env, "josh-mcp-gateway", err, {
        path,
        status: 500,
        outcome: "exception",
      });
      if (typeof ctx?.waitUntil === "function") {
        ctx.waitUntil(reportPromise);
      } else {
        await reportPromise;
      }
      return jsonResponse(
        { error: "internal_error", detail: redactSecrets(err instanceof Error ? err.message : "Unexpected error") },
        500,
      );
    }
  },
};
