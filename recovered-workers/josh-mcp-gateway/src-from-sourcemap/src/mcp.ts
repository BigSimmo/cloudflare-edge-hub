import type { AuditTarget, Env, JsonRpcRequest, McpScope, McpToolDef, RagScope } from "./types.ts";
import {
  NO_STORE_HEADERS,
  hasScope,
  highestScope,
  isBlockedMailToolName,
  isMailReadAllowed,
  jsonResponse,
  MAIL_READ_TOOLS,
  parseBoundedJsonObject,
  redactSecrets,
  resolveSecret,
} from "./security.ts";
import {
  authenticateBearerToken,
  getIssuer,
  PROTECTED_RESOURCE_METADATA_PATH,
  PRIVATE_RAG_MCP_PATH,
  RAG_MCP_PATH,
  type AuthenticatedPrincipal,
} from "./oauth.ts";
import { PUBLIC_RAG_TOOLS, executePublicRagTool } from "./publicRag.ts";
import { getKillSwitchState, writeAuditLog } from "./admin.ts";

interface UpstreamJsonRpcResult {
  ok: boolean;
  status: number;
  result?: Record<string, unknown>;
  error?: { code: number; message: string };
}

const CLINICAL_RAG_TIMEOUT_MS = 60000;
const CLINICAL_RAG_LIST_TIMEOUT_MS = 5000;
// The PC mail server serialises requests on Outlook COM; a busy call can hold tools/list past 5s.
const MAIL_LIST_TIMEOUT_MS = 20000;
const PUBLIC_RAG_FALLBACK_HINT =
  "Fallback: use public_rag_search or public_rag_answer (24/7 Cloudflare edge AI Search) if the PC tunnel is offline or busy.";
const CLINICAL_RAG_BUSY_MESSAGE =
  `Clinical RAG backend busy or timed out, retry shortly. ${PUBLIC_RAG_FALLBACK_HINT}`;
const CLINICAL_RAG_UNAVAILABLE_MESSAGE =
  `Clinical RAG tunnel service unavailable. ${PUBLIC_RAG_FALLBACK_HINT}`;

const CLINICAL_RAG_CONFIG_MESSAGES = new Set([
  "Clinical RAG tunnel service unavailable",
  CLINICAL_RAG_UNAVAILABLE_MESSAGE,
  "Upstream URL not configured",
  "EDGE_HUB_SERVICE binding unavailable",
]);

function isClinicalRagBusyFailure(status: number, message: string): boolean {
  if (status === 401 || status === 403) return false;
  if (CLINICAL_RAG_CONFIG_MESSAGES.has(message)) return false;
  if (/^(Blocked:|Insufficient scope:|Bridge Disabled)/i.test(message)) return false;
  if (status === 502 || status === 503 || status === 504) return true;
  if (message === "Upstream timeout" || /^Upstream HTTP 5\d\d/.test(message)) return true;
  if (/timed out|timeout|network|connection|fetch failed|Failed to fetch/i.test(message)) return true;
  return false;
}

function clinicalRagUpstreamClientError(upstream: UpstreamJsonRpcResult): {
  code: number;
  message: string;
  data?: Record<string, unknown>;
} {
  const error = upstream.error || { code: -32002, message: "Upstream failure" };
  const fallbackData = {
    fallback_tools: ["public_rag_search", "public_rag_answer"],
    hint: PUBLIC_RAG_FALLBACK_HINT,
  };
  if (isClinicalRagBusyFailure(upstream.status, error.message)) {
    return {
      code: typeof error.code === "number" ? error.code : -32002,
      message: CLINICAL_RAG_BUSY_MESSAGE,
      data: fallbackData,
    };
  }
  if (upstream.status === 503 || CLINICAL_RAG_CONFIG_MESSAGES.has(error.message)) {
    const message = error.message.includes("public_rag_search")
      ? error.message
      : `${error.message}. ${PUBLIC_RAG_FALLBACK_HINT}`;
    return {
      code: typeof error.code === "number" ? error.code : -32002,
      message,
      data: fallbackData,
    };
  }
  return error;
}

function parseSseJsonPayload(rawText: string): Record<string, unknown> | null {
  const lines = rawText.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (line.startsWith("data:")) {
      const payload = line.slice(5).trim();
      if (!payload || payload === "[DONE]") continue;
      try {
        const parsed = JSON.parse(payload);
        if (parsed && typeof parsed === "object") return parsed as Record<string, unknown>;
      } catch {
        // Keep scanning earlier data events
      }
    }
  }
  return null;
}

async function callMcpUpstream(
  fetcher: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>,
  url: string,
  headers: Record<string, string>,
  method: string,
  params: Record<string, unknown>,
  timeoutMs = 15000,
): Promise<UpstreamJsonRpcResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetcher(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...headers,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: crypto.randomUUID(),
        method,
        params,
      }),
      signal: controller.signal,
    });
    const text = await resp.text();
    const ct = (resp.headers.get("content-type") || "").toLowerCase();
    let parsed: Record<string, unknown> | null = null;
    if (ct.includes("text/event-stream")) {
      parsed = parseSseJsonPayload(text);
    } else {
      try {
        const raw = JSON.parse(text);
        if (raw && typeof raw === "object" && !Array.isArray(raw)) {
          parsed = raw as Record<string, unknown>;
        }
      } catch {
        parsed = parseSseJsonPayload(text);
      }
    }

    if (!resp.ok && !parsed) {
      return {
        ok: false,
        status: resp.status,
        error: { code: -32002, message: `Upstream HTTP ${resp.status}` },
      };
    }

    if (parsed?.error && typeof parsed.error === "object") {
      const errObj = parsed.error as Record<string, unknown>;
      return {
        ok: false,
        status: resp.status,
        error: {
          code: typeof errObj.code === "number" ? errObj.code : -32002,
          message: typeof errObj.message === "string" ? redactSecrets(errObj.message) : `Upstream error (${resp.status})`,
        },
      };
    }

    return {
      ok: true,
      status: resp.status,
      result: (parsed?.result as Record<string, unknown>) || {},
    };
  } catch (err) {
    const msg = err instanceof Error && err.name === "AbortError" ? "Upstream timeout" : redactSecrets(err instanceof Error ? err.message : String(err));
    return {
      ok: false,
      status: 504,
      error: { code: -32002, message: msg },
    };
  } finally {
    clearTimeout(timer);
  }
}

async function getAccessHeaders(env: Env): Promise<Record<string, string>> {
  const [clientId, clientSecret] = await Promise.all([
    resolveSecret(env.CF_ACCESS_CLIENT_ID),
    resolveSecret(env.CF_ACCESS_CLIENT_SECRET),
  ]);
  const headers: Record<string, string> = {};
  if (clientId && clientSecret) {
    headers["CF-Access-Client-Id"] = clientId;
    headers["CF-Access-Client-Secret"] = clientSecret;
  }
  return headers;
}

async function callEdgeHub(env: Env, method: string, params: Record<string, unknown>): Promise<UpstreamJsonRpcResult> {
  if (!env.EDGE_HUB_SERVICE) {
    return { ok: false, status: 503, error: { code: -32002, message: "EDGE_HUB_SERVICE binding unavailable" } };
  }
  const token = await resolveSecret(env.EDGE_HUB_TOKEN);
  const headers: Record<string, string> = token ? { authorization: `Bearer ${token}` } : {};
  return callMcpUpstream(
    (input, init) => env.EDGE_HUB_SERVICE!.fetch(input, init),
    "https://josh-edge-hub/mcp",
    headers,
    method,
    params,
    15000,
  );
}

async function callTunnelUpstream(
  env: Env,
  url: string,
  bearerSecretRef: Env["MAIL_MCP_BEARER_TOKEN"],
  method: string,
  params: Record<string, unknown>,
  timeoutMs = 20000,
): Promise<UpstreamJsonRpcResult> {
  if (!url) {
    return { ok: false, status: 503, error: { code: -32002, message: "Upstream URL not configured" } };
  }
  const [accessHeaders, bearerToken] = await Promise.all([
    getAccessHeaders(env),
    resolveSecret(bearerSecretRef),
  ]);
  const headers: Record<string, string> = {
    ...accessHeaders,
    ...(bearerToken ? { authorization: `Bearer ${bearerToken}` } : {}),
  };
  return callMcpUpstream(fetch, url, headers, method, params, timeoutMs);
}

function normalizeClinicalRagToolName(upstreamName: string): string {
  return upstreamName.startsWith("clinical_rag_") ? upstreamName : `clinical_rag_${upstreamName}`;
}

function toUpstreamClinicalRagToolName(gatewayName: string): string {
  return gatewayName.startsWith("clinical_rag_") ? gatewayName.slice("clinical_rag_".length) : gatewayName;
}

function normalizeMailToolName(upstreamName: string): string {
  return upstreamName.startsWith("mail_") ? upstreamName : `mail_${upstreamName}`;
}

function toUpstreamMailToolName(gatewayName: string): string {
  if (gatewayName.startsWith("mail_outlook_") || gatewayName === "mail_documents_search") {
    return gatewayName.slice("mail_".length);
  }
  return gatewayName;
}

function normalizeZoteroToolName(upstreamName: string): string {
  return upstreamName.startsWith("zotero_") ? upstreamName : `zotero_${upstreamName}`;
}

const PUBLIC_RAG_TOOL_NAMES = new Set(PUBLIC_RAG_TOOLS.map((t) => t.name));
const RAG_READ_TOOLS = new Set([
  "clinical_rag_search_clinical_library",
  "clinical_rag_answer_clinical_question",
  "clinical_rag_get_document_map",
  "clinical_rag_get_section_or_table",
]);

function isOwnerOAuth(env: Env, principal: AuthenticatedPrincipal): boolean {
  if (principal.tokenType !== "oauth") return false;
  const ownerEmail = (env.OWNER_EMAIL || "").trim().toLowerCase();
  const principalEmail = (principal.email || "").trim().toLowerCase();
  return Boolean(ownerEmail && principalEmail && principalEmail === ownerEmail);
}

function shouldUsePrivateClinicalRag(
  env: Env,
  principal: AuthenticatedPrincipal,
  ragScope?: RagScope,
): boolean {
  if (ragScope === "rag-private-read") return true;
  return isOwnerOAuth(env, principal) && (ragScope === "rag-read" || hasScope(principal.scopes, "research"));
}

async function callUnifiedClinicalRag(
  env: Env,
  method: string,
  params: Record<string, unknown>,
  timeoutMs = method === "tools/list" ? CLINICAL_RAG_LIST_TIMEOUT_MS : CLINICAL_RAG_TIMEOUT_MS,
  usePrivateUpstream = false,
): Promise<UpstreamJsonRpcResult> {
  if (!env.CLINICAL_RAG_URL) {
    return { ok: false, status: 503, error: { code: -32002, message: CLINICAL_RAG_UNAVAILABLE_MESSAGE } };
  }
  if (usePrivateUpstream) {
    const privateToken = await resolveSecret(env.CLINICAL_RAG_PRIVATE_BEARER_TOKEN);
    if (!privateToken) {
      return { ok: false, status: 503, error: { code: -32002, message: CLINICAL_RAG_UNAVAILABLE_MESSAGE } };
    }
    const privateUrl = new URL("/private/mcp", env.CLINICAL_RAG_URL).toString();
    return callTunnelUpstream(env, privateUrl, privateToken, method, params, timeoutMs);
  }
  const publicToken = await resolveSecret(env.CLINICAL_RAG_BEARER_TOKEN);
  if (!publicToken) {
    return { ok: false, status: 503, error: { code: -32002, message: CLINICAL_RAG_UNAVAILABLE_MESSAGE } };
  }
  return callTunnelUpstream(env, env.CLINICAL_RAG_URL, publicToken, method, params, timeoutMs);
}

function resolveToolTarget(toolName: string): { target: AuditTarget; requiredScope: McpScope; isPcTunnel: boolean } | null {
  if (toolName.startsWith("edge_")) {
    return { target: "edge", requiredScope: "ops", isPcTunnel: false };
  }
  if (toolName === "public_rag_search" || toolName === "public_rag_answer") {
    return { target: "public_rag", requiredScope: "ops", isPcTunnel: false };
  }
  if (toolName.startsWith("zotero_")) {
    return { target: "zotero", requiredScope: "research", isPcTunnel: true };
  }
  if (RAG_READ_TOOLS.has(toolName)) {
    return {
      target: "clinical_rag",
      requiredScope: "research",
      isPcTunnel: true,
    };
  }
  if (toolName.startsWith("mail_")) {
    return { target: "mail", requiredScope: "josh-private", isPcTunnel: true };
  }
  return null;
}

async function collectToolsForPrincipal(
  env: Env,
  principal: AuthenticatedPrincipal,
  ragScope?: RagScope,
): Promise<McpToolDef[]> {
  const scopes = principal.scopes;
  const tasks: Array<Promise<McpToolDef[]>> = [];

  if (hasScope(scopes, "ops") || hasScope(scopes, "rag-read") || hasScope(scopes, "rag-private-read")) {
    tasks.push(Promise.resolve([...PUBLIC_RAG_TOOLS]));
  }

  if (hasScope(scopes, "ops")) {
    tasks.push(
      callEdgeHub(env, "tools/list", {}).then((res) => {
        if (!res.ok || !Array.isArray(res.result?.tools)) return [];
        return (res.result.tools as McpToolDef[]).filter((t) => typeof t?.name === "string" && t.name.startsWith("edge_"));
      }),
    );
  }

  const canResearch = hasScope(scopes, "research");
  if (canResearch) {
    tasks.push(
      callTunnelUpstream(env, env.ZOTERO_MCP_URL, env.ZOTERO_MCP_BEARER_TOKEN, "tools/list", {}, 5000).then((res) => {
        if (!res.ok || !Array.isArray(res.result?.tools)) return [];
        return (res.result.tools as McpToolDef[])
          .filter((t) => typeof t?.name === "string")
          .map((t) => ({ ...t, name: normalizeZoteroToolName(t.name) }));
      }),
    );
  }

  if (canResearch || hasScope(scopes, "rag-read") || hasScope(scopes, "rag-private-read")) {
    const usePrivateUpstream = shouldUsePrivateClinicalRag(env, principal, ragScope);
    tasks.push(
      callUnifiedClinicalRag(env, "tools/list", {}, CLINICAL_RAG_LIST_TIMEOUT_MS, usePrivateUpstream).then((res) => {
        if (!res.ok || !Array.isArray(res.result?.tools)) return [];
        return (res.result.tools as McpToolDef[])
          .filter((t) => typeof t?.name === "string")
          .map((t) => ({
            ...t,
            name: normalizeClinicalRagToolName(t.name),
          }))
          .filter((t) => RAG_READ_TOOLS.has(t.name));
      }),
    );
  }

  // josh-private: + Mail (strictly stripping send|reply|forward)
  // mail-read (alone): only the read + draft allow-list (MAIL_READ_TOOLS)
  const fullMail = hasScope(scopes, "josh-private");
  if (fullMail || hasScope(scopes, "mail-read")) {
    tasks.push(
      callTunnelUpstream(env, env.MAIL_MCP_URL, env.MAIL_MCP_BEARER_TOKEN, "tools/list", {}, MAIL_LIST_TIMEOUT_MS).then((res) => {
        if (!res.ok || !Array.isArray(res.result?.tools)) return [];
        return (res.result.tools as McpToolDef[])
          .filter((t) => typeof t?.name === "string" && !isBlockedMailToolName(t.name))
          .map((t) => ({ ...t, name: normalizeMailToolName(t.name) }))
          .filter((t) => !isBlockedMailToolName(t.name))
          .filter((t) => fullMail || MAIL_READ_TOOLS.has(t.name));
      }),
    );
  }

  const lists = await Promise.all(tasks);
  return lists.flat();
}

export async function handleMcp(request: Request, env: Env, ragScope?: RagScope): Promise<Response> {
  const issuer = getIssuer(request, env);
  const privateRag = ragScope === "rag-private-read";
  const metadata = issuer + PROTECTED_RESOURCE_METADATA_PATH + (privateRag ? PRIVATE_RAG_MCP_PATH : ragScope ? RAG_MCP_PATH : "");
  const challenge = `Bearer realm="josh-mcp-gateway", resource_metadata="${metadata}"${ragScope ? `, scope="${ragScope}"` : ""}`;

  if (request.method === "GET") {
    return jsonResponse(
      { error: "method_not_allowed", detail: "Use POST for stateless Streamable HTTP MCP JSON-RPC" },
      405,
      { allow: "POST, DELETE, OPTIONS" },
    );
  }

  if (request.method !== "POST" && request.method !== "DELETE") {
    return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "POST, DELETE, OPTIONS" });
  }

  const principal = await authenticateBearerToken(request, env);
  if (!principal) {
    return jsonResponse(
      { error: "unauthorized", detail: "Valid OAuth 2.1 Bearer token or scoped service token required" },
      401,
      {
        "www-authenticate": challenge,
      },
    );
  }

  if ((ragScope && (principal.scopes.length !== 1 || principal.scopes[0] !== ragScope))
      || (!ragScope && principal.scopes.includes("rag-private-read"))) {
    return jsonResponse({ error: "insufficient_scope", detail: "This resource requires a RAG-only credential" }, 403, {
      "www-authenticate": `${challenge}, error="insufficient_scope"`,
    });
  }
  if (request.method === "DELETE") {
    return jsonResponse({ ok: true }, 200);
  }
  const body = (await parseBoundedJsonObject(request, 262144)) as JsonRpcRequest | null;
  if (!body || body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC Request" } }, 400);
  }

  const id = body.id ?? null;

  if (body.method === "notifications/initialized" || (body.id === undefined && body.method.startsWith("notifications/"))) {
    return new Response(null, { status: 202, headers: NO_STORE_HEADERS });
  }

  if (body.method === "initialize") {
    const params = body.params && typeof body.params === "object" ? body.params : {};
    const proto = typeof params.protocolVersion === "string" ? params.protocolVersion : "2024-11-05";
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: proto,
        capabilities: { tools: {} },
        serverInfo: { name: "josh-mcp-gateway", version: "1.0.0" },
      },
    });
  }

  if (body.method === "ping") {
    return jsonResponse({ jsonrpc: "2.0", id, result: {} });
  }

  if (body.method === "tools/list") {
    const tools = await collectToolsForPrincipal(env, principal, ragScope);
    return jsonResponse({ jsonrpc: "2.0", id, result: { tools } });
  }

  if (body.method === "tools/call") {
    const t0 = Date.now();
    const scopeLabel = highestScope(principal.scopes);
    const params = body.params && typeof body.params === "object" ? body.params : {};
    const toolName = typeof params.name === "string" ? params.name.trim() : "";
    const args =
      params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
        ? { ...(params.arguments as Record<string, unknown>) }
        : {};

    if (!toolName) {
      return jsonResponse(
        { jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid params: tool name is required" } },
        400,
      );
    }

    if (ragScope && !RAG_READ_TOOLS.has(toolName) && !PUBLIC_RAG_TOOL_NAMES.has(toolName)) {
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          error: { code: -32001, message: privateRag ? "Private Clinical RAG only" : "Clinical RAG only" },
        },
        403,
      );
    }

    // Defense-in-depth hard line: block any mail/outlook send|reply|forward tool immediately.
    if ((toolName.startsWith("mail_") || toolName.startsWith("outlook_")) && isBlockedMailToolName(toolName)) {
      await writeAuditLog(env, {
        timestamp: new Date().toISOString(),
        scope: scopeLabel,
        tool_name: toolName,
        target: "mail",
        status: "blocked",
        latency_ms: Date.now() - t0,
      });
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          error: {
            code: -32601,
            message: "Blocked: mail gateway is strictly read/draft-only (send/reply/forward prohibited)",
          },
        },
        403,
      );
    }

    const route = resolveToolTarget(toolName);
    if (!route) {
      await writeAuditLog(env, {
        timestamp: new Date().toISOString(),
        scope: scopeLabel,
        tool_name: toolName,
        target: "gateway",
        status: "error",
        latency_ms: Date.now() - t0,
      });
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } }, 404);
    }

    const hasRagRouteScope = Boolean(ragScope) || hasScope(principal.scopes, "rag-read") || hasScope(principal.scopes, "rag-private-read");
    const canReadRag = RAG_READ_TOOLS.has(toolName) && hasRagRouteScope;
    const canReadPublicRag = PUBLIC_RAG_TOOL_NAMES.has(toolName) && hasRagRouteScope;
    const canUseMailRead =
      route.target === "mail" && hasScope(principal.scopes, "mail-read") && isMailReadAllowed(toolName, args);
    if (!hasScope(principal.scopes, route.requiredScope) && !canReadRag && !canReadPublicRag && !canUseMailRead) {
      await writeAuditLog(env, {
        timestamp: new Date().toISOString(),
        scope: scopeLabel,
        tool_name: toolName,
        target: route.target,
        status: "forbidden",
        latency_ms: Date.now() - t0,
      });
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          error: { code: -32001, message: `Insufficient scope: '${toolName}' requires '${route.requiredScope}'` },
        },
        403,
      );
    }

    if (route.isPcTunnel) {
      const killSwitch = await getKillSwitchState(env);
      if (!killSwitch.remote_pc_bridge_enabled) {
        await writeAuditLog(env, {
          timestamp: new Date().toISOString(),
          scope: scopeLabel,
          tool_name: toolName,
          target: route.target,
          status: "bridge_disabled",
          latency_ms: Date.now() - t0,
        });
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32000,
              message: "Bridge Disabled",
              ...(route.target === "clinical_rag"
                ? {
                    data: {
                      fallback_tools: ["public_rag_search", "public_rag_answer"],
                      hint: PUBLIC_RAG_FALLBACK_HINT,
                    },
                  }
                : {}),
            },
          },
          503,
        );
      }
    }

    try {
      if (route.target === "public_rag") {
        const output = await executePublicRagTool(env, toolName, args);
        await writeAuditLog(env, {
          timestamp: new Date().toISOString(),
          scope: scopeLabel,
          tool_name: toolName,
          target: "public_rag",
          status: "ok",
          latency_ms: Date.now() - t0,
        });
        return jsonResponse({
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(output, null, 2) }],
          },
        });
      }

      let upstreamRes: UpstreamJsonRpcResult;
      if (route.target === "edge") {
        upstreamRes = await callEdgeHub(env, "tools/call", { name: toolName, arguments: args });
      } else if (route.target === "zotero") {
        upstreamRes = await callTunnelUpstream(
          env,
          env.ZOTERO_MCP_URL,
          env.ZOTERO_MCP_BEARER_TOKEN,
          "tools/call",
          { name: toolName, arguments: args },
        );
      } else if (route.target === "clinical_rag") {
        const upstreamArgs = { ...args };
        if (toolName === "clinical_rag_answer_clinical_question") {
          upstreamArgs.mode = "extractive";
        }
        const upstreamName = toUpstreamClinicalRagToolName(toolName);
        const usePrivateUpstream = shouldUsePrivateClinicalRag(env, principal, ragScope);
        upstreamRes = await callUnifiedClinicalRag(
          env,
          "tools/call",
          { name: upstreamName, arguments: upstreamArgs },
          CLINICAL_RAG_TIMEOUT_MS,
          usePrivateUpstream,
        );
      } else {
        const upstreamName = toUpstreamMailToolName(toolName);
        if (isBlockedMailToolName(upstreamName)) {
          await writeAuditLog(env, {
            timestamp: new Date().toISOString(),
            scope: scopeLabel,
            tool_name: toolName,
            target: "mail",
            status: "blocked",
            latency_ms: Date.now() - t0,
          });
          return jsonResponse(
            { jsonrpc: "2.0", id, error: { code: -32601, message: "Blocked: mail send/reply/forward prohibited" } },
            403,
          );
        }
        upstreamRes = await callTunnelUpstream(
          env,
          env.MAIL_MCP_URL,
          env.MAIL_MCP_BEARER_TOKEN,
          "tools/call",
          { name: upstreamName, arguments: args },
        );
      }

      if (!upstreamRes.ok) {
        await writeAuditLog(env, {
          timestamp: new Date().toISOString(),
          scope: scopeLabel,
          tool_name: toolName,
          target: route.target,
          status: "error",
          latency_ms: Date.now() - t0,
        });
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id,
            error: route.target === "clinical_rag"
              ? clinicalRagUpstreamClientError(upstreamRes)
              : (upstreamRes.error || { code: -32002, message: "Upstream failure" }),
          },
          upstreamRes.status >= 400 && upstreamRes.status < 600 ? upstreamRes.status : 502,
        );
      }

      const isToolError = upstreamRes.result?.isError === true;
      await writeAuditLog(env, {
        timestamp: new Date().toISOString(),
        scope: scopeLabel,
        tool_name: toolName,
        target: route.target,
        status: isToolError ? "error" : "ok",
        latency_ms: Date.now() - t0,
      });

      return jsonResponse({
        jsonrpc: "2.0",
        id,
        result: upstreamRes.result,
      });
    } catch (err) {
      await writeAuditLog(env, {
        timestamp: new Date().toISOString(),
        scope: scopeLabel,
        tool_name: toolName,
        target: route.target,
        status: "error",
        latency_ms: Date.now() - t0,
      });
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: redactSecrets(err instanceof Error ? err.message : String(err)) }],
          isError: true,
        },
      });
    }
  }

  return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${body.method}` } }, 400);
}
