import type { AuditLogEntry, Env, KillSwitchState, McpScope, ServiceTokenRecord } from "./types.ts";
import {
  SERVICE_TOKEN_SCOPES,
  jsonResponse,
  parseBoundedJsonObject,
  randomToken,
  sha256Hex,
  verifyAccessJwt,
} from "./security.ts";

const KILL_SWITCH_KEY = "config:remote_pc_bridge_enabled";
const AUDIT_TTL_SECONDS = 30 * 24 * 3600;

export async function getKillSwitchState(env: Env): Promise<KillSwitchState> {
  const raw = await env.OAUTH_KV.get(KILL_SWITCH_KEY);
  if (!raw) {
    return {
      remote_pc_bridge_enabled: true,
      updated_at: "",
      updated_by: "default",
    };
  }
  try {
    const parsed = JSON.parse(raw) as Partial<KillSwitchState>;
    return {
      remote_pc_bridge_enabled: parsed.remote_pc_bridge_enabled !== false,
      updated_at: typeof parsed.updated_at === "string" ? parsed.updated_at : "",
      updated_by: typeof parsed.updated_by === "string" ? parsed.updated_by : "unknown",
    };
  } catch {
    return {
      remote_pc_bridge_enabled: raw !== "false",
      updated_at: "",
      updated_by: "legacy",
    };
  }
}

export async function writeAuditLog(env: Env, entry: AuditLogEntry): Promise<void> {
  // Strictly enforce the 6-field metadata-only schema (never arguments, bodies, or responses).
  const sanitized: AuditLogEntry = {
    timestamp: entry.timestamp,
    scope: entry.scope,
    tool_name: entry.tool_name,
    target: entry.target,
    status: entry.status,
    latency_ms: Math.max(0, Math.round(entry.latency_ms)),
  };
  const key = `audit:${Date.now().toString().padStart(15, "0")}:${randomToken(6)}`;
  await env.OAUTH_KV.put(key, JSON.stringify(sanitized), {
    expirationTtl: AUDIT_TTL_SECONDS,
  });
}

async function verifyAdminAccess(request: Request, env: Env, verifyAccessFn = verifyAccessJwt) {
  const adminAud = (env.ACCESS_ADMIN_AUD || "").trim() || env.ACCESS_AUD;
  return verifyAccessFn(request, env, adminAud);
}

export async function handleKillSwitch(
  request: Request,
  env: Env,
  verifyAccessFn = verifyAccessJwt,
): Promise<Response> {
  const access = await verifyAdminAccess(request, env, verifyAccessFn);
  if (!access.ok) {
    return jsonResponse({ error: "access_unauthorized", detail: access.error }, access.status);
  }

  if (request.method === "GET") {
    const state = await getKillSwitchState(env);
    return jsonResponse({ ok: true, ...state });
  }

  if (request.method === "POST") {
    const t0 = Date.now();
    const body = await parseBoundedJsonObject(request, 8192);
    if (!body) {
      return jsonResponse({ error: "invalid_request", detail: "JSON object required" }, 400);
    }
    const rawEnabled =
      typeof body.remote_pc_bridge_enabled === "boolean"
        ? body.remote_pc_bridge_enabled
        : typeof body.enabled === "boolean"
          ? body.enabled
          : null;
    if (rawEnabled === null) {
      return jsonResponse(
        { error: "invalid_request", detail: "Boolean 'enabled' or 'remote_pc_bridge_enabled' is required" },
        400,
      );
    }

    const state: KillSwitchState = {
      remote_pc_bridge_enabled: rawEnabled,
      updated_at: new Date().toISOString(),
      updated_by: access.identity.email,
    };
    await env.OAUTH_KV.put(KILL_SWITCH_KEY, JSON.stringify(state));
    await writeAuditLog(env, {
      timestamp: state.updated_at,
      scope: "admin",
      tool_name: rawEnabled ? "kill_switch_enable" : "kill_switch_disable",
      target: "admin",
      status: "ok",
      latency_ms: Date.now() - t0,
    });
    return jsonResponse({ ok: true, ...state });
  }

  return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "GET, POST" });
}

export async function handleAuditList(
  request: Request,
  env: Env,
  verifyAccessFn = verifyAccessJwt,
): Promise<Response> {
  const access = await verifyAdminAccess(request, env, verifyAccessFn);
  if (!access.ok) {
    return jsonResponse({ error: "access_unauthorized", detail: access.error }, access.status);
  }
  if (request.method !== "GET") {
    return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "GET" });
  }

  const url = new URL(request.url);
  const limitRaw = Number(url.searchParams.get("limit") || "50");
  const limit = Number.isFinite(limitRaw) ? Math.max(1, Math.min(100, Math.floor(limitRaw))) : 50;

  const list = await env.OAUTH_KV.list({ prefix: "audit:", limit: 1000 });
  const recentKeys = list.keys.slice(-limit).reverse();
  const entries = (
    await Promise.all(
      recentKeys.map(async (k) => {
        const raw = await env.OAUTH_KV.get(k.name);
        if (!raw) return null;
        try {
          return JSON.parse(raw) as AuditLogEntry;
        } catch {
          return null;
        }
      }),
    )
  ).filter((item): item is AuditLogEntry => item !== null);

  return jsonResponse({ ok: true, count: entries.length, entries });
}

export async function handleServiceTokens(
  request: Request,
  env: Env,
  verifyAccessFn = verifyAccessJwt,
): Promise<Response> {
  const access = await verifyAdminAccess(request, env, verifyAccessFn);
  if (!access.ok) {
    return jsonResponse({ error: "access_unauthorized", detail: access.error }, access.status);
  }

  if (request.method === "POST") {
    const body = await parseBoundedJsonObject(request, 8192);
    if (!body) {
      return jsonResponse({ error: "invalid_request", detail: "JSON object required" }, 400);
    }
    const name = typeof body.name === "string" ? body.name.trim().slice(0, 80) : "";
    if (!name) {
      return jsonResponse({ error: "invalid_request", detail: "name is required" }, 400);
    }
    const rawScopes = Array.isArray(body.scopes)
      ? body.scopes.filter((s): s is McpScope => typeof s === "string" && (SERVICE_TOKEN_SCOPES as readonly string[]).includes(s))
      : [];
    if (rawScopes.length === 0) {
      return jsonResponse({ error: "invalid_request", detail: `scopes must include at least one of ${SERVICE_TOKEN_SCOPES.join(", ")}` }, 400);
    }

    const ttlRaw = typeof body.ttl_seconds === "number" && Number.isFinite(body.ttl_seconds) ? Math.floor(body.ttl_seconds) : undefined;
    const ttlSeconds = ttlRaw && ttlRaw >= 60 ? Math.min(ttlRaw, 365 * 24 * 3600) : undefined;
    const token = `mcpsk_${randomToken(32)}`;
    const hash = await sha256Hex(token);
    const id = `svc_${randomToken(8)}`;
    const record: ServiceTokenRecord = {
      id,
      name,
      scopes: rawScopes,
      created_at: new Date().toISOString(),
      created_by: access.identity.email,
      ...(ttlSeconds ? { expires_at: Date.now() + ttlSeconds * 1000 } : {}),
    };

    await env.OAUTH_KV.put(
      `svc_token:${hash}`,
      JSON.stringify(record),
      ttlSeconds ? { expirationTtl: ttlSeconds } : undefined,
    );

    return jsonResponse(
      {
        ok: true,
        id: record.id,
        name: record.name,
        scopes: record.scopes,
        token,
        expires_at: record.expires_at ? new Date(record.expires_at).toISOString() : null,
      },
      201,
    );
  }

  if (request.method === "DELETE") {
    const body = await parseBoundedJsonObject(request, 8192);
    const token = typeof body?.token === "string" ? body.token.trim() : "";
    if (!token) {
      return jsonResponse({ error: "invalid_request", detail: "token is required" }, 400);
    }
    const hash = await sha256Hex(token);
    await env.OAUTH_KV.delete(`svc_token:${hash}`);
    return jsonResponse({ ok: true, revoked: true });
  }

  return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "POST, DELETE" });
}
