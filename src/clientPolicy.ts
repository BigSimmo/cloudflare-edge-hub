import type { ClientProfileId, Env, ReadonlyPcCommandName } from "./types";
import {
  assertSafePublicUrl,
  checkStoreSendPatientData,
  redactSecrets,
  resolveSecret,
  timingSafeEqualStr,
} from "./security";
import { readEstopState } from "./estop";
import { resolveAccessAndBridgeAuth } from "./monitor";

export const READONLY_PC_CMD_TIMEOUT_MS = 20_000;

export const READONLY_PC_COMMANDS = new Set<ReadonlyPcCommandName>([
  "health",
  "disk_free",
  "service_status",
  "rag_health",
  "uptime",
  "tunnel_status",
]);

const BASE_READ_TOOLS = [
  "edge_status",
  "edge_brief",
  "estate_health_summary",
  "edge_monitor_check",
  "edge_inbox_list",
  "edge_workflow_status",
  "edge_ai_gateway_info",
  "edge_backups_list",
  "edge_paperclip_backup_check",
  "edge_ops_query",
  "edge_watcher_list",
  "edge_webhook_effect_status",
] as const;

const GENERAL_CLOUD_TOOLS = [
  ...BASE_READ_TOOLS,
  "edge_browser_markdown",
  "edge_inbox_enqueue",
  "edge_workflow_start",
  "edge_watcher_check",
  "edge_share_create",
  "edge_share_revoke",
] as const;

const MAIL_OUTLOOK_DRAFT_ONLY_TOOLS = [
  "mail_outlook_read",
  "mail_outlook_search",
  "mail_outlook_draft",
] as const;

/** Read-only cross-source search (cloud door); allowed for the four cloud agent clients and their search-only labels only. */
const CLOUD_SEARCH_TOOLS = ["search_everywhere"] as const;

const AGENT_HEARTBEAT_TOOLS = ["edge_checkin"] as const;

const LOCAL_ONLY_TOOLS = [
  "edge_pc_cmd_enqueue",
  "edge_pc_readonly_cmd",
  "patient_lookup",
] as const;

/**
 * L1.8 / L3-13 per-client tool allow-lists.
 * - `anonymous` and all cloud clients (`hermes-cloud`, `openclaw`, `grok`, `dot`) NEVER get `edge_pc_cmd_enqueue` or `patient_lookup`.
 * - `dot` stays off `edge_pc_cmd_enqueue` (uses L1.10 guarded PC door or L1.11 S25 fallback).
 * - `mail_outlook_*` is strictly Draft-Only (no send/reply/forward tool exists).
 * - `edge_checkin` is only for named signed-in agent profiles (never `anonymous` or `*-search`).
 */
export const CLIENT_TOOL_ALLOWLISTS: Record<ClientProfileId, ReadonlySet<string>> = {
  anonymous: new Set<string>([...GENERAL_CLOUD_TOOLS]),
  dot: new Set<string>([...BASE_READ_TOOLS, ...AGENT_HEARTBEAT_TOOLS, ...MAIL_OUTLOOK_DRAFT_ONLY_TOOLS, ...CLOUD_SEARCH_TOOLS]),
  "hermes-cloud": new Set<string>([
    ...GENERAL_CLOUD_TOOLS,
    ...AGENT_HEARTBEAT_TOOLS,
    ...MAIL_OUTLOOK_DRAFT_ONLY_TOOLS,
    ...CLOUD_SEARCH_TOOLS,
    "edge_pc_readonly_cmd",
  ]),
  openclaw: new Set<string>([
    ...GENERAL_CLOUD_TOOLS,
    ...AGENT_HEARTBEAT_TOOLS,
    ...MAIL_OUTLOOK_DRAFT_ONLY_TOOLS,
    ...CLOUD_SEARCH_TOOLS,
    "edge_pc_readonly_cmd",
  ]),
  grok: new Set<string>([
    ...GENERAL_CLOUD_TOOLS,
    ...AGENT_HEARTBEAT_TOOLS,
    ...MAIL_OUTLOOK_DRAFT_ONLY_TOOLS,
    ...CLOUD_SEARCH_TOOLS,
    "edge_pc_readonly_cmd",
  ]),
  // Search-only labels (Josh, 13 Dec 2026): a cloud agent can switch on search_everywhere without also gaining
  // the Outlook draft tools or edge_pc_readonly_cmd that its full label carries. Each adds only the search tool
  // to what an unlabelled (anonymous) caller already gets; dot-search keeps dot's narrower base set.
  "hermes-cloud-search": new Set<string>([...GENERAL_CLOUD_TOOLS, ...CLOUD_SEARCH_TOOLS]),
  "openclaw-search": new Set<string>([...GENERAL_CLOUD_TOOLS, ...CLOUD_SEARCH_TOOLS]),
  "grok-search": new Set<string>([...GENERAL_CLOUD_TOOLS, ...CLOUD_SEARCH_TOOLS]),
  "dot-search": new Set<string>([...BASE_READ_TOOLS, ...CLOUD_SEARCH_TOOLS]),
  "pc-operator": new Set<string>([
    ...GENERAL_CLOUD_TOOLS,
    ...AGENT_HEARTBEAT_TOOLS,
    ...MAIL_OUTLOOK_DRAFT_ONLY_TOOLS,
    ...LOCAL_ONLY_TOOLS,
  ]),
  "hermes-local": new Set<string>([
    ...GENERAL_CLOUD_TOOLS,
    ...AGENT_HEARTBEAT_TOOLS,
    ...MAIL_OUTLOOK_DRAFT_ONLY_TOOLS,
    ...LOCAL_ONLY_TOOLS,
  ]),
  "antigravity-local": new Set<string>([
    ...GENERAL_CLOUD_TOOLS,
    ...AGENT_HEARTBEAT_TOOLS,
    ...MAIL_OUTLOOK_DRAFT_ONLY_TOOLS,
    ...LOCAL_ONLY_TOOLS,
  ]),
  "claude-local": new Set<string>([
    ...GENERAL_CLOUD_TOOLS,
    ...AGENT_HEARTBEAT_TOOLS,
    ...MAIL_OUTLOOK_DRAFT_ONLY_TOOLS,
    ...LOCAL_ONLY_TOOLS,
  ]),
  "codex-local": new Set<string>([
    ...GENERAL_CLOUD_TOOLS,
    ...AGENT_HEARTBEAT_TOOLS,
    ...MAIL_OUTLOOK_DRAFT_ONLY_TOOLS,
    ...LOCAL_ONLY_TOOLS,
  ]),
};

const CLIENT_ALIASES: Record<string, ClientProfileId> = {
  anonymous: "anonymous",
  dot: "dot",
  "openai-dot": "dot",
  "chatgpt-dot": "dot",
  "hermes-cloud": "hermes-cloud",
  "cloud-hermes": "hermes-cloud",
  openclaw: "openclaw",
  "openclaw-cloud": "openclaw",
  grok: "grok",
  "grok-cli": "grok",
  "grok-bot": "grok",
  "hermes-cloud-search": "hermes-cloud-search",
  "openclaw-search": "openclaw-search",
  "dot-search": "dot-search",
  "grok-search": "grok-search",
  "pc-operator": "pc-operator",
  "hermes-local": "hermes-local",
  "antigravity-local": "antigravity-local",
  "claude-local": "claude-local",
  "codex-local": "codex-local",
};

/** Profiles a per-agent search bearer (EDGE_CLIENT_TOKENS) may hold. Nothing else can be keyed this way. */
const SEARCH_TOKEN_PROFILES = new Set<ClientProfileId>([
  "hermes-cloud-search",
  "openclaw-search",
  "dot-search",
  "grok-search",
]);
/** Tools a search bearer may list or call. The bearer alone decides the profile; headers are ignored. */
export const SEARCH_TOKEN_TOOLS: ReadonlySet<string> = new Set<string>(["search_everywhere"]);
const searchTokenProfiles = new WeakMap<Request, ClientProfileId>();

/**
 * F10: authenticate a per-agent search bearer from EDGE_CLIENT_TOKENS. Returns the bound search profile, or null.
 * Fails closed: any malformed entry (unknown profile, non-printable or short value, a value equal to the shared hub
 * token or to another entry) disables every search bearer.
 */
export async function authenticateSearchToken(
  request: Request,
  env: Pick<Env, "EDGE_CLIENT_TOKENS" | "EDGE_HUB_TOKEN" | "SS_EDGE_HUB_TOKEN" | "EDGE_HUB_TOKEN_NEXT">,
): Promise<ClientProfileId | null> {
  const raw = (env.EDGE_CLIENT_TOKENS || "").trim();
  if (!raw) return null;
  const bearer = /^Bearer\s+(.+)$/i.exec((request.headers.get("authorization") || "").trim())?.[1].trim() ?? "";
  if (!bearer) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
  const shared = await resolveSecret(env.EDGE_HUB_TOKEN, env.SS_EDGE_HUB_TOKEN);
  const next = (env.EDGE_HUB_TOKEN_NEXT || "").trim();
  const seen = new Set<string>([shared, next].filter(Boolean));
  let matched: ClientProfileId | null = null;
  for (const [id, token] of Object.entries(parsed as Record<string, unknown>)) {
    if (!SEARCH_TOKEN_PROFILES.has(id as ClientProfileId) || typeof token !== "string" ||
        !/^[!-~]{32,}$/.test(token) || seen.has(token)) {
      return null;
    }
    seen.add(token);
    if (timingSafeEqualStr(bearer, token)) matched = id as ClientProfileId;
  }
  if (matched) searchTokenProfiles.set(request, matched);
  return matched;
}

/** True when this request was authenticated by a per-agent search bearer (not the shared hub token). */
export function isSearchTokenRequest(request: Request): boolean {
  return searchTokenProfiles.has(request);
}

export function resolveClientProfile(request: Request): ClientProfileId {
  const bound = searchTokenProfiles.get(request);
  if (bound) return bound;
  const raw = (
    request.headers.get("x-edge-client-id") ||
    request.headers.get("x-client-id") ||
    ""
  )
    .trim()
    .toLowerCase();
  if (!raw) return "anonymous";
  return CLIENT_ALIASES[raw] ?? "anonymous";
}

export function isLocalClientProfile(client: ClientProfileId): boolean {
  return (
    client === "pc-operator" ||
    client === "hermes-local" ||
    client === "antigravity-local" ||
    client === "claude-local" ||
    client === "codex-local"
  );
}

export function isReadonlyPcCmdEnabled(env?: Pick<Env, "ENABLE_READONLY_PC_CMD">): boolean {
  return (env?.ENABLE_READONLY_PC_CMD || "").trim().toLowerCase() === "true";
}

export function isGrokBoxRouteEnabled(env?: Pick<Env, "ENABLE_GROK_BOX_ROUTE" | "GROK_BOX_ROUTE_URL">): boolean {
  return (
    (env?.ENABLE_GROK_BOX_ROUTE || "").trim().toLowerCase() === "true" &&
    Boolean((env?.GROK_BOX_ROUTE_URL || "").trim())
  );
}

export function isToolAllowedForClient(
  client: ClientProfileId,
  toolName: string,
  env?: Pick<Env, "ENABLE_READONLY_PC_CMD">,
): boolean {
  if (toolName === "edge_pc_readonly_cmd" && !isReadonlyPcCmdEnabled(env)) {
    return false;
  }
  const allowlist = CLIENT_TOOL_ALLOWLISTS[client] ?? CLIENT_TOOL_ALLOWLISTS.anonymous;
  return allowlist.has(toolName);
}

export function validateReadonlyPcCommand(input: unknown): { cmd: ReadonlyPcCommandName } {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    throw new Error("readonly pc-cmd payload must be a JSON object");
  }
  const obj = input as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (key !== "cmd" && key !== "route") {
      throw new Error(`Unexpected field in readonly pc-cmd: ${key}`);
    }
  }
  const cmd = typeof obj.cmd === "string" ? obj.cmd.trim() : "";
  if (!READONLY_PC_COMMANDS.has(cmd as ReadonlyPcCommandName)) {
    throw new Error(
      "cmd must be one of: health, disk_free, service_status, rag_health, uptime, tunnel_status",
    );
  }
  return { cmd: cmd as ReadonlyPcCommandName };
}

export interface ReadonlyPcCommandResult {
  ok: boolean;
  route: "primary" | "grok-box";
  cmd: ReadonlyPcCommandName;
  timeoutMs: number;
  status: number;
  output?: unknown;
  error?: string;
}

/**
 * L1.8 / L3-13 fixed read-only PC command runner with hard 20s timeout and 2nd non-SSH Grok-box route hook (Q200).
 * Remains disabled until S3 Cloudflare Access approval sets ENABLE_READONLY_PC_CMD="true".
 */
export async function executeReadonlyPcCommand(
  env: Env,
  cmd: ReadonlyPcCommandName,
  options: { route?: "primary" | "grok-box"; fetcher?: typeof fetch } = {},
): Promise<ReadonlyPcCommandResult> {
  const estop = await readEstopState(env);
  if (estop.stopped || estop.corrupt) {
    throw new Error(
      estop.corrupt
        ? "estop_blocked (estop_corrupt_stop): Global ESTOP state is corrupt/unavailable"
        : `estop_blocked (estop_active): ${estop.reason || "Manual emergency stop"}`,
    );
  }

  const route = options.route === "grok-box" ? "grok-box" : "primary";
  if (route === "grok-box") {
    if (!isGrokBoxRouteEnabled(env)) {
      throw new Error("grok_box_route_disabled_pending_s3_access");
    }
  } else if (!isReadonlyPcCmdEnabled(env)) {
    throw new Error("readonly_pc_cmd_disabled_pending_s3_access");
  }

  const targetBase =
    route === "grok-box"
      ? assertSafePublicUrl(env.GROK_BOX_ROUTE_URL || "").toString().replace(/\/+$/, "")
      : (env.MAIL_MCP_URL || "https://mail-mcp.joshsimpson.me").replace(/\/+$/, "");

  const auth = await resolveAccessAndBridgeAuth(env);
  const headers: Record<string, string> = {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
  };
  if (auth.accessClientId) headers["CF-Access-Client-Id"] = auth.accessClientId;
  if (auth.accessClientSecret) headers["CF-Access-Client-Secret"] = auth.accessClientSecret;
  if (auth.mailMcpToken) headers["Authorization"] = `Bearer ${auth.mailMcpToken}`;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), READONLY_PC_CMD_TIMEOUT_MS);
  const doFetch = options.fetcher ?? fetch;
  try {
    const resp = await doFetch(`${targetBase}/api/pc-cmd/readonly`, {
      method: "POST",
      redirect: "manual",
      signal: controller.signal,
      headers,
      body: JSON.stringify({ cmd, timeout_ms: READONLY_PC_CMD_TIMEOUT_MS }),
    });
    const rawText = await resp.text().catch(() => "");
    const phiCheck = checkStoreSendPatientData(rawText);
    if (phiCheck.blocked) {
      return {
        ok: false,
        route,
        cmd,
        timeoutMs: READONLY_PC_CMD_TIMEOUT_MS,
        status: 403,
        error: "blocked_patient_store_send_filter",
      };
    }
    const safeText = redactSecrets(rawText).slice(0, 4000);
    if (!resp.ok) {
      return {
        ok: false,
        route,
        cmd,
        timeoutMs: READONLY_PC_CMD_TIMEOUT_MS,
        status: resp.status,
        error: `HTTP ${resp.status}: ${safeText.slice(0, 200)}`,
      };
    }
    let parsed: unknown = safeText;
    try {
      parsed = JSON.parse(safeText);
    } catch {
      // keep redacted text
    }
    return {
      ok: true,
      route,
      cmd,
      timeoutMs: READONLY_PC_CMD_TIMEOUT_MS,
      status: resp.status,
      output: parsed,
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      route,
      cmd,
      timeoutMs: READONLY_PC_CMD_TIMEOUT_MS,
      status: 0,
      error: redactSecrets(msg).slice(0, 200),
    };
  } finally {
    clearTimeout(timer);
  }
}
