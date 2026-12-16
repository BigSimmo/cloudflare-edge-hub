export interface EdgeHubServiceBinding {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface GuardEnv {
  EDGE_HUB_URL: string;
  ACCESS_TEAM_DOMAIN: string;
  ACCESS_AUD?: string;
  READ_ONLY_MODE: string;
  SERVICE_TOKEN_CLIENT_MAP?: string;
  EDGE_HUB?: EdgeHubServiceBinding;
  EDGE_HUB_CF_CLIENT_ID?: string;
  EDGE_HUB_CF_CLIENT_SECRET?: string;
  EDGE_HUB_TOKEN?: string;
}

export interface AccessJwtClaims {
  iss?: string;
  sub?: string;
  email?: string;
  common_name?: string;
  aud?: string | string[];
  exp?: number;
  nbf?: number;
  [key: string]: unknown;
}

export type AccessValidationResult =
  | { ok: true; claims: AccessJwtClaims }
  | { ok: false; status: 401 | 403; error: string };

export type ClientIdentitySource =
  | "service_token_map"
  | "common_name";

export type ClientIdentityResolution =
  | { ok: true; clientId: string; source: ClientIdentitySource }
  | { ok: false; status: 403; error: string; detail?: string };

export type GuardAuthorizationResult =
  | { ok: false; response: Response }
  | {
      ok: true;
      clientId: string;
      identitySource: ClientIdentitySource;
      allowedTools: readonly string[];
    };

export const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
} as const;

/**
 * Tools explicitly denied across every portal and worker profile (including pc-operator).
 */
export const ALWAYS_DENIED_TOOLS: ReadonlySet<string> = new Set([
  "edge_pc_cmd_enqueue",
  "patient_lookup",
]);

export const KNOWN_CLIENT_PROFILES = [
  "dot",
  "hermes-cloud",
  "openclaw",
  "grok",
  "pc-operator",
] as const;

export const CLIENT_ALLOWLISTS: Record<string, readonly string[]> = {
  dot: [
    "control_health",
    "control_estop_status",
    "control_monitor_summary",
    "comms_health",
    "broker_health",
  ],
  "hermes-cloud": [
    "control_health",
    "control_estop_status",
    "control_monitor_summary",
    "control_deadman_status",
    "control_prod_window_status",
    "comms_health",
    "comms_recent_webhooks",
    "comms_watcher_snapshots",
    "comms_crosswalk_status",
    "broker_health",
    "broker_route_table",
    "broker_queue_backlog_summary",
    "broker_workflow_effect_status",
  ],
  openclaw: [
    "control_health",
    "control_estop_status",
    "control_monitor_summary",
    "control_deadman_status",
    "comms_health",
    "comms_crosswalk_status",
    "broker_health",
    "broker_route_table",
  ],
  grok: [
    "control_health",
    "control_estop_status",
    "comms_watcher_snapshots",
    "broker_q75_manifest_summary",
  ],
  "pc-operator": ["*"],
};

const ACCESS_KEY_TTL_MS = 5 * 60_000;
const accessKeys = new Map<string, { expiresAt: number; keys: Promise<Array<JsonWebKey & { kid?: string }>> }>();

function fetchAccessKeys(teamDomain: string) {
  const now = Date.now();
  const cached = accessKeys.get(teamDomain);
  if (cached && cached.expiresAt > now) return cached.keys;

  const keys = (async () => {
    const response = await fetch(`https://${teamDomain}/cdn-cgi/access/certs`, {
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
    if (!response.ok) throw new Error("Access key lookup failed");
    const body = (await response.json()) as { keys?: Array<JsonWebKey & { kid?: string }> };
    if (!Array.isArray(body.keys) || !body.keys.length) throw new Error("Access keys missing");
    return body.keys;
  })();
  accessKeys.set(teamDomain, { expiresAt: now + ACCESS_KEY_TTL_MS, keys });
  void keys.catch(() => {
    if (accessKeys.get(teamDomain)?.keys === keys) accessKeys.delete(teamDomain);
  });
  return keys;
}

function decodeBase64Url(segment: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]+$/.test(segment)) throw new Error("Invalid base64url");
  const padded =
    segment.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - (segment.length % 4)) % 4);
  return Uint8Array.from(atob(padded), (c) => c.charCodeAt(0));
}

function decodeBase64UrlJson(segment: string): Record<string, unknown> | null {
  try {
    const bytes = decodeBase64Url(segment);
    const parsed: unknown = JSON.parse(new TextDecoder().decode(bytes));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return null;
    }
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

/**
 * Validate Cloudflare Access assertions before using signed claims for authorization.
 */
export async function validateCfAccessJwtAssertion(
  token: string | null,
  expectedTeamDomain: string,
  expectedAudience: string | undefined,
  nowSeconds: number = Math.floor(Date.now() / 1000),
): Promise<AccessValidationResult> {
  const trimmed = token?.trim() ?? "";
  if (!trimmed) {
    return { ok: false, status: 403, error: "cloudflare_access_required" };
  }

  const parts = trimmed.split(".");
  if (parts.length !== 3 || parts.some((p) => p.length === 0)) {
    return { ok: false, status: 401, error: "invalid_access_jwt" };
  }

  const [headerB64, payloadB64, sigB64] = parts;
  if (!/^[A-Za-z0-9_-]+$/.test(sigB64)) {
    return { ok: false, status: 401, error: "invalid_access_jwt_signature" };
  }

  const header = decodeBase64UrlJson(headerB64);
  const payload = decodeBase64UrlJson(payloadB64);
  if (!header || !payload) {
    return { ok: false, status: 401, error: "invalid_access_jwt" };
  }

  if (header.alg !== "RS256" || typeof header.kid !== "string" || !header.kid) {
    return { ok: false, status: 401, error: "invalid_access_jwt_alg" };
  }

  if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp)) {
    return { ok: false, status: 401, error: "invalid_access_jwt_claims" };
  }
  if (payload.exp <= nowSeconds) {
    return { ok: false, status: 401, error: "expired_access_jwt" };
  }

  if (
    payload.nbf !== undefined &&
    (typeof payload.nbf !== "number" || !Number.isFinite(payload.nbf) || payload.nbf > nowSeconds)
  ) {
    return { ok: false, status: 401, error: "not_yet_valid_access_jwt" };
  }

  const hasIdentity = [payload.sub, payload.email, payload.common_name].some(
    (value) => typeof value === "string" && value.trim().length > 0,
  );
  if (!hasIdentity) {
    return { ok: false, status: 401, error: "invalid_access_jwt_claims" };
  }

  const normalizedDomain = expectedTeamDomain
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/\/+$/, "")
    .toLowerCase();
  const audience = expectedAudience?.trim();
  if (!/^[a-z0-9-]+\.cloudflareaccess\.com$/.test(normalizedDomain) || !audience) {
    return { ok: false, status: 403, error: "access_verification_unconfigured" };
  }
  if (payload.iss !== `https://${normalizedDomain}`) {
    return { ok: false, status: 403, error: "untrusted_access_issuer" };
  }
  const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
  if (!audiences.includes(audience)) {
    return { ok: false, status: 403, error: "untrusted_access_audience" };
  }

  try {
    const key = (await fetchAccessKeys(normalizedDomain)).find(
      (candidate) => candidate?.kid === header.kid && candidate.kty === "RSA",
    );
    if (key) {
      const algorithm = { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" };
      const imported = await crypto.subtle.importKey("jwk", key, algorithm, false, ["verify"]);
      const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
      if (await crypto.subtle.verify(algorithm, imported, decodeBase64Url(sigB64), signingInput)) {
        return { ok: true, claims: payload as AccessJwtClaims };
      }
    }
  } catch {
    return { ok: false, status: 401, error: "invalid_access_jwt_signature" };
  }

  return { ok: false, status: 401, error: "invalid_access_jwt_signature" };
}

export function isAlwaysDeniedTool(toolName: string): boolean {
  return ALWAYS_DENIED_TOOLS.has(toolName.trim().toLowerCase());
}

export function isToolAllowedForClient(
  clientId: string,
  toolName: string,
  registeredTools?: readonly string[],
  allowlists: Record<string, readonly string[]> = CLIENT_ALLOWLISTS,
): boolean {
  const tool = toolName.trim();
  if (!tool || isAlwaysDeniedTool(tool)) {
    return false;
  }
  if (registeredTools && !registeredTools.includes(tool)) {
    return false;
  }
  const normalizedClient = clientId.trim().toLowerCase();
  if (!normalizedClient || !Object.hasOwn(allowlists, normalizedClient)) {
    return false;
  }
  const allowed = allowlists[normalizedClient];
  return allowed.includes("*") || allowed.includes(tool);
}

export function parseServiceTokenClientMap(
  rawMap: string | undefined,
): { ok: true; map: Map<string, string> } | { ok: false; error: string } {
  const trimmed = rawMap?.trim() ?? "";
  if (!trimmed) {
    return { ok: true, map: new Map() };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return { ok: false, error: "invalid_service_token_client_map" };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, error: "invalid_service_token_client_map" };
  }
  const map = new Map<string, string>();
  for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
    const key = k.trim().toLowerCase();
    const val = typeof v === "string" ? v.trim().toLowerCase() : "";
    if (!key || !val) {
      return { ok: false, error: "invalid_service_token_client_map" };
    }
    map.set(key, val);
  }
  return { ok: true, map };
}

function lookupMappedServiceToken(
  tokenId: string,
  tokenMap: Map<string, string>,
): string | null {
  if (tokenMap.has(tokenId)) {
    return tokenMap.get(tokenId)!;
  }
  if (tokenId.endsWith(".access")) {
    const bare = tokenId.slice(0, -".access".length);
    if (tokenMap.has(bare)) {
      return tokenMap.get(bare)!;
    }
  } else if (tokenMap.has(`${tokenId}.access`)) {
    return tokenMap.get(`${tokenId}.access`)!;
  }
  return null;
}

/**
 * Resolves the calling client profile strictly and fail-closed.
 * - Signed service token common_name (`<client_id>.access`) resolves via
 *   non-secret `SERVICE_TOKEN_CLIENT_MAP`. The client ID header corroborates it.
 * - `X-Portal-Client` / `X-Edge-Client-Id` never grant a client profile on their own;
 *   conflicts between token identity and `X-Portal-Client` / `X-Edge-Client-Id`
 *   or between `claims.common_name` and `CF-Access-Client-Id` fail closed (403).
 * - Unresolved / unmapped `.access` tokens and `null` profiles fail closed (403).
 */
export function resolveClientIdentity(
  request: Request,
  claims: AccessJwtClaims,
  env: GuardEnv,
  allowlists: Record<string, readonly string[]> = CLIENT_ALLOWLISTS,
): ClientIdentityResolution {
  const parsedMap = parseServiceTokenClientMap(env.SERVICE_TOKEN_CLIENT_MAP);
  if (!parsedMap.ok) {
    return {
      ok: false,
      status: 403,
      error: parsedMap.error,
      detail: "SERVICE_TOKEN_CLIENT_MAP must be a JSON object mapping token IDs to client profiles",
    };
  }
  const tokenMap = parsedMap.map;

  const rawCommonName =
    typeof claims.common_name === "string"
      ? claims.common_name.trim().toLowerCase()
      : "";
  const rawAccessClientId = (request.headers.get("CF-Access-Client-Id") ?? "")
    .trim()
    .toLowerCase();

  let cnProfile: string | null = null;
  let cnSource: ClientIdentitySource | null = null;
  const cnIsServiceToken = rawCommonName.endsWith(".access");

  if (rawCommonName) {
    const mapped = lookupMappedServiceToken(rawCommonName, tokenMap);
    if (mapped !== null) {
      cnProfile = mapped;
      cnSource = "service_token_map";
    } else if (!cnIsServiceToken) {
      cnProfile = rawCommonName.startsWith("mcp-portal-")
        ? rawCommonName.slice("mcp-portal-".length)
        : rawCommonName;
      cnSource = "common_name";
    }
  }

  let accessHeaderProfile: string | null = null;
  if (rawAccessClientId) {
    accessHeaderProfile = lookupMappedServiceToken(rawAccessClientId, tokenMap);
    if (accessHeaderProfile === null) {
      return {
        ok: false,
        status: 403,
        error: "unknown_client_profile",
        detail: "CF-Access-Client-Id is not mapped in SERVICE_TOKEN_CLIENT_MAP",
      };
    }
  }

  if (rawCommonName && rawAccessClientId) {
    if (cnIsServiceToken && rawCommonName.replace(/\.access$/, "") !== rawAccessClientId.replace(/\.access$/, "")) {
      return {
        ok: false,
        status: 403,
        error: "client_identity_conflict",
        detail: "CF-Access-Client-Id conflicts with Access JWT common_name",
      };
    }
    if (cnProfile !== null && cnProfile !== accessHeaderProfile) {
      return {
        ok: false,
        status: 403,
        error: "client_identity_conflict",
        detail: "CF-Access-Client-Id profile conflicts with Access JWT profile",
      };
    }
  }

  if (cnIsServiceToken && cnProfile === null) {
    return {
      ok: false,
      status: 403,
      error: "unknown_client_profile",
      detail: "Service token common_name is not mapped in SERVICE_TOKEN_CLIENT_MAP",
    };
  }

  const tokenProfile = cnProfile;

  if (tokenProfile === null) {
    return {
      ok: false,
      status: 403,
      error: "unknown_client_profile",
      detail: "Missing resolved client identity",
    };
  }

  const rawPortalClient = request.headers.get("X-Portal-Client");
  const rawEdgeClient = request.headers.get("X-Edge-Client-Id");
  if (
    rawPortalClient !== null &&
    rawEdgeClient !== null &&
    rawPortalClient.trim().toLowerCase() !== rawEdgeClient.trim().toLowerCase()
  ) {
    return {
      ok: false,
      status: 403,
      error: "client_identity_conflict",
      detail: "Conflicting X-Portal-Client and X-Edge-Client-Id headers",
    };
  }

  const headerClientRaw = rawPortalClient ?? rawEdgeClient;
  const headerClient = headerClientRaw !== null ? headerClientRaw.trim().toLowerCase() : null;
  if (headerClientRaw !== null && headerClient === "") {
    return {
      ok: false,
      status: 403,
      error: "unknown_client_profile",
      detail: "Empty X-Portal-Client header",
    };
  }

  if (headerClient !== null && headerClient !== tokenProfile) {
    return {
      ok: false,
      status: 403,
      error: "client_identity_conflict",
      detail: `X-Portal-Client '${headerClient}' conflicts with token identity '${tokenProfile}'`,
    };
  }
  if (!Object.hasOwn(allowlists, tokenProfile)) {
    return { ok: false, status: 403, error: "unknown_client_profile" };
  }
  return {
    ok: true,
    clientId: tokenProfile,
    source: cnSource ?? "service_token_map",
  };
}

export async function authorizeMcpRequest(
  request: Request,
  env: GuardEnv,
  options: {
    serviceName: string;
    registeredTools: readonly string[];
    allowlists?: Record<string, readonly string[]>;
  },
): Promise<GuardAuthorizationResult> {
  const url = new URL(request.url);
  if (request.method === "GET" && url.pathname === "/health") {
    return {
      ok: false,
      response: Response.json({
        ok: true,
        service: options.serviceName,
        readOnly: true,
      }),
    };
  }

  const access = await validateCfAccessJwtAssertion(
    request.headers.get("Cf-Access-Jwt-Assertion"),
    env.ACCESS_TEAM_DOMAIN,
    env.ACCESS_AUD,
  );
  if (!access.ok) {
    return {
      ok: false,
      response: Response.json({ error: access.error }, { status: access.status }),
    };
  }

  const allowlists = options.allowlists ?? CLIENT_ALLOWLISTS;
  const identity = resolveClientIdentity(request, access.claims, env, allowlists);
  if (!identity.ok) {
    return {
      ok: false,
      response: Response.json(
        {
          error: identity.error,
          ...(identity.detail ? { detail: identity.detail } : {}),
        },
        { status: identity.status },
      ),
    };
  }

  const allowedTools = options.registeredTools.filter((tool) =>
    isToolAllowedForClient(
      identity.clientId,
      tool,
      options.registeredTools,
      allowlists,
    ),
  );

  if (request.method === "POST") {
    let body: unknown = null;
    try {
      body = await request.clone().json();
    } catch {
      return {
        ok: true,
        clientId: identity.clientId,
        identitySource: identity.source,
        allowedTools,
      };
    }

    const messages = Array.isArray(body)
      ? body
      : body && typeof body === "object"
        ? [body]
        : [];

    for (const msg of messages) {
      if (
        !msg ||
        typeof msg !== "object" ||
        Array.isArray(msg) ||
        (msg as Record<string, unknown>).method !== "tools/call"
      ) {
        continue;
      }
      const params = (msg as Record<string, unknown>).params;
      const toolName =
        params &&
        typeof params === "object" &&
        !Array.isArray(params) &&
        typeof (params as Record<string, unknown>).name === "string"
          ? ((params as Record<string, unknown>).name as string).trim()
          : "";

      if (!toolName) {
        return {
          ok: false,
          response: Response.json({ error: "missing_tool_name" }, { status: 400 }),
        };
      }
      if (isAlwaysDeniedTool(toolName)) {
        return {
          ok: false,
          response: Response.json(
            { error: "tool_explicitly_denied", tool: toolName },
            { status: 403 },
          ),
        };
      }
      if (!options.registeredTools.includes(toolName)) {
        return {
          ok: false,
          response: Response.json(
            { error: "unknown_or_unregistered_tool", tool: toolName },
            { status: 403 },
          ),
        };
      }
      if (!allowedTools.includes(toolName)) {
        return {
          ok: false,
          response: Response.json(
            {
              error: "client_tool_denied",
              client: identity.clientId,
              tool: toolName,
            },
            { status: 403 },
          ),
        };
      }
    }
  }

  return {
    ok: true,
    clientId: identity.clientId,
    identitySource: identity.source,
    allowedTools,
  };
}

export async function guardMcpRequest(
  request: Request,
  env: GuardEnv,
  options: {
    serviceName: string;
    registeredTools: readonly string[];
    allowlists?: Record<string, readonly string[]>;
  },
): Promise<Response | null> {
  const auth = await authorizeMcpRequest(request, env, options);
  return auth.ok ? null : auth.response;
}
