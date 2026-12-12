var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// src/security.ts
var ALLOWED_SCOPES = ["ops", "research", "josh-private", "rag-read", "rag-private-read"];
var SERVICE_TOKEN_SCOPES = [...ALLOWED_SCOPES, "mail-read"];
var SCOPE_RANK = {
  ops: 1,
  research: 2,
  "josh-private": 3
};
var SENSITIVE_PATTERNS = [
  [/pcp_[A-Za-z0-9_-]{10,}/g, "pcp_[REDACTED]"],
  [/sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}/g, "sk-[REDACTED]"],
  [/gh[pousr]_[A-Za-z0-9]{20,}/g, "gh_[REDACTED]"],
  [/github_pat_[A-Za-z0-9_]{20,}/g, "github_pat_[REDACTED]"],
  [/AIza[0-9A-Za-z_-]{30,}/g, "AIza[REDACTED]"],
  [/(Bearer\s+)[A-Za-z0-9._-]{16,}/gi, "$1[REDACTED]"],
  [/([?&](?:api_?key|token|secret|password|key|code|code_verifier)=)[^&\s]+/gi, "$1[REDACTED]"]
];
var NO_STORE_HEADERS = {
  "cache-control": "no-store, no-cache, must-revalidate",
  pragma: "no-cache",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer"
};
function redactSecrets(input) {
  let out = input || "";
  for (const [pattern, replacement] of SENSITIVE_PATTERNS) {
    out = out.replace(pattern, replacement);
  }
  return out;
}
__name(redactSecrets, "redactSecrets");
function jsonResponse(data, status = 200, extraHeaders) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...NO_STORE_HEADERS,
      ...extraHeaders
    }
  });
}
__name(jsonResponse, "jsonResponse");
function htmlResponse(html, status = 200, extraHeaders) {
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      ...NO_STORE_HEADERS,
      "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://127.0.0.1:* http://localhost:*; frame-ancestors 'none'",
      ...extraHeaders
    }
  });
}
__name(htmlResponse, "htmlResponse");
function escapeHtml(input) {
  return input.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
__name(escapeHtml, "escapeHtml");
function timingSafeEqualStr(a, b) {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) {
    let diff2 = 1;
    for (let i = 0; i < ab.length; i++) diff2 |= ab[i] ^ ab[i];
    return diff2 === 0 && false;
  }
  let diff = 0;
  for (let i = 0; i < ab.length; i++) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
}
__name(timingSafeEqualStr, "timingSafeEqualStr");
async function sha256Bytes(input) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return new Uint8Array(digest);
}
__name(sha256Bytes, "sha256Bytes");
async function sha256Hex(input) {
  const bytes = await sha256Bytes(input);
  return Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}
__name(sha256Hex, "sha256Hex");
function base64UrlEncode(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}
__name(base64UrlEncode, "base64UrlEncode");
function base64UrlDecode(input) {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - input.length % 4) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}
__name(base64UrlDecode, "base64UrlDecode");
async function sha256Base64Url(input) {
  return base64UrlEncode(await sha256Bytes(input));
}
__name(sha256Base64Url, "sha256Base64Url");
function randomToken(byteLength = 32) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}
__name(randomToken, "randomToken");
async function importHmacKey(secret, usage) {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    [usage]
  );
}
__name(importHmacKey, "importHmacKey");
async function signStatelessToken(secret, purpose, payload) {
  const body = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ ...payload, p: purpose })));
  const key = await importHmacKey(secret, "sign");
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${purpose}.${body}`));
  return `${body}.${base64UrlEncode(new Uint8Array(sigBuf))}`;
}
__name(signStatelessToken, "signStatelessToken");
async function verifyStatelessToken(secret, purpose, token) {
  if (!secret || secret.length < 16 || !token) return null;
  const dotIdx = token.indexOf(".");
  if (dotIdx <= 0 || dotIdx >= token.length - 1 || token.indexOf(".", dotIdx + 1) !== -1) {
    return null;
  }
  const body = token.slice(0, dotIdx);
  const sigB64 = token.slice(dotIdx + 1);
  try {
    const key = await importHmacKey(secret, "verify");
    const sigBytes = base64UrlDecode(sigB64);
    const ok = await crypto.subtle.verify("HMAC", key, sigBytes, new TextEncoder().encode(`${purpose}.${body}`));
    if (!ok) return null;
    const parsed = JSON.parse(
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(base64UrlDecode(body))
    );
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || parsed.p !== purpose) {
      return null;
    }
    if (typeof parsed.exp !== "number" || parsed.exp <= Date.now()) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}
__name(verifyStatelessToken, "verifyStatelessToken");
async function resolveSecret(val) {
  if (!val) return "";
  if (typeof val === "string") return val.trim();
  if (typeof val === "object" && typeof val.get === "function") {
    const resolved = await val.get();
    return (resolved || "").trim();
  }
  return "";
}
__name(resolveSecret, "resolveSecret");
var PayloadTooLargeError = class extends Error {
  static {
    __name(this, "PayloadTooLargeError");
  }
  constructor(maxBytes) {
    super(`Request body exceeds ${maxBytes} byte limit`);
    this.name = "PayloadTooLargeError";
  }
};
async function readBoundedText(request, maxBytes = 65536) {
  const contentLength = Number(request.headers.get("content-length") || "");
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    throw new PayloadTooLargeError(maxBytes);
  }
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {
        });
        throw new PayloadTooLargeError(maxBytes);
      }
      chunks.push(value);
    }
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(combined);
}
__name(readBoundedText, "readBoundedText");
async function parseBoundedJsonObject(request, maxBytes = 65536) {
  const text = await readBoundedText(request, maxBytes);
  try {
    const parsed = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed;
  } catch {
    return null;
  }
}
__name(parseBoundedJsonObject, "parseBoundedJsonObject");
function expandScopes(scopes) {
  const maxRank = Math.max(0, ...scopes.map((scope) => SCOPE_RANK[scope] ?? 0));
  return SERVICE_TOKEN_SCOPES.filter((scope) => (SCOPE_RANK[scope] ?? Infinity) <= maxRank || scopes.includes(scope));
}
__name(expandScopes, "expandScopes");
function highestScope(scopes) {
  if (scopes.includes("josh-private")) return "josh-private";
  if (scopes.includes("research")) return "research";
  if (scopes.includes("rag-private-read")) return "rag-private-read";
  if (scopes.includes("rag-read") && !scopes.includes("ops")) return "rag-read";
  if (scopes.includes("mail-read") && !scopes.includes("ops")) return "mail-read";
  return "ops";
}
__name(highestScope, "highestScope");
var MAIL_READ_TOOLS = /* @__PURE__ */ new Set([
  "mail_outlook_stores",
  "mail_outlook_list",
  "mail_outlook_search",
  "mail_outlook_smart_search",
  "mail_outlook_read",
  "mail_outlook_thread",
  "mail_outlook_attachment_text",
  "mail_outlook_needs_me",
  "mail_outlook_brief",
  "mail_outlook_folders",
  "mail_outlook_drafts_list",
  "mail_outlook_draft",
  "mail_outlook_draft_update",
  "mail_documents_search",
  "mail_control"
]);
function isMailReadAllowed(toolName, args = {}) {
  if (isBlockedMailToolName(toolName) || !MAIL_READ_TOOLS.has(toolName)) return false;
  if (toolName === "mail_control") {
    const action = args.action === void 0 || args.action === null ? "status" : String(args.action).trim().toLowerCase();
    return action === "status";
  }
  return true;
}
__name(isMailReadAllowed, "isMailReadAllowed");
function hasScope(scopes, required) {
  return expandScopes(scopes).includes(required);
}
__name(hasScope, "hasScope");
function parseRequestedScopes(rawScope, defaultScopes = ["ops"]) {
  if (rawScope === void 0 || rawScope === null || !rawScope.trim()) {
    return [...defaultScopes];
  }
  const tokens = rawScope.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return [...defaultScopes];
  const parsed = [];
  for (const token of tokens) {
    if (ALLOWED_SCOPES.includes(token)) {
      if (!parsed.includes(token)) {
        parsed.push(token);
      }
    } else {
      return null;
    }
  }
  return parsed;
}
__name(parseRequestedScopes, "parseRequestedScopes");
function isBlockedMailToolName(name) {
  return /(send|reply|forward)/i.test(name);
}
__name(isBlockedMailToolName, "isBlockedMailToolName");
function isIpv4Literal(host) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
}
__name(isIpv4Literal, "isIpv4Literal");
function validateRedirectUri(raw) {
  if (typeof raw !== "string") return { ok: false, error: "redirect_uri must be a string" };
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512) {
    return { ok: false, error: "redirect_uri must be 1..512 characters" };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "redirect_uri is not a valid URL" };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, error: "redirect_uri must not contain credentials" };
  }
  if (parsed.hash) {
    return { ok: false, error: "redirect_uri must not contain a fragment" };
  }
  const host = parsed.hostname.toLowerCase();
  if (!host) {
    return { ok: false, error: "redirect_uri host is missing" };
  }
  if (parsed.protocol === "http:") {
    if (host === "127.0.0.1" || host === "localhost" || host === "[::1]") {
      return { ok: true, uri: parsed.toString() };
    }
    return { ok: false, error: "http redirect_uri is only permitted for loopback (127.0.0.1, localhost, [::1])" };
  }
  if (parsed.protocol === "https:") {
    if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local") || host.endsWith(".internal") || isIpv4Literal(host) || host.includes(":") || !host.includes(".")) {
      return { ok: false, error: "https redirect_uri must use a public DNS domain" };
    }
    return { ok: true, uri: parsed.toString() };
  }
  return { ok: false, error: "redirect_uri must use https or loopback http" };
}
__name(validateRedirectUri, "validateRedirectUri");
var jwksCache = /* @__PURE__ */ new Map();
var JWKS_TTL_MS = 5 * 60 * 1e3;
async function fetchAccessJwks(teamDomain, forceRefresh = false) {
  const now = Date.now();
  const cached = jwksCache.get(teamDomain);
  if (!forceRefresh && cached && now - cached.fetchedAt < JWKS_TTL_MS) {
    return cached.keys;
  }
  const certsUrl = `https://${teamDomain}/cdn-cgi/access/certs`;
  const resp = await fetch(certsUrl, { headers: { accept: "application/json" } });
  if (!resp.ok) {
    throw new Error(`Failed to fetch Cloudflare Access JWKS (${resp.status})`);
  }
  const data = await resp.json();
  const keys = Array.isArray(data.keys) ? data.keys : [];
  jwksCache.set(teamDomain, { fetchedAt: now, keys });
  return keys;
}
__name(fetchAccessJwks, "fetchAccessJwks");
function extractAccessJwt(request) {
  const headerToken = (request.headers.get("cf-access-jwt-assertion") || "").trim();
  if (headerToken) return headerToken;
  const cookieHeader = request.headers.get("cookie") || "";
  for (const part of cookieHeader.split(";")) {
    const idx = part.indexOf("=");
    if (idx <= 0) continue;
    const name = part.slice(0, idx).trim();
    if (name === "CF_Authorization") {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return "";
}
__name(extractAccessJwt, "extractAccessJwt");
async function reportWorkerCrash(env, script, err, meta) {
  if (!env.TAIL_MONITOR) return;
  const rawMessage = err instanceof Error ? `${err.name}: ${err.message}` : String(err || "internal_error");
  const safeError = redactSecrets(rawMessage).slice(0, 400);
  try {
    await env.TAIL_MONITOR.fetch("https://tail-monitor.internal/ingest", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-tail-monitor-source": script
      },
      body: JSON.stringify({
        script,
        outcome: meta.outcome || "exception",
        error: safeError,
        path: meta.path,
        status: meta.status,
        timestamp: (/* @__PURE__ */ new Date()).toISOString()
      })
    });
  } catch {
  }
}
__name(reportWorkerCrash, "reportWorkerCrash");
async function verifyAccessJwt(request, env, audOverride) {
  const teamDomain = (env.ACCESS_TEAM_DOMAIN || "").trim().replace(/^https?:\/\//, "").replace(/\/+$/, "");
  const rawAudConfig = (audOverride || env.ACCESS_AUD || "").trim();
  const allowedAuds = rawAudConfig.split(",").map((s) => s.trim()).filter(Boolean);
  if (!teamDomain || allowedAuds.length === 0) {
    return { ok: false, status: 500, error: "Cloudflare Access verification is not configured (missing ACCESS_TEAM_DOMAIN or ACCESS_AUD)" };
  }
  const token = extractAccessJwt(request);
  if (!token) {
    return { ok: false, status: 401, error: "Missing Cf-Access-Jwt-Assertion header" };
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    return { ok: false, status: 401, error: "Malformed Access JWT" };
  }
  let header;
  let payload;
  try {
    header = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[1])));
  } catch {
    return { ok: false, status: 401, error: "Invalid Access JWT encoding" };
  }
  if (header.alg !== "RS256") {
    return { ok: false, status: 401, error: "Unsupported Access JWT algorithm" };
  }
  const expectedIss = `https://${teamDomain}`;
  if (payload.iss !== expectedIss) {
    return { ok: false, status: 401, error: "Access JWT issuer mismatch" };
  }
  const audList = Array.isArray(payload.aud) ? payload.aud : typeof payload.aud === "string" ? [payload.aud] : [];
  if (!audList.some((a) => allowedAuds.includes(a))) {
    return { ok: false, status: 403, error: "Access JWT audience mismatch" };
  }
  const nowSec = Math.floor(Date.now() / 1e3);
  if (typeof payload.exp !== "number" || payload.exp <= nowSec - 30) {
    return { ok: false, status: 401, error: "Access JWT expired" };
  }
  if (typeof payload.nbf === "number" && payload.nbf > nowSec + 30) {
    return { ok: false, status: 401, error: "Access JWT not yet valid" };
  }
  const ownerEmail = (env.OWNER_EMAIL || "").trim().toLowerCase();
  const jwtEmail = (payload.email || "").trim().toLowerCase();
  if (ownerEmail && jwtEmail !== ownerEmail) {
    return { ok: false, status: 403, error: "Access identity email is not authorized" };
  }
  const cachedBefore = jwksCache.has(teamDomain);
  let keys = await fetchAccessJwks(teamDomain, false);
  let matching = keys.filter((k) => k.kty === "RSA" && (!header.kid || k.kid === header.kid));
  let refreshed = !cachedBefore;
  if (matching.length === 0 && !refreshed) {
    keys = await fetchAccessJwks(teamDomain, true);
    refreshed = true;
    matching = keys.filter((k) => k.kty === "RSA" && (!header.kid || k.kid === header.kid));
  }
  if (matching.length === 0) {
    return { ok: false, status: 401, error: "No matching Access signing key found" };
  }
  const signingInput = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
  const signature = base64UrlDecode(parts[2]);
  const tryVerify = /* @__PURE__ */ __name(async (candidates) => {
    for (const jwk of candidates) {
      try {
        const cryptoKey = await crypto.subtle.importKey(
          "jwk",
          jwk,
          { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
          false,
          ["verify"]
        );
        if (await crypto.subtle.verify("RSASSA-PKCS1-v1_5", cryptoKey, signature, signingInput)) {
          return true;
        }
      } catch {
      }
    }
    return false;
  }, "tryVerify");
  let verified = await tryVerify(matching);
  if (!verified && !refreshed) {
    keys = await fetchAccessJwks(teamDomain, true);
    matching = keys.filter((k) => k.kty === "RSA" && (!header.kid || k.kid === header.kid));
    verified = await tryVerify(matching);
  }
  if (!verified) {
    return { ok: false, status: 401, error: "Access JWT signature verification failed" };
  }
  return {
    ok: true,
    identity: {
      sub: (payload.sub || jwtEmail || "owner").trim(),
      email: jwtEmail || ownerEmail || "unknown",
      aud: audList,
      iss: payload.iss
    }
  };
}
__name(verifyAccessJwt, "verifyAccessJwt");

// src/oauth.ts
var AUTH_CODE_TTL_SECONDS = 300;
var ACCESS_TOKEN_TTL_SECONDS = 3600;
var REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600;
var CSRF_TTL_SECONDS = 900;
async function getOAuthSigningSecret(env) {
  const secret = await resolveSecret(env.EDGE_HUB_TOKEN);
  return secret.length >= 16 ? secret : "";
}
__name(getOAuthSigningSecret, "getOAuthSigningSecret");
function getIssuer(request, env) {
  const configured = (env.GATEWAY_ISSUER || "").trim().replace(/\/+$/, "");
  if (configured) return configured;
  const u = new URL(request.url);
  return `${u.protocol}//${u.host}`;
}
__name(getIssuer, "getIssuer");
var RAG_MCP_PATH = "/rag/mcp";
var PRIVATE_RAG_MCP_PATH = "/rag-private/mcp";
var PROTECTED_RESOURCE_METADATA_PATH = "/.well-known/oauth-protected-resource";
function isPrivateRagOnly(scopes) {
  return scopes.length === 1 && scopes[0] === "rag-private-read";
}
__name(isPrivateRagOnly, "isPrivateRagOnly");
function handleProtectedResourceMetadata(request, env, ragScope) {
  const issuer = getIssuer(request, env);
  return jsonResponse({
    resource: issuer + (ragScope === "rag-private-read" ? PRIVATE_RAG_MCP_PATH : ragScope ? RAG_MCP_PATH : "/mcp"),
    authorization_servers: [issuer],
    scopes_supported: ragScope ? [ragScope] : ALLOWED_SCOPES.filter((scope) => scope !== "rag-private-read"),
    bearer_methods_supported: ["header"],
    resource_name: ragScope === "rag-private-read" ? "Private Clinical RAG" : ragScope ? "Clinical RAG" : "Josh Personal MCP Gateway"
  });
}
__name(handleProtectedResourceMetadata, "handleProtectedResourceMetadata");
function handleAuthorizationServerMetadata(request, env) {
  const issuer = getIssuer(request, env);
  return jsonResponse({
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    registration_endpoint: `${issuer}/register`,
    revocation_endpoint: `${issuer}/revoke`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token"],
    token_endpoint_auth_methods_supported: ["none", "client_secret_post"],
    code_challenge_methods_supported: ["S256"],
    scopes_supported: [...ALLOWED_SCOPES],
    client_id_metadata_document_supported: false
  });
}
__name(handleAuthorizationServerMetadata, "handleAuthorizationServerMetadata");
async function handleDynamicClientRegistration(request, env) {
  if (request.method !== "POST") {
    return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "POST" });
  }
  const body = await parseBoundedJsonObject(request, 16384);
  if (!body) {
    return jsonResponse({ error: "invalid_client_metadata", error_description: "Expected JSON object" }, 400);
  }
  if (!Array.isArray(body.redirect_uris) || body.redirect_uris.length === 0 || body.redirect_uris.length > 10) {
    return jsonResponse(
      { error: "invalid_redirect_uri", error_description: "redirect_uris must be an array of 1..10 URIs" },
      400
    );
  }
  const validatedUris = [];
  for (const rawUri of body.redirect_uris) {
    const res = validateRedirectUri(rawUri);
    if (!res.ok) {
      return jsonResponse({ error: "invalid_redirect_uri", error_description: res.error }, 400);
    }
    if (!validatedUris.includes(res.uri)) {
      validatedUris.push(res.uri);
    }
  }
  const rawAuthMethod = typeof body.token_endpoint_auth_method === "string" ? body.token_endpoint_auth_method.trim() : "none";
  if (rawAuthMethod !== "none" && rawAuthMethod !== "client_secret_post") {
    return jsonResponse(
      {
        error: "invalid_client_metadata",
        error_description: "token_endpoint_auth_method must be 'none' or 'client_secret_post'"
      },
      400
    );
  }
  const rawGrantTypes = Array.isArray(body.grant_types) ? body.grant_types.filter((g) => typeof g === "string") : ["authorization_code", "refresh_token"];
  const allowedGrants = /* @__PURE__ */ new Set(["authorization_code", "refresh_token"]);
  if (rawGrantTypes.length === 0 || rawGrantTypes.some((g) => !allowedGrants.has(g))) {
    return jsonResponse(
      {
        error: "invalid_client_metadata",
        error_description: "grant_types may only include authorization_code and refresh_token"
      },
      400
    );
  }
  const rawResponseTypes = Array.isArray(body.response_types) ? body.response_types.filter((r) => typeof r === "string") : ["code"];
  if (rawResponseTypes.length !== 1 || rawResponseTypes[0] !== "code") {
    return jsonResponse(
      { error: "invalid_client_metadata", error_description: "response_types must be ['code']" },
      400
    );
  }
  const parsedScopes = parseRequestedScopes(
    typeof body.scope === "string" ? body.scope : void 0,
    [...ALLOWED_SCOPES]
  );
  if (!parsedScopes) {
    return jsonResponse(
      { error: "invalid_client_metadata", error_description: "scope contains unsupported scope values" },
      400
    );
  }
  const clientName = typeof body.client_name === "string" && body.client_name.trim() ? body.client_name.trim().slice(0, 120) : "MCP Client";
  const clientId = `mcpc_${randomToken(18)}`;
  const issuedAt = Math.floor(Date.now() / 1e3);
  let clientSecret;
  let clientSecretHash;
  if (rawAuthMethod === "client_secret_post") {
    clientSecret = `mcps_${randomToken(32)}`;
    clientSecretHash = await sha256Hex(clientSecret);
  }
  const record = {
    client_id: clientId,
    client_name: clientName,
    redirect_uris: validatedUris,
    grant_types: rawGrantTypes,
    response_types: rawResponseTypes,
    token_endpoint_auth_method: rawAuthMethod,
    ...clientSecretHash ? { client_secret_hash: clientSecretHash } : {},
    scope: parsedScopes.join(" "),
    created_at: new Date(issuedAt * 1e3).toISOString()
  };
  await env.OAUTH_KV.put(`oauth_client:${clientId}`, JSON.stringify(record));
  const responsePayload = {
    client_id: record.client_id,
    client_id_issued_at: issuedAt,
    client_name: record.client_name,
    redirect_uris: record.redirect_uris,
    grant_types: record.grant_types,
    response_types: record.response_types,
    token_endpoint_auth_method: record.token_endpoint_auth_method,
    scope: record.scope
  };
  if (clientSecret) {
    responsePayload.client_secret = clientSecret;
    responsePayload.client_secret_expires_at = 0;
  }
  return jsonResponse(responsePayload, 201);
}
__name(handleDynamicClientRegistration, "handleDynamicClientRegistration");
function oauthErrorRedirect(redirectUri, error, description, state) {
  const target = new URL(redirectUri);
  target.searchParams.set("error", error);
  target.searchParams.set("error_description", description);
  if (state) target.searchParams.set("state", state);
  return Response.redirect(target.toString(), 302);
}
__name(oauthErrorRedirect, "oauthErrorRedirect");
async function validateAuthorizeParams(env, params) {
  const clientId = (params.get("client_id") || "").trim();
  const redirectUri = (params.get("redirect_uri") || "").trim();
  const responseType = (params.get("response_type") || "").trim();
  const codeChallenge = (params.get("code_challenge") || "").trim();
  const codeChallengeMethod = (params.get("code_challenge_method") || "").trim();
  const state = (params.get("state") || "").trim();
  const scopeRaw = params.get("scope");
  if (!clientId) {
    return { ok: false, response: jsonResponse({ error: "invalid_request", error_description: "client_id is required" }, 400) };
  }
  const clientRaw = await env.OAUTH_KV.get(`oauth_client:${clientId}`);
  if (!clientRaw) {
    return { ok: false, response: jsonResponse({ error: "invalid_client", error_description: "Unknown client_id" }, 400) };
  }
  const client = JSON.parse(clientRaw);
  if (!redirectUri || !client.redirect_uris.includes(redirectUri)) {
    return {
      ok: false,
      response: jsonResponse(
        { error: "invalid_request", error_description: "redirect_uri does not match registered client redirect_uris" },
        400
      )
    };
  }
  if (responseType !== "code") {
    return {
      ok: false,
      response: oauthErrorRedirect(redirectUri, "unsupported_response_type", "Only response_type=code is supported", state)
    };
  }
  if (codeChallengeMethod !== "S256" || !/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)) {
    return {
      ok: false,
      response: oauthErrorRedirect(
        redirectUri,
        "invalid_request",
        "PKCE S256 code_challenge is required",
        state
      )
    };
  }
  const parsedScopes = parseRequestedScopes(scopeRaw, ["ops"]);
  if (!parsedScopes) {
    return {
      ok: false,
      response: oauthErrorRedirect(redirectUri, "invalid_scope", "Requested scope is not supported", state)
    };
  }
  return {
    ok: true,
    data: {
      client,
      redirectUri,
      codeChallenge,
      state,
      requestedScopes: parsedScopes
    }
  };
}
__name(validateAuthorizeParams, "validateAuthorizeParams");
function renderConsentHtml(identity, data, csrfToken) {
  const scopeDescriptions = {
    ops: {
      title: "ops",
      detail: "Cloudflare Edge Hub tools (edge_*) and Public Clinical RAG (public_rag_*)."
    },
    research: {
      title: "research",
      detail: "Includes ops, Zotero, and Clinical RAG. Owner OAuth sessions can read screened non-patient WA Health guidance."
    },
    "josh-private": {
      title: "josh-private",
      detail: "Includes research, read/draft-only Outlook/Mail, and screened non-patient WA Health guidance for owner connections."
    },
    "rag-read": {
      title: "rag-read",
      detail: "Clinical RAG search, cited answers, maps, and sections or tables. Owner connections include screened non-patient WA Health guidance."
    },
    "rag-private-read": {
      title: "rag-private-read",
      detail: "Read public literature and approved non-patient clinical SOP excerpts from the Windows library."
    },
    "mail-read": {
      title: "mail-read",
      detail: "Service tokens only: read and draft Outlook/Mail; no send, reply, forward, rules, moves or patient lookup."
    }
  };
  const mayApprovePrivateRag = isPrivateRagOnly(data.requestedScopes);
  const selectableScopes = mayApprovePrivateRag ? data.requestedScopes : ALLOWED_SCOPES.filter((scope) => scope !== "rag-private-read");
  const checkboxes = selectableScopes.map((s) => {
    const checked = data.requestedScopes.includes(s) ? "checked" : "";
    const meta = scopeDescriptions[s];
    return `
      <label class="scope-card">
        <input type="checkbox" name="scopes" value="${escapeHtml(s)}" ${checked} />
        <div>
          <strong>${escapeHtml(meta.title)}</strong>
          <div class="muted">${escapeHtml(meta.detail)}</div>
        </div>
      </label>
    `;
  }).join("\n");
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Authorize MCP Access</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 24px; display: flex; justify-content: center; }
    .card { max-width: 520px; width: 100%; background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 24px; box-shadow: 0 20px 40px rgba(0,0,0,0.4); }
    h1 { font-size: 1.25rem; margin: 0 0 8px; }
    .pill { display: inline-block; background: #0f172a; border: 1px solid #334155; border-radius: 999px; padding: 4px 10px; font-size: 0.8rem; color: #93c5fd; margin-bottom: 16px; }
    .meta { font-size: 0.9rem; color: #cbd5e1; margin-bottom: 18px; word-break: break-all; }
    .scope-card { display: flex; gap: 12px; align-items: flex-start; background: #0f172a; border: 1px solid #334155; border-radius: 10px; padding: 12px; margin-bottom: 10px; cursor: pointer; }
    .muted { font-size: 0.82rem; color: #94a3b8; margin-top: 2px; }
    .actions { display: flex; gap: 12px; margin-top: 20px; }
    button { flex: 1; padding: 12px; border-radius: 10px; border: 0; font-size: 0.95rem; font-weight: 600; cursor: pointer; }
    .approve { background: #2563eb; color: #fff; }
    .deny { background: #334155; color: #e2e8f0; }
  </style>
</head>
<body>
  <div class="card">
    <div class="pill">Verified via Cloudflare Access: ${escapeHtml(identity.email)}</div>
    <h1>Authorize ${escapeHtml(data.client.client_name)}</h1>
    <div class="meta">
      <div><strong>Client ID:</strong> ${escapeHtml(data.client.client_id)}</div>
      <div><strong>Redirect URI:</strong> ${escapeHtml(data.redirectUri)}</div>
    </div>
    <form method="post" action="/authorize">
      <input type="hidden" name="csrf_token" value="${escapeHtml(csrfToken)}" />
      <input type="hidden" name="client_id" value="${escapeHtml(data.client.client_id)}" />
      <input type="hidden" name="redirect_uri" value="${escapeHtml(data.redirectUri)}" />
      <input type="hidden" name="response_type" value="code" />
      <input type="hidden" name="code_challenge" value="${escapeHtml(data.codeChallenge)}" />
      <input type="hidden" name="code_challenge_method" value="S256" />
      <input type="hidden" name="state" value="${escapeHtml(data.state)}" />
      ${checkboxes}
      <div class="actions">
        <button class="deny" type="submit" name="decision" value="deny">Deny</button>
        <button class="approve" type="submit" name="decision" value="approve">Approve</button>
      </div>
    </form>
  </div>
</body>
</html>`;
}
__name(renderConsentHtml, "renderConsentHtml");
function isLoopbackRedirect(uri) {
  try {
    const u = new URL(uri);
    return u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]");
  } catch {
    return false;
  }
}
__name(isLoopbackRedirect, "isLoopbackRedirect");
function renderLoopbackHandoff(clientName, callbackUrl) {
  const nonce = randomToken(16);
  const safeUrl = escapeHtml(callbackUrl);
  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Approved - copy this link</title>
  <style>
    body { font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 20px; display: flex; justify-content: center; }
    .card { max-width: 520px; width: 100%; background: #1e293b; border: 1px solid #334155; border-radius: 14px; padding: 22px; }
    h1 { font-size: 1.3rem; margin: 0 0 10px; }
    p { color: #cbd5e1; font-size: 0.95rem; line-height: 1.45; }
    textarea { width: 100%; box-sizing: border-box; height: 120px; font-size: 0.8rem; border-radius: 10px; border: 1px solid #334155; background: #0f172a; color: #e2e8f0; padding: 10px; word-break: break-all; }
    button { width: 100%; padding: 18px; margin-top: 14px; border: 0; border-radius: 12px; background: #2563eb; color: #fff; font-size: 1.15rem; font-weight: 700; }
    .ok { color: #86efac; font-weight: 600; min-height: 1.4em; margin-top: 10px; }
    .muted2 { color: #94a3b8; font-size: 0.82rem; }
  </style>
</head>
<body>
  <div class="card">
    <h1>Approved for ${escapeHtml(clientName)}</h1>
    <p>Last step: tap <strong>Copy</strong>, then go back to the agent that sent you this link and paste it there. It works for about 5 minutes.</p>
    <textarea id="cb" readonly>${safeUrl}</textarea>
    <button id="copy" type="button">Copy</button>
    <div class="ok" id="msg"></div>
    <p class="muted2">Only if you are on the same computer as the app: you can paste the copied address into this browser&#39;s address bar instead.</p>
  </div>
  <script nonce="${nonce}">
    document.getElementById("copy").addEventListener("click", async function () {
      var t = document.getElementById("cb");
      try { await navigator.clipboard.writeText(t.value); }
      catch (e) { t.focus(); t.select(); t.setSelectionRange(0, t.value.length); document.execCommand("copy"); }
      document.getElementById("msg").textContent = "Copied. Now paste it to the agent.";
    });
  <\/script>
</body>
</html>`;
  return htmlResponse(html, 200, {
    "content-security-policy": `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; form-action 'none'; frame-ancestors 'none'`
  });
}
__name(renderLoopbackHandoff, "renderLoopbackHandoff");
async function handleAuthorize(request, env, verifyAccessFn = verifyAccessJwt) {
  const accessCheck = await verifyAccessFn(request, env);
  if (!accessCheck.ok) {
    return jsonResponse({ error: "access_unauthorized", detail: accessCheck.error }, accessCheck.status);
  }
  const identity = accessCheck.identity;
  if (request.method === "GET") {
    const url = new URL(request.url);
    const validated = await validateAuthorizeParams(env, url.searchParams);
    if (!validated.ok) return validated.response;
    const privateRagConsent = isPrivateRagOnly(validated.data.requestedScopes);
    const signingSecret = await getOAuthSigningSecret(env);
    let csrfToken;
    if (signingSecret) {
      const signed = await signStatelessToken(signingSecret, "csrf", {
        sub: identity.sub,
        client_id: validated.data.client.client_id,
        redirect_uri: validated.data.redirectUri,
        code_challenge: validated.data.codeChallenge,
        state: validated.data.state,
        private_rag_consent: privateRagConsent,
        exp: Date.now() + CSRF_TTL_SECONDS * 1e3,
        nonce: randomToken(12)
      });
      csrfToken = `csrf_${signed}`;
    } else {
      csrfToken = randomToken(24);
      const csrfHash = await sha256Hex(csrfToken);
      const csrfRecord = {
        sub: identity.sub,
        client_id: validated.data.client.client_id,
        redirect_uri: validated.data.redirectUri,
        code_challenge: validated.data.codeChallenge,
        state: validated.data.state,
        private_rag_consent: privateRagConsent
      };
      await env.OAUTH_KV.put(`oauth_csrf:${csrfHash}`, JSON.stringify(csrfRecord), {
        expirationTtl: CSRF_TTL_SECONDS
      });
    }
    return htmlResponse(renderConsentHtml(identity, validated.data, csrfToken));
  }
  if (request.method === "POST") {
    const rawBody = await readBoundedText(request, 32768);
    const form = new URLSearchParams(rawBody);
    const validated = await validateAuthorizeParams(env, form);
    if (!validated.ok) return validated.response;
    const csrfToken = (form.get("csrf_token") || "").trim();
    if (!csrfToken) {
      return jsonResponse({ error: "invalid_request", detail: "Missing csrf_token" }, 400);
    }
    const signingSecret = await getOAuthSigningSecret(env);
    let csrfRecord = null;
    if (csrfToken.startsWith("csrf_")) {
      const verified = signingSecret ? await verifyStatelessToken(signingSecret, "csrf", csrfToken.slice(5)) : null;
      if (!verified || typeof verified.nonce !== "string" || !verified.nonce) {
        return jsonResponse({ error: "invalid_request", detail: "Invalid or expired consent session" }, 400);
      }
      const usedKey = `oauth_csrf_used:${verified.nonce}`;
      if (await env.OAUTH_KV.get(usedKey)) {
        return jsonResponse({ error: "invalid_request", detail: "Invalid or expired consent session" }, 400);
      }
      await env.OAUTH_KV.put(usedKey, "1", { expirationTtl: CSRF_TTL_SECONDS });
      csrfRecord = verified;
    } else {
      const csrfKey = `oauth_csrf:${await sha256Hex(csrfToken)}`;
      const csrfRaw = await env.OAUTH_KV.get(csrfKey);
      await env.OAUTH_KV.delete(csrfKey);
      if (!csrfRaw) {
        return jsonResponse({ error: "invalid_request", detail: "Invalid or expired consent session" }, 400);
      }
      csrfRecord = JSON.parse(csrfRaw);
    }
    if (csrfRecord.sub !== identity.sub || csrfRecord.client_id !== validated.data.client.client_id || csrfRecord.redirect_uri !== validated.data.redirectUri || csrfRecord.code_challenge !== validated.data.codeChallenge || csrfRecord.state !== validated.data.state) {
      return jsonResponse({ error: "invalid_request", detail: "Consent session mismatch" }, 403);
    }
    const decision = (form.get("decision") || "").trim().toLowerCase();
    if (decision !== "approve") {
      return oauthErrorRedirect(
        validated.data.redirectUri,
        "access_denied",
        "User denied authorization",
        validated.data.state
      );
    }
    const selectedRaw = form.getAll("scopes").join(" ").trim() || form.get("scope") || "";
    const approvedScopes = parseRequestedScopes(selectedRaw, []);
    if (!approvedScopes || approvedScopes.length === 0) {
      return oauthErrorRedirect(
        validated.data.redirectUri,
        "invalid_scope",
        "At least one valid scope must be approved",
        validated.data.state
      );
    }
    if (approvedScopes.includes("rag-private-read") && (!isPrivateRagOnly(approvedScopes) || csrfRecord.private_rag_consent !== true)) {
      return oauthErrorRedirect(
        validated.data.redirectUri,
        "invalid_scope",
        "Private Clinical RAG requires its own explicit consent",
        validated.data.state
      );
    }
    const expiresAt = Date.now() + AUTH_CODE_TTL_SECONDS * 1e3;
    const record = {
      client_id: validated.data.client.client_id,
      redirect_uri: validated.data.redirectUri,
      code_challenge: validated.data.codeChallenge,
      code_challenge_method: "S256",
      scopes: expandScopes(approvedScopes),
      sub: identity.sub,
      email: identity.email,
      expires_at: expiresAt
    };
    let authCode;
    if (signingSecret) {
      const signedCode = await signStatelessToken(signingSecret, "auth_code", {
        ...record,
        exp: expiresAt,
        jti: randomToken(16)
      });
      authCode = `mcpa_${signedCode}`;
    } else {
      authCode = randomToken(32);
      const codeHash = await sha256Hex(authCode);
      await env.OAUTH_KV.put(`oauth_code:${codeHash}`, JSON.stringify(record), {
        expirationTtl: AUTH_CODE_TTL_SECONDS
      });
    }
    const redirectTarget = new URL(validated.data.redirectUri);
    redirectTarget.searchParams.set("code", authCode);
    if (validated.data.state) {
      redirectTarget.searchParams.set("state", validated.data.state);
    }
    if (isLoopbackRedirect(validated.data.redirectUri)) {
      return renderLoopbackHandoff(validated.data.client.client_name, redirectTarget.toString());
    }
    return Response.redirect(redirectTarget.toString(), 302);
  }
  return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "GET, POST" });
}
__name(handleAuthorize, "handleAuthorize");
async function parseTokenParams(request) {
  const raw = await readBoundedText(request, 32768);
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  if (ct.includes("application/json")) {
    try {
      const parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
      const out = new URLSearchParams();
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === "string") out.set(k, v);
      }
      return out;
    } catch {
      return null;
    }
  }
  return new URLSearchParams(raw);
}
__name(parseTokenParams, "parseTokenParams");
async function verifyClientAuth(env, clientId, clientSecret) {
  const clientRaw = await env.OAUTH_KV.get(`oauth_client:${clientId}`);
  if (!clientRaw) {
    return { ok: false, error: "Unknown client_id" };
  }
  const client = JSON.parse(clientRaw);
  if (client.token_endpoint_auth_method === "client_secret_post") {
    if (!clientSecret || !client.client_secret_hash) {
      return { ok: false, error: "client_secret is required" };
    }
    const providedHash = await sha256Hex(clientSecret);
    if (!timingSafeEqualStr(providedHash, client.client_secret_hash)) {
      return { ok: false, error: "Invalid client_secret" };
    }
  }
  return { ok: true, client };
}
__name(verifyClientAuth, "verifyClientAuth");
async function issueTokenPair(env, opts) {
  const now = Date.now();
  const expanded = expandScopes(opts.scopes);
  const accessExp = now + ACCESS_TOKEN_TTL_SECONDS * 1e3;
  const signingSecret = await getOAuthSigningSecret(env);
  const accessToken = signingSecret ? `mcpat_s_${await signStatelessToken(signingSecret, "access", {
    client_id: opts.clientId,
    scopes: expanded,
    sub: opts.sub,
    email: opts.email,
    token_type: "oauth",
    exp: accessExp,
    jti: randomToken(16)
  })}` : `mcpat_${randomToken(32)}`;
  const refreshToken = `mcprt_${randomToken(32)}`;
  const [accessHash, refreshHash] = await Promise.all([
    sha256Hex(accessToken),
    sha256Hex(refreshToken)
  ]);
  const accessRecord = {
    client_id: opts.clientId,
    scopes: expanded,
    sub: opts.sub,
    email: opts.email,
    token_type: "oauth",
    expires_at: accessExp
  };
  const refreshRecord = {
    family_id: opts.familyId,
    client_id: opts.clientId,
    scopes: expandScopes(opts.scopes),
    sub: opts.sub,
    email: opts.email,
    used: false,
    expires_at: now + REFRESH_TOKEN_TTL_SECONDS * 1e3
  };
  await Promise.all([
    env.OAUTH_KV.put(`oauth_access:${accessHash}`, JSON.stringify(accessRecord), {
      expirationTtl: ACCESS_TOKEN_TTL_SECONDS
    }),
    env.OAUTH_KV.put(`oauth_refresh:${refreshHash}`, JSON.stringify(refreshRecord), {
      expirationTtl: REFRESH_TOKEN_TTL_SECONDS
    })
  ]);
  return {
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    refresh_token: refreshToken,
    scope: accessRecord.scopes.join(" ")
  };
}
__name(issueTokenPair, "issueTokenPair");
async function handleToken(request, env) {
  if (request.method !== "POST") {
    return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "POST" });
  }
  const params = await parseTokenParams(request);
  if (!params) {
    return jsonResponse({ error: "invalid_request", error_description: "Malformed request body" }, 400);
  }
  const grantType = (params.get("grant_type") || "").trim();
  const clientId = (params.get("client_id") || "").trim();
  const clientSecret = (params.get("client_secret") || "").trim();
  if (!clientId) {
    return jsonResponse({ error: "invalid_request", error_description: "client_id is required" }, 400);
  }
  const clientCheck = await verifyClientAuth(env, clientId, clientSecret);
  if (!clientCheck.ok) {
    return jsonResponse({ error: "invalid_client", error_description: clientCheck.error }, 401);
  }
  if (grantType === "authorization_code") {
    const code = (params.get("code") || "").trim();
    const redirectUri = (params.get("redirect_uri") || "").trim();
    const codeVerifier = (params.get("code_verifier") || "").trim();
    if (!code || !redirectUri || !codeVerifier) {
      return jsonResponse(
        { error: "invalid_request", error_description: "code, redirect_uri, and code_verifier are required" },
        400
      );
    }
    if (!/^[A-Za-z0-9._~-]{43,128}$/.test(codeVerifier)) {
      return jsonResponse({ error: "invalid_grant", error_description: "Invalid code_verifier format" }, 400);
    }
    let record = null;
    if (code.startsWith("mcpa_")) {
      const signingSecret = await getOAuthSigningSecret(env);
      const verified = signingSecret ? await verifyStatelessToken(signingSecret, "auth_code", code.slice(5)) : null;
      if (!verified || typeof verified.jti !== "string" || !verified.jti) {
        return jsonResponse({ error: "invalid_grant", error_description: "Invalid or already used authorization code" }, 400);
      }
      const usedKey = `oauth_code_used:${verified.jti}`;
      if (await env.OAUTH_KV.get(usedKey)) {
        return jsonResponse({ error: "invalid_grant", error_description: "Invalid or already used authorization code" }, 400);
      }
      await env.OAUTH_KV.put(usedKey, "1", { expirationTtl: AUTH_CODE_TTL_SECONDS });
      record = verified;
    } else {
      const codeKey = `oauth_code:${await sha256Hex(code)}`;
      const codeRaw = await env.OAUTH_KV.get(codeKey);
      await env.OAUTH_KV.delete(codeKey);
      if (!codeRaw) {
        return jsonResponse({ error: "invalid_grant", error_description: "Invalid or already used authorization code" }, 400);
      }
      record = JSON.parse(codeRaw);
    }
    if (record.expires_at <= Date.now()) {
      return jsonResponse({ error: "invalid_grant", error_description: "Authorization code expired" }, 400);
    }
    if (record.client_id !== clientId || record.redirect_uri !== redirectUri) {
      return jsonResponse({ error: "invalid_grant", error_description: "client_id or redirect_uri mismatch" }, 400);
    }
    const computedChallenge = await sha256Base64Url(codeVerifier);
    if (!timingSafeEqualStr(computedChallenge, record.code_challenge)) {
      return jsonResponse({ error: "invalid_grant", error_description: "PKCE verification failed" }, 400);
    }
    const tokenPayload = await issueTokenPair(env, {
      clientId,
      scopes: record.scopes,
      sub: record.sub,
      email: record.email,
      familyId: randomToken(16)
    });
    return jsonResponse(tokenPayload, 200);
  }
  if (grantType === "refresh_token") {
    const refreshToken = (params.get("refresh_token") || "").trim();
    if (!refreshToken) {
      return jsonResponse({ error: "invalid_request", error_description: "refresh_token is required" }, 400);
    }
    const refreshKey = `oauth_refresh:${await sha256Hex(refreshToken)}`;
    const refreshRaw = await env.OAUTH_KV.get(refreshKey);
    if (!refreshRaw) {
      return jsonResponse({ error: "invalid_grant", error_description: "Invalid or expired refresh_token" }, 400);
    }
    const record = JSON.parse(refreshRaw);
    const revokedFlag = await env.OAUTH_KV.get(`oauth_revoked_family:${record.family_id}`);
    if (revokedFlag) {
      await env.OAUTH_KV.delete(refreshKey);
      return jsonResponse({ error: "invalid_grant", error_description: "Refresh token family revoked" }, 400);
    }
    if (record.used) {
      await env.OAUTH_KV.put(`oauth_revoked_family:${record.family_id}`, "1", {
        expirationTtl: REFRESH_TOKEN_TTL_SECONDS
      });
      await env.OAUTH_KV.delete(refreshKey);
      return jsonResponse({ error: "invalid_grant", error_description: "Refresh token reuse detected" }, 400);
    }
    if (record.expires_at <= Date.now() || record.client_id !== clientId) {
      await env.OAUTH_KV.delete(refreshKey);
      return jsonResponse({ error: "invalid_grant", error_description: "Refresh token expired or client mismatch" }, 400);
    }
    const usedRecord = { ...record, used: true };
    await env.OAUTH_KV.put(refreshKey, JSON.stringify(usedRecord), { expirationTtl: 3600 });
    const tokenPayload = await issueTokenPair(env, {
      clientId,
      scopes: record.scopes,
      sub: record.sub,
      email: record.email,
      familyId: record.family_id
    });
    return jsonResponse(tokenPayload, 200);
  }
  return jsonResponse(
    { error: "unsupported_grant_type", error_description: "Only authorization_code and refresh_token are supported" },
    400
  );
}
__name(handleToken, "handleToken");
async function handleRevoke(request, env) {
  if (request.method !== "POST") {
    return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "POST" });
  }
  const params = await parseTokenParams(request);
  const token = (params?.get("token") || "").trim();
  if (token) {
    const hash = await sha256Hex(token);
    const ops = [
      env.OAUTH_KV.delete(`oauth_access:${hash}`),
      env.OAUTH_KV.delete(`oauth_refresh:${hash}`)
    ];
    if (token.startsWith("mcpat_s_")) {
      const signingSecret = await getOAuthSigningSecret(env);
      const verified = signingSecret ? await verifyStatelessToken(signingSecret, "access", token.slice(8)) : null;
      if (verified?.jti) {
        ops.push(
          env.OAUTH_KV.put(`oauth_revoked_at:${verified.jti}`, "1", {
            expirationTtl: ACCESS_TOKEN_TTL_SECONDS
          })
        );
      }
    }
    await Promise.all(ops);
  }
  return jsonResponse({ ok: true }, 200);
}
__name(handleRevoke, "handleRevoke");
async function authenticateBearerToken(request, env) {
  const auth = (request.headers.get("authorization") || "").trim();
  const match = /^Bearer\s+(.+)$/i.exec(auth);
  if (!match) return null;
  const token = match[1].trim();
  if (!token) return null;
  if (token.startsWith("mcpat_s_")) {
    const signingSecret = await getOAuthSigningSecret(env);
    const verified = signingSecret ? await verifyStatelessToken(signingSecret, "access", token.slice(8)) : null;
    if (verified && typeof verified.jti === "string" && verified.jti) {
      const revoked = await env.OAUTH_KV.get(`oauth_revoked_at:${verified.jti}`);
      if (revoked) return null;
      return {
        scopes: expandScopes(verified.scopes),
        sub: verified.sub,
        email: verified.email,
        tokenType: "oauth"
      };
    }
    return null;
  }
  const hash = await sha256Hex(token);
  const accessRaw = await env.OAUTH_KV.get(`oauth_access:${hash}`);
  if (accessRaw) {
    const record = JSON.parse(accessRaw);
    if (record.expires_at > Date.now()) {
      return {
        scopes: expandScopes(record.scopes),
        sub: record.sub,
        email: record.email,
        tokenType: "oauth"
      };
    }
  }
  const svcRaw = await env.OAUTH_KV.get(`svc_token:${hash}`);
  if (svcRaw) {
    const record = JSON.parse(svcRaw);
    if (!record.expires_at || record.expires_at > Date.now()) {
      return {
        scopes: expandScopes(record.scopes),
        sub: record.id,
        email: record.created_by,
        tokenType: "service"
      };
    }
  }
  const staticChecks = [
    [env.GATEWAY_PRIVATE_TOKEN, "josh-private"],
    [env.GATEWAY_RESEARCH_TOKEN, "research"],
    [env.GATEWAY_OPS_TOKEN, "ops"]
  ];
  for (const [secretRef, scope] of staticChecks) {
    const expected = await resolveSecret(secretRef);
    if (expected && timingSafeEqualStr(token, expected)) {
      return {
        scopes: expandScopes([scope]),
        sub: `static:${scope}`,
        email: (env.OWNER_EMAIL || "owner").trim(),
        tokenType: "service"
      };
    }
  }
  return null;
}
__name(authenticateBearerToken, "authenticateBearerToken");

// src/admin.ts
var KILL_SWITCH_KEY = "config:remote_pc_bridge_enabled";
var AUDIT_TTL_SECONDS = 30 * 24 * 3600;
async function getKillSwitchState(env) {
  const raw = await env.OAUTH_KV.get(KILL_SWITCH_KEY);
  if (!raw) {
    return {
      remote_pc_bridge_enabled: true,
      updated_at: "",
      updated_by: "default"
    };
  }
  try {
    const parsed = JSON.parse(raw);
    return {
      remote_pc_bridge_enabled: parsed.remote_pc_bridge_enabled !== false,
      updated_at: typeof parsed.updated_at === "string" ? parsed.updated_at : "",
      updated_by: typeof parsed.updated_by === "string" ? parsed.updated_by : "unknown"
    };
  } catch {
    return {
      remote_pc_bridge_enabled: raw !== "false",
      updated_at: "",
      updated_by: "legacy"
    };
  }
}
__name(getKillSwitchState, "getKillSwitchState");
async function writeAuditLog(env, entry) {
  const sanitized = {
    timestamp: entry.timestamp,
    scope: entry.scope,
    tool_name: entry.tool_name,
    target: entry.target,
    status: entry.status,
    latency_ms: Math.max(0, Math.round(entry.latency_ms))
  };
  const key = `audit:${Date.now().toString().padStart(15, "0")}:${randomToken(6)}`;
  await env.OAUTH_KV.put(key, JSON.stringify(sanitized), {
    expirationTtl: AUDIT_TTL_SECONDS
  });
}
__name(writeAuditLog, "writeAuditLog");
async function verifyAdminAccess(request, env, verifyAccessFn = verifyAccessJwt) {
  const adminAud = (env.ACCESS_ADMIN_AUD || "").trim() || env.ACCESS_AUD;
  return verifyAccessFn(request, env, adminAud);
}
__name(verifyAdminAccess, "verifyAdminAccess");
async function handleKillSwitch(request, env, verifyAccessFn = verifyAccessJwt) {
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
    const rawEnabled = typeof body.remote_pc_bridge_enabled === "boolean" ? body.remote_pc_bridge_enabled : typeof body.enabled === "boolean" ? body.enabled : null;
    if (rawEnabled === null) {
      return jsonResponse(
        { error: "invalid_request", detail: "Boolean 'enabled' or 'remote_pc_bridge_enabled' is required" },
        400
      );
    }
    const state = {
      remote_pc_bridge_enabled: rawEnabled,
      updated_at: (/* @__PURE__ */ new Date()).toISOString(),
      updated_by: access.identity.email
    };
    await env.OAUTH_KV.put(KILL_SWITCH_KEY, JSON.stringify(state));
    await writeAuditLog(env, {
      timestamp: state.updated_at,
      scope: "admin",
      tool_name: rawEnabled ? "kill_switch_enable" : "kill_switch_disable",
      target: "admin",
      status: "ok",
      latency_ms: Date.now() - t0
    });
    return jsonResponse({ ok: true, ...state });
  }
  return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "GET, POST" });
}
__name(handleKillSwitch, "handleKillSwitch");
async function handleAuditList(request, env, verifyAccessFn = verifyAccessJwt) {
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
  const list = await env.OAUTH_KV.list({ prefix: "audit:", limit: 1e3 });
  const recentKeys = list.keys.slice(-limit).reverse();
  const entries = (await Promise.all(
    recentKeys.map(async (k) => {
      const raw = await env.OAUTH_KV.get(k.name);
      if (!raw) return null;
      try {
        return JSON.parse(raw);
      } catch {
        return null;
      }
    })
  )).filter((item) => item !== null);
  return jsonResponse({ ok: true, count: entries.length, entries });
}
__name(handleAuditList, "handleAuditList");
async function handleServiceTokens(request, env, verifyAccessFn = verifyAccessJwt) {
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
    const rawScopes = Array.isArray(body.scopes) ? body.scopes.filter((s) => typeof s === "string" && SERVICE_TOKEN_SCOPES.includes(s)) : [];
    if (rawScopes.length === 0) {
      return jsonResponse({ error: "invalid_request", detail: `scopes must include at least one of ${SERVICE_TOKEN_SCOPES.join(", ")}` }, 400);
    }
    const ttlRaw = typeof body.ttl_seconds === "number" && Number.isFinite(body.ttl_seconds) ? Math.floor(body.ttl_seconds) : void 0;
    const ttlSeconds = ttlRaw && ttlRaw >= 60 ? Math.min(ttlRaw, 365 * 24 * 3600) : void 0;
    const token = `mcpsk_${randomToken(32)}`;
    const hash = await sha256Hex(token);
    const id = `svc_${randomToken(8)}`;
    const record = {
      id,
      name,
      scopes: rawScopes,
      created_at: (/* @__PURE__ */ new Date()).toISOString(),
      created_by: access.identity.email,
      ...ttlSeconds ? { expires_at: Date.now() + ttlSeconds * 1e3 } : {}
    };
    await env.OAUTH_KV.put(
      `svc_token:${hash}`,
      JSON.stringify(record),
      ttlSeconds ? { expirationTtl: ttlSeconds } : void 0
    );
    return jsonResponse(
      {
        ok: true,
        id: record.id,
        name: record.name,
        scopes: record.scopes,
        token,
        expires_at: record.expires_at ? new Date(record.expires_at).toISOString() : null
      },
      201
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
__name(handleServiceTokens, "handleServiceTokens");

// src/publicRag.ts
var PUBLIC_RAG_TOOLS = [
  {
    name: "public_rag_search",
    description: "Search the 24/7 cloud Public Clinical Reference RAG (Cloudflare AI Search instance josh-public-rag). Only public/non-confidential guidelines are ever indexed here.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Clinical reference query" },
        limit: { type: "integer", minimum: 1, maximum: 20, default: 6 },
        match_threshold: {
          type: "number",
          minimum: 0,
          maximum: 1,
          description: "Optional similarity score threshold (0-1)"
        }
      },
      required: ["query"],
      additionalProperties: false
    }
  },
  {
    name: "public_rag_answer",
    description: "Generate a grounded answer with citations from the 24/7 cloud Public Clinical Reference RAG (josh-public-rag AI Search).",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Clinical reference question" },
        limit: { type: "integer", minimum: 1, maximum: 15, default: 6 },
        match_threshold: {
          type: "number",
          minimum: 0,
          maximum: 1,
          description: "Optional similarity score threshold (0-1)"
        }
      },
      required: ["query"],
      additionalProperties: false
    }
  }
];
function isEmptyOrPausedError(err) {
  const msg = err instanceof Error ? err.message : String(err);
  return /not.?found|empty|no.?chunks|no.?vectors|paused|no.?items|404|index/i.test(msg);
}
__name(isEmptyOrPausedError, "isEmptyOrPausedError");
function extractCitations(chunks) {
  return chunks.map((chunk, idx) => {
    const metadata = chunk.item?.metadata && typeof chunk.item.metadata === "object" && !Array.isArray(chunk.item.metadata) ? chunk.item.metadata : {};
    const key = typeof chunk.item?.key === "string" && chunk.item.key || typeof chunk.filename === "string" && chunk.filename || "";
    const title = typeof metadata.title === "string" && metadata.title.trim() ? metadata.title.trim() : typeof metadata.doc_id === "string" && metadata.doc_id.trim() ? metadata.doc_id.trim() : key || null;
    return {
      rank: idx + 1,
      id: typeof chunk.id === "string" ? chunk.id : `chunk_${idx + 1}`,
      key,
      title,
      score: typeof chunk.score === "number" ? chunk.score : 0,
      metadata,
      excerpt: typeof chunk.text === "string" ? chunk.text.slice(0, 800) : ""
    };
  });
}
__name(extractCitations, "extractCitations");
function formatSearchResponse(instanceName, paused, completedCount, fallbackQuery, raw) {
  const chunks = Array.isArray(raw.chunks) ? raw.chunks : [];
  const citations = extractCitations(chunks);
  return {
    ok: true,
    instance: instanceName,
    status: chunks.length > 0 ? "ok" : paused ? "sync_paused_or_no_matches" : "no_matches",
    paused,
    completed_items: completedCount,
    result_count: chunks.length,
    search_query: typeof raw.search_query === "string" && raw.search_query ? raw.search_query : fallbackQuery,
    citations,
    chunks,
    ...chunks.length === 0 ? {
      note: paused ? "No results returned; Public RAG sync is currently paused." : "No matching chunks found in josh-public-rag."
    } : {}
  };
}
__name(formatSearchResponse, "formatSearchResponse");
function formatAnswerResponse(instanceName, paused, completedCount, raw) {
  const chunks = Array.isArray(raw.chunks) ? raw.chunks : [];
  const citations = extractCitations(chunks);
  const choices = Array.isArray(raw.choices) ? raw.choices : [];
  const choiceContent = typeof choices[0]?.message?.content === "string" ? choices[0].message.content : "";
  const directResponse = typeof raw.response === "string" ? raw.response : "";
  const answerText = (choiceContent || directResponse).trim();
  return {
    ok: true,
    instance: instanceName,
    status: answerText || chunks.length > 0 ? "ok" : paused ? "sync_paused_or_no_matches" : "no_matches",
    paused,
    completed_items: completedCount,
    model: typeof raw.model === "string" ? raw.model : null,
    result_count: chunks.length,
    answer: answerText || (paused ? "Public RAG index is currently empty / sync paused; no answer generated." : "No matching public guidelines found."),
    citations,
    chunks
  };
}
__name(formatAnswerResponse, "formatAnswerResponse");
async function callAiSearchRestFallback(env, mode, query, limit, matchThreshold) {
  const accountId = (env.CF_ACCOUNT_ID || "").trim();
  const instanceId = (env.PUBLIC_RAG_INSTANCE || "josh-public-rag").trim();
  const apiToken = await resolveSecret(env.CF_AI_SEARCH_API_TOKEN);
  if (!accountId || !apiToken) {
    return {
      ok: false,
      status: 503,
      detail: "PUBLIC_RAG_SEARCH binding not configured and CF_AI_SEARCH_API_TOKEN unavailable"
    };
  }
  const endpoint = mode === "search" ? `https://api.cloudflare.com/client/v4/accounts/${accountId}/ai-search/namespaces/default/instances/${instanceId}/search` : `https://api.cloudflare.com/client/v4/accounts/${accountId}/ai-search/namespaces/default/instances/${instanceId}/chat/completions`;
  const retrieval = { max_num_results: limit, return_on_failure: true };
  if (matchThreshold !== void 0) {
    retrieval.match_threshold = matchThreshold;
  }
  const body = mode === "search" ? { query, ai_search_options: { retrieval } } : { messages: [{ role: "user", content: query }], ai_search_options: { retrieval } };
  const resp = await fetch(endpoint, {
    method: "POST",
    headers: {
      authorization: `Bearer ${apiToken}`,
      "content-type": "application/json"
    },
    body: JSON.stringify(body)
  });
  if (!resp.ok) {
    const errText = await resp.text().catch(() => "");
    return { ok: false, status: resp.status, detail: `AI Search API ${resp.status}: ${errText.slice(0, 200)}` };
  }
  const json = await resp.json();
  const unwrapped = json.result && typeof json.result === "object" && !Array.isArray(json.result) ? json.result : json;
  return { ok: true, data: unwrapped };
}
__name(callAiSearchRestFallback, "callAiSearchRestFallback");
async function executePublicRagTool(env, toolName, args) {
  const query = typeof args.query === "string" ? args.query.trim() : "";
  if (!query) {
    throw new Error("query is required and must be a non-empty string");
  }
  const limit = typeof args.limit === "number" && Number.isFinite(args.limit) ? Math.max(1, Math.min(20, Math.floor(args.limit))) : 6;
  const matchThreshold = typeof args.match_threshold === "number" && Number.isFinite(args.match_threshold) ? Math.max(0, Math.min(1, args.match_threshold)) : void 0;
  const instanceName = (env.PUBLIC_RAG_INSTANCE || "josh-public-rag").trim();
  if (!env.PUBLIC_RAG_SEARCH) {
    const mode = toolName === "public_rag_answer" ? "chat" : "search";
    const rest = await callAiSearchRestFallback(env, mode, query, limit, matchThreshold);
    if (!rest.ok) {
      return {
        ok: true,
        instance: instanceName,
        status: "empty_or_sync_paused",
        result_count: 0,
        message: `Public RAG index (${instanceName}) is currently unindexed / sync paused (${rest.detail}).`,
        citations: [],
        chunks: []
      };
    }
    return mode === "chat" ? formatAnswerResponse(instanceName, false, null, rest.data) : formatSearchResponse(instanceName, false, null, query, rest.data);
  }
  let paused = false;
  let completedCount = null;
  try {
    const [info, stats] = await Promise.all([
      env.PUBLIC_RAG_SEARCH.info().catch(() => null),
      env.PUBLIC_RAG_SEARCH.stats().catch(() => null)
    ]);
    paused = Boolean(info?.paused);
    completedCount = typeof stats?.completed === "number" ? stats.completed : null;
    if (completedCount === 0 && (stats?.running ?? 0) === 0) {
      return {
        ok: true,
        instance: instanceName,
        status: paused ? "sync_paused_empty" : "index_empty",
        paused,
        completed_items: 0,
        result_count: 0,
        message: `Public RAG index (${instanceName}) currently has 0 indexed items${paused ? " (sync is paused)" : ""}.`,
        citations: [],
        chunks: []
      };
    }
  } catch {
  }
  const retrieval = {
    max_num_results: limit,
    return_on_failure: true
  };
  if (matchThreshold !== void 0) {
    retrieval.match_threshold = matchThreshold;
  }
  try {
    if (toolName === "public_rag_search") {
      const res = await env.PUBLIC_RAG_SEARCH.search({
        query,
        ai_search_options: { retrieval }
      });
      return formatSearchResponse(instanceName, paused, completedCount, query, res);
    }
    if (toolName === "public_rag_answer") {
      const res = await env.PUBLIC_RAG_SEARCH.chatCompletions({
        messages: [{ role: "user", content: query }],
        ai_search_options: { retrieval }
      });
      return formatAnswerResponse(instanceName, paused, completedCount, res);
    }
  } catch (err) {
    if (isEmptyOrPausedError(err)) {
      return {
        ok: true,
        instance: instanceName,
        status: "empty_or_sync_paused",
        paused,
        result_count: 0,
        message: `Public RAG index (${instanceName}) is currently empty or sync paused.`,
        citations: [],
        chunks: []
      };
    }
    throw err;
  }
  throw new Error(`Unsupported Public RAG tool: ${toolName}`);
}
__name(executePublicRagTool, "executePublicRagTool");

// src/mcp.ts
var CLINICAL_RAG_TIMEOUT_MS = 6e4;
var CLINICAL_RAG_LIST_TIMEOUT_MS = 5e3;
var MAIL_LIST_TIMEOUT_MS = 2e4;
var PUBLIC_RAG_FALLBACK_HINT = "Fallback: use public_rag_search or public_rag_answer (24/7 Cloudflare edge AI Search) if the PC tunnel is offline or busy.";
var CLINICAL_RAG_BUSY_MESSAGE = `Clinical RAG backend busy or timed out, retry shortly. ${PUBLIC_RAG_FALLBACK_HINT}`;
var CLINICAL_RAG_UNAVAILABLE_MESSAGE = `Clinical RAG tunnel service unavailable. ${PUBLIC_RAG_FALLBACK_HINT}`;
var CLINICAL_RAG_CONFIG_MESSAGES = /* @__PURE__ */ new Set([
  "Clinical RAG tunnel service unavailable",
  CLINICAL_RAG_UNAVAILABLE_MESSAGE,
  "Upstream URL not configured",
  "EDGE_HUB_SERVICE binding unavailable"
]);
function isClinicalRagBusyFailure(status, message) {
  if (status === 401 || status === 403) return false;
  if (CLINICAL_RAG_CONFIG_MESSAGES.has(message)) return false;
  if (/^(Blocked:|Insufficient scope:|Bridge Disabled)/i.test(message)) return false;
  if (status === 502 || status === 503 || status === 504) return true;
  if (message === "Upstream timeout" || /^Upstream HTTP 5\d\d/.test(message)) return true;
  if (/timed out|timeout|network|connection|fetch failed|Failed to fetch/i.test(message)) return true;
  return false;
}
__name(isClinicalRagBusyFailure, "isClinicalRagBusyFailure");
function clinicalRagUpstreamClientError(upstream) {
  const error = upstream.error || { code: -32002, message: "Upstream failure" };
  const fallbackData = {
    fallback_tools: ["public_rag_search", "public_rag_answer"],
    hint: PUBLIC_RAG_FALLBACK_HINT
  };
  if (isClinicalRagBusyFailure(upstream.status, error.message)) {
    return {
      code: typeof error.code === "number" ? error.code : -32002,
      message: CLINICAL_RAG_BUSY_MESSAGE,
      data: fallbackData
    };
  }
  if (upstream.status === 503 || CLINICAL_RAG_CONFIG_MESSAGES.has(error.message)) {
    const message = error.message.includes("public_rag_search") ? error.message : `${error.message}. ${PUBLIC_RAG_FALLBACK_HINT}`;
    return {
      code: typeof error.code === "number" ? error.code : -32002,
      message,
      data: fallbackData
    };
  }
  return error;
}
__name(clinicalRagUpstreamClientError, "clinicalRagUpstreamClientError");
function parseSseJsonPayload(rawText) {
  const lines = rawText.split(/\r?\n/);
  for (let i = lines.length - 1; i >= 0; i--) {
    const line = lines[i].trim();
    if (line.startsWith("data:")) {
      const payload = line.slice(5).trim();
      if (!payload || payload === "[DONE]") continue;
      try {
        const parsed = JSON.parse(payload);
        if (parsed && typeof parsed === "object") return parsed;
      } catch {
      }
    }
  }
  return null;
}
__name(parseSseJsonPayload, "parseSseJsonPayload");
async function callMcpUpstream(fetcher, url, headers, method, params, timeoutMs = 15e3) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetcher(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...headers
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: crypto.randomUUID(),
        method,
        params
      }),
      signal: controller.signal
    });
    const text = await resp.text();
    const ct = (resp.headers.get("content-type") || "").toLowerCase();
    let parsed = null;
    if (ct.includes("text/event-stream")) {
      parsed = parseSseJsonPayload(text);
    } else {
      try {
        const raw = JSON.parse(text);
        if (raw && typeof raw === "object" && !Array.isArray(raw)) {
          parsed = raw;
        }
      } catch {
        parsed = parseSseJsonPayload(text);
      }
    }
    if (!resp.ok && !parsed) {
      return {
        ok: false,
        status: resp.status,
        error: { code: -32002, message: `Upstream HTTP ${resp.status}` }
      };
    }
    if (parsed?.error && typeof parsed.error === "object") {
      const errObj = parsed.error;
      return {
        ok: false,
        status: resp.status,
        error: {
          code: typeof errObj.code === "number" ? errObj.code : -32002,
          message: typeof errObj.message === "string" ? redactSecrets(errObj.message) : `Upstream error (${resp.status})`
        }
      };
    }
    return {
      ok: true,
      status: resp.status,
      result: parsed?.result || {}
    };
  } catch (err) {
    const msg = err instanceof Error && err.name === "AbortError" ? "Upstream timeout" : redactSecrets(err instanceof Error ? err.message : String(err));
    return {
      ok: false,
      status: 504,
      error: { code: -32002, message: msg }
    };
  } finally {
    clearTimeout(timer);
  }
}
__name(callMcpUpstream, "callMcpUpstream");
async function getAccessHeaders(env) {
  const [clientId, clientSecret] = await Promise.all([
    resolveSecret(env.CF_ACCESS_CLIENT_ID),
    resolveSecret(env.CF_ACCESS_CLIENT_SECRET)
  ]);
  const headers = {};
  if (clientId && clientSecret) {
    headers["CF-Access-Client-Id"] = clientId;
    headers["CF-Access-Client-Secret"] = clientSecret;
  }
  return headers;
}
__name(getAccessHeaders, "getAccessHeaders");
async function callEdgeHub(env, method, params) {
  if (!env.EDGE_HUB_SERVICE) {
    return { ok: false, status: 503, error: { code: -32002, message: "EDGE_HUB_SERVICE binding unavailable" } };
  }
  const token = await resolveSecret(env.EDGE_HUB_TOKEN);
  const headers = token ? { authorization: `Bearer ${token}` } : {};
  return callMcpUpstream(
    (input, init) => env.EDGE_HUB_SERVICE.fetch(input, init),
    "https://josh-edge-hub/mcp",
    headers,
    method,
    params,
    15e3
  );
}
__name(callEdgeHub, "callEdgeHub");
async function callTunnelUpstream(env, url, bearerSecretRef, method, params, timeoutMs = 2e4) {
  if (!url) {
    return { ok: false, status: 503, error: { code: -32002, message: "Upstream URL not configured" } };
  }
  const [accessHeaders, bearerToken] = await Promise.all([
    getAccessHeaders(env),
    resolveSecret(bearerSecretRef)
  ]);
  const headers = {
    ...accessHeaders,
    ...bearerToken ? { authorization: `Bearer ${bearerToken}` } : {}
  };
  return callMcpUpstream(fetch, url, headers, method, params, timeoutMs);
}
__name(callTunnelUpstream, "callTunnelUpstream");
function normalizeClinicalRagToolName(upstreamName) {
  return upstreamName.startsWith("clinical_rag_") ? upstreamName : `clinical_rag_${upstreamName}`;
}
__name(normalizeClinicalRagToolName, "normalizeClinicalRagToolName");
function toUpstreamClinicalRagToolName(gatewayName) {
  return gatewayName.startsWith("clinical_rag_") ? gatewayName.slice("clinical_rag_".length) : gatewayName;
}
__name(toUpstreamClinicalRagToolName, "toUpstreamClinicalRagToolName");
function normalizeMailToolName(upstreamName) {
  return upstreamName.startsWith("mail_") ? upstreamName : `mail_${upstreamName}`;
}
__name(normalizeMailToolName, "normalizeMailToolName");
function toUpstreamMailToolName(gatewayName) {
  if (gatewayName.startsWith("mail_outlook_") || gatewayName === "mail_documents_search") {
    return gatewayName.slice("mail_".length);
  }
  return gatewayName;
}
__name(toUpstreamMailToolName, "toUpstreamMailToolName");
function normalizeZoteroToolName(upstreamName) {
  return upstreamName.startsWith("zotero_") ? upstreamName : `zotero_${upstreamName}`;
}
__name(normalizeZoteroToolName, "normalizeZoteroToolName");
var PUBLIC_RAG_TOOL_NAMES = new Set(PUBLIC_RAG_TOOLS.map((t) => t.name));
var RAG_READ_TOOLS = /* @__PURE__ */ new Set([
  "clinical_rag_search_clinical_library",
  "clinical_rag_answer_clinical_question",
  "clinical_rag_get_document_map",
  "clinical_rag_get_section_or_table"
]);
function isOwnerOAuth(env, principal) {
  if (principal.tokenType !== "oauth") return false;
  const ownerEmail = (env.OWNER_EMAIL || "").trim().toLowerCase();
  const principalEmail = (principal.email || "").trim().toLowerCase();
  return Boolean(ownerEmail && principalEmail && principalEmail === ownerEmail);
}
__name(isOwnerOAuth, "isOwnerOAuth");
function shouldUsePrivateClinicalRag(env, principal, ragScope) {
  if (ragScope === "rag-private-read") return true;
  return isOwnerOAuth(env, principal) && (ragScope === "rag-read" || hasScope(principal.scopes, "research"));
}
__name(shouldUsePrivateClinicalRag, "shouldUsePrivateClinicalRag");
async function callUnifiedClinicalRag(env, method, params, timeoutMs = method === "tools/list" ? CLINICAL_RAG_LIST_TIMEOUT_MS : CLINICAL_RAG_TIMEOUT_MS, usePrivateUpstream = false) {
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
__name(callUnifiedClinicalRag, "callUnifiedClinicalRag");
function resolveToolTarget(toolName) {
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
      isPcTunnel: true
    };
  }
  if (toolName.startsWith("mail_")) {
    return { target: "mail", requiredScope: "josh-private", isPcTunnel: true };
  }
  return null;
}
__name(resolveToolTarget, "resolveToolTarget");
async function collectToolsForPrincipal(env, principal, ragScope) {
  const scopes = principal.scopes;
  const tasks = [];
  if (hasScope(scopes, "ops") || hasScope(scopes, "rag-read") || hasScope(scopes, "rag-private-read")) {
    tasks.push(Promise.resolve([...PUBLIC_RAG_TOOLS]));
  }
  if (hasScope(scopes, "ops")) {
    tasks.push(
      callEdgeHub(env, "tools/list", {}).then((res) => {
        if (!res.ok || !Array.isArray(res.result?.tools)) return [];
        return res.result.tools.filter((t) => typeof t?.name === "string" && t.name.startsWith("edge_"));
      })
    );
  }
  const canResearch = hasScope(scopes, "research");
  if (canResearch) {
    tasks.push(
      callTunnelUpstream(env, env.ZOTERO_MCP_URL, env.ZOTERO_MCP_BEARER_TOKEN, "tools/list", {}, 5e3).then((res) => {
        if (!res.ok || !Array.isArray(res.result?.tools)) return [];
        return res.result.tools.filter((t) => typeof t?.name === "string").map((t) => ({ ...t, name: normalizeZoteroToolName(t.name) }));
      })
    );
  }
  if (canResearch || hasScope(scopes, "rag-read") || hasScope(scopes, "rag-private-read")) {
    const usePrivateUpstream = shouldUsePrivateClinicalRag(env, principal, ragScope);
    tasks.push(
      callUnifiedClinicalRag(env, "tools/list", {}, CLINICAL_RAG_LIST_TIMEOUT_MS, usePrivateUpstream).then((res) => {
        if (!res.ok || !Array.isArray(res.result?.tools)) return [];
        return res.result.tools.filter((t) => typeof t?.name === "string").map((t) => ({
          ...t,
          name: normalizeClinicalRagToolName(t.name)
        })).filter((t) => RAG_READ_TOOLS.has(t.name));
      })
    );
  }
  const fullMail = hasScope(scopes, "josh-private");
  if (fullMail || hasScope(scopes, "mail-read")) {
    tasks.push(
      callTunnelUpstream(env, env.MAIL_MCP_URL, env.MAIL_MCP_BEARER_TOKEN, "tools/list", {}, MAIL_LIST_TIMEOUT_MS).then((res) => {
        if (!res.ok || !Array.isArray(res.result?.tools)) return [];
        return res.result.tools.filter((t) => typeof t?.name === "string" && !isBlockedMailToolName(t.name)).map((t) => ({ ...t, name: normalizeMailToolName(t.name) })).filter((t) => !isBlockedMailToolName(t.name)).filter((t) => fullMail || MAIL_READ_TOOLS.has(t.name));
      })
    );
  }
  const lists = await Promise.all(tasks);
  return lists.flat();
}
__name(collectToolsForPrincipal, "collectToolsForPrincipal");
async function handleMcp(request, env, ragScope) {
  const issuer = getIssuer(request, env);
  const privateRag = ragScope === "rag-private-read";
  const metadata = issuer + PROTECTED_RESOURCE_METADATA_PATH + (privateRag ? PRIVATE_RAG_MCP_PATH : ragScope ? RAG_MCP_PATH : "");
  const challenge = `Bearer realm="josh-mcp-gateway", resource_metadata="${metadata}"${ragScope ? `, scope="${ragScope}"` : ""}`;
  if (request.method === "GET") {
    return jsonResponse(
      { error: "method_not_allowed", detail: "Use POST for stateless Streamable HTTP MCP JSON-RPC" },
      405,
      { allow: "POST, DELETE, OPTIONS" }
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
        "www-authenticate": challenge
      }
    );
  }
  if (ragScope && (principal.scopes.length !== 1 || principal.scopes[0] !== ragScope) || !ragScope && principal.scopes.includes("rag-private-read")) {
    return jsonResponse({ error: "insufficient_scope", detail: "This resource requires a RAG-only credential" }, 403, {
      "www-authenticate": `${challenge}, error="insufficient_scope"`
    });
  }
  if (request.method === "DELETE") {
    return jsonResponse({ ok: true }, 200);
  }
  const body = await parseBoundedJsonObject(request, 262144);
  if (!body || body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid JSON-RPC Request" } }, 400);
  }
  const id = body.id ?? null;
  if (body.method === "notifications/initialized" || body.id === void 0 && body.method.startsWith("notifications/")) {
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
        serverInfo: { name: "josh-mcp-gateway", version: "1.0.0" }
      }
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
    const args = params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments) ? { ...params.arguments } : {};
    if (!toolName) {
      return jsonResponse(
        { jsonrpc: "2.0", id, error: { code: -32602, message: "Invalid params: tool name is required" } },
        400
      );
    }
    if (ragScope && !RAG_READ_TOOLS.has(toolName) && !PUBLIC_RAG_TOOL_NAMES.has(toolName)) {
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          error: { code: -32001, message: privateRag ? "Private Clinical RAG only" : "Clinical RAG only" }
        },
        403
      );
    }
    if ((toolName.startsWith("mail_") || toolName.startsWith("outlook_")) && isBlockedMailToolName(toolName)) {
      await writeAuditLog(env, {
        timestamp: (/* @__PURE__ */ new Date()).toISOString(),
        scope: scopeLabel,
        tool_name: toolName,
        target: "mail",
        status: "blocked",
        latency_ms: Date.now() - t0
      });
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          error: {
            code: -32601,
            message: "Blocked: mail gateway is strictly read/draft-only (send/reply/forward prohibited)"
          }
        },
        403
      );
    }
    const route = resolveToolTarget(toolName);
    if (!route) {
      await writeAuditLog(env, {
        timestamp: (/* @__PURE__ */ new Date()).toISOString(),
        scope: scopeLabel,
        tool_name: toolName,
        target: "gateway",
        status: "error",
        latency_ms: Date.now() - t0
      });
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } }, 404);
    }
    const hasRagRouteScope = Boolean(ragScope) || hasScope(principal.scopes, "rag-read") || hasScope(principal.scopes, "rag-private-read");
    const canReadRag = RAG_READ_TOOLS.has(toolName) && hasRagRouteScope;
    const canReadPublicRag = PUBLIC_RAG_TOOL_NAMES.has(toolName) && hasRagRouteScope;
    const canUseMailRead = route.target === "mail" && hasScope(principal.scopes, "mail-read") && isMailReadAllowed(toolName, args);
    if (!hasScope(principal.scopes, route.requiredScope) && !canReadRag && !canReadPublicRag && !canUseMailRead) {
      await writeAuditLog(env, {
        timestamp: (/* @__PURE__ */ new Date()).toISOString(),
        scope: scopeLabel,
        tool_name: toolName,
        target: route.target,
        status: "forbidden",
        latency_ms: Date.now() - t0
      });
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          error: { code: -32001, message: `Insufficient scope: '${toolName}' requires '${route.requiredScope}'` }
        },
        403
      );
    }
    if (route.isPcTunnel) {
      const killSwitch = await getKillSwitchState(env);
      if (!killSwitch.remote_pc_bridge_enabled) {
        await writeAuditLog(env, {
          timestamp: (/* @__PURE__ */ new Date()).toISOString(),
          scope: scopeLabel,
          tool_name: toolName,
          target: route.target,
          status: "bridge_disabled",
          latency_ms: Date.now() - t0
        });
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32e3,
              message: "Bridge Disabled",
              ...route.target === "clinical_rag" ? {
                data: {
                  fallback_tools: ["public_rag_search", "public_rag_answer"],
                  hint: PUBLIC_RAG_FALLBACK_HINT
                }
              } : {}
            }
          },
          503
        );
      }
    }
    try {
      if (route.target === "public_rag") {
        const output = await executePublicRagTool(env, toolName, args);
        await writeAuditLog(env, {
          timestamp: (/* @__PURE__ */ new Date()).toISOString(),
          scope: scopeLabel,
          tool_name: toolName,
          target: "public_rag",
          status: "ok",
          latency_ms: Date.now() - t0
        });
        return jsonResponse({
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(output, null, 2) }]
          }
        });
      }
      let upstreamRes;
      if (route.target === "edge") {
        upstreamRes = await callEdgeHub(env, "tools/call", { name: toolName, arguments: args });
      } else if (route.target === "zotero") {
        upstreamRes = await callTunnelUpstream(
          env,
          env.ZOTERO_MCP_URL,
          env.ZOTERO_MCP_BEARER_TOKEN,
          "tools/call",
          { name: toolName, arguments: args }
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
          usePrivateUpstream
        );
      } else {
        const upstreamName = toUpstreamMailToolName(toolName);
        if (isBlockedMailToolName(upstreamName)) {
          await writeAuditLog(env, {
            timestamp: (/* @__PURE__ */ new Date()).toISOString(),
            scope: scopeLabel,
            tool_name: toolName,
            target: "mail",
            status: "blocked",
            latency_ms: Date.now() - t0
          });
          return jsonResponse(
            { jsonrpc: "2.0", id, error: { code: -32601, message: "Blocked: mail send/reply/forward prohibited" } },
            403
          );
        }
        upstreamRes = await callTunnelUpstream(
          env,
          env.MAIL_MCP_URL,
          env.MAIL_MCP_BEARER_TOKEN,
          "tools/call",
          { name: upstreamName, arguments: args }
        );
      }
      if (!upstreamRes.ok) {
        await writeAuditLog(env, {
          timestamp: (/* @__PURE__ */ new Date()).toISOString(),
          scope: scopeLabel,
          tool_name: toolName,
          target: route.target,
          status: "error",
          latency_ms: Date.now() - t0
        });
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id,
            error: route.target === "clinical_rag" ? clinicalRagUpstreamClientError(upstreamRes) : upstreamRes.error || { code: -32002, message: "Upstream failure" }
          },
          upstreamRes.status >= 400 && upstreamRes.status < 600 ? upstreamRes.status : 502
        );
      }
      const isToolError = upstreamRes.result?.isError === true;
      await writeAuditLog(env, {
        timestamp: (/* @__PURE__ */ new Date()).toISOString(),
        scope: scopeLabel,
        tool_name: toolName,
        target: route.target,
        status: isToolError ? "error" : "ok",
        latency_ms: Date.now() - t0
      });
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        result: upstreamRes.result
      });
    } catch (err) {
      await writeAuditLog(env, {
        timestamp: (/* @__PURE__ */ new Date()).toISOString(),
        scope: scopeLabel,
        tool_name: toolName,
        target: route.target,
        status: "error",
        latency_ms: Date.now() - t0
      });
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: redactSecrets(err instanceof Error ? err.message : String(err)) }],
          isError: true
        }
      });
    }
  }
  return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${body.method}` } }, 400);
}
__name(handleMcp, "handleMcp");

// src/index.ts
function handleOptions() {
  return new Response(null, {
    status: 204,
    headers: {
      ...NO_STORE_HEADERS,
      "access-control-allow-origin": "*",
      "access-control-allow-methods": "GET, POST, DELETE, OPTIONS",
      "access-control-allow-headers": "Authorization, Content-Type, Accept, Mcp-Session-Id",
      "access-control-max-age": "86400"
    }
  });
}
__name(handleOptions, "handleOptions");
var index_default = {
  async fetch(request, env, ctx) {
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
          remote_pc_bridge_enabled: killSwitch.remote_pc_bridge_enabled
        });
      }
      if (method === "GET" && path === PROTECTED_RESOURCE_METADATA_PATH + RAG_MCP_PATH) {
        return handleProtectedResourceMetadata(request, env, "rag-read");
      }
      if (method === "GET" && path === PROTECTED_RESOURCE_METADATA_PATH + PRIVATE_RAG_MCP_PATH) {
        return handleProtectedResourceMetadata(request, env, "rag-private-read");
      }
      if (method === "GET" && (path === PROTECTED_RESOURCE_METADATA_PATH || path === PROTECTED_RESOURCE_METADATA_PATH + "/mcp")) {
        return handleProtectedResourceMetadata(request, env);
      }
      if (method === "GET" && (path === "/.well-known/oauth-authorization-server" || path === "/.well-known/openid-configuration")) {
        return handleAuthorizationServerMetadata(request, env);
      }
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
      if (path === "/admin/kill-switch") {
        return await handleKillSwitch(request, env);
      }
      if (path === "/admin/audit") {
        return await handleAuditList(request, env);
      }
      if (path === "/admin/service-tokens") {
        return await handleServiceTokens(request, env);
      }
      if (path === PRIVATE_RAG_MCP_PATH) {
        return await handleMcp(request, env, "rag-private-read");
      }
      if (path === "/mcp" || path === RAG_MCP_PATH) {
        return await handleMcp(request, env, path === RAG_MCP_PATH ? "rag-read" : void 0);
      }
      return jsonResponse({ error: "not_found" }, 404);
    } catch (err) {
      if (err instanceof PayloadTooLargeError) {
        return jsonResponse({ error: "payload_too_large", detail: err.message }, 413);
      }
      const reportPromise = reportWorkerCrash(env, "josh-mcp-gateway", err, {
        path,
        status: 500,
        outcome: "exception"
      });
      if (typeof ctx?.waitUntil === "function") {
        ctx.waitUntil(reportPromise);
      } else {
        await reportPromise;
      }
      return jsonResponse(
        { error: "internal_error", detail: redactSecrets(err instanceof Error ? err.message : "Unexpected error") },
        500
      );
    }
  }
};
export {
  index_default as default
};
//# sourceMappingURL=index.js.map
