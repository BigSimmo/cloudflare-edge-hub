import type { AccessIdentity, Env, McpScope, SecretValue } from "./types.ts";

export const ALLOWED_SCOPES: readonly McpScope[] = ["ops", "research", "josh-private", "rag-read", "rag-private-read"];
/** Scopes an admin may mint as service tokens. mail-read is service-token only (never offered over OAuth). */
export const SERVICE_TOKEN_SCOPES: readonly McpScope[] = [...ALLOWED_SCOPES, "mail-read"];
const SCOPE_RANK: Partial<Record<McpScope, number>> = {
  ops: 1,
  research: 2,
  "josh-private": 3,
};

const SENSITIVE_PATTERNS: Array<[RegExp, string]> = [
  [/pcp_[A-Za-z0-9_-]{10,}/g, "pcp_[REDACTED]"],
  [/sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}/g, "sk-[REDACTED]"],
  [/gh[pousr]_[A-Za-z0-9]{20,}/g, "gh_[REDACTED]"],
  [/github_pat_[A-Za-z0-9_]{20,}/g, "github_pat_[REDACTED]"],
  [/AIza[0-9A-Za-z_-]{30,}/g, "AIza[REDACTED]"],
  [/(Bearer\s+)[A-Za-z0-9._-]{16,}/gi, "$1[REDACTED]"],
  [/([?&](?:api_?key|token|secret|password|key|code|code_verifier)=)[^&\s]+/gi, "$1[REDACTED]"],
];

export const NO_STORE_HEADERS: Record<string, string> = {
  "cache-control": "no-store, no-cache, must-revalidate",
  pragma: "no-cache",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
};

export function redactSecrets(input: string): string {
  let out = input || "";
  for (const [pattern, replacement] of SENSITIVE_PATTERNS) {
    out = out.replace(pattern, replacement);
  }
  return out;
}

export function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      ...NO_STORE_HEADERS,
      ...extraHeaders,
    },
  });
}

export function htmlResponse(html: string, status = 200, extraHeaders?: Record<string, string>): Response {
  return new Response(html, {
    status,
    headers: {
      "content-type": "text/html; charset=utf-8",
      ...NO_STORE_HEADERS,
      "content-security-policy":
        "default-src 'none'; style-src 'unsafe-inline'; form-action 'self' https: http://127.0.0.1:* http://localhost:*; frame-ancestors 'none'",
      ...extraHeaders,
    },
  });
}

export function escapeHtml(input: string): string {
  return input
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function timingSafeEqualStr(a: string, b: string): boolean {
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) {
    let diff = 1;
    for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ ab[i];
    return diff === 0 && false;
  }
  let diff = 0;
  for (let i = 0; i < ab.length; i++) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
}

export async function sha256Bytes(input: string): Promise<Uint8Array> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return new Uint8Array(digest);
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = await sha256Bytes(input);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(input: string): Uint8Array {
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (input.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export async function sha256Base64Url(input: string): Promise<string> {
  return base64UrlEncode(await sha256Bytes(input));
}

export function randomToken(byteLength = 32): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return base64UrlEncode(bytes);
}

async function importHmacKey(secret: string, usage: "sign" | "verify"): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    [usage],
  );
}

/**
 * Signs a short-lived OAuth payload with HMAC-SHA256 using domain separation (`purpose`)
 * so consent, auth-code, and bearer verification remain globally consistent across Cloudflare KV lag.
 */
export async function signStatelessToken(
  secret: string,
  purpose: string,
  payload: Record<string, unknown>,
): Promise<string> {
  const body = base64UrlEncode(new TextEncoder().encode(JSON.stringify({ ...payload, p: purpose })));
  const key = await importHmacKey(secret, "sign");
  const sigBuf = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${purpose}.${body}`));
  return `${body}.${base64UrlEncode(new Uint8Array(sigBuf))}`;
}

export async function verifyStatelessToken<T extends object>(
  secret: string,
  purpose: string,
  token: string,
): Promise<(T & { exp?: number }) | null> {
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
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(base64UrlDecode(body)),
    ) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed) || parsed.p !== purpose) {
      return null;
    }
    if (typeof parsed.exp !== "number" || parsed.exp <= Date.now()) {
      return null;
    }
    return parsed as T & { exp?: number };
  } catch {
    return null;
  }
}

export async function resolveSecret(val: SecretValue): Promise<string> {
  if (!val) return "";
  if (typeof val === "string") return val.trim();
  if (typeof val === "object" && typeof val.get === "function") {
    const resolved = await val.get();
    return (resolved || "").trim();
  }
  return "";
}

export class PayloadTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`Request body exceeds ${maxBytes} byte limit`);
    this.name = "PayloadTooLargeError";
  }
}

export async function readBoundedText(request: Request, maxBytes = 65536): Promise<string> {
  const contentLength = Number(request.headers.get("content-length") || "");
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    throw new PayloadTooLargeError(maxBytes);
  }
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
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

export async function parseBoundedJsonObject(
  request: Request,
  maxBytes = 65536,
): Promise<Record<string, unknown> | null> {
  const text = await readBoundedText(request, maxBytes);
  try {
    const parsed: unknown = JSON.parse(text);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    return parsed as Record<string, unknown>;
  } catch {
    return null;
  }
}

/**
 * Resolve effective scope hierarchy:
 * - josh-private includes research and ops
 * - research includes ops
 */
export function expandScopes(scopes: readonly McpScope[]): McpScope[] {
  const maxRank = Math.max(0, ...scopes.map((scope) => SCOPE_RANK[scope] ?? 0));
  return SERVICE_TOKEN_SCOPES.filter((scope) => (SCOPE_RANK[scope] ?? Infinity) <= maxRank || scopes.includes(scope));
}

export function highestScope(scopes: readonly McpScope[]): McpScope {
  if (scopes.includes("josh-private")) return "josh-private";
  if (scopes.includes("research")) return "research";
  if (scopes.includes("rag-private-read")) return "rag-private-read";
  if (scopes.includes("rag-read") && !scopes.includes("ops")) return "rag-read";
  if (scopes.includes("mail-read") && !scopes.includes("ops")) return "mail-read";
  return "ops";
}

/**
 * mail-read (service tokens only, 12 Dec 2026, Josh): standalone, unranked scope for cloud agents.
 * Read + draft only. Exposes nothing else (no edge_*, zotero, RAG, rules, moves, flags,
 * categories, settings, draft deletion or patient lookup). send|reply|forward stays blocked
 * for every scope by isBlockedMailToolName.
 */
export const MAIL_READ_TOOLS: ReadonlySet<string> = new Set([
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
  "mail_control",
]);

/** True when a mail-read principal may call this gateway mail tool with these arguments. */
export function isMailReadAllowed(toolName: string, args: Record<string, unknown> = {}): boolean {
  if (isBlockedMailToolName(toolName) || !MAIL_READ_TOOLS.has(toolName)) return false;
  if (toolName === "mail_control") {
    const action = args.action === undefined || args.action === null ? "status" : String(args.action).trim().toLowerCase();
    return action === "status";
  }
  return true;
}

export function hasScope(scopes: readonly McpScope[], required: McpScope): boolean {
  return expandScopes(scopes).includes(required);
}

export function parseRequestedScopes(rawScope: string | null | undefined, defaultScopes: McpScope[] = ["ops"]): McpScope[] | null {
  if (rawScope === undefined || rawScope === null || !rawScope.trim()) {
    return [...defaultScopes];
  }
  const tokens = rawScope.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) return [...defaultScopes];
  const parsed: McpScope[] = [];
  for (const token of tokens) {
    if ((ALLOWED_SCOPES as readonly string[]).includes(token)) {
      if (!parsed.includes(token as McpScope)) {
        parsed.push(token as McpScope);
      }
    } else {
      return null;
    }
  }
  return parsed;
}

/**
 * Defense-in-depth hard line: NEVER permit any mail tool whose name contains send, reply, or forward.
 */
export function isBlockedMailToolName(name: string): boolean {
  return /(send|reply|forward)/i.test(name);
}

function isIpv4Literal(host: string): boolean {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host);
}

/**
 * Bounded redirect_uri validator for Dynamic Client Registration (OAuth 2.1 + RFC 8252).
 * Allows:
 * - Loopback http://127.0.0.1[:port]/path or http://localhost[:port]/path
 * - Public https:// URLs with a domain hostname (no IP literals, no credentials, no fragment)
 */
export function validateRedirectUri(raw: unknown): { ok: true; uri: string } | { ok: false; error: string } {
  if (typeof raw !== "string") return { ok: false, error: "redirect_uri must be a string" };
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 512) {
    return { ok: false, error: "redirect_uri must be 1..512 characters" };
  }
  let parsed: URL;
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
    if (
      host === "localhost" ||
      host.endsWith(".localhost") ||
      host.endsWith(".local") ||
      host.endsWith(".internal") ||
      isIpv4Literal(host) ||
      host.includes(":") ||
      !host.includes(".")
    ) {
      return { ok: false, error: "https redirect_uri must use a public DNS domain" };
    }
    return { ok: true, uri: parsed.toString() };
  }

  return { ok: false, error: "redirect_uri must use https or loopback http" };
}

interface JwksCacheEntry {
  fetchedAt: number;
  keys: Array<JsonWebKey & { kid?: string; alg?: string; kty?: string }>;
}

const jwksCache = new Map<string, JwksCacheEntry>();
const JWKS_TTL_MS = 5 * 60 * 1000;

async function fetchAccessJwks(
  teamDomain: string,
  forceRefresh = false,
): Promise<Array<JsonWebKey & { kid?: string; alg?: string; kty?: string }>> {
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
  const data = (await resp.json()) as { keys?: Array<JsonWebKey & { kid?: string; alg?: string; kty?: string }> };
  const keys = Array.isArray(data.keys) ? data.keys : [];
  jwksCache.set(teamDomain, { fetchedAt: now, keys });
  return keys;
}

export function extractAccessJwt(request: Request): string {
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

/**
 * Verify Cloudflare Access RS256 JWT (`Cf-Access-Jwt-Assertion`).
 * Enforces `iss`, `aud`, `exp`, `nbf`, RS256 signature against Access JWKS,
 * and owner email if `OWNER_EMAIL` is configured.
 */
export async function reportWorkerCrash(
  env: Env,
  script: string,
  err: unknown,
  meta: { path: string; status: number; outcome?: string },
): Promise<void> {
  if (!env.TAIL_MONITOR) return;
  const rawMessage = err instanceof Error ? `${err.name}: ${err.message}` : String(err || "internal_error");
  const safeError = redactSecrets(rawMessage).slice(0, 400);
  try {
    await env.TAIL_MONITOR.fetch("https://tail-monitor.internal/ingest", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-tail-monitor-source": script,
      },
      body: JSON.stringify({
        script,
        outcome: meta.outcome || "exception",
        error: safeError,
        path: meta.path,
        status: meta.status,
        timestamp: new Date().toISOString(),
      }),
    });
  } catch {
    // Best-effort crash reporting; never throw from error reporter
  }
}

export async function verifyAccessJwt(
  request: Request,
  env: Env,
  audOverride?: string,
): Promise<{ ok: true; identity: AccessIdentity } | { ok: false; status: number; error: string }> {
  const teamDomain = (env.ACCESS_TEAM_DOMAIN || "").trim().replace(/^https?:\/\//, "").replace(/\/+$/, "");
  const rawAudConfig = (audOverride || env.ACCESS_AUD || "").trim();
  const allowedAuds = rawAudConfig
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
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

  let header: { alg?: string; kid?: string };
  let payload: { iss?: string; aud?: string | string[]; exp?: number; nbf?: number; sub?: string; email?: string };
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

  const nowSec = Math.floor(Date.now() / 1000);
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

  const tryVerify = async (candidates: typeof matching): Promise<boolean> => {
    for (const jwk of candidates) {
      try {
        const cryptoKey = await crypto.subtle.importKey(
          "jwk",
          jwk,
          { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
          false,
          ["verify"],
        );
        if (await crypto.subtle.verify("RSASSA-PKCS1-v1_5", cryptoKey, signature, signingInput)) {
          return true;
        }
      } catch {
        // Try next key if multiple
      }
    }
    return false;
  };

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
      iss: payload.iss,
    },
  };
}
