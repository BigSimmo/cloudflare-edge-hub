import type {
  AccessIdentity,
  AccessTokenRecord,
  AuthCodeRecord,
  Env,
  McpScope,
  RagScope,
  RefreshTokenRecord,
  RegisteredClient,
  ServiceTokenRecord,
} from "./types.ts";
import {
  ALLOWED_SCOPES,
  escapeHtml,
  expandScopes,
  htmlResponse,
  jsonResponse,
  parseBoundedJsonObject,
  parseRequestedScopes,
  randomToken,
  readBoundedText,
  resolveSecret,
  sha256Base64Url,
  sha256Hex,
  signStatelessToken,
  timingSafeEqualStr,
  validateRedirectUri,
  verifyAccessJwt,
  verifyStatelessToken,
} from "./security.ts";

const AUTH_CODE_TTL_SECONDS = 300;
const ACCESS_TOKEN_TTL_SECONDS = 3600;
const REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 3600;
const CSRF_TTL_SECONDS = 900;

interface CsrfRecord {
  sub: string;
  client_id: string;
  redirect_uri: string;
  code_challenge: string;
  state: string;
  private_rag_consent?: boolean;
  exp?: number;
  nonce?: string;
}

async function getOAuthSigningSecret(env: Env): Promise<string> {
  const secret = await resolveSecret(env.EDGE_HUB_TOKEN);
  return secret.length >= 16 ? secret : "";
}

export function getIssuer(request: Request, env: Env): string {
  const configured = (env.GATEWAY_ISSUER || "").trim().replace(/\/+$/, "");
  if (configured) return configured;
  const u = new URL(request.url);
  return `${u.protocol}//${u.host}`;
}

export const RAG_MCP_PATH = "/rag/mcp";
export const PRIVATE_RAG_MCP_PATH = "/rag-private/mcp";
export const PROTECTED_RESOURCE_METADATA_PATH = "/.well-known/oauth-protected-resource";

function isPrivateRagOnly(scopes: McpScope[]): boolean {
  return scopes.length === 1 && scopes[0] === "rag-private-read";
}

export function handleProtectedResourceMetadata(request: Request, env: Env, ragScope?: RagScope): Response {
  const issuer = getIssuer(request, env);
  return jsonResponse({
    resource: issuer + (ragScope === "rag-private-read" ? PRIVATE_RAG_MCP_PATH : ragScope ? RAG_MCP_PATH : "/mcp"),
    authorization_servers: [issuer],
    scopes_supported: ragScope ? [ragScope] : ALLOWED_SCOPES.filter((scope) => scope !== "rag-private-read"),
    bearer_methods_supported: ["header"],
    resource_name: ragScope === "rag-private-read" ? "Private Clinical RAG" : ragScope ? "Clinical RAG" : "Josh Personal MCP Gateway",
  });
}

export function handleAuthorizationServerMetadata(request: Request, env: Env): Response {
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
    client_id_metadata_document_supported: false,
  });
}

export async function handleDynamicClientRegistration(request: Request, env: Env): Promise<Response> {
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
      400,
    );
  }

  const validatedUris: string[] = [];
  for (const rawUri of body.redirect_uris) {
    const res = validateRedirectUri(rawUri);
    if (!res.ok) {
      return jsonResponse({ error: "invalid_redirect_uri", error_description: res.error }, 400);
    }
    if (!validatedUris.includes(res.uri)) {
      validatedUris.push(res.uri);
    }
  }

  const rawAuthMethod =
    typeof body.token_endpoint_auth_method === "string" ? body.token_endpoint_auth_method.trim() : "none";
  if (rawAuthMethod !== "none" && rawAuthMethod !== "client_secret_post") {
    return jsonResponse(
      {
        error: "invalid_client_metadata",
        error_description: "token_endpoint_auth_method must be 'none' or 'client_secret_post'",
      },
      400,
    );
  }

  const rawGrantTypes = Array.isArray(body.grant_types)
    ? body.grant_types.filter((g): g is string => typeof g === "string")
    : ["authorization_code", "refresh_token"];
  const allowedGrants = new Set(["authorization_code", "refresh_token"]);
  if (rawGrantTypes.length === 0 || rawGrantTypes.some((g) => !allowedGrants.has(g))) {
    return jsonResponse(
      {
        error: "invalid_client_metadata",
        error_description: "grant_types may only include authorization_code and refresh_token",
      },
      400,
    );
  }

  const rawResponseTypes = Array.isArray(body.response_types)
    ? body.response_types.filter((r): r is string => typeof r === "string")
    : ["code"];
  if (rawResponseTypes.length !== 1 || rawResponseTypes[0] !== "code") {
    return jsonResponse(
      { error: "invalid_client_metadata", error_description: "response_types must be ['code']" },
      400,
    );
  }

  const parsedScopes = parseRequestedScopes(
    typeof body.scope === "string" ? body.scope : undefined,
    [...ALLOWED_SCOPES],
  );
  if (!parsedScopes) {
    return jsonResponse(
      { error: "invalid_client_metadata", error_description: "scope contains unsupported scope values" },
      400,
    );
  }

  const clientName =
    typeof body.client_name === "string" && body.client_name.trim()
      ? body.client_name.trim().slice(0, 120)
      : "MCP Client";

  const clientId = `mcpc_${randomToken(18)}`;
  const issuedAt = Math.floor(Date.now() / 1000);
  let clientSecret: string | undefined;
  let clientSecretHash: string | undefined;
  if (rawAuthMethod === "client_secret_post") {
    clientSecret = `mcps_${randomToken(32)}`;
    clientSecretHash = await sha256Hex(clientSecret);
  }

  const record: RegisteredClient = {
    client_id: clientId,
    client_name: clientName,
    redirect_uris: validatedUris,
    grant_types: rawGrantTypes,
    response_types: rawResponseTypes,
    token_endpoint_auth_method: rawAuthMethod,
    ...(clientSecretHash ? { client_secret_hash: clientSecretHash } : {}),
    scope: parsedScopes.join(" "),
    created_at: new Date(issuedAt * 1000).toISOString(),
  };

  await env.OAUTH_KV.put(`oauth_client:${clientId}`, JSON.stringify(record));

  const responsePayload: Record<string, unknown> = {
    client_id: record.client_id,
    client_id_issued_at: issuedAt,
    client_name: record.client_name,
    redirect_uris: record.redirect_uris,
    grant_types: record.grant_types,
    response_types: record.response_types,
    token_endpoint_auth_method: record.token_endpoint_auth_method,
    scope: record.scope,
  };
  if (clientSecret) {
    responsePayload.client_secret = clientSecret;
    responsePayload.client_secret_expires_at = 0;
  }

  return jsonResponse(responsePayload, 201);
}

function oauthErrorRedirect(redirectUri: string, error: string, description: string, state: string): Response {
  const target = new URL(redirectUri);
  target.searchParams.set("error", error);
  target.searchParams.set("error_description", description);
  if (state) target.searchParams.set("state", state);
  return Response.redirect(target.toString(), 302);
}

interface AuthorizeParamsValidation {
  client: RegisteredClient;
  redirectUri: string;
  codeChallenge: string;
  state: string;
  requestedScopes: McpScope[];
}

async function validateAuthorizeParams(
  env: Env,
  params: URLSearchParams,
): Promise<{ ok: true; data: AuthorizeParamsValidation } | { ok: false; response: Response }> {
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
  const client = JSON.parse(clientRaw) as RegisteredClient;

  if (!redirectUri || !client.redirect_uris.includes(redirectUri)) {
    return {
      ok: false,
      response: jsonResponse(
        { error: "invalid_request", error_description: "redirect_uri does not match registered client redirect_uris" },
        400,
      ),
    };
  }

  if (responseType !== "code") {
    return {
      ok: false,
      response: oauthErrorRedirect(redirectUri, "unsupported_response_type", "Only response_type=code is supported", state),
    };
  }

  if (codeChallengeMethod !== "S256" || !/^[A-Za-z0-9_-]{43,128}$/.test(codeChallenge)) {
    return {
      ok: false,
      response: oauthErrorRedirect(
        redirectUri,
        "invalid_request",
        "PKCE S256 code_challenge is required",
        state,
      ),
    };
  }

  const parsedScopes = parseRequestedScopes(scopeRaw, ["ops"]);
  if (!parsedScopes) {
    return {
      ok: false,
      response: oauthErrorRedirect(redirectUri, "invalid_scope", "Requested scope is not supported", state),
    };
  }

  return {
    ok: true,
    data: {
      client,
      redirectUri,
      codeChallenge,
      state,
      requestedScopes: parsedScopes,
    },
  };
}

function renderConsentHtml(
  identity: AccessIdentity,
  data: AuthorizeParamsValidation,
  csrfToken: string,
): string {
  const scopeDescriptions: Record<McpScope, { title: string; detail: string }> = {
    ops: {
      title: "ops",
      detail: "Cloudflare Edge Hub tools (edge_*) and Public Clinical RAG (public_rag_*).",
    },
    research: {
      title: "research",
      detail: "Includes ops, Zotero, and Clinical RAG. Owner OAuth sessions can read screened non-patient WA Health guidance.",
    },
    "josh-private": {
      title: "josh-private",
      detail: "Includes research, read/draft-only Outlook/Mail, and screened non-patient WA Health guidance for owner connections.",
    },
    "rag-read": {
      title: "rag-read",
      detail: "Clinical RAG search, cited answers, maps, and sections or tables. Owner connections include screened non-patient WA Health guidance.",
    },
    "rag-private-read": {
      title: "rag-private-read",
      detail: "Read public literature and approved non-patient clinical SOP excerpts from the Windows library.",
    },
    "mail-read": {
      title: "mail-read",
      detail: "Service tokens only: read and draft Outlook/Mail; no send, reply, forward, rules, moves or patient lookup.",
    },
  };

  const mayApprovePrivateRag = isPrivateRagOnly(data.requestedScopes);
  const selectableScopes = mayApprovePrivateRag
    ? data.requestedScopes
    : ALLOWED_SCOPES.filter((scope) => scope !== "rag-private-read");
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

export function isLoopbackRedirect(uri: string): boolean {
  try {
    const u = new URL(uri);
    return u.protocol === "http:" && (u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]");
  } catch {
    return false;
  }
}

function renderLoopbackHandoff(clientName: string, callbackUrl: string): Response {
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
  </script>
</body>
</html>`;
  return htmlResponse(html, 200, {
    "content-security-policy": `default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}'; form-action 'none'; frame-ancestors 'none'`,
  });
}
export async function handleAuthorize(
  request: Request,
  env: Env,
  verifyAccessFn = verifyAccessJwt,
): Promise<Response> {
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
    let csrfToken: string;
    if (signingSecret) {
      const signed = await signStatelessToken(signingSecret, "csrf", {
        sub: identity.sub,
        client_id: validated.data.client.client_id,
        redirect_uri: validated.data.redirectUri,
        code_challenge: validated.data.codeChallenge,
        state: validated.data.state,
        private_rag_consent: privateRagConsent,
        exp: Date.now() + CSRF_TTL_SECONDS * 1000,
        nonce: randomToken(12),
      });
      csrfToken = `csrf_${signed}`;
    } else {
      csrfToken = randomToken(24);
      const csrfHash = await sha256Hex(csrfToken);
      const csrfRecord: CsrfRecord = {
        sub: identity.sub,
        client_id: validated.data.client.client_id,
        redirect_uri: validated.data.redirectUri,
        code_challenge: validated.data.codeChallenge,
        state: validated.data.state,
        private_rag_consent: privateRagConsent,
      };
      await env.OAUTH_KV.put(`oauth_csrf:${csrfHash}`, JSON.stringify(csrfRecord), {
        expirationTtl: CSRF_TTL_SECONDS,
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
    let csrfRecord: CsrfRecord | null = null;
    if (csrfToken.startsWith("csrf_")) {
      const verified = signingSecret
        ? await verifyStatelessToken<CsrfRecord & Record<string, unknown>>(signingSecret, "csrf", csrfToken.slice(5))
        : null;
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
      csrfRecord = JSON.parse(csrfRaw) as CsrfRecord;
    }

    if (
      csrfRecord.sub !== identity.sub ||
      csrfRecord.client_id !== validated.data.client.client_id ||
      csrfRecord.redirect_uri !== validated.data.redirectUri ||
      csrfRecord.code_challenge !== validated.data.codeChallenge ||
      csrfRecord.state !== validated.data.state
    ) {
      return jsonResponse({ error: "invalid_request", detail: "Consent session mismatch" }, 403);
    }

    const decision = (form.get("decision") || "").trim().toLowerCase();
    if (decision !== "approve") {
      return oauthErrorRedirect(
        validated.data.redirectUri,
        "access_denied",
        "User denied authorization",
        validated.data.state,
      );
    }

    const selectedRaw = form.getAll("scopes").join(" ").trim() || form.get("scope") || "";
    const approvedScopes = parseRequestedScopes(selectedRaw, []);
    if (!approvedScopes || approvedScopes.length === 0) {
      return oauthErrorRedirect(
        validated.data.redirectUri,
        "invalid_scope",
        "At least one valid scope must be approved",
        validated.data.state,
      );
    }
    if (approvedScopes.includes("rag-private-read")
        && (!isPrivateRagOnly(approvedScopes) || csrfRecord.private_rag_consent !== true)) {
      return oauthErrorRedirect(
        validated.data.redirectUri,
        "invalid_scope",
        "Private Clinical RAG requires its own explicit consent",
        validated.data.state,
      );
    }

    const expiresAt = Date.now() + AUTH_CODE_TTL_SECONDS * 1000;
    const record: AuthCodeRecord = {
      client_id: validated.data.client.client_id,
      redirect_uri: validated.data.redirectUri,
      code_challenge: validated.data.codeChallenge,
      code_challenge_method: "S256",
      scopes: expandScopes(approvedScopes),
      sub: identity.sub,
      email: identity.email,
      expires_at: expiresAt,
    };

    let authCode: string;
    if (signingSecret) {
      const signedCode = await signStatelessToken(signingSecret, "auth_code", {
        ...record,
        exp: expiresAt,
        jti: randomToken(16),
      });
      authCode = `mcpa_${signedCode}`;
    } else {
      authCode = randomToken(32);
      const codeHash = await sha256Hex(authCode);
      await env.OAUTH_KV.put(`oauth_code:${codeHash}`, JSON.stringify(record), {
        expirationTtl: AUTH_CODE_TTL_SECONDS,
      });
    }

    const redirectTarget = new URL(validated.data.redirectUri);
    redirectTarget.searchParams.set("code", authCode);
    if (validated.data.state) {
      redirectTarget.searchParams.set("state", validated.data.state);
    }
    // A loopback listener may be on another machine (e.g. a cloud CLI approved from a phone).
    // Never redirect from HTTPS to http://127.0.0.1; show an HTTPS hand-off page with a Copy button.
    if (isLoopbackRedirect(validated.data.redirectUri)) {
      return renderLoopbackHandoff(validated.data.client.client_name, redirectTarget.toString());
    }    return Response.redirect(redirectTarget.toString(), 302);
  }

  return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "GET, POST" });
}

async function parseTokenParams(request: Request): Promise<URLSearchParams | null> {
  const raw = await readBoundedText(request, 32768);
  const ct = (request.headers.get("content-type") || "").toLowerCase();
  if (ct.includes("application/json")) {
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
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

async function verifyClientAuth(
  env: Env,
  clientId: string,
  clientSecret: string,
): Promise<{ ok: true; client: RegisteredClient } | { ok: false; error: string }> {
  const clientRaw = await env.OAUTH_KV.get(`oauth_client:${clientId}`);
  if (!clientRaw) {
    return { ok: false, error: "Unknown client_id" };
  }
  const client = JSON.parse(clientRaw) as RegisteredClient;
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

async function issueTokenPair(
  env: Env,
  opts: {
    clientId: string;
    scopes: McpScope[];
    sub: string;
    email: string;
    familyId: string;
  },
): Promise<Record<string, unknown>> {
  const now = Date.now();
  const expanded = expandScopes(opts.scopes);
  const accessExp = now + ACCESS_TOKEN_TTL_SECONDS * 1000;
  const signingSecret = await getOAuthSigningSecret(env);
  const accessToken = signingSecret
    ? `mcpat_s_${await signStatelessToken(signingSecret, "access", {
        client_id: opts.clientId,
        scopes: expanded,
        sub: opts.sub,
        email: opts.email,
        token_type: "oauth",
        exp: accessExp,
        jti: randomToken(16),
      })}`
    : `mcpat_${randomToken(32)}`;
  const refreshToken = `mcprt_${randomToken(32)}`;
  const [accessHash, refreshHash] = await Promise.all([
    sha256Hex(accessToken),
    sha256Hex(refreshToken),
  ]);

  const accessRecord: AccessTokenRecord = {
    client_id: opts.clientId,
    scopes: expanded,
    sub: opts.sub,
    email: opts.email,
    token_type: "oauth",
    expires_at: accessExp,
  };
  const refreshRecord: RefreshTokenRecord = {
    family_id: opts.familyId,
    client_id: opts.clientId,
    scopes: expandScopes(opts.scopes),
    sub: opts.sub,
    email: opts.email,
    used: false,
    expires_at: now + REFRESH_TOKEN_TTL_SECONDS * 1000,
  };

  await Promise.all([
    env.OAUTH_KV.put(`oauth_access:${accessHash}`, JSON.stringify(accessRecord), {
      expirationTtl: ACCESS_TOKEN_TTL_SECONDS,
    }),
    env.OAUTH_KV.put(`oauth_refresh:${refreshHash}`, JSON.stringify(refreshRecord), {
      expirationTtl: REFRESH_TOKEN_TTL_SECONDS,
    }),
  ]);

  return {
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: ACCESS_TOKEN_TTL_SECONDS,
    refresh_token: refreshToken,
    scope: accessRecord.scopes.join(" "),
  };
}

export async function handleToken(request: Request, env: Env): Promise<Response> {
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
        400,
      );
    }
    if (!/^[A-Za-z0-9._~-]{43,128}$/.test(codeVerifier)) {
      return jsonResponse({ error: "invalid_grant", error_description: "Invalid code_verifier format" }, 400);
    }

    let record: AuthCodeRecord | null = null;
    if (code.startsWith("mcpa_")) {
      const signingSecret = await getOAuthSigningSecret(env);
      const verified = signingSecret
        ? await verifyStatelessToken<AuthCodeRecord & { jti?: string }>(signingSecret, "auth_code", code.slice(5))
        : null;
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
      record = JSON.parse(codeRaw) as AuthCodeRecord;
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
      familyId: randomToken(16),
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

    const record = JSON.parse(refreshRaw) as RefreshTokenRecord;
    const revokedFlag = await env.OAUTH_KV.get(`oauth_revoked_family:${record.family_id}`);
    if (revokedFlag) {
      await env.OAUTH_KV.delete(refreshKey);
      return jsonResponse({ error: "invalid_grant", error_description: "Refresh token family revoked" }, 400);
    }

    if (record.used) {
      // Refresh token reuse detected -> revoke entire token family.
      await env.OAUTH_KV.put(`oauth_revoked_family:${record.family_id}`, "1", {
        expirationTtl: REFRESH_TOKEN_TTL_SECONDS,
      });
      await env.OAUTH_KV.delete(refreshKey);
      return jsonResponse({ error: "invalid_grant", error_description: "Refresh token reuse detected" }, 400);
    }

    if (record.expires_at <= Date.now() || record.client_id !== clientId) {
      await env.OAUTH_KV.delete(refreshKey);
      return jsonResponse({ error: "invalid_grant", error_description: "Refresh token expired or client mismatch" }, 400);
    }

    // Mark old refresh token used with short TTL to catch replay attacks.
    const usedRecord: RefreshTokenRecord = { ...record, used: true };
    await env.OAUTH_KV.put(refreshKey, JSON.stringify(usedRecord), { expirationTtl: 3600 });

    const tokenPayload = await issueTokenPair(env, {
      clientId,
      scopes: record.scopes,
      sub: record.sub,
      email: record.email,
      familyId: record.family_id,
    });
    return jsonResponse(tokenPayload, 200);
  }

  return jsonResponse(
    { error: "unsupported_grant_type", error_description: "Only authorization_code and refresh_token are supported" },
    400,
  );
}

export async function handleRevoke(request: Request, env: Env): Promise<Response> {
  if (request.method !== "POST") {
    return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "POST" });
  }
  const params = await parseTokenParams(request);
  const token = (params?.get("token") || "").trim();
  if (token) {
    const hash = await sha256Hex(token);
    const ops: Array<Promise<unknown>> = [
      env.OAUTH_KV.delete(`oauth_access:${hash}`),
      env.OAUTH_KV.delete(`oauth_refresh:${hash}`),
    ];
    if (token.startsWith("mcpat_s_")) {
      const signingSecret = await getOAuthSigningSecret(env);
      const verified = signingSecret
        ? await verifyStatelessToken<{ jti?: string } & Record<string, unknown>>(signingSecret, "access", token.slice(8))
        : null;
      if (verified?.jti) {
        ops.push(
          env.OAUTH_KV.put(`oauth_revoked_at:${verified.jti}`, "1", {
            expirationTtl: ACCESS_TOKEN_TTL_SECONDS,
          }),
        );
      }
    }
    await Promise.all(ops);
  }
  return jsonResponse({ ok: true }, 200);
}

export interface AuthenticatedPrincipal {
  scopes: McpScope[];
  sub: string;
  email: string;
  tokenType: "oauth" | "service";
}

export async function authenticateBearerToken(
  request: Request,
  env: Env,
): Promise<AuthenticatedPrincipal | null> {
  const auth = (request.headers.get("authorization") || "").trim();
  const match = /^Bearer\s+(.+)$/i.exec(auth);
  if (!match) return null;
  const token = match[1].trim();
  if (!token) return null;

  if (token.startsWith("mcpat_s_")) {
    const signingSecret = await getOAuthSigningSecret(env);
    const verified = signingSecret
      ? await verifyStatelessToken<AccessTokenRecord & { jti?: string }>(signingSecret, "access", token.slice(8))
      : null;
    if (verified && typeof verified.jti === "string" && verified.jti) {
      const revoked = await env.OAUTH_KV.get(`oauth_revoked_at:${verified.jti}`);
      if (revoked) return null;
      return {
        scopes: expandScopes(verified.scopes),
        sub: verified.sub,
        email: verified.email,
        tokenType: "oauth",
      };
    }
    return null;
  }

  const hash = await sha256Hex(token);

  // 1. OAuth access token (SHA-256 hashed in KV)
  const accessRaw = await env.OAUTH_KV.get(`oauth_access:${hash}`);
  if (accessRaw) {
    const record = JSON.parse(accessRaw) as AccessTokenRecord;
    if (record.expires_at > Date.now()) {
      return {
        scopes: expandScopes(record.scopes),
        sub: record.sub,
        email: record.email,
        tokenType: "oauth",
      };
    }
  }

  // 2. Scoped service/testing token stored SHA-256 hashed in KV
  const svcRaw = await env.OAUTH_KV.get(`svc_token:${hash}`);
  if (svcRaw) {
    const record = JSON.parse(svcRaw) as ServiceTokenRecord;
    if (!record.expires_at || record.expires_at > Date.now()) {
      return {
        scopes: expandScopes(record.scopes),
        sub: record.id,
        email: record.created_by,
        tokenType: "service",
      };
    }
  }

  // 3. Optional static scoped Worker/Secrets Store testing tokens
  const staticChecks: Array<[typeof env.GATEWAY_PRIVATE_TOKEN, McpScope]> = [
    [env.GATEWAY_PRIVATE_TOKEN, "josh-private"],
    [env.GATEWAY_RESEARCH_TOKEN, "research"],
    [env.GATEWAY_OPS_TOKEN, "ops"],
  ];
  for (const [secretRef, scope] of staticChecks) {
    const expected = await resolveSecret(secretRef);
    if (expected && timingSafeEqualStr(token, expected)) {
      return {
        scopes: expandScopes([scope]),
        sub: `static:${scope}`,
        email: (env.OWNER_EMAIL || "owner").trim(),
        tokenType: "service",
      };
    }
  }

  return null;
}
