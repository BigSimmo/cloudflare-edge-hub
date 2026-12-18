import type { Env, IntakeMessage, JobPayload } from "./types";
import { collectHealth, renderHealthHtml } from "./health";
import {
  assertSafePublicUrl,
  jsonResponse,
  parseBoundedJsonObject,
  redactSecrets,
  resolveSecret,
  safeDecodeUriSegment,
  timingSafeEqualStr,
  validateWorkflowPayload,
} from "./security";
import { getHubState } from "./state";
import { observedMonitorStatus } from "./monitorStatus";
import { flushPaperclipInbox, runMonitorCycle } from "./monitor";
import { renderMarkdownText } from "./browser";
import { listBackups } from "./backups";
import { ingestStructuredEmail } from "./email";
import { logWebhookAudit } from "./opsDb";

const CERT_CACHE_TTL_MS = 10 * 60 * 1000;
const CERT_REFRESH_COOLDOWN_MS = 30 * 1000;
const VALID_PRIORITIES = new Set<IntakeMessage["priority"]>(["low", "normal", "high", "critical"]);

interface CachedCertSet {
  certsUrl: string;
  fetchedAt: number;
  expiresAt: number;
  keys: Map<string, CryptoKey>;
}

interface AccessJwk extends JsonWebKey {
  kid?: string;
  alg?: string;
}

interface AccessCertsPayload {
  keys?: AccessJwk[];
  public_cert?: { kid?: string; cert?: string };
}

interface AccessJwtHeader {
  alg?: string;
  kid?: string;
}

interface AccessJwtPayload {
  aud?: string | string[];
  iss?: string;
  exp?: number;
  nbf?: number;
  email?: string;
  sub?: string;
}

export interface DashboardAuthResult {
  ok: true;
  via: "access" | "bearer";
  user: string;
}

let certCache: CachedCertSet | null = null;

function normalizeTeamDomain(rawDomain: string | undefined): string {
  return (rawDomain || "")
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/\/+$/, "");
}

function decodeBase64UrlToBytes(segment: string): Uint8Array {
  if (!segment || !/^[A-Za-z0-9_-]+$/.test(segment)) {
    throw new Error("Invalid base64url segment");
  }
  const padded = segment.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (segment.length % 4)) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function decodeBase64UrlJson<T>(segment: string): T {
  const bytes = decodeBase64UrlToBytes(segment);
  const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes);
  return JSON.parse(text) as T;
}

async function fetchAccessCertKeys(certsUrl: string, forceRefresh = false): Promise<Map<string, CryptoKey>> {
  const now = Date.now();
  if (!forceRefresh && certCache && certCache.certsUrl === certsUrl && certCache.expiresAt > now) {
    return certCache.keys;
  }

  const resp = await fetch(certsUrl, {
    method: "GET",
    headers: { accept: "application/json" },
  });
  if (!resp.ok) {
    await resp.body?.cancel?.().catch(() => {});
    throw new Error(`Failed to fetch Access certs (${resp.status})`);
  }

  const data = (await resp.json()) as AccessCertsPayload;
  const keys = new Map<string, CryptoKey>();
  for (const jwk of data.keys || []) {
    if (!jwk || typeof jwk.kid !== "string" || !jwk.kid) continue;
    if (jwk.kty !== "RSA") continue;
    try {
      const cryptoKey = await crypto.subtle.importKey(
        "jwk",
        jwk,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      );
      keys.set(jwk.kid, cryptoKey);
    } catch {
      // Skip non-RS256 or unsupported JWK entries.
    }
  }

  if (keys.size === 0) {
    throw new Error("No valid RS256 JWKs returned from Access certs endpoint");
  }

  certCache = {
    certsUrl,
    fetchedAt: now,
    expiresAt: now + CERT_CACHE_TTL_MS,
    keys,
  };
  return keys;
}

async function verifyAccessJwt(token: string, env: Env): Promise<DashboardAuthResult | null> {
  const teamDomain = normalizeTeamDomain(env.ACCESS_TEAM_DOMAIN);
  const expectedAud = (env.ACCESS_AUD || "").trim();
  if (!teamDomain || !expectedAud) return null;

  const parts = token.trim().split(".");
  if (parts.length !== 3) return null;

  try {
    const header = decodeBase64UrlJson<AccessJwtHeader>(parts[0]);
    if (header.alg !== "RS256" || typeof header.kid !== "string" || !header.kid.trim()) {
      return null;
    }

    const expectedIss = `https://${teamDomain}`;
    const certsUrl = `${expectedIss}/cdn-cgi/access/certs`;

    let keys = await fetchAccessCertKeys(certsUrl, false);
    let verifyKey = keys.get(header.kid);
    if (!verifyKey && certCache && Date.now() - certCache.fetchedAt > CERT_REFRESH_COOLDOWN_MS) {
      keys = await fetchAccessCertKeys(certsUrl, true);
      verifyKey = keys.get(header.kid);
    }
    if (!verifyKey) return null;

    const signedBytes = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const sigBytes = decodeBase64UrlToBytes(parts[2]);
    const validSig = await crypto.subtle.verify(
      { name: "RSASSA-PKCS1-v1_5" },
      verifyKey,
      sigBytes,
      signedBytes,
    );
    if (!validSig) return null;

    const payload = decodeBase64UrlJson<AccessJwtPayload>(parts[1]);
    const nowSec = Math.floor(Date.now() / 1000);
    if (typeof payload.exp !== "number" || !Number.isFinite(payload.exp) || payload.exp <= nowSec) {
      return null;
    }
    if (typeof payload.nbf === "number" && Number.isFinite(payload.nbf) && payload.nbf > nowSec + 60) {
      return null;
    }
    if (typeof payload.iss !== "string" || !timingSafeEqualStr(payload.iss, expectedIss)) {
      return null;
    }

    const audValues = Array.isArray(payload.aud)
      ? payload.aud.filter((a): a is string => typeof a === "string")
      : typeof payload.aud === "string"
        ? [payload.aud]
        : [];
    const audMatches = audValues.some((aud) => timingSafeEqualStr(aud, expectedAud));
    if (!audMatches) return null;

    const user =
      (typeof payload.email === "string" && payload.email.trim()) ||
      (typeof payload.sub === "string" && payload.sub.trim()) ||
      "access-user";
    return { ok: true, via: "access", user };
  } catch {
    return null;
  }
}

async function verifyBearerFallback(request: Request, env: Env): Promise<DashboardAuthResult | null> {
  const expectedToken = await resolveSecret(env.EDGE_HUB_TOKEN, env.SS_EDGE_HUB_TOKEN);
  if (!expectedToken) return null;
  const authHeader = (request.headers.get("authorization") || "").trim();
  const match = /^Bearer\s+(.+)$/i.exec(authHeader);
  if (!match) return null;
  const supplied = match[1].trim();
  const nextToken = (env.EDGE_HUB_TOKEN_NEXT || "").trim();
  const matchesCurrent = timingSafeEqualStr(supplied, expectedToken);
  const matchesNext = nextToken.length > 0 && timingSafeEqualStr(supplied, nextToken);
  if (!(matchesCurrent || matchesNext)) return null;
  return { ok: true, via: "bearer", user: "bearer-token" };
}

/**
 * Verifies dashboard access via Cloudflare Access JWT (primary) or Bearer EDGE_HUB_TOKEN (fallback).
 */
export async function verifyDashboardAuth(
  request: Request,
  env: Env,
): Promise<DashboardAuthResult | Response> {
  const jwt = (request.headers.get("cf-access-jwt-assertion") || "").trim();
  if (jwt) {
    const accessOk = await verifyAccessJwt(jwt, env);
    if (accessOk) return accessOk;
  }

  const bearerOk = await verifyBearerFallback(request, env);
  if (bearerOk) return bearerOk;

  return jsonResponse(
    { error: "unauthorized", detail: "Valid Cloudflare Access assertion or Bearer token required" },
    401,
    { "www-authenticate": 'Bearer realm="josh-edge-hub"' },
  );
}

function parseJsonObject(request: Request): Promise<Record<string, unknown> | null> {
  return parseBoundedJsonObject(request, 131072);
}

function buildAiGatewayInfo(env: Env) {
  const accountId = (env.CF_ACCOUNT_ID || "").trim() || "unconfigured";
  const gatewayId = (env.AI_GATEWAY_ID || "").trim() || "josh-ai-gateway";
  const baseUrl = `https://gateway.ai.cloudflare.com/v1/${accountId}/${gatewayId}`;
  return {
    accountId,
    gatewayId,
    baseUrl,
    endpoints: {
      compat: `${baseUrl}/compat/chat/completions`,
      openai: `${baseUrl}/openai`,
      anthropic: `${baseUrl}/anthropic`,
      googleAiStudio: `${baseUrl}/google-ai-studio`,
      workersAi: `${baseUrl}/workers-ai`,
    },
  };
}

function validateWorkflowInput(body: Record<string, unknown>): JobPayload {
  return validateWorkflowPayload(body);
}

function renderDashboardHtml(nonce: string, auth: DashboardAuthResult): Response {
  const csp = [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    "connect-src 'self'",
    "img-src 'self' data:",
    "base-uri 'none'",
    "form-action 'self' https://young-star-3948.cloudflareaccess.com",
    "frame-ancestors 'none'",
  ].join("; ");

  const safeAuthLabel = auth.via === "access" ? `Access (${auth.user})` : "Bearer Token";
  const safeAuthJson = JSON.stringify(safeAuthLabel).replace(/</g, "\\u003c").replace(/>/g, "\\u003e");

  const html = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta name="color-scheme" content="light dark">
  <title>Josh Edge Hub</title>
  <style nonce="${nonce}">
    :root {
      --bg: #f4f6f9;
      --surface: #ffffff;
      --surface-2: #f8fafc;
      --text: #0f172a;
      --muted: #475569;
      --border: #dbe3ee;
      --accent: #0f62fe;
      --accent-hover: #0353e9;
      --ok-bg: #dcfce7;
      --ok-fg: #166534;
      --bad-bg: #fee2e2;
      --bad-fg: #991b1b;
      --warn-bg: #fef3c7;
      --warn-fg: #92400e;
      --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      --shadow: 0 1px 3px rgba(15, 23, 42, 0.08), 0 1px 2px rgba(15, 23, 42, 0.04);
    }
    @media (prefers-color-scheme: dark) {
      :root {
        --bg: #0b111b;
        --surface: #111827;
        --surface-2: #172033;
        --text: #e2e8f0;
        --muted: #94a3b8;
        --border: #263248;
        --accent: #3b82f6;
        --accent-hover: #2563eb;
        --ok-bg: #052e16;
        --ok-fg: #86efac;
        --bad-bg: #450a0a;
        --bad-fg: #fca5a5;
        --warn-bg: #451a03;
        --warn-fg: #fcd34d;
        --shadow: 0 2px 6px rgba(0, 0, 0, 0.35);
      }
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: var(--sans);
      background: var(--bg);
      color: var(--text);
      line-height: 1.45;
      padding: env(safe-area-inset-top) env(safe-area-inset-right) calc(24px + env(safe-area-inset-bottom)) env(safe-area-inset-left);
    }
    header {
      position: sticky;
      top: 0;
      z-index: 10;
      background: var(--surface);
      border-bottom: 1px solid var(--border);
      padding: 12px 16px;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
    }
    .brand { display: flex; flex-direction: column; gap: 2px; }
    .brand h1 { margin: 0; font-size: 1.1rem; font-weight: 700; letter-spacing: -0.01em; }
    .brand .sub { font-size: 0.78rem; color: var(--muted); }
    .header-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
    main {
      max-width: 1360px;
      margin: 0 auto;
      padding: 16px;
      display: grid;
      grid-template-columns: repeat(12, minmax(0, 1fr));
      gap: 16px;
    }
    .card {
      grid-column: span 6;
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      box-shadow: var(--shadow);
      display: flex;
      flex-direction: column;
      gap: 12px;
      min-width: 0;
    }
    @media (max-width: 960px) {
      .card { grid-column: span 12; }
    }
    .card-head {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 8px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 10px;
    }
    .card-head h2 { margin: 0; font-size: 0.98rem; font-weight: 700; }
    .row { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
    .stack { display: flex; flex-direction: column; gap: 8px; }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 5px;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.74rem;
      font-weight: 600;
      background: var(--surface-2);
      border: 1px solid var(--border);
      color: var(--muted);
    }
    .pill.ok { background: var(--ok-bg); color: var(--ok-fg); border-color: transparent; }
    .pill.bad { background: var(--bad-bg); color: var(--bad-fg); border-color: transparent; }
    .pill.warn { background: var(--warn-bg); color: var(--warn-fg); border-color: transparent; }
    button {
      appearance: none;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      padding: 8px 12px;
      border-radius: 8px;
      font-size: 0.85rem;
      font-weight: 600;
      cursor: pointer;
      min-height: 36px;
    }
    button.primary {
      background: var(--accent);
      border-color: var(--accent);
      color: #ffffff;
    }
    button.primary:hover { background: var(--accent-hover); }
    button:disabled { opacity: 0.6; cursor: not-allowed; }
    button.sm { padding: 4px 9px; font-size: 0.76rem; min-height: 28px; }
    input, select, textarea {
      width: 100%;
      border: 1px solid var(--border);
      background: var(--surface-2);
      color: var(--text);
      border-radius: 8px;
      padding: 8px 10px;
      font-family: var(--sans);
      font-size: 16px;
    }
    textarea { min-height: 76px; resize: vertical; }
    label.check {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-size: 0.84rem;
      color: var(--muted);
      cursor: pointer;
    }
    label.check input { width: auto; }
    .list { display: flex; flex-direction: column; gap: 8px; max-height: 340px; overflow-y: auto; }
    .item {
      border: 1px solid var(--border);
      background: var(--surface-2);
      border-radius: 8px;
      padding: 10px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .item-top {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 6px;
    }
    .item-title { font-weight: 600; font-size: 0.88rem; word-break: break-word; }
    .meta { font-size: 0.76rem; color: var(--muted); word-break: break-word; }
    pre.output {
      margin: 0;
      padding: 10px;
      border-radius: 8px;
      border: 1px solid var(--border);
      background: var(--surface-2);
      font-family: var(--mono);
      font-size: 0.78rem;
      white-space: pre-wrap;
      word-break: break-word;
      max-height: 260px;
      overflow-y: auto;
    }
    .kv-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(110px, 1fr));
      gap: 8px;
    }
    .stat {
      border: 1px solid var(--border);
      background: var(--surface-2);
      border-radius: 8px;
      padding: 8px 10px;
    }
    .stat .val { font-size: 1.15rem; font-weight: 700; }
    .stat .lbl { font-size: 0.74rem; color: var(--muted); }
    .banner {
      display: none;
      margin: 12px 16px 0;
      padding: 10px 14px;
      border-radius: 8px;
      background: var(--bad-bg);
      color: var(--bad-fg);
      font-size: 0.86rem;
      justify-content: space-between;
      align-items: center;
      gap: 10px;
    }
    .banner.visible { display: flex; flex-wrap: wrap; }
    .tabs { display: flex; flex-wrap: wrap; gap: 6px; }
    .tab.active { background: var(--accent); color: #fff; border-color: var(--accent); }
    .mono { font-family: var(--mono); font-size: 0.76rem; }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <h1>Josh Edge Hub</h1>
      <span class="sub" id="last-updated">Loading overview...</span>
    </div>
    <div class="header-actions">
      <span class="pill" id="auth-pill"></span>
      <button type="button" id="btn-refresh">Refresh All</button>
    </div>
  </header>

  <div class="banner" id="auth-banner">
    <span id="auth-banner-text">Session expired or unauthorized.</span>
    <button type="button" id="btn-reload">Reload Session</button>
  </div>

  <main>
    <section class="card" aria-label="Service Uptime">
      <div class="card-head">
        <h2>1. Service Uptime</h2>
        <button type="button" class="primary sm" id="btn-monitor-check">Run Check</button>
      </div>
      <div class="list" id="monitors-list"></div>
      <div class="meta" id="monitor-status"></div>
    </section>

    <section class="card" aria-label="PC-Asleep Inbox">
      <div class="card-head">
        <h2>2. PC-Asleep Inbox</h2>
        <div class="row">
          <button type="button" class="sm" id="btn-inbox-flush">Flush Paperclip</button>
        </div>
      </div>
      <div class="kv-grid" id="inbox-stats"></div>
      <form class="stack" id="form-enqueue">
        <input id="inq-title" type="text" placeholder="Item title" maxlength="200" required>
        <textarea id="inq-body" placeholder="Task or note body" maxlength="4000" required></textarea>
        <div class="row">
          <select id="inq-priority" aria-label="Priority">
            <option value="normal">Priority: normal</option>
            <option value="high">Priority: high</option>
            <option value="critical">Priority: critical</option>
            <option value="low">Priority: low</option>
          </select>
          <select id="inq-target" aria-label="Target">
            <option value="paperclip">Target: paperclip</option>
            <option value="inbox">Target: inbox</option>
          </select>
        </div>
        <div class="row">
          <label class="check"><input id="inq-async" type="checkbox"> Deliver async via Queue</label>
          <button type="submit" class="primary sm">Enqueue Item</button>
        </div>
      </form>
      <div class="tabs" id="inbox-tabs">
        <button type="button" class="sm tab active" data-status="all">All</button>
        <button type="button" class="sm tab" data-status="queued">Queued</button>
        <button type="button" class="sm tab" data-status="delivered">Delivered</button>
        <button type="button" class="sm tab" data-status="acked">Acked</button>
      </div>
      <div class="list" id="inbox-list"></div>
      <div class="meta" id="inbox-status"></div>
    </section>

    <section class="card" aria-label="Cloud Browser Markdown">
      <div class="card-head">
        <h2>3. Cloud Browser Markdown</h2>
      </div>
      <form class="stack" id="form-browser">
        <input id="browser-url" type="url" placeholder="https://example.com" required>
        <div class="row">
          <button type="submit" class="primary sm" id="btn-browser-run">Render Markdown</button>
          <span class="meta" id="browser-status"></span>
        </div>
      </form>
      <pre class="output" id="browser-output">Submit a public http/https URL to render Markdown via Cloudflare Browser Rendering.</pre>
    </section>

    <section class="card" aria-label="Durable Workflows">
      <div class="card-head">
        <h2>4. Durable Workflows</h2>
        <div class="row">
          <button type="button" class="primary sm" id="btn-wf-health">Run Health Audit</button>
        </div>
      </div>
      <form class="stack" id="form-wf-research">
        <input id="wf-title" type="text" placeholder="Research digest title (optional)" maxlength="160">
        <textarea id="wf-urls" placeholder="1-5 public URLs (one per line or comma-separated)"></textarea>
        <div class="row">
          <label class="check"><input id="wf-notify" type="checkbox"> Telegram notify</label>
          <button type="submit" class="sm">Start URL Research</button>
          <button type="button" class="sm" id="btn-wf-deliver">Run Inbox Deliver</button>
        </div>
      </form>
      <div class="row">
        <input id="wf-id-input" type="text" placeholder="Workflow instance ID">
        <button type="button" class="sm" id="btn-wf-poll">Check Status</button>
      </div>
      <div class="row">
        <button type="button" class="primary sm" id="btn-wf-approve">Approve Workflow</button>
        <button type="button" class="sm" id="btn-wf-reject">Reject Workflow</button>
        <span class="meta" id="wf-decision-status"></span>
      </div>
      <pre class="output" id="wf-output">No workflow selected yet.</pre>
    </section>

    <section class="card" aria-label="Webhooks and Email Intake">
      <div class="card-head">
        <h2>5. Webhooks &amp; Email Intake</h2>
        <div class="row">
          <button type="button" class="sm" id="btn-fill-alert">Fill Alert Sample</button>
          <button type="button" class="sm" id="btn-fill-clinical">Fill Policy Block Test</button>
        </div>
      </div>
      <form class="stack" id="form-email-test">
        <div class="row">
          <input id="em-from" type="text" placeholder="From address" value="alerts@github.com" required>
          <input id="em-subject" type="text" placeholder="Email subject" value="Build failed on main" required>
        </div>
        <textarea id="em-text" placeholder="Email body text">CI workflow error on deploy step (HTTP 502).</textarea>
        <div class="row">
          <label class="check"><input id="em-dryrun" type="checkbox" checked> Dry-run only (do not queue)</label>
          <button type="submit" class="primary sm">Run Email Intake Test</button>
        </div>
      </form>
      <pre class="output" id="email-test-output">Run a dry-run test to verify clinical policy blocking and alert routing.</pre>
      <div class="meta">Recent Emails</div>
      <div class="list" id="emails-list"></div>
      <div class="meta">Recent Webhooks</div>
      <div class="list" id="webhooks-list"></div>
    </section>

    <section class="card" aria-label="AI Gateway and Encrypted Backups">
      <div class="card-head">
        <h2>6. AI Gateway &amp; Encrypted Backups</h2>
        <button type="button" class="sm" id="btn-backups-refresh">Refresh Backups</button>
      </div>
      <div class="list" id="aigw-list"></div>
      <div class="meta">Encrypted Backup Snapshots (AES-256-GCM ciphertext only)</div>
      <div class="list" id="backups-list"></div>
    </section>
  </main>

  <script nonce="${nonce}">
    (function () {
      const state = {
        overview: null,
        inboxFilter: "all",
        workflowTimer: null
      };

      const el = (id) => document.getElementById(id);
      const authPill = el("auth-pill");
      authPill.textContent = ${safeAuthJson};

      function clearNode(node) {
        while (node.firstChild) node.removeChild(node.firstChild);
      }

      function makeEl(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
      }

      function showBanner(msg) {
        el("auth-banner-text").textContent = msg;
        el("auth-banner").classList.add("visible");
      }

      function hideBanner() {
        el("auth-banner").classList.remove("visible");
      }

      async function apiFetch(path, options) {
        const opts = Object.assign({ credentials: "same-origin" }, options || {});
        opts.headers = Object.assign({ "accept": "application/json" }, opts.headers || {});
        const resp = await fetch(path, opts);
        if (resp.status === 401) {
          showBanner("Authentication required (401). Reload to refresh Cloudflare Access session.");
        } else {
          hideBanner();
        }
        const text = await resp.text();
        let data = null;
        try {
          data = JSON.parse(text);
        } catch {
          data = { raw: text };
        }
        if (!resp.ok) {
          const detail = (data && (data.detail || data.error)) || ("HTTP " + resp.status);
          throw new Error(detail);
        }
        return data;
      }

      function renderMonitors(monitors) {
        const root = el("monitors-list");
        clearNode(root);
        if (!monitors || monitors.length === 0) {
          root.appendChild(makeEl("div", "meta", "No monitor checks recorded yet."));
          return;
        }
        for (const m of monitors) {
          const card = makeEl("div", "item");
          const top = makeEl("div", "item-top");
          top.appendChild(makeEl("span", "item-title", m.target));
          const status = m.observedStatus || "unknown";
          const colour = status === "up" ? "ok" : status === "down" ? "bad" : "warn";
          const label = status === "up" ? "OK" : status.toUpperCase();
          const showCode = status === "up" || status === "degraded" || status === "down";
          top.appendChild(makeEl("span", "pill " + colour, showCode ? label + " " + m.last_code : label));
          card.appendChild(top);
          card.appendChild(makeEl("div", "meta mono", m.url));
          card.appendChild(makeEl("div", "meta", "Latency: " + m.last_latency_ms + " ms | Failures: " + m.consecutive_failures + " | Checked: " + m.last_checked_at));
          if (m.last_error) {
            card.appendChild(makeEl("div", "meta", "Error: " + m.last_error));
          }
          root.appendChild(card);
        }
      }

      function renderInbox(summary, items) {
        const stats = el("inbox-stats");
        clearNode(stats);
        const counters = [
          ["Queued", summary ? summary.inboxQueued : 0],
          ["Delivered", summary ? summary.inboxDelivered : 0],
          ["Acked", summary ? summary.inboxAcked : 0]
        ];
        for (const [label, val] of counters) {
          const box = makeEl("div", "stat");
          box.appendChild(makeEl("div", "val", val));
          box.appendChild(makeEl("div", "lbl", label));
          stats.appendChild(box);
        }

        const root = el("inbox-list");
        clearNode(root);
        const filtered = (items || []).filter((item) => state.inboxFilter === "all" || item.status === state.inboxFilter);
        if (filtered.length === 0) {
          root.appendChild(makeEl("div", "meta", "No items in this view."));
          return;
        }
        for (const item of filtered) {
          const box = makeEl("div", "item");
          const top = makeEl("div", "item-top");
          top.appendChild(makeEl("span", "item-title", item.title));
          const row = makeEl("div", "row");
          const pillCls = item.status === "delivered" || item.status === "acked" ? "ok" : "warn";
          row.appendChild(makeEl("span", "pill " + pillCls, item.status));
          row.appendChild(makeEl("span", "pill", item.priority));
          if (item.status !== "acked") {
            const ackBtn = makeEl("button", "sm", "Ack");
            ackBtn.type = "button";
            ackBtn.addEventListener("click", async () => {
              ackBtn.disabled = true;
              try {
                await apiFetch("/dashboard-api/inbox/" + encodeURIComponent(item.id) + "/ack", { method: "POST" });
                el("inbox-status").textContent = "Acknowledged " + item.id;
                await loadOverview();
              } catch (err) {
                el("inbox-status").textContent = "Ack failed: " + err.message;
                ackBtn.disabled = false;
              }
            });
            row.appendChild(ackBtn);
          }
          top.appendChild(row);
          box.appendChild(top);
          box.appendChild(makeEl("div", "meta", "Source: " + item.source + " -> " + item.target + " | Attempts: " + item.attempts + (item.remote_id ? " | Remote: " + item.remote_id : "")));
          box.appendChild(makeEl("div", "meta", item.body));
          if (item.last_error) {
            box.appendChild(makeEl("div", "meta", "Last error: " + item.last_error));
          }
          root.appendChild(box);
        }
      }

      function renderEmails(emails) {
        const root = el("emails-list");
        clearNode(root);
        if (!emails || emails.length === 0) {
          root.appendChild(makeEl("div", "meta", "No email intake events yet."));
          return;
        }
        for (const ev of emails) {
          const box = makeEl("div", "item");
          const top = makeEl("div", "item-top");
          top.appendChild(makeEl("span", "item-title", ev.subject));
          const accepted = Number(ev.accepted) === 1;
          const cls = accepted ? "ok" : (ev.reason === "blocked_clinical_policy" ? "bad" : "warn");
          top.appendChild(makeEl("span", "pill " + cls, ev.reason));
          box.appendChild(top);
          box.appendChild(makeEl("div", "meta", ev.from_addr + " -> " + ev.to_addr + " | " + ev.received_at));
          box.appendChild(makeEl("div", "meta", ev.summary));
          root.appendChild(box);
        }
      }

      function renderWebhooks(webhooks) {
        const root = el("webhooks-list");
        clearNode(root);
        if (!webhooks || webhooks.length === 0) {
          root.appendChild(makeEl("div", "meta", "No webhook events yet."));
          return;
        }
        for (const wh of webhooks) {
          const box = makeEl("div", "item");
          const top = makeEl("div", "item-top");
          top.appendChild(makeEl("span", "item-title", wh.source + " / " + wh.event_type));
          top.appendChild(makeEl("span", "pill " + (Number(wh.accepted) === 1 ? "ok" : "warn"), wh.reason));
          box.appendChild(top);
          box.appendChild(makeEl("div", "meta", wh.received_at));
          box.appendChild(makeEl("div", "meta", wh.summary));
          root.appendChild(box);
        }
      }

      function renderAiGatewayAndBackups(aiGateway, backups) {
        const gwRoot = el("aigw-list");
        clearNode(gwRoot);
        if (aiGateway) {
          const headerItem = makeEl("div", "item");
          headerItem.appendChild(makeEl("div", "item-title", "Gateway: " + aiGateway.gatewayId));
          headerItem.appendChild(makeEl("div", "meta mono", aiGateway.baseUrl));
          for (const [name, url] of Object.entries(aiGateway.endpoints || {})) {
            headerItem.appendChild(makeEl("div", "meta mono", name + ": " + url));
          }
          gwRoot.appendChild(headerItem);
        }

        const bRoot = el("backups-list");
        clearNode(bRoot);
        if (!backups || backups.length === 0) {
          bRoot.appendChild(makeEl("div", "meta", "No encrypted backup snapshots uploaded yet."));
          return;
        }
        for (const b of backups) {
          const box = makeEl("div", "item");
          const top = makeEl("div", "item-top");
          top.appendChild(makeEl("span", "item-title", b.label));
          top.appendChild(makeEl("span", "pill ok", b.storage_backend + " / " + b.key_version));
          box.appendChild(top);
          box.appendChild(makeEl("div", "meta mono", "id=" + b.id + " | bytes=" + b.size_bytes + " | sha256=" + String(b.sha256 || "").slice(0, 16) + "..."));
          box.appendChild(makeEl("div", "meta", "Created: " + b.created_at));
          bRoot.appendChild(box);
        }
      }

      async function loadOverview() {
        try {
          const data = await apiFetch("/dashboard-api/overview");
          state.overview = data;
          el("last-updated").textContent = "Updated " + data.generatedAt;
          renderMonitors(data.summary ? data.summary.monitors : []);
          renderInbox(data.summary, data.inboxItems || []);
          renderEmails(data.emails || (data.summary ? data.summary.recentEmails : []));
          renderWebhooks(data.summary ? data.summary.recentWebhooks : []);
          renderAiGatewayAndBackups(data.aiGateway, data.backups || []);
        } catch (err) {
          el("last-updated").textContent = "Overview error: " + err.message;
        }
      }

      async function pollWorkflow(id) {
        if (!id) return;
        try {
          const data = await apiFetch("/dashboard-api/workflow/" + encodeURIComponent(id));
          el("wf-output").textContent = JSON.stringify(data, null, 2);
          const status = String(data.status || "").toLowerCase();
          if (status === "complete" || status === "errored" || status === "terminated") {
            if (state.workflowTimer) {
              clearInterval(state.workflowTimer);
              state.workflowTimer = null;
            }
          }
        } catch (err) {
          el("wf-output").textContent = "Workflow status error: " + err.message;
          if (state.workflowTimer) {
            clearInterval(state.workflowTimer);
            state.workflowTimer = null;
          }
        }
      }

      function startWorkflowPolling(id) {
        el("wf-id-input").value = id;
        if (state.workflowTimer) clearInterval(state.workflowTimer);
        pollWorkflow(id);
        state.workflowTimer = setInterval(() => pollWorkflow(id), 2500);
      }

      el("btn-reload").addEventListener("click", () => location.reload());
      el("btn-refresh").addEventListener("click", loadOverview);

      el("btn-monitor-check").addEventListener("click", async () => {
        const btn = el("btn-monitor-check");
        btn.disabled = true;
        el("monitor-status").textContent = "Running probe cycle...";
        try {
          const res = await apiFetch("/dashboard-api/monitor/check", { method: "POST" });
          el("monitor-status").textContent = "Checked " + (res.results ? res.results.length : 0) + " targets.";
          await loadOverview();
        } catch (err) {
          el("monitor-status").textContent = "Check failed: " + err.message;
        } finally {
          btn.disabled = false;
        }
      });

      el("btn-inbox-flush").addEventListener("click", async () => {
        const btn = el("btn-inbox-flush");
        btn.disabled = true;
        el("inbox-status").textContent = "Flushing queued Paperclip items...";
        try {
          const res = await apiFetch("/dashboard-api/inbox/flush", { method: "POST" });
          el("inbox-status").textContent = "Checked=" + res.checked + ", delivered=" + res.delivered + ", failed=" + res.failed;
          await loadOverview();
        } catch (err) {
          el("inbox-status").textContent = "Flush failed: " + err.message;
        } finally {
          btn.disabled = false;
        }
      });

      el("inbox-tabs").addEventListener("click", (ev) => {
        const target = ev.target;
        if (!(target instanceof HTMLButtonElement) || !target.dataset.status) return;
        state.inboxFilter = target.dataset.status;
        for (const btn of el("inbox-tabs").querySelectorAll(".tab")) {
          btn.classList.toggle("active", btn === target);
        }
        if (state.overview) {
          renderInbox(state.overview.summary, state.overview.inboxItems || []);
        }
      });

      el("form-enqueue").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        el("inbox-status").textContent = "Queueing item...";
        try {
          const payload = {
            title: el("inq-title").value.trim(),
            body: el("inq-body").value.trim(),
            priority: el("inq-priority").value,
            target: el("inq-target").value,
            deliverAsync: el("inq-async").checked,
            source: "dashboard"
          };
          const res = await apiFetch("/dashboard-api/inbox/enqueue", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(payload)
          });
          el("inq-title").value = "";
          el("inq-body").value = "";
          el("inbox-status").textContent = "Enqueued item " + (res.item ? res.item.id : "");
          await loadOverview();
        } catch (err) {
          el("inbox-status").textContent = "Enqueue failed: " + err.message;
        }
      });

      el("form-browser").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        const btn = el("btn-browser-run");
        btn.disabled = true;
        el("browser-status").textContent = "Rendering via Cloudflare Browser...";
        try {
          const url = el("browser-url").value.trim();
          const res = await apiFetch("/dashboard-api/browser/markdown", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ url })
          });
          el("browser-output").textContent = res.markdown || "";
          el("browser-status").textContent = "Rendered " + res.url;
        } catch (err) {
          el("browser-output").textContent = "Error: " + err.message;
          el("browser-status").textContent = "Failed";
        } finally {
          btn.disabled = false;
        }
      });

      async function startWorkflow(payload) {
        el("wf-output").textContent = "Starting workflow...";
        try {
          const res = await apiFetch("/dashboard-api/workflow/run", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify(payload)
          });
          startWorkflowPolling(res.id);
        } catch (err) {
          el("wf-output").textContent = "Workflow start error: " + err.message;
        }
      }

      el("btn-wf-health").addEventListener("click", () => {
        startWorkflow({ kind: "health-audit", notify: el("wf-notify").checked });
      });

      el("btn-wf-deliver").addEventListener("click", () => {
        startWorkflow({ kind: "inbox-deliver", maxAttempts: 3 });
      });

      el("form-wf-research").addEventListener("submit", (ev) => {
        ev.preventDefault();
        const raw = el("wf-urls").value;
        const urls = raw.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
        if (urls.length === 0) {
          el("wf-output").textContent = "Enter 1-5 public http/https URLs first.";
          return;
        }
        const title = el("wf-title").value.trim();
        const payload = { kind: "url-research", urls, notify: el("wf-notify").checked };
        if (title) payload.title = title;
        startWorkflow(payload);
      });

      el("btn-wf-poll").addEventListener("click", () => {
        const id = el("wf-id-input").value.trim();
        if (id) startWorkflowPolling(id);
      });

      async function submitWorkflowDecision(decision) {
        const id = el("wf-id-input").value.trim();
        if (!id || !/^[A-Za-z0-9_-]{4,100}$/.test(id)) {
          el("wf-decision-status").textContent = "Enter a valid workflow instance ID first.";
          return;
        }
        const approveBtn = el("btn-wf-approve");
        const rejectBtn = el("btn-wf-reject");
        approveBtn.disabled = true;
        rejectBtn.disabled = true;
        el("wf-decision-status").textContent = "Submitting " + decision + "...";
        try {
          const res = await apiFetch("/dashboard-api/workflow/" + encodeURIComponent(id) + "/decision", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ decision })
          });
          el("wf-decision-status").textContent = "Submitted: " + res.decision;
          el("wf-output").textContent = JSON.stringify(res, null, 2);
          startWorkflowPolling(id);
          await loadOverview();
        } catch (err) {
          el("wf-decision-status").textContent = "Decision failed: " + err.message;
        } finally {
          approveBtn.disabled = false;
          rejectBtn.disabled = false;
        }
      }

      el("btn-wf-approve").addEventListener("click", () => submitWorkflowDecision("approve"));
      el("btn-wf-reject").addEventListener("click", () => submitWorkflowDecision("reject"));

      el("btn-fill-alert").addEventListener("click", () => {
        el("em-from").value = "alerts@github.com";
        el("em-subject").value = "Build failed on main";
        el("em-text").value = "CI workflow error on deploy step (HTTP 502).";
        el("em-dryrun").checked = true;
      });

      el("btn-fill-clinical").addEventListener("click", () => {
        el("em-from").value = "sender@health.wa.gov.au";
        el("em-subject").value = "Clinical policy boundary test";
        el("em-text").value = "Synthetic test mentioning health.wa.gov.au marker.";
        el("em-dryrun").checked = true;
      });

      el("form-email-test").addEventListener("submit", async (ev) => {
        ev.preventDefault();
        el("email-test-output").textContent = "Running email intake check...";
        try {
          const res = await apiFetch("/dashboard-api/email/test", {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({
              from: el("em-from").value.trim(),
              subject: el("em-subject").value.trim(),
              text: el("em-text").value.trim(),
              dryRun: el("em-dryrun").checked
            })
          });
          el("email-test-output").textContent = JSON.stringify(res, null, 2);
          await loadOverview();
        } catch (err) {
          el("email-test-output").textContent = "Email test error: " + err.message;
        }
      });

      el("btn-backups-refresh").addEventListener("click", async () => {
        try {
          const data = await apiFetch("/dashboard-api/backups");
          renderAiGatewayAndBackups(data.aiGateway, data.backups || []);
        } catch (err) {
          el("last-updated").textContent = "Backups refresh failed: " + err.message;
        }
      });

      loadOverview();

      const wfParam = new URLSearchParams(location.search).get("wf");
      if (wfParam && /^[A-Za-z0-9_-]{4,100}$/.test(wfParam.trim())) {
        const cleanWfId = wfParam.trim();
        startWorkflowPolling(cleanWfId);
        el("btn-wf-approve").scrollIntoView({ behavior: "smooth", block: "center" });
      }
    })();
  </script>
</body>
</html>`;

  return new Response(html, {
    status: 200,
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": csp,
      "x-content-type-options": "nosniff",
      "x-frame-options": "DENY",
      "referrer-policy": "no-referrer",
    },
  });
}

/**
 * Handles /dashboard and /dashboard-api/* routes behind Access JWT / Bearer auth.
 */
export async function handleDashboardRoute(request: Request, env: Env, url: URL): Promise<Response> {
  const auth = await verifyDashboardAuth(request, env);
  if (auth instanceof Response) return auth;

  const path = url.pathname;
  const method = request.method;

  if (path === "/dashboard" || path === "/dashboard/") {
    if (method !== "GET" && method !== "HEAD") {
      return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "GET, HEAD" });
    }
    const nonce = crypto.randomUUID().replace(/-/g, "");
    const resp = renderDashboardHtml(nonce, auth);
    return method === "HEAD" ? new Response(null, { status: resp.status, headers: resp.headers }) : resp;
  }

  if (method === "GET" && (path === "/dashboard/health" || path === "/dashboard-api/health")) {
    const report = await collectHealth(env);
    return path === "/dashboard/health" ? renderHealthHtml(report) : jsonResponse(report);
  }

  if (method === "GET" && path === "/dashboard-api/overview") {
    const state = getHubState(env);
    const [summary, inboxItems, backups, emails] = await Promise.all([
      state.getSummary(),
      state.listItems("all", 30),
      listBackups(env, 20),
      state.listEmailEvents(20),
    ]);
    const nowMs = Date.now();
    return jsonResponse({
      ok: true,
      auth: { via: auth.via, user: auth.user },
      summary: {
        ...summary,
        monitors: summary.monitors.map((row) => ({ ...row, observedStatus: observedMonitorStatus(row, nowMs) })),
      },
      inboxItems,
      backups,
      emails,
      aiGateway: buildAiGatewayInfo(env),
      generatedAt: new Date(nowMs).toISOString(),
    });
  }

  if (method === "POST" && path === "/dashboard-api/monitor/check") {
    const result = await runMonitorCycle(env, { flushInboxIfHealthy: false, notifyOnTransition: false });
    return jsonResponse({ ok: true, ...result });
  }

  if (method === "POST" && path === "/dashboard-api/inbox/enqueue") {
    const body = await parseJsonObject(request);
    if (!body) {
      return jsonResponse({ error: "invalid_request", detail: "Valid JSON object required" }, 400);
    }
    const title = typeof body.title === "string" ? body.title.trim() : "";
    const itemBody = typeof body.body === "string" ? body.body.trim() : "";
    if (!title || !itemBody) {
      return jsonResponse({ error: "invalid_request", detail: "title and body are required" }, 400);
    }
    if (body.target !== undefined && body.target !== null && body.target !== "inbox" && body.target !== "paperclip") {
      return jsonResponse({ error: "invalid_request", detail: "target must be 'inbox' or 'paperclip'" }, 400);
    }
    if (
      body.priority !== undefined &&
      body.priority !== null &&
      (typeof body.priority !== "string" || !VALID_PRIORITIES.has(body.priority as IntakeMessage["priority"]))
    ) {
      return jsonResponse(
        { error: "invalid_request", detail: "priority must be low, normal, high, or critical" },
        400,
      );
    }

    const id = typeof body.id === "string" && body.id.trim() ? body.id.trim().slice(0, 80) : crypto.randomUUID();
    const source = typeof body.source === "string" && body.source.trim() ? body.source.trim().slice(0, 64) : "dashboard";
    const priority = typeof body.priority === "string" ? (body.priority as IntakeMessage["priority"]) : "normal";
    const target: IntakeMessage["target"] = body.target === "paperclip" ? "paperclip" : "inbox";

    const item = await getHubState(env).enqueueItem({
      id,
      source,
      title,
      body: itemBody,
      priority,
      target,
    });

    if (body.deliverAsync === true) {
      await env.INTAKE_QUEUE.send({
        id: item.id,
        source: item.source,
        title: item.title,
        body: item.body,
        priority,
        target,
      });
    }

    return jsonResponse({ ok: true, queued: true, item }, 202);
  }

  if (method === "POST" && path === "/dashboard-api/inbox/flush") {
    const result = await flushPaperclipInbox(env);
    return jsonResponse({ ok: true, ...result });
  }

  const ackMatch = /^\/dashboard-api\/inbox\/([^/]+)\/ack$/.exec(path);
  if (ackMatch && method === "POST") {
    const id = safeDecodeUriSegment(ackMatch[1]);
    if (!id) return jsonResponse({ error: "invalid_id" }, 400);
    const ok = await getHubState(env).ackItem(id);
    return jsonResponse({ ok, id }, ok ? 200 : 404);
  }

  if (method === "POST" && path === "/dashboard-api/browser/markdown") {
    const body = await parseJsonObject(request);
    if (!body || typeof body.url !== "string" || !body.url.trim()) {
      return jsonResponse({ error: "invalid_request", detail: "JSON body with non-empty url is required" }, 400);
    }
    let safeUrl: string;
    try {
      safeUrl = assertSafePublicUrl(body.url).toString();
    } catch (err) {
      return jsonResponse(
        { error: "invalid_url", detail: err instanceof Error ? err.message : "Invalid URL" },
        400,
      );
    }
    try {
      const markdown = await renderMarkdownText(env, safeUrl);
      return jsonResponse({ ok: true, url: safeUrl, markdown });
    } catch (err) {
      const detail = redactSecrets(err instanceof Error ? err.message : String(err)).slice(0, 300);
      return jsonResponse({ error: "browser_render_failed", detail }, 502);
    }
  }

  if (method === "POST" && path === "/dashboard-api/workflow/run") {
    const body = await parseJsonObject(request);
    if (!body) {
      return jsonResponse({ error: "invalid_request", detail: "Valid JSON object required" }, 400);
    }
    let payload: JobPayload;
    try {
      payload = validateWorkflowInput(body);
    } catch (err) {
      return jsonResponse(
        { error: "invalid_workflow_payload", detail: err instanceof Error ? err.message : "Invalid payload" },
        400,
      );
    }
    const inst = await env.EDGE_WORKFLOW.create({ id: crypto.randomUUID(), params: payload });
    return jsonResponse({ ok: true, id: inst.id, status: await inst.status() }, 202);
  }

  const wfMatch = /^\/dashboard-api\/workflow\/([^/]+)$/.exec(path);
  if (wfMatch && method === "GET") {
    const id = safeDecodeUriSegment(wfMatch[1]);
    if (!id) return jsonResponse({ error: "invalid_id" }, 400);
    try {
      const inst = await env.EDGE_WORKFLOW.get(id);
      return jsonResponse({ ok: true, id, ...(await inst.status()) });
    } catch (err) {
      const detail = redactSecrets(err instanceof Error ? err.message : String(err)).slice(0, 240);
      return jsonResponse({ error: "workflow_not_found", id, detail }, 404);
    }
  }

  const wfDecisionMatch = /^\/dashboard-api\/workflow\/([^/]+)\/decision$/.exec(path);
  if (wfDecisionMatch && method === "POST") {
    const id = safeDecodeUriSegment(wfDecisionMatch[1]);
    if (!id || !/^[A-Za-z0-9_-]{4,100}$/.test(id)) {
      return jsonResponse({ error: "invalid_id", detail: "Invalid workflow instance ID" }, 400);
    }
    const body = await parseJsonObject(request);
    const decision = typeof body?.decision === "string" ? body.decision.trim().toLowerCase() : "";
    if (decision !== "approve" && decision !== "reject") {
      return jsonResponse(
        { error: "invalid_decision", detail: "decision must be 'approve' or 'reject'" },
        400,
      );
    }
    const receivedAt = new Date().toISOString();
    const by = auth.user || "dashboard";
    let statusObj: unknown;
    try {
      const inst = await env.EDGE_WORKFLOW.get(id);
      await inst.sendEvent({
        type: "telegram-approval",
        payload: {
          decision,
          by,
          receivedAt,
        },
      });
      statusObj = await inst.status();
    } catch (err) {
      const detail = redactSecrets(err instanceof Error ? err.message : String(err)).slice(0, 240);
      return jsonResponse({ error: "workflow_not_found", id, detail }, 404);
    }
    const eventId = `dash_wf_${crypto.randomUUID()}`;
    await getHubState(env).recordWebhook({
      id: eventId,
      received_at: receivedAt,
      source: "dashboard",
      event_type: `workflow.${decision}`,
      accepted: 1,
      reason: "workflow_event_sent",
      summary: `instance=${id} decision=${decision} by=${by}`.slice(0, 300),
    });
    await logWebhookAudit(env, {
      id: eventId,
      received_at: receivedAt,
      source: "dashboard",
      event_type: `workflow.${decision}`,
      accepted: 1,
      reason: "workflow_event_sent",
      triage_urgency: "normal",
      triage_summary: `Cloud dashboard workflow ${decision} (${id})`.slice(0, 200),
    });
    return jsonResponse({ ok: true, id, decision, eventSent: true, by, status: statusObj });
  }

  if (method === "POST" && path === "/dashboard-api/email/test") {
    const body = await parseJsonObject(request);
    if (!body) {
      return jsonResponse({ error: "invalid_request", detail: "Valid JSON object required" }, 400);
    }
    const from = typeof body.from === "string" ? body.from.trim() : "";
    const subject = typeof body.subject === "string" ? body.subject.trim() : "";
    const text = typeof body.text === "string" ? body.text.trim() : "";
    const html = typeof body.html === "string" ? body.html.trim() : "";
    if (!from || (!subject && !text && !html)) {
      return jsonResponse(
        { error: "invalid_request", detail: "from and subject/text are required" },
        400,
      );
    }
    const dryRun = body.dryRun === undefined ? true : Boolean(body.dryRun);
    const headers: Record<string, string> = {};
    if (body.headers && typeof body.headers === "object" && !Array.isArray(body.headers)) {
      for (const [k, v] of Object.entries(body.headers)) {
        if (typeof v === "string") headers[k] = v;
      }
    }
    const result = await ingestStructuredEmail(env, {
      from,
      to: typeof body.to === "string" ? body.to : undefined,
      subject,
      text: text || undefined,
      html: html || undefined,
      headers,
      dryRun,
      target: body.target === "inbox" ? "inbox" : "paperclip",
    });
    return jsonResponse(result, result.queued ? 202 : 200);
  }

  if (method === "GET" && path === "/dashboard-api/backups") {
    const limitRaw = url.searchParams.get("limit");
    const parsedLimit = limitRaw ? Number(limitRaw) : 20;
    const limit = Number.isFinite(parsedLimit) ? Math.max(1, Math.min(100, Math.floor(parsedLimit))) : 20;
    const backups = await listBackups(env, limit);
    return jsonResponse({ ok: true, backups, aiGateway: buildAiGatewayInfo(env) });
  }

  return jsonResponse({ error: "not_found" }, 404);
}
