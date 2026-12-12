export interface SecretsStoreLike {
  get(): Promise<string>;
}

export interface Env {
  THROTTLE_KV: KVNamespace;
  TELEGRAM_BOT_TOKEN?: string;
  TELEGRAM_BOT_TOKEN_STORE?: SecretsStoreLike;
  TELEGRAM_CHAT_ID: string;
  THROTTLE_WINDOW_SECONDS?: string;
}

const DEFAULT_THROTTLE_SECONDS = 900;
const INTERNAL_INGEST_HOST = "tail-monitor.internal";
const INTERNAL_SOURCE_HEADER = "x-tail-monitor-source";

const SECRET_PATTERNS: Array<[RegExp, string]> = [
  [/\b\d{8,12}:[A-Za-z0-9_-]{30,}\b/g, "[TG_BOT_TOKEN_REDACTED]"],
  [/pcp_[A-Za-z0-9_-]{10,}/g, "pcp_[REDACTED]"],
  [/sk-(?:proj-|live-|test-|ant-[a-z0-9-]+)?[A-Za-z0-9_-]{16,}/gi, "sk-[REDACTED]"],
  [/gh[pousr]_[A-Za-z0-9]{20,}/g, "gh_[REDACTED]"],
  [/github_pat_[A-Za-z0-9_]{20,}/g, "github_pat_[REDACTED]"],
  [/AIza[0-9A-Za-z_-]{30,}/g, "AIza[REDACTED]"],
  [/xox[baprs]-[A-Za-z0-9-]{16,}/gi, "xox-[REDACTED]"],
  [/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, "[JWT_REDACTED]"],
  [/(\bBearer\s+)[A-Za-z0-9._~+/-]{12,}=*/gi, "$1[REDACTED]"],
  [/(\bBasic\s+)[A-Za-z0-9+/=]{8,}/gi, "$1[REDACTED]"],
  [/([?&](?:api_?key|token|secret|password|passwd|auth|sig|signature|key)=)[^&\s]+/gi, "$1[REDACTED]"],
  [/((?:CF[-_]Access[-_]Client[-_]Secret|cf-aig-authorization|authorization|x-api-key)\s*[:=]\s*)[^\s,;]+/gi, "$1[REDACTED]"],
];

// Isolate-local burst cache so duplicate errors inside one batch or warm isolate
// never emit repeat alerts even before KV eventual consistency settles.
const localThrottleUntil = new Map<string, number>();

export function redactSecrets(input: string): string {
  let out = input || "";
  for (const [pattern, replacement] of SECRET_PATTERNS) {
    out = out.replace(pattern, replacement);
  }
  return out;
}

function sanitizeUrlPath(rawUrl: string | undefined): string {
  if (!rawUrl) return "";
  const trimmed = rawUrl.trim();
  if (trimmed.startsWith("/")) {
    return redactSecrets(trimmed.split("?")[0] || "/").slice(0, 160);
  }
  try {
    const parsed = new URL(trimmed);
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return redactSecrets(trimmed.split("?")[0] || "").slice(0, 160);
  }
}

function isFetchEvent(event: TraceItem["event"]): event is TraceItemFetchEventInfo {
  return Boolean(event && typeof event === "object" && "request" in event);
}

function isScheduledEvent(event: TraceItem["event"]): event is TraceItemScheduledEventInfo {
  return Boolean(event && typeof event === "object" && "cron" in event);
}

function isQueueEvent(event: TraceItem["event"]): event is TraceItemQueueEventInfo {
  return Boolean(event && typeof event === "object" && "queue" in event);
}

function describeTrigger(event: TraceItem["event"]): string {
  if (isFetchEvent(event)) {
    const method = (event.request?.method || "FETCH").toUpperCase();
    const safeUrl = sanitizeUrlPath(event.request?.url);
    const status = event.response?.status;
    return `${method} ${safeUrl}${typeof status === "number" ? ` -> ${status}` : ""}`;
  }
  if (isScheduledEvent(event)) {
    return `cron(${event.cron})`;
  }
  if (isQueueEvent(event)) {
    return `queue(${event.queue}, batch=${event.batchSize})`;
  }
  return "worker-event";
}

export interface DetectedFailure {
  scriptName: string;
  kind: string;
  signature: string;
  summary: string;
  trigger: string;
  cpuMs: number;
  wallMs: number;
}

function firstLine(text: string | undefined, maxLen = 200): string {
  if (!text) return "";
  const line = text.replace(/\r?\n[\s\S]*/m, "").trim();
  return redactSecrets(line).slice(0, maxLen);
}

export function classifyTraceItem(item: TraceItem): DetectedFailure | null {
  const scriptName = (item.scriptName || "unknown-worker").trim();
  const outcome = (item.outcome || "unknown").trim();
  const exceptions = Array.isArray(item.exceptions) ? item.exceptions : [];
  const fetchStatus = isFetchEvent(item.event) ? item.event.response?.status : undefined;

  const isCpuOrMem = outcome === "exceededCpu" || outcome === "exceededMemory";
  const hasException = exceptions.length > 0 || outcome === "exception";
  const is5xx = typeof fetchStatus === "number" && fetchStatus >= 500;
  const isOtherFatal = outcome === "scriptNotFound" || outcome === "internalError";

  if (!isCpuOrMem && !hasException && !is5xx && !isOtherFatal) {
    return null;
  }

  let kind = outcome;
  let signature = outcome;
  let detail = "";

  if (isCpuOrMem) {
    kind = outcome;
    signature = outcome;
    detail = `Worker resource limit reached (${outcome})`;
  } else if (hasException) {
    const firstEx = exceptions[0];
    const exName = firstLine(firstEx?.name || "UncaughtException", 64) || "UncaughtException";
    const exMsg = firstLine(firstEx?.message || outcome, 200);
    kind = `exception:${exName}`;
    signature = `${exName}:${exMsg.slice(0, 100)}`;
    detail = exMsg ? `${exName}: ${exMsg}` : exName;
  } else if (is5xx) {
    kind = `http_${fetchStatus}`;
    const triggerPath = isFetchEvent(item.event) ? sanitizeUrlPath(item.event.request?.url) : "";
    signature = `http_${fetchStatus}:${triggerPath}`;
    detail = `Unhandled HTTP ${fetchStatus} response`;
  } else {
    kind = outcome;
    signature = outcome;
    detail = `Worker invocation failed with outcome=${outcome}`;
  }

  return {
    scriptName,
    kind,
    signature,
    summary: redactSecrets(detail).slice(0, 240),
    trigger: describeTrigger(item.event),
    cpuMs: Math.round((item.cpuTime || 0) * 10) / 10,
    wallMs: Math.round((item.wallTime || 0) * 10) / 10,
  };
}

export interface IngestPayload {
  script?: unknown;
  outcome?: unknown;
  error?: unknown;
  path?: unknown;
  status?: unknown;
  timestamp?: unknown;
}

export function classifyIngestPayload(payload: IngestPayload): DetectedFailure | null {
  const scriptName =
    typeof payload.script === "string" && payload.script.trim()
      ? firstLine(payload.script, 64)
      : "unknown-worker";
  const outcome =
    typeof payload.outcome === "string" && payload.outcome.trim()
      ? firstLine(payload.outcome, 64)
      : "exception";
  const safePath =
    typeof payload.path === "string" && payload.path.trim()
      ? sanitizeUrlPath(payload.path)
      : "/";
  const status =
    typeof payload.status === "number" && Number.isFinite(payload.status)
      ? Math.trunc(payload.status)
      : undefined;
  const errorText =
    typeof payload.error === "string" && payload.error.trim()
      ? firstLine(payload.error, 200)
      : "";

  const isCpuOrMem = outcome === "exceededCpu" || outcome === "exceededMemory";
  const is5xx = typeof status === "number" && status >= 500;
  const isFailureOutcome =
    outcome === "exception" || outcome === "internalError" || outcome === "scriptNotFound" || Boolean(errorText);

  if (!isCpuOrMem && !is5xx && !isFailureOutcome) {
    return null;
  }

  const kind = isCpuOrMem
    ? outcome
    : is5xx && !errorText
      ? `http_${status}`
      : `ingest:${outcome}`;
  const summary = errorText || (is5xx ? `Unhandled HTTP ${status}` : `Worker failure (${outcome})`);
  const signature = `${kind}:${safePath}:${summary.slice(0, 100)}`;

  return {
    scriptName,
    kind,
    signature,
    summary: redactSecrets(summary).slice(0, 240),
    trigger: `${safePath}${typeof status === "number" ? ` -> ${status}` : ""}`,
    cpuMs: 0,
    wallMs: 0,
  };
}

async function throttleKey(scriptName: string, signature: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(`${scriptName}\0${signature}`),
  );
  const hex = Array.from(new Uint8Array(digest))
    .slice(0, 16)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `tail:throttle:${hex}`;
}

async function shouldAlertAndRecord(
  env: Env,
  failure: DetectedFailure,
  windowSeconds: number,
): Promise<boolean> {
  const key = await throttleKey(failure.scriptName, failure.signature);
  const now = Date.now();
  const cachedUntil = localThrottleUntil.get(key) || 0;
  if (now < cachedUntil) {
    return false;
  }

  // Reserve locally before awaiting KV so concurrent items in the same batch deduplicate.
  localThrottleUntil.set(key, now + windowSeconds * 1000);
  if (localThrottleUntil.size > 512) {
    const firstKey = localThrottleUntil.keys().next().value;
    if (firstKey) localThrottleUntil.delete(firstKey);
  }

  try {
    const existing = await env.THROTTLE_KV.get(key);
    if (existing) {
      return false;
    }
    await env.THROTTLE_KV.put(key, String(now), { expirationTtl: Math.max(60, windowSeconds) });
  } catch {
    // Fall back to isolate-local throttle if KV is momentarily unavailable.
  }

  return true;
}

async function resolveTelegramToken(env: Env): Promise<string> {
  if (env.TELEGRAM_BOT_TOKEN_STORE) {
    try {
      const storeVal = (await env.TELEGRAM_BOT_TOKEN_STORE.get()).trim();
      if (storeVal) return storeVal;
    } catch {
      // Fall back to Worker secret if Secrets Store binding fails or is absent.
    }
  }
  return (env.TELEGRAM_BOT_TOKEN || "").trim();
}

async function sendTelegramAlert(env: Env, failure: DetectedFailure): Promise<boolean> {
  const token = await resolveTelegramToken(env);
  const chatId = (env.TELEGRAM_CHAT_ID || "").trim();
  if (!token || !chatId) return false;

  const lines = [
    `CF Tail Alert: ${failure.scriptName}`,
    `Kind: ${failure.kind}`,
    `Trigger: ${failure.trigger}`,
    `Detail: ${failure.summary}`,
    `Timing: cpu=${failure.cpuMs}ms wall=${failure.wallMs}ms (15m dedup)`,
  ];
  const safeText = redactSecrets(lines.join("\n")).slice(0, 3500);

  const resp = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: "POST",
    headers: { "content-type": "application/json; charset=utf-8" },
    body: JSON.stringify({
      chat_id: chatId,
      text: safeText,
      disable_web_page_preview: true,
    }),
  });
  await resp.body?.cancel?.().catch(() => {});
  return resp.ok;
}

function getWindowSeconds(env: Env): number {
  const parsedWindow = Number.parseInt(env.THROTTLE_WINDOW_SECONDS || "", 10);
  return Number.isFinite(parsedWindow) && parsedWindow >= 60 ? parsedWindow : DEFAULT_THROTTLE_SECONDS;
}

function jsonReply(data: unknown, status: number): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" },
  });
}

export function isAuthorizedInternalIngest(request: Request, url: URL): boolean {
  if (url.hostname.toLowerCase() !== INTERNAL_INGEST_HOST) {
    return false;
  }
  const sourceHeader = (request.headers.get(INTERNAL_SOURCE_HEADER) || "").trim();
  return sourceHeader.length > 0;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (request.method === "GET" && url.pathname === "/health") {
      return jsonReply(
        {
          ok: true,
          service: "josh-tail-monitor",
          ingestPath: "/ingest",
          throttleWindowSec: getWindowSeconds(env),
        },
        200,
      );
    }

    if (request.method === "POST" && url.pathname === "/ingest") {
      if (!isAuthorizedInternalIngest(request, url)) {
        return jsonReply({ error: "forbidden", detail: "Internal service binding required" }, 403);
      }

      let rawBody: string;
      try {
        rawBody = await request.text();
      } catch {
        return jsonReply({ error: "invalid_body" }, 400);
      }
      if (rawBody.length > 8192) {
        return jsonReply({ error: "payload_too_large" }, 413);
      }

      let parsed: IngestPayload;
      try {
        const obj = JSON.parse(rawBody);
        if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
          return jsonReply({ error: "invalid_json_object" }, 400);
        }
        parsed = obj as IngestPayload;
      } catch {
        return jsonReply({ error: "invalid_json" }, 400);
      }

      const failure = classifyIngestPayload(parsed);
      if (!failure) {
        return jsonReply({ ok: true, alerted: false, throttled: false, ignored: true }, 200);
      }

      const windowSeconds = getWindowSeconds(env);
      const shouldSend = await shouldAlertAndRecord(env, failure, windowSeconds);
      if (!shouldSend) {
        return jsonReply({ ok: true, alerted: false, throttled: true, script: failure.scriptName }, 200);
      }

      const sent = await sendTelegramAlert(env, failure);
      return jsonReply({ ok: true, alerted: sent, throttled: false, script: failure.scriptName }, 202);
    }

    return jsonReply({ error: "not_found" }, 404);
  },

  async tail(events: TraceItem[], env: Env, ctx: ExecutionContext): Promise<void> {
    if (!Array.isArray(events) || events.length === 0) return;

    const windowSeconds = getWindowSeconds(env);

    const work = async () => {
      for (const item of events) {
        // Never process tail events emitted by josh-tail-monitor itself to prevent feedback loops.
        if (item.scriptName === "josh-tail-monitor") continue;
        const failure = classifyTraceItem(item);
        if (!failure) continue;
        const shouldSend = await shouldAlertAndRecord(env, failure, windowSeconds);
        if (!shouldSend) continue;
        await sendTelegramAlert(env, failure);
      }
    };

    ctx.waitUntil(work());
  },
};
