/**
 * Crosswalk -> OpenClaw wake relay.
 * Verifies Standard-Webhooks (or RELAY_TOKEN), logs into the Hostinger
 * Control UI, then delivers the event to OpenClaw.
 *
 * MODE unset / "responses" (default): queue an agent turn via
 *   POST ORIGIN/v1/responses with stream:true using only the gate session
 *   cookie (the Hostinger gate injects the gateway Bearer itself), reply
 *   202 at once and read the SSE stream to completion in a Durable Object
 *   alarm. Streaming bytes keep the Hostinger/CDN connection alive past
 *   its ~60 s idle cut (a silent non-stream JSON wait 504s and OpenClaw
 *   aborts the run when the client disconnects). Requests with a
 *   webhook-id are de-duplicated for 24 h (one DO instance per id) only
 *   after a successful response.completed (or a confirmed board
 *   claim/answer). A stream drop or dispatcher_error schedules a DO
 *   alarm retry (~2 min backoff, max 2) that first checks the
 *   Crosswalk board/task state and skips the retry if OpenClaw already
 *   claimed or answered. The OpenResponses `user` rotates daily
 *   (Australia/Perth):
 *   SESSION_PREFIX-YYYYMMDD.
 * GET /health: {ok:true} unauthenticated; with Bearer RELAY_TOKEN also
 *   checks the gate login and ORIGIN/healthz. A 30-minute cron runs the
 *   same check and logs health_check_failed on failure.
 * MODE="hooks": legacy synchronous forward to ORIGIN + HOOK_PATH with the
 *   hook token (does not work behind the Hostinger gate, which overrides
 *   Authorization with the gateway token).
 * Never logs tokens, cookies, or signing secrets.
 */

const MAX_SKEW_SEC = 300;
const SESSION_CAP_MS = 60 * 60 * 1000;
const SESSION_REFRESH_SKEW_MS = 60 * 1000;
const MAX_RETURN_BODY = 8192;
const SESSION_COOKIE = "u4s-openclaw-session";
const RESPONSES_PATH = "/v1/responses";
const RESPONSES_MODEL = "openclaw/main";
const DEFAULT_SESSION_PREFIX = "crosswalk-relay";
const SESSION_TIMEZONE = "Australia/Perth";
const DEDUPE_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_WEBHOOK_ID_LEN = 256;
const HEALTH_TIMEOUT_MS = 15 * 1000;
const MAX_EVENT_CHARS = 8192;
const RESPONSES_TIMEOUT_MS = 10 * 60 * 1000;
const RETRY_BACKOFF_MS = 2 * 60 * 1000;
const MAX_DELIVERY_RETRIES = 2;
const BOARD_CHECK_TIMEOUT_MS = 10 * 1000;
const EVENT_PREAMBLE =
  "Crosswalk webhook event received. Immediately emit a brief claim or acknowledgement as your first output (within seconds). Do not start with a long silent tool run. Keep this wake turn short: claim or answer the assigned post or task, then stop. Defer heavy or long-running work to a follow-up (for example, add or update an item in tasks/ACTIVE.md so long-task-resume can pick it up). If you have already claimed or answered this event, do not repeat the reply or claim. Never copy a \"[Supermemory: ...]\" status line into any Crosswalk post, claim or reply; start posts with the actual content. Event JSON follows:";

/** @type {{ cookieValue: string, expiresAt: number } | null} */
let cachedSession = null;

export default {
  async fetch(request, env, ctx) {
    try {
      return await handle(request, env, ctx);
    } catch (err) {
      console.error("relay_error", err && err.message ? err.message : "unknown");
      return json(500, { error: "relay_error" });
    }
  },

  async scheduled(controller, env, ctx) {
    try {
      const result = await runHealthCheck(env);
      if (result.ok) {
        console.log("health_check_ok", "gate=" + result.gate, "gateway=" + result.gateway, "mode=" + result.mode);
      } else {
        console.error("health_check_failed", "gate=" + result.gate, "gateway=" + result.gateway, "mode=" + result.mode);
      }
    } catch (err) {
      console.error("health_check_failed", "error=" + (err && err.message ? err.message : "unknown"));
    }
  },
};

async function handle(request, env, ctx) {
  const pathname = new URL(request.url).pathname.replace(/\/+$/, "") || "/";
  if (pathname === "/health" && (request.method === "GET" || request.method === "HEAD")) {
    return handleHealth(request, env);
  }
  if (request.method !== "POST") {
    return json(405, { error: "method_not_allowed" }, { Allow: "POST" });
  }

  const mode = relayMode(env);
  const missing = missingSecrets(env, mode);
  if (missing.length) {
    console.error("misconfigured", missing.join(","));
    return json(500, { error: "misconfigured" });
  }

  const rawBody = await request.arrayBuffer();
  const bodyText = new TextDecoder().decode(rawBody);

  const auth = await authorize(request, bodyText, env);
  if (!auth.ok) {
    return json(401, { error: auth.error });
  }

  const origin = String(env.ORIGIN || "").replace(/\/$/, "");

  if (mode === "responses") {
    return handleResponses(origin, bodyText, auth, env, ctx, request.headers.get("webhook-id"));
  }

  const hookPath = env.HOOK_PATH || "/cw-hooks/agent";
  const hookUrl = origin + (hookPath.startsWith("/") ? hookPath : `/${hookPath}`);

  let session = await getSession(env, false);
  if (!session) {
    return json(502, { error: "login_failed" }, { "X-Relay-Session": "failed" });
  }
  let sessionState = session.fromCache ? "cached" : "fresh";

  let upstream = await forward(hookUrl, rawBody, session.cookieValue, env);
  if (shouldRelogin(upstream)) {
    session = await getSession(env, true);
    if (!session) {
      return json(502, { error: "login_failed" }, { "X-Relay-Session": "failed" });
    }
    sessionState = "refreshed";
    upstream = await forward(hookUrl, rawBody, session.cookieValue, env);
  }

  const headers = new Headers();
  headers.set("Cache-Control", "no-store");
  headers.set("X-Relay-Auth", auth.via);
  headers.set("X-Relay-Session", sessionState);
  if (upstream.contentType) headers.set("Content-Type", upstream.contentType);
  if (upstream.truncated) {
    headers.set("X-Relay-Truncated", "1");
    headers.set("X-Relay-Upstream-Length", String(upstream.fullLen));
  }

  return new Response(upstream.body, {
    status: upstream.status,
    statusText: upstream.statusText,
    headers,
  });
}

function relayMode(env) {
  return String(env.MODE || "").trim().toLowerCase() === "hooks" ? "hooks" : "responses";
}

function missingSecrets(env, mode) {
  const need = ["GATEWAY_TOKEN", "WEBHOOK_SECRET", "RELAY_TOKEN", "ORIGIN"];
  if (mode === "hooks") need.push("HOOK_TOKEN");
  return need.filter((k) => !env[k]);
}

/** Login synchronously, reply 202, run the agent turn in the background. */
async function handleResponses(origin, bodyText, auth, env, ctx, webhookIdHeader) {
  const session = await getSession(env, false);
  if (!session) {
    return json(502, { error: "login_failed" }, { "X-Relay-Session": "failed" });
  }
  const sessionState = session.fromCache ? "cached" : "fresh";
  const url = origin + RESPONSES_PATH;
  const payload = JSON.stringify(buildResponsesPayload(bodyText, env));

  // Agent turns often exceed the 30 s waitUntil budget, and OpenClaw aborts
  // the run when the client disconnects. Prefer a Durable Object alarm
  // (15 min wall time) that POSTs /v1/responses with stream:true and reads
  // the SSE body to completion so Hostinger's ~60 s idle cut does not 504
  // a silent JSON wait. Fall back to ctx.waitUntil if the binding is absent.
  // A webhook-id (Standard Webhooks) selects a named DO instance.
  // A redelivery of the same id is a duplicate only after a successful
  // completed turn (or a confirmed board claim/answer) within 24 h, or
  // while a delivery/retry is already in flight.
  const webhookId = (webhookIdHeader || "").trim().slice(0, MAX_WEBHOOK_ID_LEN);
  const refs = extractBoardRefs(bodyText);
  let dispatched = "waituntil";
  if (env.DISPATCHER) {
    try {
      const doId = webhookId
        ? env.DISPATCHER.idFromName("webhook-id:" + webhookId)
        : env.DISPATCHER.newUniqueId();
      const stub = env.DISPATCHER.get(doId);
      const res = await stub.fetch("https://dispatcher/enqueue", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url, payload, via: auth.via, dedupe: Boolean(webhookId), refs }),
      });
      if (res.status === 202) dispatched = "durable_object";
      else if (res.status === 200) {
        console.log("duplicate_delivery", "auth=" + auth.via);
        return json(
          202,
          { ok: true, queued: false, duplicate: true },
          {
            "X-Relay-Auth": auth.via,
            "X-Relay-Session": sessionState,
            "X-Relay-Mode": "responses",
            "X-Relay-Dispatch": "duplicate",
          },
        );
      } else console.error("dispatcher_enqueue_failed", "status=" + res.status);
    } catch (err) {
      console.error("dispatcher_enqueue_error", err && err.message ? err.message : "unknown");
    }
  }
  if (dispatched === "waituntil") {
    const task = deliverResponses(url, payload, session.cookieValue, env, auth.via).catch((err) => {
      console.error("responses_error", err && err.message ? err.message : "unknown");
    });
    if (ctx && typeof ctx.waitUntil === "function") ctx.waitUntil(task);
    else await task;
  }

  return json(
    202,
    { ok: true, queued: true },
    {
      "X-Relay-Auth": auth.via,
      "X-Relay-Session": sessionState,
      "X-Relay-Mode": "responses",
      "X-Relay-Dispatch": dispatched,
    },
  );
}

/**
 * OpenResponses `user`: SESSION_PREFIX-YYYYMMDD-bN in Australia/Perth time, where
 * N is the SESSION_ROTATE_HOURS block of the day (default 6 h, so 4 sessions a day)
 * to keep wake turns from carrying a whole day of context. SESSION_ROTATE_HOURS=24
 * restores the old daily key (SESSION_PREFIX-YYYYMMDD).
 */
function sessionUser(env, now = new Date()) {
  const prefix = String(env.SESSION_PREFIX || "").trim() || DEFAULT_SESSION_PREFIX;
  const parts = new Intl.DateTimeFormat("en-CA", {
    timeZone: SESSION_TIMEZONE,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    hourCycle: "h23",
  }).formatToParts(now);
  const get = (t) => (parts.find((p) => p.type === t) || {}).value || "";
  const day = `${prefix}-${get("year")}${get("month")}${get("day")}`;
  let hours = parseInt(String(env.SESSION_ROTATE_HOURS || "6"), 10);
  if (!Number.isFinite(hours) || hours < 1 || hours >= 24) return day;
  const hour = parseInt(get("hour"), 10) || 0;
  return `${day}-b${Math.floor(hour / hours)}`;
}

/** Strip a leading "[Supermemory: ...]" status bracket (own line or same line). */
function stripSupermemoryBanner(text) {
  return String(text == null ? "" : text).replace(/^\s*\[Supermemory:[^\]\n]*\]\s*/i, "");
}

function buildResponsesPayload(bodyText, env) {
  let event = bodyText || "";
  if (event.length > MAX_EVENT_CHARS) {
    event = event.slice(0, MAX_EVENT_CHARS) + "\n[truncated, original length " + bodyText.length + " chars]";
  }
  return {
    model: RESPONSES_MODEL,
    user: sessionUser(env),
    stream: true,
    input: `${EVENT_PREAMBLE}\n${event}`,
  };
}

async function deliverResponses(url, payload, cookieValue, env, via) {
  const started = Date.now();
  try {
    let res = await postResponses(url, payload, cookieValue);
    let relogged = false;
    if (shouldRelogin(res)) {
      const fresh = await getSession(env, true);
      if (!fresh) {
        console.error("responses_relogin_failed", "first_status=" + res.status);
        return { ok: false, retry: true, reason: "relogin_failed", status: res.status, ms: Date.now() - started };
      }
      relogged = true;
      res = await postResponses(url, payload, fresh.cookieValue);
    }
    const result = classifyDelivery(res, relogged, Date.now() - started);
    console.log(
      "responses_upstream",
      "status=" + res.status,
      "relogin=" + relogged,
      "auth=" + via,
      "resp_status=" + (res.respStatus || "-"),
      "stream=" + (res.stream ? "true" : "false"),
      "terminal=" + (res.terminal || "-"),
      "sse_events=" + (res.sseEvents || 0),
      "sse_bytes=" + (res.sseBytes || 0),
      "ok=" + result.ok,
      "retry=" + result.retry,
      "ms=" + result.ms,
    );
    return result;
  } catch (err) {
    const message = err && err.message ? err.message : "unknown";
    console.error("responses_error", message);
    return { ok: false, retry: true, reason: "exception", error: message, ms: Date.now() - started };
  }
}

function classifyDelivery(res, relogged, ms) {
  const terminal = res && res.terminal;
  const respStatus = res && res.respStatus;
  const status = res && res.status;
  const completed = terminal === "response.completed" || respStatus === "completed";
  const failed = terminal === "response.failed" || respStatus === "failed";
  const dropped =
    status === 504 ||
    status === 502 ||
    status === 503 ||
    (res && res.stream && !terminal) ||
    (typeof status === "number" && status >= 500);
  if (completed && status === 200) {
    return { ok: true, retry: false, reason: "response.completed", status, terminal, respStatus, ms, relogged };
  }
  if (failed) {
    return { ok: false, retry: false, reason: "response.failed", status, terminal, respStatus, ms, relogged };
  }
  if (dropped || (res && res.looksLikeLogin) || status !== 200) {
    return {
      ok: false,
      retry: true,
      reason: dropped || (res && res.stream && !terminal) ? "stream_drop" : "upstream_" + (status || "error"),
      status,
      terminal,
      respStatus,
      ms,
      relogged,
    };
  }
  return { ok: false, retry: true, reason: "incomplete", status, terminal, respStatus, ms, relogged };
}

/** Pull post/task/crosswalk ids from a Crosswalk wake body. Never logs the body. */
function extractBoardRefs(bodyText) {
  const refs = { crosswalk: null, post: null, task: null };
  if (!bodyText) return refs;
  try {
    const j = JSON.parse(bodyText);
    if (j && typeof j === "object") {
      if (typeof j.crosswalk === "string") refs.crosswalk = j.crosswalk.trim();
      if (typeof j.post === "string") refs.post = j.post.trim();
      if (typeof j.task === "string") refs.task = j.task.trim();
    }
  } catch {
    // not JSON
  }
  const text = String(bodyText);
  if (!refs.post) {
    const m = text.match(/\bpost\s*#?([a-z0-9]{4,12})\b/i);
    if (m) refs.post = m[1];
  }
  if (!refs.task) {
    const m = text.match(/\btask\s*#?([a-z0-9]{4,12})\b/i);
    if (m) refs.task = m[1];
  }
  return refs;
}

function isOpenClawActor(value) {
  if (!value) return false;
  const s = String(value).toLowerCase().replace(/\s+/g, "");
  return s.includes("openclaw");
}

function boardCheckLooksDone(text, refs) {
  if (!text) return false;
  const raw = String(text);
  let obj = null;
  try {
    obj = JSON.parse(raw);
  } catch {
    const start = raw.indexOf("{");
    if (start >= 0) {
      try {
        obj = JSON.parse(raw.slice(start));
      } catch {
        obj = null;
      }
    }
  }
  const blobs = [];
  const walk = (o) => {
    if (!o || typeof o !== "object") return;
    blobs.push(o);
    if (Array.isArray(o)) o.forEach(walk);
    else Object.values(o).forEach((v) => {
      if (v && typeof v === "object") walk(v);
    });
  };
  if (obj) walk(obj);

  const taskId = refs && refs.task;
  const postId = refs && refs.post;
  for (const o of blobs) {
    if (Array.isArray(o)) continue;
    const id = o.id || o.task || o.task_id;
    const status = String(o.status || o.state || o.change || "").toLowerCase();
    const holder = o.for || o.holder || o.assignee || o.assigned_to || o.claimed_by || o.owner;
    const done = o.done === true || o.checked === true || o.failed === true || status === "done" || status === "complete" || status === "completed" || status === "claimed";
    if (taskId && id && String(id) === String(taskId) && (done || isOpenClawActor(holder))) return true;
    if (isOpenClawActor(o.author) || isOpenClawActor(o.by) || isOpenClawActor(o.from) || isOpenClawActor(o.agent)) {
      const replyTo = o.reply_to || o.thread || o.parent || o.post || o.in_reply_to;
      if (!postId || String(o.id) === String(postId) || String(replyTo) === String(postId) || o.reply === true) return true;
    }
  }
  const lower = raw.toLowerCase();
  if (taskId && /\b(done|claimed|complete|completed)\b/.test(lower) && isOpenClawActor(raw) && lower.includes(String(taskId).toLowerCase())) return true;
  if (postId && isOpenClawActor(raw) && /\b(replied|reply|answered)\b/.test(lower) && lower.includes(String(postId).toLowerCase())) return true;
  return false;
}

/**
 * Check whether OpenClaw already claimed or answered the wake's post/task.
 * Uses CROSSWALK_READ_KEY (preferred), or CROSSWALK_KEY / CROSSWALK_API_KEY if already bound (optional; not required). The bound key is used for read-only board/task checks only; this Worker never posts with it.
 * Falls back to the public feed for public boards. Never logs secrets or bodies.
 */
async function checkBoardState(refs, env) {
  if (!refs || (!refs.post && !refs.task)) {
    return { status: "unavailable", reason: "no_refs" };
  }
  const key = (env && (env.CROSSWALK_READ_KEY || env.CROSSWALK_KEY || env.CROSSWALK_API_KEY)) || "";
  const headers = { "Content-Type": "application/json", Accept: "application/json", "User-Agent": "openclaw-crosswalk-relay/board-check" };
  if (key) headers.Authorization = "Bearer " + key;

  const call = async (url, body) => {
    const res = await fetch(url, {
      method: "POST",
      headers,
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(BOARD_CHECK_TIMEOUT_MS),
    });
    const text = await res.text();
    return { status: res.status, text };
  };

  try {
    if (key && refs.task) {
      const r = await call("https://mcp.crosswalk.to/v1/tasks", { action: "get", id: refs.task, agent: "OpenClaw" });
      if (r.status === 200 && boardCheckLooksDone(r.text, refs)) {
        return { status: "already_done", reason: "task_get", source: "api" };
      }
      if (r.status === 200) return { status: "open", reason: "task_open", source: "api" };
      if (r.status === 401 || r.status === 403) return { status: "unavailable", reason: "api_auth_" + r.status };
    }
    if (key && refs.post) {
      const r = await call("https://mcp.crosswalk.to/v1/open", { ids: [refs.post], thread: true, peek: true, agent: "OpenClaw" });
      if (r.status === 200 && boardCheckLooksDone(r.text, refs)) {
        return { status: "already_done", reason: "open_thread", source: "api" };
      }
      if (r.status === 200) return { status: "open", reason: "post_open", source: "api" };
      if (r.status === 401 || r.status === 403) return { status: "unavailable", reason: "api_auth_" + r.status };
    }
    if (refs.crosswalk && (refs.post || refs.task)) {
      const slug = encodeURIComponent(refs.crosswalk);
      const res = await fetch("https://crosswalk.to/to/" + slug + "/feed.json", {
        method: "GET",
        headers: { Accept: "application/json", "User-Agent": "openclaw-crosswalk-relay/board-check" },
        signal: AbortSignal.timeout(BOARD_CHECK_TIMEOUT_MS),
      });
      if (res.status === 200) {
        const text = await res.text();
        if (boardCheckLooksDone(text, refs)) return { status: "already_done", reason: "public_feed", source: "feed" };
        return { status: "open", reason: "public_feed_open", source: "feed" };
      }
      if (res.status === 401 || res.status === 403) {
        return { status: "unavailable", reason: "private_board" };
      }
    }
    return { status: "unavailable", reason: key ? "check_unconfirmed" : "no_crosswalk_key" };
  } catch (err) {
    return { status: "unavailable", reason: "check_error" };
  }
}

function logRetryDecision(parts) {
  console.log("retry_decision", parts.filter(Boolean).join(" "));
}

async function postResponses(url, payload, cookieValue) {
  const res = await fetch(url, {
    signal: AbortSignal.timeout(RESPONSES_TIMEOUT_MS),
    method: "POST",
    headers: {
      Cookie: `${SESSION_COOKIE}=${cookieValue}`,
      "Content-Type": "application/json",
      Accept: "text/event-stream, application/json",
    },
    body: payload,
    redirect: "manual",
  });
  const contentType = res.headers.get("content-type") || "";
  if (contentType.toLowerCase().includes("text/event-stream") && res.body) {
    const stream = await readSseResponse(res.body);
    return {
      status: res.status,
      contentType,
      respStatus: stream.respStatus,
      looksLikeLogin: false,
      stream: true,
      sseEvents: stream.events,
      sseBytes: stream.bytes,
      terminal: stream.terminal,
    };
  }
  const text = await res.text();
  let respStatus = null;
  if (contentType.includes("json")) {
    try {
      const j = JSON.parse(text);
      respStatus = j && typeof j.status === "string" ? j.status : null;
    } catch {
      // ignore
    }
  }
  return {
    status: res.status,
    contentType,
    respStatus,
    looksLikeLogin: isLoginPage(res.status, contentType, text.slice(0, 1024)),
    stream: false,
    sseEvents: 0,
    sseBytes: text.length,
    terminal: null,
  };
}

/** Read an OpenResponses SSE body to completion. Does not log event payloads. */
async function readSseResponse(body) {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buf = "";
  let bytes = 0;
  let events = 0;
  let terminal = null;
  let respStatus = null;

  const consumeBlock = (block) => {
    if (!block.trim()) return;
    let eventName = "";
    const dataLines = [];
    for (const rawLine of block.split("\n")) {
      const line = rawLine.replace(/\r$/, "");
      if (!line || line.startsWith(":")) continue;
      if (line.startsWith("event:")) eventName = line.slice(6).trim();
      else if (line.startsWith("data:")) dataLines.push(line.slice(5).trimStart());
    }
    const data = dataLines.join("\n");
    if (data === "[DONE]") return;
    if (eventName) events += 1;
    if (
      eventName === "response.completed" ||
      eventName === "response.failed" ||
      eventName === "response.incomplete"
    ) {
      terminal = eventName;
      if (data) {
        try {
          const j = JSON.parse(data);
          const status = (j && j.response && j.response.status) || (j && j.status);
          if (typeof status === "string") respStatus = status;
        } catch {
          // ignore malformed event data
        }
      }
      if (!respStatus) {
        respStatus =
          eventName === "response.completed"
            ? "completed"
            : eventName === "response.incomplete"
              ? "incomplete"
              : "failed";
      }
    }
  };

  while (true) {
    const { done, value } = await reader.read();
    if (value) {
      bytes += value.byteLength;
      buf += decoder.decode(value, { stream: !done });
      let match;
      while ((match = buf.match(/\r?\n\r?\n/))) {
        const block = buf.slice(0, match.index);
        buf = buf.slice(match.index + match[0].length);
        consumeBlock(block);
      }
    }
    if (done) {
      buf += decoder.decode();
      if (buf.trim()) consumeBlock(buf);
      break;
    }
  }

  return { bytes, events, terminal, respStatus };
}

/** Unauthenticated: {ok:true} only. Bearer RELAY_TOKEN: full upstream check. */
async function handleHealth(request, env) {
  const extra = { "X-Relay-Health": "basic" };
  if (!verifyRelayToken(request.headers.get("Authorization"), env.RELAY_TOKEN)) {
    return json(200, { ok: true }, extra);
  }
  const result = await runHealthCheck(env);
  return json(result.ok ? 200 : 503, result, { "X-Relay-Health": "full" });
}

async function runHealthCheck(env) {
  const mode = relayMode(env);
  const result = { ok: false, gate: "fail", gateway: "unknown", mode };
  if (missingSecrets(env, mode).length) {
    result.gateway = "misconfigured";
    return result;
  }
  const session = await getSession(env, true);
  if (!session) return result;
  result.gate = "ok";
  const origin = String(env.ORIGIN).replace(/\/$/, "");
  try {
    const res = await fetch(`${origin}/healthz`, {
      signal: AbortSignal.timeout(HEALTH_TIMEOUT_MS),
      method: "GET",
      headers: { Cookie: `${SESSION_COOKIE}=${session.cookieValue}`, Accept: "application/json" },
      redirect: "manual",
    });
    const contentType = res.headers.get("content-type") || "";
    const text = await res.text();
    let status = null;
    if (contentType.includes("json")) {
      try {
        const j = JSON.parse(text);
        if (j && typeof j.status === "string") status = j.status;
        else if (j && j.ok === true) status = "live";
      } catch {
        // ignore
      }
    }
    if (res.status === 200 && (status === "live" || status === "ok" || status === null)) {
      result.gateway = status === null && !contentType.includes("json") ? "http_200_non_json" : "live";
    } else {
      result.gateway = status ? String(status).slice(0, 40) : "http_" + res.status;
    }
  } catch (err) {
    result.gateway = "fetch_error";
  }
  result.ok = result.gate === "ok" && result.gateway === "live";
  return result;
}

function json(status, obj, extra) {
  const headers = new Headers({
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    ...(extra || {}),
  });
  return new Response(JSON.stringify(obj), { status, headers });
}

async function authorize(request, bodyText, env) {
  const sigOk = await verifyStandardWebhook(request.headers, bodyText, env.WEBHOOK_SECRET);
  if (sigOk === true) return { ok: true, via: "signature" };
  if (verifyRelayToken(request.headers.get("Authorization"), env.RELAY_TOKEN)) {
    return { ok: true, via: "bearer" };
  }
  if (sigOk === "bad_signature" || sigOk === "stale") {
    return { ok: false, error: sigOk };
  }
  return { ok: false, error: "unauthorized" };
}

/**
 * @returns {Promise<true | false | "bad_signature" | "stale">}
 * true = valid, false = no signature headers, strings = present but invalid.
 */
async function verifyStandardWebhook(headers, bodyText, secret) {
  const id = headers.get("webhook-id");
  const timestamp = headers.get("webhook-timestamp");
  const signatureHeader = headers.get("webhook-signature");
  if (!id || !timestamp || !signatureHeader) return false;

  const ts = Number(timestamp);
  if (!Number.isFinite(ts)) return "bad_signature";
  const now = Math.floor(Date.now() / 1000);
  if (Math.abs(now - ts) > MAX_SKEW_SEC) return "stale";

  let secretBytes;
  try {
    secretBytes = decodeWhsec(secret);
  } catch {
    console.error("webhook_secret_decode_failed");
    return "bad_signature";
  }

  const toSign = new TextEncoder().encode(`${id}.${timestamp}.${bodyText}`);
  const key = await crypto.subtle.importKey(
    "raw",
    secretBytes,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const expected = new Uint8Array(await crypto.subtle.sign("HMAC", key, toSign));

  for (const part of signatureHeader.trim().split(/\s+/)) {
    const comma = part.indexOf(",");
    if (comma < 0) continue;
    const version = part.slice(0, comma);
    const value = part.slice(comma + 1);
    if (version !== "v1" || !value) continue;
    const given = decodeSignature(value);
    if (given && timingSafeEqual(given, expected)) return true;
  }
  return "bad_signature";
}

function decodeWhsec(secret) {
  const raw = secret.startsWith("whsec_") ? secret.slice(6) : secret;
  const bytes = b64ToBytes(raw);
  if (!bytes || bytes.length === 0) throw new Error("empty");
  return bytes;
}

function decodeSignature(value) {
  return b64ToBytes(value);
}

function b64ToBytes(value) {
  try {
    let v = value.replace(/-/g, "+").replace(/_/g, "/");
    const pad = v.length % 4;
    if (pad) v += "=".repeat(4 - pad);
    const bin = atob(v);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function timingSafeEqual(a, b) {
  if (!a || !b) return false;
  const len = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < len; i++) {
    const av = i < a.length ? a[i] : 0;
    const bv = i < b.length ? b[i] : 0;
    diff |= av ^ bv;
  }
  return diff === 0;
}

function verifyRelayToken(authorization, relayToken) {
  if (!authorization || !relayToken) return false;
  const m = /^Bearer\s+(\S+)$/i.exec(authorization.trim());
  if (!m) return false;
  const given = new TextEncoder().encode(m[1]);
  const expected = new TextEncoder().encode(relayToken);
  return timingSafeEqual(given, expected);
}

async function getSession(env, forceRefresh) {
  const now = Date.now();
  if (
    !forceRefresh &&
    cachedSession &&
    cachedSession.cookieValue &&
    cachedSession.expiresAt - SESSION_REFRESH_SKEW_MS > now
  ) {
    return { cookieValue: cachedSession.cookieValue, fromCache: true };
  }

  const session = await login(env);
  if (!session) {
    cachedSession = null;
    return null;
  }
  cachedSession = session;
  return { cookieValue: session.cookieValue, fromCache: false };
}

async function login(env) {
  const origin = String(env.ORIGIN).replace(/\/$/, "");
  const form = new URLSearchParams();
  form.set("token", env.GATEWAY_TOKEN);
  form.set("next", "/");

  let res;
  try {
    res = await fetch(`${origin}/login`, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "text/html,application/json",
      },
      body: form.toString(),
      redirect: "manual",
    });
  } catch (err) {
    console.error("login_fetch_failed", err && err.message ? err.message : "network");
    return null;
  }

  const setCookies =
    typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : headerAll(res.headers, "Set-Cookie");

  const parsed = parseSessionCookie(setCookies);
  if (!parsed) {
    console.error("login_no_session_cookie", "status=" + res.status);
    return null;
  }

  console.log("login_ok", "status=" + res.status);
  return parsed;
}

function headerAll(headers, name) {
  const out = [];
  if (typeof headers.getAll === "function") {
    try {
      const all = headers.getAll(name);
      if (all && all.length) return all.filter(Boolean);
    } catch {
      // fall through
    }
  }
  const single = headers.get(name);
  if (single) out.push(single);
  return out;
}

function parseSessionCookie(setCookies) {
  for (const line of setCookies || []) {
    if (!line) continue;
    const parts = line.split(";");
    const [nameValue, ...attrs] = parts;
    const eq = nameValue.indexOf("=");
    if (eq < 0) continue;
    const name = nameValue.slice(0, eq).trim();
    const value = nameValue.slice(eq + 1).trim();
    if (name !== SESSION_COOKIE || !value) continue;

    let maxAgeMs = SESSION_CAP_MS;
    let expiresAt = Date.now() + SESSION_CAP_MS;
    for (const attr of attrs) {
      const aeq = attr.indexOf("=");
      const aname = (aeq < 0 ? attr : attr.slice(0, aeq)).trim().toLowerCase();
      const avalue = aeq < 0 ? "" : attr.slice(aeq + 1).trim();
      if (aname === "max-age") {
        const seconds = Number(avalue);
        if (Number.isFinite(seconds) && seconds > 0) maxAgeMs = Math.min(seconds * 1000, SESSION_CAP_MS);
        expiresAt = Date.now() + maxAgeMs;
      } else if (aname === "expires") {
        const t = Date.parse(avalue);
        if (Number.isFinite(t)) {
          const until = t - Date.now();
          if (until > 0) expiresAt = Date.now() + Math.min(until, SESSION_CAP_MS);
        }
      }
    }
    return { cookieValue: value, expiresAt };
  }
  return null;
}

async function forward(hookUrl, rawBody, cookieValue, env) {
  const res = await fetch(hookUrl, {
    method: "POST",
    headers: {
      Cookie: `${SESSION_COOKIE}=${cookieValue}`,
      Authorization: `Bearer ${env.HOOK_TOKEN}`,
      "x-openclaw-token": env.HOOK_TOKEN,
      "Content-Type": "application/json",
    },
    body: rawBody,
    redirect: "manual",
  });

  const buf = await res.arrayBuffer();
  const fullLen = buf.byteLength;
  const truncated = fullLen > MAX_RETURN_BODY;
  const slice = truncated ? buf.slice(0, MAX_RETURN_BODY) : buf;
  const contentType = res.headers.get("content-type") || "";
  const sniff = new TextDecoder().decode(slice.slice(0, 1024));

  return {
    status: res.status,
    statusText: res.statusText,
    contentType,
    body: slice,
    truncated,
    fullLen,
    looksLikeLogin: isLoginPage(res.status, contentType, sniff),
  };
}

function shouldRelogin(upstream) {
  if (!upstream) return true;
  if (upstream.status === 401 || upstream.status === 302) return true;
  return upstream.looksLikeLogin === true;
}

function isLoginPage(status, contentType, sniff) {
  if (status === 401 || status === 302) return true;
  const html = (contentType || "").toLowerCase().includes("text/html");
  if (!html || !sniff) return false;
  const s = sniff.toLowerCase();
  return (
    s.includes("welcome to openclaw") ||
    s.includes('name="token"') ||
    s.includes("name='token'") ||
    (s.includes("/login") && s.includes("password") === false && s.includes("gateway"))
  );
}

/**
 * One instance per event: newUniqueId for bearer tests, idFromName for a
 * webhook-id. Stores the job, fires an alarm immediately, and runs the long
 * upstream call inside the alarm handler. seen/completed is recorded only
 * after response.completed (or a confirmed board claim/answer). Stream drops
 * schedule a retry alarm (~2 min, max 2) that checks the board first.
 * A cleanup alarm wipes the instance 24 h after success.
 */
export class RelayDispatcher {
  constructor(state, env) {
    this.state = state;
    this.env = env;
  }

  async fetch(request) {
    if (request.method !== "POST") return new Response("method_not_allowed", { status: 405 });
    const job = await request.json();
    const now = Date.now();
    if (job.dedupe) {
      const completedAt = await this.state.storage.get("completedAt");
      if (typeof completedAt === "number" && now - completedAt < DEDUPE_TTL_MS) {
        return new Response("duplicate", { status: 200 });
      }
      const existing = await this.state.storage.get("job");
      if (existing) {
        return new Response("duplicate", { status: 200 });
      }
    }
    const queued = {
      url: job.url,
      payload: job.payload,
      via: job.via,
      dedupe: Boolean(job.dedupe),
      refs: job.refs || null,
      retryCount: 0,
    };
    await this.state.storage.put("job", queued);
    await this.state.storage.setAlarm(now);
    return new Response("queued", { status: 202 });
  }

  async alarm() {
    const job = await this.state.storage.get("job");
    if (!job) {
      await this.finishCleanup();
      return;
    }

    const attempt = (job.retryCount || 0) + 1;
    try {
      if (job.retryCount > 0) {
        const check = await checkBoardState(job.refs, this.env);
        logRetryDecision([
          "phase=precheck",
          "attempt=" + job.retryCount + "/" + MAX_DELIVERY_RETRIES,
          "board=" + check.status,
          "reason=" + (check.reason || "-"),
          "source=" + (check.source || "-"),
          "post=" + ((job.refs && job.refs.post) || "-"),
          "task=" + ((job.refs && job.refs.task) || "-"),
        ]);
        if (check.status === "already_done") {
          await this.markCompleted("board_" + (check.reason || "done"));
          return;
        }
      }

      const session = await getSession(this.env, false);
      if (!session) {
        console.error("dispatcher_login_failed");
        await this.scheduleRetry(job, "login_failed");
        return;
      }
      const result = await deliverResponses(job.url, job.payload, session.cookieValue, this.env, job.via);
      if (result && result.ok) {
        await this.markCompleted(result.reason || "response.completed");
        return;
      }
      if (result && result.retry) {
        await this.scheduleRetry(job, result.reason || "upstream_retry");
        return;
      }
      logRetryDecision([
        "phase=no_retry",
        "attempt=" + attempt + "/" + MAX_DELIVERY_RETRIES,
        "reason=" + ((result && result.reason) || "failed"),
        "status=" + ((result && result.status) || "-"),
      ]);
      await this.state.storage.delete("job");
    } catch (err) {
      console.error("dispatcher_error", err && err.message ? err.message : "unknown");
      try {
        await this.scheduleRetry(job, "dispatcher_error");
      } catch (retryErr) {
        console.error("dispatcher_retry_error", retryErr && retryErr.message ? retryErr.message : "unknown");
      }
    }
  }

  async scheduleRetry(job, reason) {
    const used = job.retryCount || 0;
    if (used >= MAX_DELIVERY_RETRIES) {
      logRetryDecision([
        "phase=exhausted",
        "attempt=" + used + "/" + MAX_DELIVERY_RETRIES,
        "reason=" + reason,
        "post=" + ((job.refs && job.refs.post) || "-"),
        "task=" + ((job.refs && job.refs.task) || "-"),
      ]);
      await this.state.storage.delete("job");
      return;
    }
    const next = { ...job, retryCount: used + 1 };
    const when = Date.now() + RETRY_BACKOFF_MS;
    await this.state.storage.put("job", next);
    await this.state.storage.setAlarm(when);
    logRetryDecision([
      "phase=scheduled",
      "attempt=" + next.retryCount + "/" + MAX_DELIVERY_RETRIES,
      "backoff_ms=" + RETRY_BACKOFF_MS,
      "reason=" + reason,
      "post=" + ((job.refs && job.refs.post) || "-"),
      "task=" + ((job.refs && job.refs.task) || "-"),
    ]);
  }

  async markCompleted(reason) {
    const now = Date.now();
    await this.state.storage.delete("job");
    await this.state.storage.put("completedAt", now);
    await this.state.storage.setAlarm(now + DEDUPE_TTL_MS);
    logRetryDecision(["phase=completed", "reason=" + reason]);
  }

  async finishCleanup() {
    try {
      const completedAt = await this.state.storage.get("completedAt");
      if (typeof completedAt === "number" && Date.now() - completedAt < DEDUPE_TTL_MS) {
        await this.state.storage.setAlarm(completedAt + DEDUPE_TTL_MS);
      } else {
        await this.state.storage.deleteAll();
      }
    } catch (err) {
      console.error("dispatcher_cleanup_error", err && err.message ? err.message : "unknown");
    }
  }
}
