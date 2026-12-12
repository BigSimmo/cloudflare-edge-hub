var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// src/index.js
var UPSTREAM_ORIGIN = "https://paperclip.joshsimpson.me";
var RETRY_DELAY_MS = 250;
var NON_SSE_TIMEOUT_MS = 2e4;
var MAX_FALLBACK_BODY_BYTES = 64 * 1024;
var OFFLINE_STATUS_CODES = /* @__PURE__ */ new Set([502, 503, 522, 524, 530]);
var ISSUE_CREATE_PATH_RE = /^\/api\/companies\/[^/]+\/issues\/?$/;
var STRIPPED_REQUEST_HEADERS = /* @__PURE__ */ new Set([
  "host",
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailers",
  "transfer-encoding",
  "upgrade",
  "forwarded",
  "true-client-ip",
  "x-real-ip",
  "x-edge-simulate-sleep",
  "x-paperclip-allow-queue"
]);
function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
__name(sleep, "sleep");
function timingSafeEqualText(a, b) {
  if (typeof a !== "string" || typeof b !== "string") {
    return false;
  }
  const enc = new TextEncoder();
  const ab = enc.encode(a);
  const bb = enc.encode(b);
  if (ab.length !== bb.length) {
    let diff2 = 1;
    for (let i = 0; i < ab.length; i += 1) {
      diff2 |= ab[i] ^ ab[i];
    }
    return diff2 === 0 && false;
  }
  let diff = 0;
  for (let i = 0; i < ab.length; i += 1) {
    diff |= ab[i] ^ bb[i];
  }
  return diff === 0;
}
__name(timingSafeEqualText, "timingSafeEqualText");
function isAuthorizedPaperclipRequest(request, env) {
  const expected = typeof env?.PAPERCLIP_API_KEY === "string" ? env.PAPERCLIP_API_KEY.trim() : "";
  if (!expected) {
    return false;
  }
  const auth = request.headers.get("authorization") || "";
  const match = /^Bearer\s+(.+)$/i.exec(auth.trim());
  if (!match) {
    return false;
  }
  const supplied = match[1].trim();
  if (!supplied) {
    return false;
  }
  return timingSafeEqualText(supplied, expected);
}
__name(isAuthorizedPaperclipRequest, "isAuthorizedPaperclipRequest");
async function readSmallRequestBodyOrStream(request, maxBytes) {
  const contentLengthRaw = request.headers.get("content-length");
  if (contentLengthRaw !== null) {
    const parsedLen = Number(contentLengthRaw);
    if (Number.isFinite(parsedLen) && parsedLen > maxBytes) {
      return { bufferedBodyText: null, streamBody: request.body };
    }
  }
  if (!request.body) {
    return { bufferedBodyText: "", streamBody: void 0 };
  }
  const reader = request.body.getReader();
  const chunks = [];
  let total = 0;
  let exceeded = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    if (value) {
      chunks.push(value);
      total += value.byteLength;
      if (total > maxBytes) {
        exceeded = true;
        break;
      }
    }
  }
  if (!exceeded) {
    reader.releaseLock();
    const combined = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return { bufferedBodyText: new TextDecoder().decode(combined), streamBody: void 0 };
  }
  const streamBody = new ReadableStream({
    start(controller) {
      for (const chunk of chunks) {
        controller.enqueue(chunk);
      }
    },
    async pull(controller) {
      const { done, value } = await reader.read();
      if (done) {
        reader.releaseLock();
        controller.close();
        return;
      }
      if (value) {
        controller.enqueue(value);
      }
    },
    async cancel(reason) {
      await reader.cancel(reason).catch(() => {
      });
      reader.releaseLock();
    }
  });
  return { bufferedBodyText: null, streamBody };
}
__name(readSmallRequestBodyOrStream, "readSmallRequestBodyOrStream");
function normalizeQueuePriority(rawPriority) {
  const value = typeof rawPriority === "string" ? rawPriority.trim().toLowerCase() : "";
  if (value === "critical" || value === "urgent") return "critical";
  if (value === "high") return "high";
  if (value === "low") return "low";
  return "normal";
}
__name(normalizeQueuePriority, "normalizeQueuePriority");
function pickNonEmptyString(obj, keys) {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
    return "";
  }
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === "string" && val.trim()) {
      return val.trim();
    }
  }
  return "";
}
__name(pickNonEmptyString, "pickNonEmptyString");
function buildFallbackQueuePayload(pathname, rawBodyText) {
  let parsed = null;
  const trimmedRaw = (rawBodyText || "").trim();
  if (trimmedRaw) {
    try {
      parsed = JSON.parse(trimmedRaw);
    } catch {
      parsed = null;
    }
  }
  const extractedTitle = pickNonEmptyString(parsed, ["title", "subject", "name"]);
  const extractedBody = pickNonEmptyString(parsed, ["description", "body", "comment", "message", "prompt"]);
  const title = (extractedTitle || `Paperclip queued POST ${pathname}`).slice(0, 200);
  const preview = trimmedRaw ? trimmedRaw.slice(0, 3500) : "(empty body)";
  const body = (extractedBody || `Original path: ${pathname}

Payload preview:
${preview}`).slice(0, 4e3);
  const priority = normalizeQueuePriority(parsed && !Array.isArray(parsed) ? parsed.priority : void 0);
  return {
    source: "paperclip-fallback",
    target: "paperclip",
    title,
    body,
    priority
  };
}
__name(buildFallbackQueuePayload, "buildFallbackQueuePayload");
async function tryQueuePaperclipFallback(env, pathname, rawBodyText) {
  const edgeHubToken = typeof env?.EDGE_HUB_TOKEN === "string" ? env.EDGE_HUB_TOKEN.trim() : "";
  if (!env?.EDGE_HUB || !edgeHubToken) {
    return null;
  }
  const payload = buildFallbackQueuePayload(pathname, rawBodyText);
  try {
    const resp = await env.EDGE_HUB.fetch("https://josh-edge-hub/api/inbox/enqueue", {
      method: "POST",
      headers: {
        authorization: `Bearer ${edgeHubToken}`,
        "content-type": "application/json; charset=utf-8"
      },
      body: JSON.stringify(payload)
    });
    if (!resp.ok) {
      await resp.body?.cancel?.().catch(() => {
      });
      return null;
    }
    const data = await resp.json().catch(() => null);
    return new Response(
      JSON.stringify({
        ok: true,
        queued: true,
        pcAsleep: true,
        inboxId: data?.item?.id ?? data?.id ?? null,
        message: "PC asleep; task queued in josh-edge-hub for automatic delivery"
      }),
      {
        status: 202,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store"
        }
      }
    );
  } catch {
    return null;
  }
}
__name(tryQueuePaperclipFallback, "tryQueuePaperclipFallback");
async function fetchWithOptionalTimeout(url, init, timeoutMs) {
  if (!(timeoutMs > 0)) {
    return await fetch(url, init);
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}
__name(fetchWithOptionalTimeout, "fetchWithOptionalTimeout");
var index_default = {
  async fetch(request, env) {
    const incomingUrl = new URL(request.url);
    if (incomingUrl.pathname.startsWith("//") || incomingUrl.pathname.includes("\\")) {
      return new Response(JSON.stringify({ error: "invalid_path" }), {
        status: 400,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store"
        }
      });
    }
    const upstreamUrl = new URL(UPSTREAM_ORIGIN);
    upstreamUrl.pathname = incomingUrl.pathname;
    upstreamUrl.search = incomingUrl.search;
    if (upstreamUrl.origin !== UPSTREAM_ORIGIN) {
      return new Response(JSON.stringify({ error: "invalid_origin" }), {
        status: 400,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store"
        }
      });
    }
    const isWebSocket = (request.headers.get("upgrade") || "").toLowerCase() === "websocket";
    const headers = new Headers();
    for (const [name, value] of request.headers.entries()) {
      const lower = name.toLowerCase();
      if (lower.startsWith("cf-") || lower.startsWith("x-forwarded-")) {
        continue;
      }
      if (STRIPPED_REQUEST_HEADERS.has(lower) && !(isWebSocket && (lower === "upgrade" || lower === "connection"))) {
        continue;
      }
      headers.append(name, value);
    }
    if (isWebSocket) {
      headers.set("Upgrade", "websocket");
      headers.set("Connection", "Upgrade");
    }
    headers.set("X-Forwarded-Host", incomingUrl.host);
    headers.set("X-Forwarded-Proto", "https");
    const cfAccessClientId = env?.CF_ACCESS_CLIENT_ID?.trim();
    const cfAccessClientSecret = env?.CF_ACCESS_CLIENT_SECRET?.trim();
    if (cfAccessClientId && cfAccessClientSecret) {
      headers.set("CF-Access-Client-Id", cfAccessClientId);
      headers.set("CF-Access-Client-Secret", cfAccessClientSecret);
    }
    if (isWebSocket) {
      try {
        return await fetch(upstreamUrl.toString(), { method: "GET", headers });
      } catch {
        return new Response(JSON.stringify({ error: "upstream_unavailable" }), {
          status: 502,
          headers: {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "no-store"
          }
        });
      }
    }
    const method = request.method.toUpperCase();
    const hasBody = method !== "GET" && method !== "HEAD";
    const acceptHeader = (request.headers.get("accept") || "").toLowerCase();
    const contentTypeHeader = (request.headers.get("content-type") || "").toLowerCase();
    const isSse = incomingUrl.pathname.startsWith("/mcp") || acceptHeader.includes("text/event-stream");
    const isJsonContent = contentTypeHeader.includes("application/json") || contentTypeHeader.includes("+json");
    const allowQueueHeader = (request.headers.get("x-paperclip-allow-queue") || "").trim() === "1";
    const isQueueablePath = ISSUE_CREATE_PATH_RE.test(incomingUrl.pathname);
    const isFallbackCandidate = method === "POST" && !isSse && isJsonContent && incomingUrl.pathname.startsWith("/api/") && (isQueueablePath || allowQueueHeader);
    let bufferedBodyText = null;
    let upstreamBody = hasBody ? request.body : void 0;
    if (isFallbackCandidate) {
      const readResult = await readSmallRequestBodyOrStream(request, MAX_FALLBACK_BODY_BYTES);
      bufferedBodyText = readResult.bufferedBodyText;
      upstreamBody = bufferedBodyText !== null ? bufferedBodyText : readResult.streamBody;
    }
    const canQueueFallback = bufferedBodyText !== null && isAuthorizedPaperclipRequest(request, env);
    const simulateSleep = (request.headers.get("x-edge-simulate-sleep") || "").trim() === "1";
    if (canQueueFallback && simulateSleep) {
      const queuedResponse = await tryQueuePaperclipFallback(env, incomingUrl.pathname, bufferedBodyText);
      if (queuedResponse) {
        return queuedResponse;
      }
    }
    const canRetry = (method === "GET" || method === "HEAD") && !isSse;
    const timeoutMs = isSse ? 0 : NON_SSE_TIMEOUT_MS;
    const init = {
      method,
      headers,
      body: upstreamBody,
      redirect: "manual"
    };
    try {
      let upstreamResponse;
      try {
        upstreamResponse = await fetchWithOptionalTimeout(upstreamUrl.toString(), init, timeoutMs);
      } catch (err) {
        if (!canRetry) throw err;
        await sleep(RETRY_DELAY_MS);
        upstreamResponse = await fetchWithOptionalTimeout(upstreamUrl.toString(), init, timeoutMs);
      }
      if (canRetry && (upstreamResponse.status === 502 || upstreamResponse.status === 503)) {
        await upstreamResponse.body?.cancel?.().catch(() => {
        });
        await sleep(RETRY_DELAY_MS);
        upstreamResponse = await fetchWithOptionalTimeout(upstreamUrl.toString(), init, timeoutMs);
      }
      if (canQueueFallback && OFFLINE_STATUS_CODES.has(upstreamResponse.status)) {
        const queuedResponse = await tryQueuePaperclipFallback(env, incomingUrl.pathname, bufferedBodyText);
        if (queuedResponse) {
          await upstreamResponse.body?.cancel?.().catch(() => {
          });
          return queuedResponse;
        }
      }
      return new Response(upstreamResponse.body, {
        status: upstreamResponse.status,
        statusText: upstreamResponse.statusText,
        headers: upstreamResponse.headers
      });
    } catch (err) {
      if (canQueueFallback) {
        const queuedResponse = await tryQueuePaperclipFallback(env, incomingUrl.pathname, bufferedBodyText);
        if (queuedResponse) {
          return queuedResponse;
        }
      }
      const isTimeout = err?.name === "AbortError";
      return new Response(JSON.stringify({ error: isTimeout ? "upstream_timeout" : "upstream_unavailable" }), {
        status: isTimeout ? 504 : 502,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": "no-store"
        }
      });
    }
  }
};
export {
  index_default as default
};
//# sourceMappingURL=index.js.map
