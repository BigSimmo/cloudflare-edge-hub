import type { Env } from "./types";
import { assertSafePublicUrl, jsonResponse } from "./security";

export type BrowserQuickAction = "markdown" | "content" | "screenshot" | "pdf" | "links";

export async function runBrowserAction(
  env: Env,
  action: BrowserQuickAction,
  rawUrl: string,
  options: Record<string, unknown> = {},
): Promise<Response> {
  const safeUrl = assertSafePublicUrl(rawUrl);
  if (!env.BROWSER || typeof env.BROWSER.quickAction !== "function") {
    return jsonResponse({ error: "browser_binding_unavailable" }, 503);
  }

  const payload: Record<string, unknown> = { url: safeUrl.toString() };
  if (action === "screenshot" && options.fullPage !== undefined) {
    payload.screenshotOptions = { fullPage: Boolean(options.fullPage) };
  }
  if (action === "pdf") {
    payload.pdfOptions = {
      format: typeof options.format === "string" ? options.format : "A4",
      printBackground: options.printBackground !== false,
    };
  }
  if (action === "links") {
    payload.visibleLinksOnly = options.visibleLinksOnly !== false;
    if (options.excludeExternalLinks !== undefined) {
      payload.excludeExternalLinks = Boolean(options.excludeExternalLinks);
    }
  }

  const upstream = await env.BROWSER.quickAction(action, payload);
  if (!upstream.ok) {
    const errBody = await upstream.text().catch(() => "");
    return jsonResponse(
      {
        error: "browser_action_failed",
        action,
        status: upstream.status,
        detail: errBody.slice(0, 500),
      },
      upstream.status >= 400 ? upstream.status : 502,
    );
  }

  const ct = upstream.headers.get("content-type") || "application/octet-stream";
  if (action === "screenshot" || action === "pdf") {
    return new Response(upstream.body, {
      status: 200,
      headers: {
        "content-type": ct,
        "cache-control": "no-store",
      },
    });
  }

  const text = await upstream.text();
  return jsonResponse({
    ok: true,
    action,
    url: safeUrl.toString(),
    contentType: ct,
    result: ct.includes("application/json") ? safeJsonParse(text) : text,
  });
}

export async function renderMarkdownText(env: Env, rawUrl: string): Promise<string> {
  const resp = await runBrowserAction(env, "markdown", rawUrl);
  if (!resp.ok) {
    const errText = await resp.text().catch(() => `HTTP ${resp.status}`);
    throw new Error(`Browser markdown failed for ${rawUrl}: ${errText}`);
  }
  const data = (await resp.json()) as { result?: unknown };
  if (typeof data.result === "string") return data.result;
  if (data.result && typeof data.result === "object" && "result" in data.result) {
    return String((data.result as { result: unknown }).result || "");
  }
  return JSON.stringify(data.result ?? "");
}

function safeJsonParse(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}
