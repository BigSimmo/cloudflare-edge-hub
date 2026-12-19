import { redactSecrets } from "./security";
import type { Env } from "./types";

export const OUTSIDE_WATCH_HOST = "hc-ping.com";
export const OUTSIDE_WATCH_TIMEOUT_MS = 10_000;

function sanitizeErrorMessage(err: unknown, secretsToStrip: string[]): string {
  let msg = err instanceof Error ? err.message : String(err);
  for (const s of secretsToStrip) {
    if (s) msg = msg.split(s).join("[redacted-url]");
  }
  return redactSecrets(msg);
}

/**
 * Ping an external Healthchecks.io monitor at the end of the 5-minute hub cycle.
 * Only allows https://hc-ping.com/<check> URLs; unset secret is a silent no-op; never throws.
 */
export async function pingOutsideWatch(
  env: Pick<Env, "HEALTHCHECKS_HUB_PING_URL">,
  ok: boolean,
  opts?: { timeoutMs?: number },
): Promise<void> {
  const raw = typeof env?.HEALTHCHECKS_HUB_PING_URL === "string" ? env.HEALTHCHECKS_HUB_PING_URL.trim() : "";
  if (!raw) return;

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    console.log("[outside-watch] ignored HEALTHCHECKS_HUB_PING_URL: invalid URL");
    return;
  }

  const basePath = parsed.pathname.replace(/\/+$/, "");
  if (
    parsed.protocol !== "https:" ||
    parsed.host.toLowerCase() !== OUTSIDE_WATCH_HOST ||
    parsed.username ||
    parsed.password ||
    !basePath
  ) {
    console.log("[outside-watch] ignored HEALTHCHECKS_HUB_PING_URL: only https://hc-ping.com/<check> URLs are allowed");
    return;
  }

  const target = new URL(parsed.toString());
  target.pathname = ok ? basePath : `${basePath}/fail`;
  target.hash = "";
  const targetStr = target.toString();

  const timeoutMs =
    typeof opts?.timeoutMs === "number" && opts.timeoutMs > 0 ? opts.timeoutMs : OUTSIDE_WATCH_TIMEOUT_MS;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  try {
    const res = await fetch(targetStr, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
    });
    await res.body?.cancel().catch(() => {});
    if (!res.ok) {
      console.log(`[outside-watch] ping (${ok ? "ok" : "fail"}) returned HTTP ${res.status}`);
    }
  } catch (err) {
    const safeErr = sanitizeErrorMessage(err, [targetStr, raw, basePath]);
    console.log(`[outside-watch] ping (${ok ? "ok" : "fail"}) failed: ${safeErr}`);
  } finally {
    clearTimeout(timer);
  }
}
