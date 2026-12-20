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

type OutsideWatchUrlCheck =
  | { ok: true; parsed: URL; basePath: string }
  | { ok: false; reason: "invalid_url" | "not_allowed" };

/** Validate a raw outside-watch URL. Only https://hc-ping.com/<check> URLs (no credentials) are accepted. */
function checkOutsideWatchUrl(raw: string): OutsideWatchUrlCheck {
  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, reason: "invalid_url" };
  }
  const basePath = parsed.pathname.replace(/\/+$/, "");
  if (
    parsed.protocol !== "https:" ||
    parsed.host.toLowerCase() !== OUTSIDE_WATCH_HOST ||
    parsed.username ||
    parsed.password ||
    !basePath
  ) {
    return { ok: false, reason: "not_allowed" };
  }
  return { ok: true, parsed, basePath };
}

export type OutsideWatchState = "configured" | "not_set" | "invalid";

/**
 * Display-only: says whether the outside watch secret is present and accepted. Reads only whether
 * HEALTHCHECKS_HUB_PING_URL is set and passes the same check the ping uses; never returns or logs its value.
 */
export function outsideWatchState(env: Pick<Env, "HEALTHCHECKS_HUB_PING_URL"> | null | undefined): OutsideWatchState {
  const raw = typeof env?.HEALTHCHECKS_HUB_PING_URL === "string" ? env.HEALTHCHECKS_HUB_PING_URL.trim() : "";
  if (!raw) return "not_set";
  return checkOutsideWatchUrl(raw).ok ? "configured" : "invalid";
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

  const check = checkOutsideWatchUrl(raw);
  if (!check.ok) {
    console.log(
      check.reason === "invalid_url"
        ? "[outside-watch] ignored HEALTHCHECKS_HUB_PING_URL: invalid URL"
        : "[outside-watch] ignored HEALTHCHECKS_HUB_PING_URL: only https://hc-ping.com/<check> URLs are allowed",
    );
    return;
  }
  const { parsed, basePath } = check;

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
