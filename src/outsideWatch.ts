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

const FAILED_RUN_KEY = "outside-watch:failed-run:v1";

/** A failed run is remembered for this many runs after it. */
const FAILED_RUN_WINDOW = 3;

/**
 * Report one 5-minute run. A failed run sends /fail when any of the three runs before it also failed, and nothing
 * otherwise, so one brief blip never pages but failing every second run does. A dead hub still pages, because its pings
 * stop. If the last failure can't be remembered, this one is reported at once.
 */
export async function reportRunToOutsideWatch(
  env: Pick<Env, "HEALTHCHECKS_HUB_PING_URL" | "OAUTH_KV">,
  ok: boolean,
  /** For a failure that has had its second chance, or whose step doesn't run again in the next run. */
  failNow = false,
): Promise<void> {
  if (outsideWatchState(env) === "configured" && env.OAUTH_KV) {
    try {
      // How many good runs there have been since the last failed one.
      const kept = await env.OAUTH_KV.get(FAILED_RUN_KEY);
      const failedBefore = kept !== null;
      const goodRuns = (Number(kept) || 0) + 1;
      if (ok && failedBefore) {
        if (goodRuns >= FAILED_RUN_WINDOW) await env.OAUTH_KV.delete(FAILED_RUN_KEY);
        else await env.OAUTH_KV.put(FAILED_RUN_KEY, String(goodRuns));
      }
      if (!ok && kept !== "0") await env.OAUTH_KV.put(FAILED_RUN_KEY, "0");
      if (!ok && !failedBefore) {
        if (!failNow) {
          console.log("[outside-watch] first failed run; no ping sent");
          return;
        }
      }
    } catch {
      console.log("[outside-watch] failed-run record unavailable");
    }
  }
  await pingOutsideWatch(env, ok);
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
