import defaultQuietHours from "../quiet-hours.json" with { type: "json" };

/**
 * Shared quiet-hours check (Package 11, aligned with ai-rules/quiet-hours.json and
 * agent-estate vm/services/quiet-hours.mjs).
 *
 * - Default window: 21:00-07:00 AWST (UTC+8, no DST).
 * - Fails open (returns false = do not hold) when config or timestamp is missing, unreadable, or corrupt.
 * - Never holds ESTOP, safety/critical/security alerts, owner/direct replies, or unclassified alerts.
 */

export const AWST_OFFSET_MS = 8 * 60 * 60 * 1000;
const HHMM_RE = /^([01]\d|2[0-3]):([0-5]\d)$/;

export const DEFAULT_QUIET_HOURS_CONFIG: QuietHoursRawConfig = defaultQuietHours;

export const NEVER_HOLD_CATEGORIES: ReadonlySet<string> = new Set([
  // Canonical vm/services/quiet-hours.mjs categories
  "estop",
  "safety",
  "safety_alert",
  "safety-alert",
  "red",
  "critical",
  "direct_reply",
  "direct-reply",
  "reply",
  // Package 11 owner-reply / security aliases
  "security",
  "reply_to_josh",
  "reply-to-josh",
  "owner_reply",
  "owner-reply",
  // edge-platform alertBudget.ts INSTANT categories (fail-safe: never hold)
  "outage",
  "dead_man",
  "guard_trip",
  "phi_stop",
  "secret_leak",
  "failed_backup",
  "failed_restore",
  "unknown",
]);

export interface QuietHoursRawConfig {
  tz?: unknown;
  start?: unknown;
  end?: unknown;
  shifts?: unknown;
}

export interface ParsedQuietHours {
  tz: "AWST";
  start: string;
  end: string;
  startMin: number;
  endMin: number;
  shifts: unknown[];
}

function parseMinutes(value: unknown): number | null {
  if (typeof value !== "string") return null;
  const m = HHMM_RE.exec(value.trim());
  if (!m) return null;
  return Number(m[1]) * 60 + Number(m[2]);
}

/** Validate and normalize a quiet-hours config object or JSON string. Returns null if missing/corrupt. */
export function parseQuietHours(config: unknown): ParsedQuietHours | null {
  try {
    let raw: unknown = config;
    if (typeof raw === "string") {
      if (!raw.trim()) return null;
      raw = JSON.parse(raw);
    }
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
    const obj = raw as QuietHoursRawConfig;
    if (typeof obj.tz !== "string" || obj.tz.trim().toUpperCase() !== "AWST") return null;
    const startMin = parseMinutes(obj.start);
    const endMin = parseMinutes(obj.end);
    if (startMin === null || endMin === null) return null;
    if (startMin === endMin) return null;
    const shifts = Array.isArray(obj.shifts) ? obj.shifts : [];
    return {
      tz: "AWST",
      start: (obj.start as string).trim(),
      end: (obj.end as string).trim(),
      startMin,
      endMin,
      shifts,
    };
  } catch {
    return null;
  }
}

/** Return minutes since midnight in Perth AWST (UTC+8), or null for an invalid timestamp. */
export function awstMinutesOfDay(now: Date | number | string): number | null {
  const ms =
    now instanceof Date
      ? now.getTime()
      : typeof now === "number"
        ? now
        : Date.parse(String(now));
  if (!Number.isFinite(ms)) return null;
  const d = new Date(ms + AWST_OFFSET_MS);
  return d.getUTCHours() * 60 + d.getUTCMinutes();
}

/**
 * Determine whether a notification of `category` should be held during quiet hours.
 *
 * - Passing 2 arguments uses the bundled canonical `quiet-hours.json`.
 * - Passing an explicit 3rd argument (including `undefined`, `null`, or corrupt JSON) validates that
 *   value and fails open (`false`) if missing or invalid.
 * - Empty/whitespace/unclassified and all `NEVER_HOLD_CATEGORIES` always return `false`.
 */
export function shouldHold(
  category: string | null | undefined,
  now: Date | number | string = Date.now(),
  ...configArg: [config?: unknown]
): boolean {
  const normCat = String(category ?? "").trim().toLowerCase();
  if (!normCat || NEVER_HOLD_CATEGORIES.has(normCat)) return false;

  const rawConfig = configArg.length > 0 ? configArg[0] : defaultQuietHours;
  const cfg = parseQuietHours(rawConfig);
  if (!cfg) return false; // fail-open when missing or corrupt

  const minute = awstMinutesOfDay(now);
  if (minute === null) return false;

  if (cfg.startMin > cfg.endMin) {
    // Overnight window, e.g. 21:00 -> 07:00
    return minute >= cfg.startMin || minute < cfg.endMin;
  }
  return minute >= cfg.startMin && minute < cfg.endMin;
}
