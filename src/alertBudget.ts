import type { Env } from "./types";
import { checkStoreSendPatientData, matchesClinicalPolicy, redactSecrets } from "./security";
import { sendTelegramMessage } from "./telegram";
import { readEstopState } from "./estop";
import {
  cleanText,
  isAlertsToPaperclipEnabled,
  isHealthOnly,
  type AlertEventInput,
} from "./alertEvents";
import { getHubState } from "./state";

/**
 * Alert budget (B11 F22, JOSA-1070):
 * Keeps ALL Telegram routes; changes timing only.
 *
 * - INSTANT (sent immediately, exactly as today):
 *   outage, estop, guard_trip, phi_stop, secret_leak, failed_backup, failed_restore,
 *   plus any unclear/unrecognised type (fail-safe to INSTANT).
 * - ROUTINE (stored in KV as short fixed text with no payloads):
 *   guideline_update, health_audit, url_research, email_notice, routine_notice.
 *   Flushed once per day at 07:30 AWST (23:30 UTC) via the existing 5-minute cron:
 *   one Telegram message + one Paperclip task through the existing alert bridge, then cleared.
 * - Under ESTOP (active or fail-closed corrupt), keeps today's behaviour (send immediately).
 */

export const ALERT_DIGEST_KV_KEY = "alert-budget:digest:v1";
export const AWST_OFFSET_MS = 8 * 3600 * 1000;
export const DIGEST_HOUR_AWST = 7;
export const DIGEST_MINUTE_AWST = 30;
const MAX_DIGEST_ITEMS = 50;
const MAX_ITEM_TEXT_LEN = 120;

export type AlertUrgency = "INSTANT" | "ROUTINE";

export type InstantAlertType =
  | "outage"
  | "estop"
  | "guard_trip"
  | "phi_stop"
  | "secret_leak"
  | "failed_backup"
  | "failed_restore"
  | "unknown";

export type RoutineAlertType =
  | "guideline_update"
  | "health_audit"
  | "url_research"
  | "email_notice"
  | "routine_notice";

export type AlertCategory = InstantAlertType | RoutineAlertType;

const INSTANT_CATEGORIES = new Set<string>([
  "outage",
  "estop",
  "guard_trip",
  "phi_stop",
  "secret_leak",
  "failed_backup",
  "failed_restore",
  "unknown",
]);

const ROUTINE_CATEGORIES = new Set<string>([
  "guideline_update",
  "health_audit",
  "url_research",
  "email_notice",
  "routine_notice",
]);

export interface AlertBudgetOptions {
  /** Alert classification. Unset or unrecognised values default to INSTANT. */
  category?: AlertCategory | string;
  /** Short fixed text (no payloads) stored for ROUTINE alerts in the daily digest. */
  digestText?: string;
  /** Optional clock override for deterministic tests. */
  nowMs?: number;
}

export interface AlertDispatchResult {
  urgency: AlertUrgency;
  category: AlertCategory;
  action: "sent_instant" | "sent_estop" | "queued_digest" | "failed";
  sent: boolean;
  queued: boolean;
  error?: string;
}

export interface DigestItem {
  category: RoutineAlertType;
  text: string;
  at: number;
  count: number;
}

export interface AlertDigestState {
  last_sent_date: string | null;
  items: DigestItem[];
}

export interface DigestFlushResult {
  awstDate: string;
  due: boolean;
  sent: boolean;
  itemCount: number;
  telegramSent: boolean;
  paperclipRecorded: boolean;
  error?: string;
}

function normalizeCategory(category?: string | null): AlertCategory {
  const raw = typeof category === "string" ? category.trim().toLowerCase() : "";
  if (ROUTINE_CATEGORIES.has(raw)) return raw as RoutineAlertType;
  if (INSTANT_CATEGORIES.has(raw)) return raw as InstantAlertType;
  return "unknown";
}

/** Classify an alert category. Any unclear, empty, or unknown type defaults to INSTANT. */
export function classifyAlert(category?: string | null): AlertUrgency {
  const norm = normalizeCategory(category);
  return ROUTINE_CATEGORIES.has(norm) ? "ROUTINE" : "INSTANT";
}

/** Classify webhook alert types into alert budget categories; unclear defaults to unknown (INSTANT). */
export function classifyWebhookAlertCategory(
  source: string,
  eventType: string,
  summaryText = "",
): AlertCategory {
  const ev = eventType.trim().toLowerCase();
  const src = source.trim().toLowerCase();
  const combined = `${ev} ${summaryText}`.toLowerCase();

  if (ev.startsWith("secret_scanning_alert") || /\b(secret[\s_-]*leak|key[\s_-]*leak|leaked[\s_-]*(key|token|secret))\b/.test(combined)) {
    return "secret_leak";
  }
  if (
    ev.startsWith("code_scanning_alert") ||
    ev.startsWith("dependabot_alert") ||
    /\b(guard[\s_-]*(trip|tripped|block|blocked|fail)|policy[\s_-]*guard)\b/.test(combined)
  ) {
    return "guard_trip";
  }
  if (/\b(phi|patient[\s_-]*detail|clinical[\s_-]*policy|redacted_clinical_policy)\b/.test(combined)) {
    return "phi_stop";
  }
  if (/\bestop\b/.test(combined)) {
    return "estop";
  }
  if (/\brestore\b/.test(combined) && /\b(fail|failed|failure|error|corrupt)\b/.test(combined)) {
    return "failed_restore";
  }
  if (/\b(backup|snapshot)\b/.test(combined) && /\b(fail|failed|failure|missed|stale|error|too[\s_-]*small)\b/.test(combined)) {
    return "failed_backup";
  }
  if (/\b(tunnel|outage|down|unhealthy|offline|crash|fatal|502|503|504)\b/.test(combined)) {
    return "outage";
  }
  if (src === "github" && (ev.startsWith("pull_request.") || ev.startsWith("issues."))) {
    return "routine_notice";
  }
  return "unknown";
}

const FALLBACK_ROUTINE_TEXT: Record<RoutineAlertType, string> = {
  guideline_update: "Guideline update detected",
  health_audit: "Health audit completed",
  url_research: "URL research completed",
  email_notice: "Inbound email queued in inbox",
  routine_notice: "Routine hub notice",
};

/** Build a short, single-line fixed text safe for KV storage with zero secrets, PHI, or raw payloads. */
export function formatRoutineDigestText(category: RoutineAlertType, text: string): string {
  const singleLine = text.replace(/[\r\n\t]+/g, " ").replace(/\s+/g, " ").trim();
  if (!singleLine) return FALLBACK_ROUTINE_TEXT[category];
  if (checkStoreSendPatientData(singleLine).blocked || matchesClinicalPolicy(singleLine)) {
    return `${FALLBACK_ROUTINE_TEXT[category]} (details withheld)`;
  }
  const redacted = redactSecrets(singleLine)
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  if (!redacted) return FALLBACK_ROUTINE_TEXT[category];
  return redacted.slice(0, MAX_ITEM_TEXT_LEN);
}

/** Compute Perth AWST calendar date (YYYY-MM-DD) and the UTC epoch ms for that day's 07:30 AWST cutoff. */
export function awstDigestWindow(nowMs: number): { awstDate: string; cutoffMs: number } {
  const awst = new Date(nowMs + AWST_OFFSET_MS);
  const y = awst.getUTCFullYear();
  const m = awst.getUTCMonth();
  const d = awst.getUTCDate();
  const awstDate = `${y}-${String(m + 1).padStart(2, "0")}-${String(d).padStart(2, "0")}`;
  const cutoffMs = Date.UTC(y, m, d, DIGEST_HOUR_AWST, DIGEST_MINUTE_AWST, 0, 0) - AWST_OFFSET_MS;
  return { awstDate, cutoffMs };
}

function isValidDigestItem(raw: unknown): raw is DigestItem {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  const r = raw as Record<string, unknown>;
  return (
    typeof r.category === "string" &&
    ROUTINE_CATEGORIES.has(r.category) &&
    typeof r.text === "string" &&
    r.text.length > 0 &&
    typeof r.at === "number" &&
    Number.isFinite(r.at) &&
    typeof r.count === "number" &&
    Number.isInteger(r.count) &&
    r.count >= 1
  );
}

export async function readAlertDigestState(env: Env): Promise<AlertDigestState | null> {
  if (!env.OAUTH_KV || typeof env.OAUTH_KV.get !== "function") return null;
  let raw: string | null;
  try {
    raw = await env.OAUTH_KV.get(ALERT_DIGEST_KV_KEY);
  } catch {
    return null;
  }
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Partial<AlertDigestState>;
    if (!parsed || typeof parsed !== "object") return null;
    const lastSent = typeof parsed.last_sent_date === "string" ? parsed.last_sent_date : null;
    const items = Array.isArray(parsed.items) ? parsed.items.filter(isValidDigestItem).slice(0, MAX_DIGEST_ITEMS) : [];
    return { last_sent_date: lastSent, items };
  } catch {
    return null;
  }
}

async function queueRoutineDigestItem(
  env: Env,
  category: RoutineAlertType,
  text: string,
  nowMs: number,
): Promise<boolean> {
  if (!env.OAUTH_KV || typeof env.OAUTH_KV.get !== "function" || typeof env.OAUTH_KV.put !== "function") {
    return false;
  }
  const safeText = formatRoutineDigestText(category, text);
  const current = (await readAlertDigestState(env)) ?? { last_sent_date: null, items: [] };
  const items = current.items.slice();
  const { cutoffMs } = awstDigestWindow(nowMs);
  // Collapse identical lines within the same digest bucket (before vs after today's 07:30 cutoff).
  const isBeforeCutoff = nowMs <= cutoffMs;
  const existingIdx = items.findIndex(
    (item) => item.category === category && item.text === safeText && (item.at <= cutoffMs) === isBeforeCutoff,
  );
  if (existingIdx >= 0) {
    items[existingIdx] = {
      ...items[existingIdx],
      count: items[existingIdx].count + 1,
      at: Math.min(items[existingIdx].at, nowMs),
    };
  } else if (items.length < MAX_DIGEST_ITEMS) {
    items.push({ category, text: safeText, at: nowMs, count: 1 });
  } else {
    // Bounded store: fold overflow into the final summary slot.
    items[items.length - 1] = {
      ...items[items.length - 1],
      count: items[items.length - 1].count + 1,
    };
  }
  try {
    await env.OAUTH_KV.put(ALERT_DIGEST_KV_KEY, JSON.stringify({ last_sent_date: current.last_sent_date, items }));
    return true;
  } catch {
    return false;
  }
}

/**
 * Route a Telegram alert through the alert budget:
 * - INSTANT (or unclear) sends immediately as today.
 * - ROUTINE under active/corrupt ESTOP sends immediately as today.
 * - ROUTINE otherwise queues short fixed text in KV for the 07:30 AWST daily digest.
 */
export async function dispatchTelegramAlert(
  env: Env,
  text: string,
  options: AlertBudgetOptions = {},
): Promise<AlertDispatchResult> {
  const category = normalizeCategory(options.category);
  const urgency = classifyAlert(category);
  const nowMs = options.nowMs ?? Date.now();

  if (urgency === "INSTANT") {
    const res = await sendTelegramMessage(env, text);
    return {
      urgency,
      category,
      action: res.ok ? "sent_instant" : "failed",
      sent: res.ok,
      queued: false,
      ...(res.error ? { error: res.error } : {}),
    };
  }

  const estop = await readEstopState(env, nowMs).catch(() => ({
    stopped: true,
    corrupt: true,
  }));
  if (estop.stopped || estop.corrupt) {
    const res = await sendTelegramMessage(env, text);
    return {
      urgency,
      category,
      action: res.ok ? "sent_estop" : "failed",
      sent: res.ok,
      queued: false,
      ...(res.error ? { error: res.error } : {}),
    };
  }

  const digestSource = options.digestText ?? FALLBACK_ROUTINE_TEXT[category as RoutineAlertType];
  const queued = await queueRoutineDigestItem(env, category as RoutineAlertType, digestSource, nowMs);
  if (queued) {
    return {
      urgency,
      category,
      action: "queued_digest",
      sent: false,
      queued: true,
    };
  }

  // KV unavailable or write failed: fail safe by sending immediately rather than dropping an alert.
  const fallback = await sendTelegramMessage(env, text);
  return {
    urgency,
    category,
    action: fallback.ok ? "sent_instant" : "failed",
    sent: fallback.ok,
    queued: false,
    ...(fallback.error ? { error: fallback.error } : {}),
  };
}

/**
 * Daily 07:30 AWST (23:30 UTC) digest flush, called from the existing 5-minute cron.
 * Sends ONE Telegram message + records ONE Paperclip alert event through the existing alert bridge,
 * then clears the flushed items. Empty days send nothing and perform zero KV writes.
 */
export async function flushAlertDigest(env: Env, nowMs = Date.now()): Promise<DigestFlushResult> {
  const { awstDate, cutoffMs } = awstDigestWindow(nowMs);
  const due = nowMs >= cutoffMs;
  if (!due) {
    return { awstDate, due: false, sent: false, itemCount: 0, telegramSent: false, paperclipRecorded: false };
  }

  const state = await readAlertDigestState(env);
  if (!state || state.items.length === 0) {
    return { awstDate, due: true, sent: false, itemCount: 0, telegramSent: false, paperclipRecorded: false };
  }
  if (state.last_sent_date === awstDate) {
    return { awstDate, due: true, sent: false, itemCount: 0, telegramSent: false, paperclipRecorded: false };
  }

  const eligible = state.items.filter((item) => item.at <= cutoffMs);
  const remaining = state.items.filter((item) => item.at > cutoffMs);
  if (eligible.length === 0) {
    return { awstDate, due: true, sent: false, itemCount: 0, telegramSent: false, paperclipRecorded: false };
  }

  const totalCount = eligible.reduce((sum, item) => sum + item.count, 0);
  const header = `Daily Edge Hub digest (${awstDate} 07:30 AWST, ${totalCount} ${totalCount === 1 ? "item" : "items"}):`;
  const lines = eligible.map((item) =>
    item.count > 1 ? `- ${item.text} (x${item.count})` : `- ${item.text}`,
  );
  const digestText = [header, ...lines].join("\n").slice(0, 3500);

  let paperclipRecorded = false;
  const estop = await readEstopState(env, nowMs).catch(() => ({ stopped: true, corrupt: true }));
  const viaPaperclip = isAlertsToPaperclipEnabled(env) && !isHealthOnly(env);
  if (viaPaperclip && !estop.stopped && !estop.corrupt && env.HUB_STATE) {
    const hubState = getHubState(env);
    if (typeof hubState?.recordAlertEvent === "function") {
      const ev: AlertEventInput = {
        eventId: `alert-digest:${awstDate}`,
        sourceKey: `alert-digest:${awstDate}`,
        op: "open",
        kind: "digest",
        priority: "medium",
        title: cleanText(`Daily Edge Hub alert digest (${awstDate})`, 140),
        detail: cleanText(digestText, 3500),
      };
      await hubState.recordAlertEvent(ev, { suppressRepeatOpen: true });
      paperclipRecorded = true;
    }
  }

  const tgRes = await sendTelegramMessage(env, digestText);
  if (!tgRes.ok) {
    return {
      awstDate,
      due: true,
      sent: false,
      itemCount: eligible.length,
      telegramSent: false,
      paperclipRecorded,
      error: tgRes.error,
    };
  }

  if (env.OAUTH_KV && typeof env.OAUTH_KV.put === "function") {
    const nextState: AlertDigestState = {
      last_sent_date: awstDate,
      items: remaining,
    };
    await env.OAUTH_KV.put(ALERT_DIGEST_KV_KEY, JSON.stringify(nextState));
  }

  return {
    awstDate,
    due: true,
    sent: true,
    itemCount: eligible.length,
    telegramSent: true,
    paperclipRecorded,
  };
}
