import type { Env } from "./types";
import { sendTelegramAlert } from "./monitor";
import { listBackups } from "./backups";

/**
 * Missed-backup alarm for the Paperclip board (JOSA-307 change 1 / JOSA-316).
 *
 * The Paperclip VM uploads one encrypted dump per night to the R2 bucket
 * `paperclip-backups` under `daily/`. This check reads object metadata only
 * (names, upload times, sizes; never the contents) and raises one Telegram
 * alert per problem episode, plus one "recovered" message when a good backup
 * lands again. It needs no PC and no new credential: only an R2 binding.
 */

export const PAPERCLIP_BACKUP_PREFIX = "daily/";
export const PAPERCLIP_BACKUP_MAX_AGE_HOURS = 26;
/** A dump smaller than this fraction of the recent largest is treated as suspect (e.g. an empty database). */
export const PAPERCLIP_BACKUP_MIN_SIZE_RATIO = 0.5;
export const PAPERCLIP_BACKUP_STATE_KEY = "paperclip_backup_freshness_v1";
const RECENT_WINDOW = 7;
const HUB_SNAPSHOT_ALERT_KEY = "hub_snapshot_alert_active";
// The PC uploads weekly. Allow two hours for the scheduled upload to finish.
const HUB_SNAPSHOT_MAX_AGE_HOURS = 7 * 24 + 2;

export async function checkHubSnapshotFreshness(env: Env, nowMs = Date.now()): Promise<void> {
  const kv = env.OAUTH_KV;
  if (!kv) throw new Error("Hub snapshot alarm state is unavailable");

  const [newest] = await listBackups(env, 1);
  const createdMs = newest ? Date.parse(newest.created_at) : NaN;
  const ageHours = (nowMs - createdMs) / 3_600_000;
  const stale = !Number.isFinite(ageHours) || ageHours < 0 || ageHours > HUB_SNAPSHOT_MAX_AGE_HOURS;
  const alertActive = (await kv.get(HUB_SNAPSHOT_ALERT_KEY)) === "1";
  if (stale === alertActive) return;

  const message = stale
    ? "RED: Edge Hub has no fresh encrypted snapshot. Check the weekly Estate_Edge_Hub_Backup task and the Hub snapshot listing."
    : "OK: A fresh encrypted Edge Hub snapshot is available.";
  if (await sendTelegramAlert(env, message, { category: "failed_backup", nowMs })) {
    await kv.put(HUB_SNAPSHOT_ALERT_KEY, stale ? "1" : "0");
  }
}

export type PaperclipBackupProblem = "binding_missing" | "no_backups" | "stale" | "too_small" | null;

export interface PaperclipBackupCheckResult {
  ok: boolean;
  problem: PaperclipBackupProblem;
  checkedAt: string;
  newestKey: string | null;
  newestUploadedAt: string | null;
  newestSizeBytes: number | null;
  ageHours: number | null;
  objectCount: number;
  recentMaxSizeBytes: number | null;
  alertSent: boolean;
  recoverySent: boolean;
  dryRun: boolean;
}

interface StoredState {
  alerted_problem: PaperclipBackupProblem;
  alerted_key: string | null;
  alerted_at: string | null;
  last_result_ok: boolean;
  last_checked_at: string;
  last_newest_key: string | null;
}

interface ListedObject {
  key: string;
  uploadedMs: number;
  size: number;
}

async function listAllDaily(bucket: R2Bucket): Promise<ListedObject[]> {
  const out: ListedObject[] = [];
  let cursor: string | undefined;
  // Hard stop so a misbehaving listing can never loop forever (1000 keys/page).
  for (let page = 0; page < 50; page++) {
    const res = await bucket.list({ prefix: PAPERCLIP_BACKUP_PREFIX, cursor, limit: 1000 });
    for (const obj of res.objects) {
      const uploadedMs = obj.uploaded instanceof Date ? obj.uploaded.getTime() : Date.parse(String(obj.uploaded));
      if (!Number.isFinite(uploadedMs)) continue;
      out.push({ key: obj.key, uploadedMs, size: Number(obj.size) || 0 });
    }
    if (!res.truncated) break;
    cursor = (res as { cursor?: string }).cursor;
    if (!cursor) break;
  }
  return out;
}

async function readState(env: Env): Promise<StoredState | null> {
  if (!env.OAUTH_KV) return null;
  const raw = await env.OAUTH_KV.get(PAPERCLIP_BACKUP_STATE_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as StoredState;
  } catch {
    return null;
  }
}

function describe(problem: PaperclipBackupProblem, r: PaperclipBackupCheckResult): string {
  switch (problem) {
    case "binding_missing":
      return "RED: Paperclip backup check cannot run: the edge hub has no binding to the paperclip-backups bucket.";
    case "no_backups":
      return "RED: No Paperclip backups found in the paperclip-backups bucket (daily/). The nightly backup may not be running.";
    case "stale":
      return `RED: Paperclip backup missed. Newest backup is ${r.ageHours}h old (${r.newestKey}, uploaded ${r.newestUploadedAt}); expected one every night. Check the Paperclip VM backup job.`;
    case "too_small":
      return `RED: Newest Paperclip backup looks too small (${r.newestSizeBytes} bytes vs ${r.recentMaxSizeBytes} bytes recently; ${r.newestKey}). It may be empty or partial.`;
    default:
      return "";
  }
}

export async function checkPaperclipBackupFreshness(
  env: Env,
  options: { nowMs?: number; maxAgeHours?: number; notify?: boolean } = {},
): Promise<PaperclipBackupCheckResult> {
  const nowMs = options.nowMs ?? Date.now();
  const maxAgeHours = options.maxAgeHours ?? PAPERCLIP_BACKUP_MAX_AGE_HOURS;
  const notify = options.notify !== false;
  const result: PaperclipBackupCheckResult = {
    ok: false,
    problem: null,
    checkedAt: new Date(nowMs).toISOString(),
    newestKey: null,
    newestUploadedAt: null,
    newestSizeBytes: null,
    ageHours: null,
    objectCount: 0,
    recentMaxSizeBytes: null,
    alertSent: false,
    recoverySent: false,
    dryRun: !notify,
  };

  const bucket = env.PAPERCLIP_BACKUPS_R2;
  if (!bucket || typeof bucket.list !== "function") {
    result.problem = "binding_missing";
  } else {
    const objects = await listAllDaily(bucket);
    result.objectCount = objects.length;
    if (objects.length === 0) {
      result.problem = "no_backups";
    } else {
      objects.sort((a, b) => b.uploadedMs - a.uploadedMs);
      const newest = objects[0];
      result.newestKey = newest.key;
      result.newestUploadedAt = new Date(newest.uploadedMs).toISOString();
      result.newestSizeBytes = newest.size;
      result.ageHours = Math.round(((nowMs - newest.uploadedMs) / 3_600_000) * 10) / 10;
      const previous = objects.slice(1, 1 + RECENT_WINDOW);
      result.recentMaxSizeBytes = previous.length ? Math.max(...previous.map((o) => o.size)) : null;
      if (nowMs - newest.uploadedMs > maxAgeHours * 3_600_000) {
        result.problem = "stale";
      } else if (
        result.recentMaxSizeBytes !== null &&
        newest.size < result.recentMaxSizeBytes * PAPERCLIP_BACKUP_MIN_SIZE_RATIO
      ) {
        result.problem = "too_small";
      } else {
        result.ok = true;
      }
    }
  }

  if (!notify) return result;

  const prior = await readState(env);
  const episodeKey = result.newestKey;
  if (!result.ok) {
    const alreadyAlerted = prior?.alerted_problem === result.problem && prior?.alerted_key === episodeKey;
    if (!alreadyAlerted) {
      result.alertSent = await sendTelegramAlert(env, describe(result.problem, result), { category: "failed_backup", nowMs });
    }
  } else if (prior?.alerted_problem) {
    result.recoverySent = await sendTelegramAlert(
      env,
      `OK: Paperclip backups recovered. Newest backup ${result.newestKey} (${result.newestSizeBytes} bytes, ${result.ageHours}h old).`,
      { category: "failed_backup", nowMs },
    );
  }

  if (env.OAUTH_KV) {
    const keepAlert = !result.ok && (result.alertSent || (prior?.alerted_problem === result.problem && prior?.alerted_key === episodeKey));
    const next: StoredState = {
      alerted_problem: keepAlert ? result.problem : result.ok ? null : (prior?.alerted_problem ?? null),
      alerted_key: keepAlert ? episodeKey : result.ok ? null : (prior?.alerted_key ?? null),
      alerted_at: result.alertSent ? result.checkedAt : keepAlert ? (prior?.alerted_at ?? null) : result.ok ? null : (prior?.alerted_at ?? null),
      last_result_ok: result.ok,
      last_checked_at: result.checkedAt,
      last_newest_key: result.newestKey,
    };
    // If the recovery message failed to send, keep the alert so we try again next run.
    if (result.ok && prior?.alerted_problem && !result.recoverySent) {
      next.alerted_problem = prior.alerted_problem;
      next.alerted_key = prior.alerted_key;
      next.alerted_at = prior.alerted_at;
    }
    await env.OAUTH_KV.put(PAPERCLIP_BACKUP_STATE_KEY, JSON.stringify(next));
  }
  return result;
}
