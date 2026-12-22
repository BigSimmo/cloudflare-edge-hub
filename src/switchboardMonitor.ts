import type { Env } from "./types";

const KEY = "switchboard/monitor/heartbeat.json";
const QUIET_MS = 5 * 60_000;

interface Heartbeat {
  lastHeartbeatAt: string;
  outageOpenedAt: string | null;
}

const BACKUP_MAX_AGE_MS = 48 * 60 * 60_000;

export function switchboardBackupKey(timeMs: number): string {
  return `switchboard/receipts/${new Date(timeMs).toISOString().slice(0, 10)}.json`;
}

/** Written only after a day's backup was read back and matched. It names that object's ETag. */
export function switchboardBackupVerifiedKey(timeMs: number): string {
  return `switchboard/receipts/${new Date(timeMs).toISOString().slice(0, 10)}.verified`;
}

/**
 * True only while the marker names the object that is stored now. A marker left behind by an
 * overlapping write that replaced the object proves nothing, and neither does the object alone.
 */
export async function switchboardBackupVerified(bucket: R2Bucket, timeMs: number): Promise<boolean> {
  const [marker, backup] = await Promise.all([
    bucket.head(switchboardBackupVerifiedKey(timeMs)), bucket.head(switchboardBackupKey(timeMs)),
  ]);
  const etag = marker?.customMetadata?.etag;
  return typeof etag === "string" && etag !== "" && backup?.etag === etag;
}

function isoTime(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const ms = Date.parse(value);
  return Number.isFinite(ms) && new Date(ms).toISOString() === value;
}

// Null means the stored state is corrupt. R2 read errors from get() still throw.
async function parseHeartbeat(object: R2ObjectBody): Promise<Heartbeat | null> {
  try {
    const value = await object.json<Heartbeat>();
    return isoTime(value?.lastHeartbeatAt) ? value : null;
  } catch {
    return null;
  }
}

async function loadHeartbeat(bucket: R2Bucket): Promise<{ heartbeat: Heartbeat; firstHeartbeatAt: string } | null> {
  const object = await bucket.get(KEY);
  if (!object) return null;
  const heartbeat = await parseHeartbeat(object);
  if (!heartbeat) throw new Error("Switchboard monitor state is corrupt");
  const first = object.customMetadata?.firstHeartbeatAt;
  return { heartbeat, firstHeartbeatAt: isoTime(first) ? first : heartbeat.lastHeartbeatAt };
}

export async function readSwitchboardHeartbeat(env: Env): Promise<Heartbeat | null> {
  if (!env.BACKUPS_R2) throw new Error("Switchboard monitor storage unavailable");
  return (await loadHeartbeat(env.BACKUPS_R2))?.heartbeat ?? null;
}

/** Panel state. A verified backup dated today or yesterday (UTC) is at most 48 hours old. */
export async function readSwitchboardWatch(env: Env, nowMs: number): Promise<{ heartbeat: Heartbeat | null; backupOverdue: boolean }> {
  const bucket = env.BACKUPS_R2;
  if (!bucket) throw new Error("Switchboard monitor storage unavailable");
  const state = await loadHeartbeat(bucket);
  if (!state) return { heartbeat: null, backupOverdue: false };
  let backupOverdue = nowMs - Date.parse(state.firstHeartbeatAt) > BACKUP_MAX_AGE_MS;
  if (backupOverdue) {
    const found = await Promise.all([0, 86_400_000].map(ago => switchboardBackupVerified(bucket, nowMs - ago)));
    backupOverdue = !found.some(Boolean);
  }
  return { heartbeat: state.heartbeat, backupOverdue };
}

async function updateHeartbeat(env: Env, nowMs: number, record: boolean): Promise<boolean> {
  const bucket = env.BACKUPS_R2;
  if (!bucket) {
    if (record) throw new Error("Switchboard monitor storage unavailable");
    return false;
  }

  const now = new Date(nowMs).toISOString();
  for (let attempt = 0; attempt < 4; attempt++) {
    const object = await bucket.get(KEY);
    const current = object ? await parseHeartbeat(object) : null;
    // A fresh pulse replaces corrupt state; the scheduled check reports it instead.
    if (object && !current && !record) throw new Error("Switchboard monitor state is corrupt");
    let next: Heartbeat;
    if (record) {
      if (current && Date.parse(current.lastHeartbeatAt) >= nowMs) return false;
      next = { lastHeartbeatAt: now, outageOpenedAt: null };
    } else {
      if (!current || current.outageOpenedAt || nowMs - Date.parse(current.lastHeartbeatAt) < QUIET_MS) return false;
      next = { lastHeartbeatAt: current.lastHeartbeatAt, outageOpenedAt: now };
    }

    // A newer heartbeat or another check may have changed the state since this read.
    const onlyIf = object ? { etagMatches: object.etag } : { etagDoesNotMatch: "*" };
    // Metadata keeps the first pulse time without changing the stored JSON.
    const first = object?.customMetadata?.firstHeartbeatAt;
    const customMetadata = { firstHeartbeatAt: isoTime(first) ? first : current?.lastHeartbeatAt ?? now };
    if (await bucket.put(KEY, JSON.stringify(next), { onlyIf, customMetadata })) return true;
  }
  throw new Error("Switchboard monitor state changed concurrently");
}

export async function recordSwitchboardHeartbeat(env: Env, nowMs: number): Promise<void> {
  await updateHeartbeat(env, nowMs, true);
}

export async function checkSwitchboardHeartbeat(env: Env, nowMs: number): Promise<boolean> {
  return updateHeartbeat(env, nowMs, false);
}
