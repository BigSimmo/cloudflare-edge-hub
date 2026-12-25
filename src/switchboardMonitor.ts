import type { Env } from "./types";

const KEY = "switchboard/monitor/heartbeat.json";
const QUIET_MS = 5 * 60_000;

interface Heartbeat {
  lastHeartbeatAt: string;
  outageOpenedAt: string | null;
}

const BACKUP_MAX_AGE_MS = 48 * 60 * 60_000;

function day(timeMs: number): string {
  return new Date(timeMs).toISOString().slice(0, 10);
}

/**
 * A snapshot is stored under its own SHA-256, so an object can only ever be rewritten with the
 * same bytes. Overlapping requests for one day cannot replace each other's snapshot.
 */
export function switchboardBackupKey(timeMs: number, sha256Hex: string): string {
  return `switchboard/receipts/${day(timeMs)}/${sha256Hex}.json`;
}

/**
 * The day's single commit point. Created once, only after a snapshot was read back and matched,
 * and never replaced. Its metadata names that snapshot's key.
 */
export function switchboardBackupVerifiedKey(timeMs: number): string {
  return `switchboard/receipts/${day(timeMs)}.verified`;
}

/** The key of the day's verified snapshot, or null. A snapshot without the marker proves nothing. */
export async function switchboardBackupVerified(bucket: R2Bucket, timeMs: number): Promise<string | null> {
  const key = (await bucket.head(switchboardBackupVerifiedKey(timeMs)))?.customMetadata?.key;
  const prefix = `switchboard/receipts/${day(timeMs)}/`;
  if (typeof key !== "string" || !key.startsWith(prefix) || !/^[0-9a-f]{64}\.json$/.test(key.slice(prefix.length))) return null;
  return await bucket.head(key) ? key : null;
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
