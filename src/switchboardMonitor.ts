import type { Env } from "./types";

const KEY = "switchboard/monitor/heartbeat.json";
const QUIET_MS = 5 * 60_000;

interface Heartbeat {
  lastHeartbeatAt: string;
  outageOpenedAt: string | null;
}

export async function readSwitchboardHeartbeat(env: Env): Promise<Heartbeat | null> {
  const object = await env.BACKUPS_R2?.get(KEY);
  return object ? object.json<Heartbeat>() : null;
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
    const current = object ? await object.json<Heartbeat>() : null;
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
    if (await bucket.put(KEY, JSON.stringify(next), { onlyIf })) return true;
  }
  throw new Error("Switchboard monitor state changed concurrently");
}

export async function recordSwitchboardHeartbeat(env: Env, nowMs: number): Promise<void> {
  await updateHeartbeat(env, nowMs, true);
}

export async function checkSwitchboardHeartbeat(env: Env, nowMs: number): Promise<boolean> {
  return updateHeartbeat(env, nowMs, false);
}
