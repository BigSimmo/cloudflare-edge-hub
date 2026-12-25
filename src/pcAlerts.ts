import type { Env, ProbeResult } from "./types";
import { observeCheckin, type CheckinView } from "./hub";
import { ensureOpsSchema } from "./opsDb";
import { PC_LINK_TARGETS } from "./pcLink";

/**
 * Two PC faults that nothing else reports: the D: drive is missing, and the PC's own health reports have stopped while
 * the PC is on. Both feed the incident engine, so each gives one alert and one "back" message.
 *
 * "No observation" is the rule for doubt. A PC that is off, asleep or only just back says nothing about either fault:
 * no alert, and an open one is not closed.
 */
export const PC_HEALTH_AGENT = "pc-health-metrics";
export const PC_DRIVE_KEY = "pc:drive-d";
export const PC_REPORTS_KEY = "pc:health-reports";

/** The PC reports every 15 minutes: three missed reports. */
export const REPORTS_QUIET_MS = 45 * 60_000;
/** The monitor checks every 5 minutes, so a full window holds nine. One may be late or lost. */
const MIN_ON_CHECKS = 8;
/** A drive can take a few minutes to appear after Windows starts. */
const DRIVE_GRACE_HOURS = 0.25;

export type PcObservation = { key: string; ok: boolean };

function driveObservation(row: CheckinView, nowMs: number): PcObservation[] {
  const m = row.metrics;
  // The hub keeps old metrics when a check-in carries none, so their own time counts, not the check-in's.
  const age = nowMs - Date.parse(m?.at ?? "");
  if (!m?.missing_drives || !(age >= 0 && age <= row.interval_min * 2 * 60_000)) return [];
  const ok = !m.missing_drives.includes("D");
  if (!ok && (m.uptime_hours ?? Infinity) < DRIVE_GRACE_HOURS) return [];
  return [{ key: PC_DRIVE_KEY, ok }];
}

/** Was something on the PC answering through its tunnel for the whole quiet window, and is it now? */
async function pcOnThroughout(env: Env, probes: ProbeResult[], nowMs: number): Promise<boolean> {
  if (!probes.some((p) => PC_LINK_TARGETS.has(p.target) && p.ok)) return false;
  const db = await ensureOpsSchema(env);
  if (!db) return false;
  const names = [...PC_LINK_TARGETS];
  const { results } = await db
    .prepare(`SELECT checked_at, MAX(ok) AS up FROM monitor_history WHERE checked_at > ? AND checked_at <= ? AND target IN (${names.map(() => "?").join(",")}) GROUP BY checked_at`)
    .bind(new Date(nowMs - REPORTS_QUIET_MS).toISOString(), new Date(nowMs).toISOString(), ...names)
    .all<{ checked_at: string; up: number }>();
  // One log write gives every target of a cycle the same time; the 5-minute slot also covers a cycle that straddles it.
  const slot = (iso: string) => Math.floor(Date.parse(iso) / 300_000);
  const up = new Set((results ?? []).filter((r) => r.up).map((r) => slot(r.checked_at)));
  return up.size >= MIN_ON_CHECKS;
}

/** Never throws: a failed read is no observation. */
export async function collectPcObservations(env: Env, checkins: CheckinView[], probes: ProbeResult[], nowMs: number): Promise<PcObservation[]> {
  const row = checkins.find((c) => c.agent === PC_HEALTH_AGENT);
  if (!row) return [];
  const drive = driveObservation(row, nowMs);
  const age = nowMs - Date.parse(row.last_seen_at);
  if (observeCheckin(row, nowMs).observed !== "stale") return [{ key: PC_REPORTS_KEY, ok: true }, ...drive];
  if (!(age > REPORTS_QUIET_MS)) return [];
  const on = await pcOnThroughout(env, probes, nowMs).catch(() => false);
  return on ? [{ key: PC_REPORTS_KEY, ok: false }] : [];
}

export interface PcWording { down: string; back: string }

/** "1:05 pm Perth" */
export const perthClock = (ms: number): string =>
  `${new Date(ms + 8 * 3_600_000).toLocaleTimeString("en-AU", { timeZone: "UTC", hour: "numeric", minute: "2-digit", hour12: true })} Perth`;

/** Plain wording for these two alerts; null for every other key. */
export function pcWording(key: string): PcWording | null {
  if (key === PC_DRIVE_KEY) {
    return { down: "The PC can't see its D: drive", back: "the PC can see its D: drive again" };
  }
  if (key === PC_REPORTS_KEY) {
    return { down: "The PC is on but its health reports have stopped", back: "the PC's health reports are working again" };
  }
  return null;
}
