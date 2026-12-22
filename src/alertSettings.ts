import type { Env } from "./types";
import { shouldHold } from "./quietHours";

/**
 * Josh's own alert settings (asked for 22 Dec 2026): silence an alert until a date, and choose how it reaches him.
 *
 * Rules that live here, not on the page:
 * - Every silence has an end date, at most MAX_SILENCE_DAYS away.
 * - Locked alerts (emergency stop, safety, serious security, the dead-man alarm, failed backups, anything unrecognised) can't be silenced or moved.
 * - Any doubt sends the alert: no row, a bad value, or D1 being unavailable all mean today's behaviour.
 * - A silenced alert is counted, and Josh gets one message when the silence ends.
 */
export const MAX_SILENCE_DAYS = 90;
const DAY_MS = 86_400_000;
const AWST_OFFSET_MS = 8 * 3_600_000;

export type AlertRoute = "telegram" | "pushover" | "both" | "brief" | "page";
export type AlertHours = "any" | "day";
export interface AlertDef {
  id: string;
  name: string;
  about: string;
  source: "hub" | "server";
  locked?: string;
  routes: readonly AlertRoute[];
  route: AlertRoute;
  hours: AlertHours;
}

const HUB_ROUTES = ["telegram", "brief", "page"] as const;
const SERVER_ROUTES = ["both", "telegram", "pushover"] as const;
const LOCK = "Always reaches your phone, at any hour.";
const hub = (id: string, name: string, about: string, route: AlertRoute): AlertDef => ({ id: `hub:${id}`, name, about, source: "hub", routes: HUB_ROUTES, route, hours: "any" });
const hubLocked = (id: string, name: string, about: string): AlertDef => ({ ...hub(id, name, about, "telegram"), locked: LOCK });
const server = (id: string, name: string, about: string, route: AlertRoute): AlertDef => ({ id: `server:${id}`, name, about, source: "server", routes: SERVER_ROUTES, route, hours: "day" });

/** hub:<x> ids match the categories in alertBudget.ts; server:<x> ids match paperclip-alert-routes.mjs in agent-estate. */
export const ALERTS: readonly AlertDef[] = [
  { ...server("stop", "Emergency stop turned on", "The server's agents have stopped.", "both"), hours: "any", locked: LOCK },
  hubLocked("estop", "Emergency stop, seen by the hub", "The stop was used or changed."),
  hubLocked("secret_leak", "Password or key leak", "A key or password may be exposed."),
  hubLocked("phi_stop", "Patient detail blocked", "The patient filter stopped something."),
  hubLocked("guard_trip", "Security warning", "A safety guard or a code security check raised a warning."),
  hubLocked("dead_man", "Monitoring has gone quiet", "The regular check-in stopped, so other faults could be missed."),
  hubLocked("failed_backup", "Backup failed", "A backup is missing, old or failed."),
  hubLocked("failed_restore", "Restore test failed", "A backup could not be restored in a test."),
  hubLocked("unknown", "Anything the hub doesn't recognise", "Kept on so that nothing new is missed."),
  hub("outage", "Something is down", "A service, connection or scheduled job stopped working, or came back. Anything about safety or security still gets through.", "telegram"),
  server("data-disk", "Server data disk filling", "Under 2 GB free. Under 0.5 GB always wakes you, even if this is silenced.", "both"),
  server("main-disk", "Server main disk filling", "Under 2 GB free.", "both"),
  server("disk-check", "Server can't read its disks", "A disk could fill without a warning.", "both"),
  server("telegram", "Telegram not working", "Alerts sent only by Telegram may not reach you.", "both"),
  server("pushover", "Pushover not working", "Your second alert route is down.", "telegram"),
  server("watcher", "Outside watcher not hearing the server", "Nothing outside would notice if the server died.", "telegram"),
  hub("guideline_update", "Guideline update", "A public guideline page changed.", "brief"),
  hub("health_audit", "Health check finished", "A routine check passed.", "brief"),
  hub("url_research", "Research finished", "A web research job finished.", "brief"),
  hub("email_notice", "Email added to the hub inbox", "A message is waiting in the hub inbox.", "brief"),
  hub("routine_notice", "Routine notice", "Pull requests, new versions and similar.", "brief"),
];
const BY_ID = new Map(ALERTS.map((a) => [a.id, a]));

export interface AlertPref { route: AlertRoute; hours: AlertHours; silencedUntil: number | null }
interface PrefRow { alert: string; route: string | null; hours: string | null; silenced_until: number | null; held: number }

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS alert_prefs (alert TEXT PRIMARY KEY, route TEXT, hours TEXT, silenced_until INTEGER, held INTEGER NOT NULL DEFAULT 0)`,
  `CREATE TABLE IF NOT EXISTS alert_prefs_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, alert TEXT NOT NULL, change TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS alert_activity (alert TEXT PRIMARY KEY, last_at INTEGER NOT NULL, action TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS alert_held (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, alert TEXT NOT NULL, text TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS alert_prefs_reads (reader TEXT PRIMARY KEY, at INTEGER NOT NULL)`,
];
let readyDb: D1Database | null = null;
async function prefsDb(env: Env): Promise<D1Database | null> {
  const db = env.OPS_DB;
  if (!db) return null;
  if (readyDb !== db) {
    await db.batch(SCHEMA.map((sql) => db.prepare(sql)));
    readyDb = db;
  }
  return db;
}

/** A stored value that isn't valid for this alert falls back to the alert's default. */
function toPref(def: AlertDef, row: PrefRow | null | undefined): AlertPref {
  if (!row || def.locked) return { route: def.route, hours: def.hours, silencedUntil: null };
  return {
    route: def.routes.includes(row.route as AlertRoute) ? (row.route as AlertRoute) : def.route,
    hours: row.hours === "any" || row.hours === "day" ? row.hours : def.hours,
    silencedUntil: Number.isFinite(row.silenced_until) ? row.silenced_until : null,
  };
}

/** Wording that must never be held back, whatever category the sender gave it. */
const PROTECTED = /\b(e-?stop|emergency stop|guard\w*|safety|patient\w*|phi|secrets?|passwords?|credentials?|tokens?|security|breach\w*|leak\w*)\b/i;

export type HubDecision = "default" | "send" | "brief" | "page" | "silenced";

/** What the hub should do with one of its own alerts. "default" means exactly what it did before settings existed. */
export async function decideHubAlert(env: Env, category: string, text: string, nowMs: number, stopIsOn: () => Promise<boolean>): Promise<{ decision: HubDecision; name: string }> {
  const def = BY_ID.get(`hub:${category}`);
  const asBefore = { decision: "default" as const, name: def?.name ?? "" };
  if (!def || def.locked || PROTECTED.test(text)) return asBefore;
  try {
    const db = await prefsDb(env);
    const row = await db?.prepare("SELECT alert, route, hours, silenced_until, held FROM alert_prefs WHERE alert = ?").bind(def.id).first<PrefRow>();
    if (!db || !row || (await stopIsOn())) return asBefore;
    const pref = toPref(def, row);
    if (pref.silencedUntil !== null && pref.silencedUntil > nowMs) {
      await db.prepare("UPDATE alert_prefs SET held = held + 1 WHERE alert = ?").bind(def.id).run();
      return { decision: "silenced", name: def.name };
    }
    if (pref.route === "page" || pref.route === "brief") return { decision: pref.route, name: def.name };
    return { decision: pref.hours === "day" && shouldHold("routine_notice", nowMs) ? "brief" : "send", name: def.name };
  } catch {
    return asBefore;
  }
}

/** Remembers when each alert last fired, for the page. Best effort: it must never affect an alert. */
export async function noteHubAlert(env: Env, category: string, action: string, nowMs: number): Promise<void> {
  if (!BY_ID.has(`hub:${category}`)) return;
  try {
    const db = await prefsDb(env);
    await db?.prepare("INSERT INTO alert_activity (alert, last_at, action) VALUES (?, ?, ?) ON CONFLICT(alert) DO UPDATE SET last_at = excluded.last_at, action = excluded.action")
      .bind(`hub:${category}`, nowMs, action).run();
  } catch { /* the page shows the older time */ }
}

const HELD_DAYS = 30;
const HELD_MAX = 200;

/** Keeps what a held alert said, so the page can show it. `safeText` must already be filtered. False means it wasn't kept. */
export async function keepHeldAlert(env: Env, category: string, safeText: string, nowMs: number): Promise<boolean> {
  try {
    const db = await prefsDb(env);
    if (!db) return false;
    await db.batch([
      db.prepare("INSERT INTO alert_held (at, alert, text) VALUES (?, ?, ?)").bind(nowMs, `hub:${category}`, safeText),
      db.prepare("DELETE FROM alert_held WHERE at < ? OR id <= (SELECT MAX(id) FROM alert_held) - ?").bind(nowMs - HELD_DAYS * DAY_MS, HELD_MAX),
    ]);
    return true;
  } catch {
    return false;
  }
}

export async function listAlertSettings(env: Env, nowMs = Date.now()): Promise<Record<string, unknown> | null> {
  const db = await prefsDb(env);
  if (!db) return null;
  const rows = new Map(((await db.prepare("SELECT alert, route, hours, silenced_until, held FROM alert_prefs").all<PrefRow>()).results ?? []).map((r) => [r.alert, r]));
  const seen = new Map(((await db.prepare("SELECT alert, last_at FROM alert_activity").all<{ alert: string; last_at: number }>()).results ?? []).map((r) => [r.alert, r.last_at]));
  const log = (await db.prepare("SELECT at, alert, change FROM alert_prefs_log ORDER BY id DESC LIMIT 20").all<{ at: number; alert: string; change: string }>()).results ?? [];
  const held = (await db.prepare("SELECT at, alert, text FROM alert_held WHERE at >= ? ORDER BY id DESC LIMIT 50").bind(nowMs - HELD_DAYS * DAY_MS).all<{ at: number; alert: string; text: string }>()).results ?? [];
  const read = await db.prepare("SELECT at FROM alert_prefs_reads WHERE reader = 'server'").first<{ at: number }>();
  return {
    now: nowMs,
    max_silence_days: MAX_SILENCE_DAYS,
    server_read_at: read?.at ?? null,
    alerts: ALERTS.map((def) => {
      const pref = toPref(def, rows.get(def.id));
      const silenced = pref.silencedUntil !== null && pref.silencedUntil > nowMs;
      return {
        id: def.id, name: def.name, about: def.about, source: def.source, locked: def.locked ?? null, routes: def.routes,
        route: pref.route, hours: pref.hours, silenced_until: silenced ? pref.silencedUntil : null,
        held: silenced ? rows.get(def.id)?.held ?? 0 : 0, last_at: seen.get(def.id) ?? null,
      };
    }),
    held: held.map((h) => ({ at: h.at, name: BY_ID.get(h.alert)?.name ?? "Removed alert", text: h.text })),
    changes: log.map((l) => ({ at: l.at, name: BY_ID.get(l.alert)?.name ?? "Removed alert", change: l.change })),
  };
}

/** The server's copy. It holds choices only, and each read is timed so the page can say whether they were picked up. */
export async function serverAlertSettings(env: Env, nowMs = Date.now()): Promise<Record<string, unknown> | null> {
  const db = await prefsDb(env);
  if (!db) return null;
  const rows = (await db.prepare("SELECT alert, route, hours, silenced_until, held FROM alert_prefs WHERE alert LIKE 'server:%'").all<PrefRow>()).results ?? [];
  const alerts: Record<string, AlertPref> = {};
  for (const row of rows) {
    const def = BY_ID.get(row.alert);
    if (def && !def.locked) alerts[row.alert.slice("server:".length)] = toPref(def, row);
  }
  await db.prepare("INSERT INTO alert_prefs_reads (reader, at) VALUES ('server', ?) ON CONFLICT(reader) DO UPDATE SET at = excluded.at").bind(nowMs).run();
  return { version: 1, generated_at: nowMs, alerts };
}

/** 07:00 in Perth on the given date, or null for a date that doesn't exist. */
function perthMorning(date: string): number | null {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return null;
  const ms = Date.parse(`${date}T07:00:00+08:00`);
  return Number.isFinite(ms) && new Date(ms + AWST_OFFSET_MS).toISOString().slice(0, 10) === date ? ms : null;
}

const ROUTE_WORDS: Record<AlertRoute, string> = { telegram: "Telegram", pushover: "Pushover", both: "Telegram and Pushover", brief: "the 07:30 brief", page: "this page only" };

/** Applies one change from the page. Throws Error("<code>") for anything not allowed. */
export async function changeAlertSetting(env: Env, body: Record<string, unknown>, nowMs = Date.now()): Promise<void> {
  const def = typeof body.alert === "string" ? BY_ID.get(body.alert) : undefined;
  if (!def) throw new Error("unknown_alert");
  if (def.locked) throw new Error("alert_locked");
  let column: "route" | "hours" | "silenced_until";
  let value: string | number | null;
  let change: string;
  if (body.action === "silence") {
    const until = body.days === 1 || body.days === 7 || body.days === 14 ? nowMs + body.days * DAY_MS
      : typeof body.until === "string" ? perthMorning(body.until) : null;
    if (until === null || until <= nowMs) throw new Error("end_date_required");
    if (until > nowMs + MAX_SILENCE_DAYS * DAY_MS) throw new Error("end_date_too_far");
    column = "silenced_until"; value = until;
    change = `Silenced until ${new Date(until + AWST_OFFSET_MS).toISOString().slice(0, 16).replace("T", " ")} AWST`;
  } else if (body.action === "unsilence") {
    // Ends now rather than being cleared, so endedSilences() still reports anything held back.
    column = "silenced_until"; value = nowMs; change = "Silence ended";
  } else if (body.action === "route" && def.routes.includes(body.value as AlertRoute)) {
    column = "route"; value = body.value as AlertRoute; change = `Sent by ${ROUTE_WORDS[value as AlertRoute]}`;
  } else if (body.action === "hours" && (body.value === "any" || body.value === "day")) {
    column = "hours"; value = body.value; change = value === "any" ? "Allowed at any hour" : "Daytime only";
  } else throw new Error("invalid_change");
  const db = await prefsDb(env);
  if (!db) throw new Error("settings_unavailable");
  await db.batch([
    db.prepare(`INSERT INTO alert_prefs (alert, ${column}) VALUES (?, ?) ON CONFLICT(alert) DO UPDATE SET ${column} = excluded.${column}`).bind(def.id, value),
    db.prepare("INSERT INTO alert_prefs_log (at, alert, change) VALUES (?, ?, ?)").bind(nowMs, def.id, change),
  ]);
}

/**
 * Called from the 5-minute cron. When a silence is over and it held something back, tells Josh once, in the daytime,
 * because a fault that began during the silence may still be open and won't announce itself again.
 */
export async function reportEndedSilences(env: Env, send: (text: string) => Promise<boolean>, nowMs = Date.now()): Promise<number> {
  if (shouldHold("routine_notice", nowMs)) return 0;
  try {
    const db = await prefsDb(env);
    if (!db) return 0;
    const rows = (await db.prepare("SELECT alert, route, hours, silenced_until, held FROM alert_prefs WHERE held > 0 AND silenced_until <= ?").bind(nowMs).all<PrefRow>()).results ?? [];
    let told = 0;
    for (const row of rows) {
      // Claimed before sending, so two overlapping cron runs can't both tell him. Given back if the send fails.
      const claim = await db.prepare("UPDATE alert_prefs SET held = held - ? WHERE alert = ? AND held >= ? AND silenced_until = ?").bind(row.held, row.alert, row.held, row.silenced_until).run();
      if (!claim.meta.changes) continue;
      const name = BY_ID.get(row.alert)?.name ?? "An alert";
      const count = row.held === 1 ? "1 alert was" : `${row.held} alerts were`;
      const ok = await send(`AMBER: Your silence on "${name}" has ended.\nWhat it means: ${count} held back while it was on, and the cause may still be there.\nYou need to: see what they were: https://hub.joshsimpson.me/alerts`).catch(() => false);
      if (ok) told++;
      else await db.prepare("UPDATE alert_prefs SET held = held + ? WHERE alert = ?").bind(row.held, row.alert).run();
    }
    return told;
  } catch {
    return 0;
  }
}
