/**
 * Live tracker: for each place (a server, the PC, a cloud agent) and each item (rules for one agent, or a code
 * repository), what is approved, downloaded, installed, loaded and last checked.
 *
 * Core rules:
 * - The four states stay separate. "Installed" never implies "loaded".
 * - "Current" is shown only when a recent full check proves it. A partial install, an old check, a text hash that
 *   differs from the approved text, or a merge newer than the check all prevent it.
 * - A place that should report and does not is shown as "not reporting", never left out.
 *
 * The hub page doesn't show this. Results go to the live_tracker and live_changes tables, which the separate change
 * list page reads.
 */
import type { Env } from "./types";
import type { ChangeRow } from "./hubChanges";
import { checkStoreSendPatientData, redactSecrets } from "./security";
import { ensureOpsSchema } from "./opsDb";

export const RECEIPT_KIND = "receipt";
export const CHANGE_KIND = "change";
/** Behind for longer than this is worth telling josh; anything shorter is ordinary waiting. Rules reach agents by themselves, programs go out in daily releases. */
export const BEHIND_ALERT_MS = { rules: 3 * 3600_000, code: 48 * 3600_000 } as const;
/** Checks run daily, so two missed hours past a day means the check itself has stopped. */
export const CHECK_MAX_AGE_MS = 26 * 3600_000;
const MAX_FUTURE_MS = 5 * 60_000;
const MAX_ROWS = 200;

const NAME = /^[a-z0-9][a-z0-9._-]{0,63}$/;
const COMMIT = /^[0-9a-f]{40}$/;
const UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
const STATUSES = ["current", "behind", "waiting", "held", "stopped", "failed", "undone"] as const;
const TIMES = ["approved_at", "downloaded_at", "installed_at", "loaded_at", "checked_at"] as const;
const FIELDS = new Set(["agent", "kind", "item", "commit", "text_hash", "loaded_text_hash", "scope", "status", "reason", ...TIMES]);

export interface LiveReceipt {
  place: string;
  item: string;
  commit: string;
  /**
   * Git blob id of core.md as installed (`git hash-object core.md`), the same fingerprint the hub's own pull of
   * ai-rules stores. Decides "current" for rules, because most merges don't change the rules.
   */
  text_hash: string | null;
  /** Hash of the text a real session loaded, reported from inside that session. */
  loaded_text_hash: string | null;
  /** "full" = everything this place takes from the repository was compared; "partial" can never prove "current". */
  scope: "full" | "partial";
  status: (typeof STATUSES)[number];
  reason: string;
  approved_at: string | null;
  downloaded_at: string | null;
  installed_at: string | null;
  loaded_at: string | null;
  checked_at: string;
}

export interface StoredReceipt extends LiveReceipt {
  received_at: string;
  behind_since: string | null;
}

export interface TrackedItem {
  place: string;
  item: string;
  label: string;
  /** "rules" compares text hashes; "code" compares the checked commit with newer merges; "manual" can't report itself. */
  kind: "rules" | "code" | "manual";
  repo?: string;
  branch?: string;
}

const rules = (place: string, agent: string, label: string): TrackedItem => ({ place, item: `rules.${agent}`, label: `${label}: rules`, kind: "rules" });
const code = (place: string, repo: string, branch: string, label: string): TrackedItem => ({ place, item: `code.${repo}`, label, kind: "code", repo: `BigSimmo/${repo}`, branch });
const manual = (agent: string, label: string): TrackedItem => ({ place: agent, item: `rules.${agent}`, label: `${label}: rules`, kind: "manual" });

/** Everything that should be tracked. A row missing from the reports shows as "not reporting". */
export const TRACKED: TrackedItem[] = [
  rules("hermes-cloud", "hermes-cloud", "Hermes Cloud"),
  rules("openclaw-cloud", "openclaw-cloud", "OpenClaw Cloud"),
  rules("paperclip-vm", "paperclip", "Paperclip agents"),
  rules("josh-pc", "claude-code", "Claude Code (PC)"),
  rules("josh-pc", "codex", "Codex (PC)"),
  rules("josh-pc", "antigravity", "Antigravity (PC)"),
  rules("josh-pc", "hermes-local", "Hermes (PC)"),
  rules("josh-pc", "openclaw-local", "OpenClaw (PC)"),
  rules("josh-pc", "grok", "Grok (PC)"),
  rules("josh-pc", "copilot", "Copilot (PC)"),
  code("paperclip-vm", "agent-estate", "review-base", "Paperclip server programs"),
  code("josh-pc", "agent-estate", "review-base", "PC programs"),
  code("josh-pc", "clinical-rag-mcp", "main", "PC clinical library"),
  code("gateway", "josh-mcp-gateway", "main", "Online tool gateway"),
  manual("dot", "Dot"),
  manual("claude-duet", "Claude Duet"),
  manual("grok-cloud", "Grok (cloud)"),
  manual("claude-ai", "Claude chat"),
  manual("chatgpt", "ChatGPT"),
];

const CHANGE_FIELDS = new Set(["agent", "kind", "change", "title", "system", "stage", "at"]);
const STAGES = { ready: "ready_at", approved: "approved_at", started: "started_at", installed: "installed_at", checked: "checked_at", undone: "ended_at", failed: "ended_at" } as const;
type Stage = keyof typeof STAGES;
const CHANGE_RETAIN_MS = 90 * 86400_000;

/** One step in the life of one change: ready, approved, started, installed, checked, or put back. Stuck at started means it was cut off. */
export interface ChangeStep {
  place: string;
  change: string;
  title: string;
  system: string;
  stage: Stage;
  at: string;
}

export const isLiveReport = (body: Record<string, unknown>): boolean => body.kind === RECEIPT_KIND || body.kind === CHANGE_KIND;
export const isLiveReceipt = (body: Record<string, unknown>): boolean => body.kind === RECEIPT_KIND;

/**
 * Strict: unknown fields, unknown places or items, future times and "current" without a full check are refused.
 * `agent` is the reporting place, so a per-place check-in key can only ever write that place's own rows.
 */
export function validateLiveReceipt(body: Record<string, unknown>, nowMs = Date.now()): LiveReceipt | null {
  if (!isLiveReceipt(body) || Object.keys(body).some((k) => !FIELDS.has(k))) return null;
  const { agent: place, item, commit, scope, status } = body;
  if (typeof place !== "string" || !NAME.test(place) || typeof item !== "string" || !NAME.test(item)) return null;
  if (!TRACKED.some((t) => t.place === place && t.item === item && t.kind !== "manual")) return null;
  if (typeof commit !== "string" || !COMMIT.test(commit)) return null;
  if (scope !== "full" && scope !== "partial") return null;
  if (!STATUSES.includes(status as LiveReceipt["status"])) return null;
  const hashes: Record<string, string | null> = {};
  for (const key of ["text_hash", "loaded_text_hash"]) {
    const v = body[key];
    if (v === undefined || v === null) hashes[key] = null;
    else if (typeof v === "string" && COMMIT.test(v)) hashes[key] = v;
    else return null;
  }
  const times: Record<string, string | null> = {};
  for (const key of TIMES) {
    const v = body[key];
    if (v === undefined || v === null) {
      times[key] = null;
      continue;
    }
    if (typeof v !== "string" || !UTC.test(v)) return null;
    const ms = Date.parse(v);
    if (!Number.isFinite(ms) || ms > nowMs + MAX_FUTURE_MS) return null;
    times[key] = new Date(ms).toISOString();
  }
  if (!times.checked_at) return null;
  // A load is evidence only with the hash of what was loaded.
  if (Boolean(times.loaded_at) !== Boolean(hashes.loaded_text_hash)) return null;
  const rawReason = body.reason ?? "";
  if (typeof rawReason !== "string") return null;
  const cleaned = rawReason.replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  if (cleaned && checkStoreSendPatientData(cleaned).blocked) return null;
  return {
    place, item, commit, scope,
    status: status as LiveReceipt["status"],
    text_hash: hashes.text_hash,
    loaded_text_hash: hashes.loaded_text_hash,
    reason: redactSecrets(cleaned).slice(0, 160),
    approved_at: times.approved_at,
    downloaded_at: times.downloaded_at,
    installed_at: times.installed_at,
    loaded_at: times.loaded_at,
    checked_at: times.checked_at,
  };
}

export function validateChangeStep(body: Record<string, unknown>, nowMs = Date.now()): ChangeStep | null {
  if (body.kind !== CHANGE_KIND || Object.keys(body).some((k) => !CHANGE_FIELDS.has(k))) return null;
  const { agent: place, change, system, stage, title, at } = body;
  if (typeof place !== "string" || !TRACKED.some((t) => t.place === place && t.kind !== "manual")) return null;
  if (typeof change !== "string" || !NAME.test(change) || typeof system !== "string" || !NAME.test(system)) return null;
  if (typeof stage !== "string" || !Object.hasOwn(STAGES, stage)) return null;
  if (typeof at !== "string" || !UTC.test(at)) return null;
  const ms = Date.parse(at);
  if (!Number.isFinite(ms) || ms > nowMs + MAX_FUTURE_MS) return null;
  if (typeof title !== "string") return null;
  const cleaned = title.replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  if (!cleaned || checkStoreSendPatientData(cleaned).blocked) return null;
  return { place, change, system, stage: stage as Stage, title: redactSecrets(cleaned).slice(0, 120), at: new Date(ms).toISOString() };
}

const CHANGES_SCHEMA = `CREATE TABLE IF NOT EXISTS live_changes (
  place TEXT NOT NULL, change_id TEXT NOT NULL, title TEXT NOT NULL, system TEXT NOT NULL, stage TEXT NOT NULL,
  ready_at TEXT, approved_at TEXT, started_at TEXT, installed_at TEXT, checked_at TEXT, ended_at TEXT, updated_at TEXT NOT NULL,
  PRIMARY KEY (place, change_id))`;
const TRACKER_SCHEMA = `CREATE TABLE IF NOT EXISTS live_tracker (
  id TEXT PRIMARY KEY, position INTEGER NOT NULL, label TEXT NOT NULL, state TEXT NOT NULL, detail TEXT NOT NULL,
  live_version TEXT, loaded TEXT NOT NULL, approved_at TEXT, downloaded_at TEXT, installed_at TEXT, loaded_at TEXT,
  checked_at TEXT, behind_since TEXT, alert INTEGER NOT NULL, computed_at TEXT NOT NULL)`;
const SCHEMA = `CREATE TABLE IF NOT EXISTS live_receipts (
  place TEXT NOT NULL, item TEXT NOT NULL, commit_sha TEXT NOT NULL, text_hash TEXT, loaded_text_hash TEXT,
  scope TEXT NOT NULL, status TEXT NOT NULL, reason TEXT NOT NULL,
  approved_at TEXT, downloaded_at TEXT, installed_at TEXT, loaded_at TEXT, checked_at TEXT NOT NULL,
  received_at TEXT NOT NULL, behind_since TEXT, PRIMARY KEY (place, item))`;
let readyDb: D1Database | null = null;

async function trackerDb(env: Env): Promise<D1Database | null> {
  const db = await ensureOpsSchema(env);
  if (!db) return null;
  if (readyDb !== db) {
    for (const ddl of [SCHEMA, CHANGES_SCHEMA, TRACKER_SCHEMA]) await db.prepare(ddl).run();
    readyDb = db;
  }
  return db;
}

const UNRESOLVED = new Set<LiveReceipt["status"]>(["failed", "undone", "behind"]);

/**
 * What to store given what is already known. Installing or undoing one part says nothing about a failure or gap
 * elsewhere, so only a full check clears those. Evidence a report doesn't mention is kept, not erased.
 */
export function mergeReceipt(prior: LiveReceipt | null, next: LiveReceipt): LiveReceipt {
  if (!prior) return next;
  if (next.scope === "partial") {
    if (next.status === "current" && UNRESOLVED.has(prior.status)) return { ...prior, installed_at: next.installed_at ?? prior.installed_at };
    if (prior.status === "failed" && next.status !== "failed") return prior;
  }
  const same = prior.commit === next.commit;
  const loaded = next.loaded_at ? next : prior;
  return {
    ...next,
    text_hash: next.text_hash ?? (same ? prior.text_hash : null),
    approved_at: next.approved_at ?? (same ? prior.approved_at : null),
    downloaded_at: next.downloaded_at ?? (same ? prior.downloaded_at : null),
    installed_at: next.installed_at ?? (same ? prior.installed_at : null),
    loaded_at: loaded.loaded_at,
    loaded_text_hash: loaded.loaded_text_hash,
  };
}

/** Keeps only the newest check per place and item. An older report arriving late is ignored. Returns false without a database. */
export async function storeLiveReceipt(env: Env, report: LiveReceipt, nowMs = Date.now()): Promise<boolean> {
  const db = await trackerDb(env);
  if (!db) return false;
  const prior = await db.prepare("SELECT *, commit_sha AS \"commit\" FROM live_receipts WHERE place = ? AND item = ?").bind(report.place, report.item).first<StoredReceipt>();
  if (prior && Date.parse(report.checked_at) < Date.parse(prior.checked_at)) return true;
  const r = mergeReceipt(prior, report);
  await db.prepare(
    `INSERT INTO live_receipts (place, item, commit_sha, text_hash, loaded_text_hash, scope, status, reason,
       approved_at, downloaded_at, installed_at, loaded_at, checked_at, received_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(place, item) DO UPDATE SET
       commit_sha = excluded.commit_sha, text_hash = excluded.text_hash, loaded_text_hash = excluded.loaded_text_hash,
       scope = excluded.scope, status = excluded.status, reason = excluded.reason, approved_at = excluded.approved_at,
       downloaded_at = excluded.downloaded_at, installed_at = excluded.installed_at, loaded_at = excluded.loaded_at,
       checked_at = excluded.checked_at, received_at = excluded.received_at
     WHERE excluded.checked_at >= live_receipts.checked_at`,
  ).bind(r.place, r.item, r.commit, r.text_hash, r.loaded_text_hash, r.scope, r.status, r.reason,
    r.approved_at, r.downloaded_at, r.installed_at, r.loaded_at, r.checked_at, new Date(nowMs).toISOString()).run();
  return true;
}

export async function listLiveReceipts(env: Env): Promise<StoredReceipt[] | null> {
  const db = await trackerDb(env);
  if (!db) return null;
  const res = await db.prepare("SELECT *, commit_sha AS \"commit\" FROM live_receipts ORDER BY place, item LIMIT ?").bind(MAX_ROWS).all<StoredReceipt>();
  return res.results ?? [];
}

export type LiveState = "current" | "pending" | "behind" | "failed" | "paused" | "stale" | "unproven" | "not_reporting" | "unconfirmed";

export interface TrackerRow {
  id: string;
  label: string;
  state: LiveState;
  /** Plain words for the page. */
  detail: string;
  live_version: string | null;
  loaded: "yes" | "no" | "not_proven";
  approved_at: string | null;
  downloaded_at: string | null;
  installed_at: string | null;
  loaded_at: string | null;
  checked_at: string | null;
  behind_since: string | null;
  /** True only for a failure, a stopped check, or waiting for longer than BEHIND_ALERT_MS. */
  alert: boolean;
}

export interface TrackerInputs {
  receipts: StoredReceipt[];
  /** Git blob id of core.md on ai-rules main; null when the hub can't read it. */
  rulesHash: string | null;
  merges: ChangeRow[];
  /** Repositories (lowercase) whose merge list was cut short. */
  truncated: ReadonlyArray<string>;
}

export function computeTracker(input: TrackerInputs, nowMs: number, tracked: TrackedItem[] = TRACKED): TrackerRow[] {
  const byKey = new Map(input.receipts.map((r) => [`${r.place}|${r.item}`, r]));
  return tracked.map((t) => {
    const r = t.kind === "manual" ? undefined : byKey.get(`${t.place}|${t.item}`);
    // A gap seen earlier still counts while the state is unproven, or it would go quiet once the merge leaves the 7-day feed.
    const row = (state: LiveState, detail: string, since = state === "behind" || state === "unproven" ? r?.behind_since ?? null : null): TrackerRow => {
      const waitedMs = since ? nowMs - Date.parse(since) : 0;
      // These reports name the version that was wanted, not the one that is there.
      const notThere = r?.status === "failed" || r?.status === "undone" || r?.status === "behind";
      const limit = t.kind === "code" ? BEHIND_ALERT_MS.code : BEHIND_ALERT_MS.rules;
      return {
        id: `${t.place}.${t.item}`,
        label: t.label,
        state,
        detail,
        live_version: r && !notThere ? r.commit.slice(0, 7) : null,
        loaded: !r?.loaded_at || !r.loaded_text_hash || !input.rulesHash ? "not_proven" : r.loaded_text_hash === input.rulesHash ? "yes" : "no",
        approved_at: r?.approved_at ?? null,
        downloaded_at: r?.downloaded_at ?? null,
        installed_at: r?.installed_at ?? null,
        loaded_at: r?.loaded_at ?? null,
        checked_at: r?.checked_at ?? null,
        behind_since: since,
        alert: state === "failed" || state === "stale" || waitedMs > limit,
      };
    };
    if (t.kind === "manual") return row("unconfirmed", "Can't report by itself. Needs its own confirmation.");
    if (!r) return row("not_reporting", "No report received yet.");
    if (r.status === "failed") return row("failed", r.reason || "The last install failed.");
    if (nowMs - Date.parse(r.checked_at) > CHECK_MAX_AGE_MS) return row("stale", "The daily check has stopped reporting.");
    if (r.status === "held" || r.status === "stopped") return row("paused", r.reason || "Paused on purpose.");
    if (r.status === "undone") return row("behind", r.reason || "The last install was undone.");
    if (r.status === "behind" || r.status === "waiting") return row("behind", r.reason || "A newer approved version isn't installed.");
    if (r.scope !== "full") return row("unproven", "Only part of this was checked.");
    if (t.kind === "rules") {
      if (!input.rulesHash) return row("unproven", "The approved rules text can't be read right now.");
      if (r.text_hash !== input.rulesHash) return row("behind", r.text_hash ? "Holds an older version of the rules." : "The rules text wasn't reported.");
      if (r.loaded_text_hash && r.loaded_text_hash !== input.rulesHash) return row("pending", "Installed. The last session seen loaded older rules, so it waits for a new session.");
      return row("current", r.loaded_text_hash ? "Installed and loaded." : "Installed. Not yet proven loaded.");
    }
    const repo = (t.repo ?? "").toLowerCase();
    const merges = input.merges.filter((m) => m.kind === "merge" && m.repo.toLowerCase() === repo && m.ref === t.branch);
    // The check compared this place with one commit. Merges after that commit haven't been compared yet.
    const checkedMerge = merges.find((m) => m.sha === r.commit);
    const from = checkedMerge ? Date.parse(checkedMerge.at) : Date.parse(r.checked_at);
    const newer = merges.filter((m) => m.sha !== r.commit && Date.parse(m.at) > from);
    if (newer.length) {
      const oldest = newer.reduce((a, m) => (m.at < a ? m.at : a), newer[0].at);
      return row("pending", `${newer.length} newer merged change${newer.length === 1 ? "" : "s"} waiting for the next release.`, checkedMerge ? oldest : r.behind_since ?? oldest);
    }
    if (!checkedMerge) return row("unproven", input.truncated.includes(repo) ? "Too many recent merges to prove it." : "The checked version isn't among recent merges.");
    return row("current", "Matches the newest merged version.");
  });
}

/** Records when each place first fell behind, so a run of new changes can't keep resetting the clock. Catching up clears it. */
export async function updateBehindSince(env: Env, rows: TrackerRow[], nowMs: number, tracked: TrackedItem[] = TRACKED): Promise<void> {
  const db = await trackerDb(env);
  if (!db) return;
  for (const row of rows) {
    const t = tracked.find((x) => `${x.place}.${x.item}` === row.id);
    if (!t || t.kind === "manual") continue;
    if (row.state !== "behind" && row.state !== "pending" && row.state !== "current") continue;
    const since = row.state === "behind" ? row.behind_since ?? new Date(nowMs).toISOString() : row.behind_since;
    await db.prepare("UPDATE live_receipts SET behind_since = ?1 WHERE place = ?2 AND item = ?3 AND behind_since IS NOT ?1").bind(since, t.place, t.item).run();
  }
}

/** Replaces the saved picture in one go, so the page never sees half of it. */
export async function saveTracker(env: Env, rows: TrackerRow[], nowMs: number): Promise<void> {
  const db = await trackerDb(env);
  if (!db) return;
  const at = new Date(nowMs).toISOString();
  await db.batch([
    db.prepare("DELETE FROM live_tracker"),
    ...rows.map((r, i) => db.prepare(
      `INSERT INTO live_tracker (id, position, label, state, detail, live_version, loaded, approved_at, downloaded_at,
         installed_at, loaded_at, checked_at, behind_since, alert, computed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    ).bind(r.id, i, r.label, r.state, r.detail, r.live_version, r.loaded, r.approved_at, r.downloaded_at, r.installed_at, r.loaded_at,
      r.checked_at, r.behind_since, r.alert ? 1 : 0, at)),
  ]);
}

/** Records a step. A late, older step fills in its own time but never moves the change backwards. */
export async function storeChangeStep(env: Env, step: ChangeStep, nowMs = Date.now()): Promise<boolean> {
  const db = await trackerDb(env);
  if (!db) return false;
  const column = STAGES[step.stage];
  await db.prepare(
    `INSERT INTO live_changes (place, change_id, title, system, stage, ${column}, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)
     ON CONFLICT(place, change_id) DO UPDATE SET
       ${column} = excluded.${column},
       stage = CASE WHEN excluded.updated_at >= live_changes.updated_at THEN excluded.stage ELSE live_changes.stage END,
       title = CASE WHEN excluded.updated_at >= live_changes.updated_at THEN excluded.title ELSE live_changes.title END,
       updated_at = MAX(excluded.updated_at, live_changes.updated_at)`,
  ).bind(step.place, step.change, step.title, step.system, step.stage, step.at, step.at).run();
  await db.prepare("DELETE FROM live_changes WHERE updated_at < ?").bind(new Date(nowMs - CHANGE_RETAIN_MS).toISOString()).run();
  return true;
}

export async function handleLiveReport(env: Env, body: Record<string, unknown>): Promise<{ status: number; body: Record<string, unknown> }> {
  const receipt = isLiveReceipt(body) ? validateLiveReceipt(body) : null;
  const step = receipt ? null : validateChangeStep(body);
  if (!receipt && !step) return { status: 400, body: { error: "invalid_live_report" } };
  try {
    const stored = receipt ? await storeLiveReceipt(env, receipt) : await storeChangeStep(env, step as ChangeStep);
    return stored ? { status: 200, body: { ok: true, agent: receipt?.place ?? step?.place } } : { status: 503, body: { error: "ops_db_unavailable" } };
  } catch {
    return { status: 503, body: { error: "ops_db_unavailable" } };
  }
}
