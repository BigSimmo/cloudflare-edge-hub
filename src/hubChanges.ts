/**
 * Change feed (F55): merged pull requests and successful deploys from the GitHub webhooks the worker already
 * receives. Read-only on the dashboard; no outbound calls and no new secrets.
 */
import type { Env } from "./types";
import { checkStoreSendPatientData, redactSecrets } from "./security";
import { ensureOpsSchema } from "./opsDb";

export interface ChangeRow {
  id: string;
  kind: "merge" | "deploy";
  repo: string;
  ref: string;
  title: string;
  at: string;
}

export const CHANGE_FEED_SCHEMA =
  "CREATE TABLE IF NOT EXISTS change_feed (id TEXT PRIMARY KEY, kind TEXT, repo TEXT, ref TEXT, title TEXT, at TEXT)";
const DAY_MS = 86400000;
const RETAIN_MS = 7 * DAY_MS;
const MAX_ITEMS = 50;

const rec = (v: unknown): Record<string, unknown> | null =>
  v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
const str = (v: unknown): string => (typeof v === "string" ? v.trim() : "");
const idPart = (v: unknown): string => (typeof v === "number" || typeof v === "string" ? String(v).replace(/[^A-Za-z0-9_.-]/g, "").slice(0, 40) : "");
const validTime = (v: string): string | null => (v && Number.isFinite(Date.parse(v)) ? new Date(Date.parse(v)).toISOString() : null);

function safeText(text: string, fallback: string): string {
  const clean = text.replace(/[\u0000-\u001f\u007f]/g, " ").trim();
  if (!clean || checkStoreSendPatientData(clean).blocked) return fallback;
  const redacted = redactSecrets(clean);
  if (checkStoreSendPatientData(redacted).blocked) return fallback;
  return redacted.slice(0, 100);
}

/** Pure: a GitHub event name and parsed body -> a change row, or null when it is not a merge or successful deploy. */
export function changeFromGithubEvent(event: string, body: Record<string, unknown>): ChangeRow | null {
  const ev = event.trim().toLowerCase();
  const repo = str(rec(body.repository)?.full_name).slice(0, 100);
  if (!repo) return null;
  if (ev === "pull_request") {
    const pr = rec(body.pull_request);
    if (str(body.action).toLowerCase() !== "closed" || !pr || pr.merged !== true) return null;
    const n = idPart(pr.number);
    const at = validTime(str(pr.merged_at));
    if (!n || !at) return null;
    return {
      id: `merge:${repo}#${n}`,
      kind: "merge",
      repo,
      ref: str(rec(pr.base)?.ref).slice(0, 60),
      title: safeText(str(pr.title), `PR #${n}`),
      at,
    };
  }
  if (ev === "deployment_status") {
    const st = rec(body.deployment_status);
    const dep = rec(body.deployment);
    if (!st || str(st.state).toLowerCase() !== "success") return null;
    const id = idPart(dep?.id);
    const at = validTime(str(st.created_at) || str(st.updated_at));
    if (!id || !at) return null;
    return {
      id: `deploy:${repo}:${id}`,
      kind: "deploy",
      repo,
      ref: str(dep?.ref).slice(0, 60),
      title: safeText(str(dep?.environment) || str(st.environment), "deployment"),
      at,
    };
  }
  if (ev === "workflow_run") {
    const run = rec(body.workflow_run);
    if (!run || str(run.conclusion).toLowerCase() !== "success" || !/deploy/i.test(str(run.name))) return null;
    const id = idPart(run.id);
    const at = validTime(str(run.updated_at) || str(run.run_started_at));
    if (!id || !at) return null;
    return {
      id: `deploy:${repo}:${id}`,
      kind: "deploy",
      repo,
      ref: str(run.head_branch).slice(0, 60),
      title: safeText(str(run.name), "deploy workflow"),
      at,
    };
  }
  return null;
}

let readyDb: D1Database | null = null;

async function changeDb(env: Env): Promise<D1Database | null> {
  const db = await ensureOpsSchema(env);
  if (!db) return null;
  if (readyDb !== db) {
    await db.prepare(CHANGE_FEED_SCHEMA).run();
    readyDb = db;
  }
  return db;
}

/** Idempotent insert (INSERT OR IGNORE on the deterministic id), then prune rows older than 7 days. */
export async function recordChange(env: Env, row: ChangeRow, nowMs = Date.now()): Promise<void> {
  const db = await changeDb(env);
  if (!db) return;
  await db
    .prepare("INSERT OR IGNORE INTO change_feed (id, kind, repo, ref, title, at) VALUES (?, ?, ?, ?, ?, ?)")
    .bind(row.id, row.kind, row.repo, row.ref, row.title, row.at)
    .run();
  await db.prepare("DELETE FROM change_feed WHERE at < ?").bind(new Date(nowMs - RETAIN_MS).toISOString()).run();
}

export async function listChanges(env: Env, nowMs = Date.now()): Promise<{ as_of: string; items: ChangeRow[]; error?: string }> {
  const as_of = new Date(nowMs).toISOString();
  const db = await changeDb(env);
  if (!db) return { as_of, items: [], error: "no_db" };
  const res = await db
    .prepare("SELECT id, kind, repo, ref, title, at FROM change_feed WHERE at >= ? AND at <= ? ORDER BY at DESC LIMIT ?")
    .bind(new Date(nowMs - DAY_MS).toISOString(), as_of, MAX_ITEMS)
    .all<ChangeRow>();
  return { as_of, items: res.results || [] };
}

/** Webhook hook: never throws, never changes the response. */
export async function recordGithubChange(env: Env, event: string, body: Record<string, unknown>): Promise<void> {
  try {
    const row = changeFromGithubEvent(event, body);
    if (row) await recordChange(env, row);
  } catch (err) {
    console.log(`[change-feed] record failed: ${redactSecrets(err instanceof Error ? err.message : String(err)).slice(0, 120)}`);
  }
}

/** Raw feed rows for the deploy-gap panel: the whole retention window (7 days), newest first. */
export async function listChangeFeedWindow(env: Env, nowMs = Date.now()): Promise<{ since: string; items: ChangeRow[]; error?: string }> {
  const since = new Date(nowMs - RETAIN_MS).toISOString();
  const db = await changeDb(env);
  if (!db) return { since, items: [], error: "no_db" };
  const res = await db
    .prepare("SELECT id, kind, repo, ref, title, at FROM change_feed WHERE at >= ? AND at <= ? ORDER BY at DESC LIMIT ?")
    .bind(since, new Date(nowMs).toISOString(), 300)
    .all<ChangeRow>();
  return { since, items: res.results ?? [] };
}
