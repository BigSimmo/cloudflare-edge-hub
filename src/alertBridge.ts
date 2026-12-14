import type { Env, InboxItem } from "./types";
import { resolveSecret } from "./security";
import { fetchTarget } from "./monitor";
import { getHubState } from "./state";
import { ASSIGNEE_AGENT_NAME, classifyInboxAlert, cleanText, isAlertsToPaperclipEnabled } from "./alertClassify";
export { classifyInboxAlert, isAlertsToPaperclipEnabled, isProtectedFromDrain } from "./alertClassify";
export type { AlertKind, BridgeClassification } from "./alertClassify";

const SOURCE_KEY_PREFIX = "alertbridge:src:";
const MAX_SEEN_ITEMS = 25;
const BRIDGE_BATCH = 20;

// ---------------------------------------------------------------------------------------------
// Paperclip client + per-source state
// ---------------------------------------------------------------------------------------------

interface SourceState {
  issueId: string;
  identifier: string;
  status: "open" | "closed";
  count: number;
  openedAt: string;
  lastAt: string;
  seenItemIds: string[];
}

async function kvKey(sourceKey: string): Promise<string> {
  const bytes = new TextEncoder().encode(sourceKey);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  const hex = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 32);
  return `${SOURCE_KEY_PREFIX}${hex}`;
}

async function readSource(env: Env, sourceKey: string): Promise<SourceState | null> {
  if (!env.OAUTH_KV) return null;
  const raw = await env.OAUTH_KV.get(await kvKey(sourceKey));
  if (!raw) return null;
  try {
    return JSON.parse(raw) as SourceState;
  } catch {
    return null;
  }
}

async function writeSource(env: Env, sourceKey: string, state: SourceState): Promise<void> {
  if (!env.OAUTH_KV) return;
  await env.OAUTH_KV.put(await kvKey(sourceKey), JSON.stringify({ ...state, sourceKey }));
}

interface PaperclipCtx {
  baseUrl: string;
  companyId: string;
  apiKey: string;
  assigneeAgentId?: string;
  env: Env;
}

async function resolveApiKey(env: Env): Promise<string> {
  const dedicated = (env.PAPERCLIP_ALERTS_API_KEY || "").trim();
  if (dedicated) return dedicated;
  return await resolveSecret(env.PAPERCLIP_API_KEY, env.SS_PAPERCLIP_API_KEY);
}

async function pcFetch(ctx: PaperclipCtx, path: string, init: RequestInit = {}): Promise<Response> {
  return fetchTarget(
    "paperclip-hub",
    `${ctx.baseUrl}${path}`,
    {
      ...init,
      headers: {
        authorization: `Bearer ${ctx.apiKey}`,
        "content-type": "application/json; charset=utf-8",
        ...(init.headers || {}),
      },
    },
    ctx.env,
  );
}

export async function listPaperclipAgents(env: Env): Promise<
  { ok: true; agents: Array<Record<string, unknown>> } | { ok: false; error: string }
> {
  const apiKey = await resolveApiKey(env);
  const companyId = (env.PAPERCLIP_COMPANY_ID || "").trim();
  if (!apiKey || !companyId) return { ok: false, error: "paperclip_credentials_missing" };
  const ctx: PaperclipCtx = { baseUrl: env.PAPERCLIP_PUBLIC_URL.replace(/\/+$/, ""), companyId, apiKey, env };
  try {
    const resp = await pcFetch(ctx, `/api/companies/${encodeURIComponent(companyId)}/agents`);
    if (!resp.ok) {
      await resp.body?.cancel?.().catch(() => {});
      return { ok: false, error: `http_${resp.status}` };
    }
    const data = (await resp.json()) as unknown;
    const list = Array.isArray(data) ? data : Array.isArray((data as { agents?: unknown })?.agents) ? (data as { agents: unknown[] }).agents : [];
    return { ok: true, agents: list.filter((a): a is Record<string, unknown> => !!a && typeof a === "object") };
  } catch (err) {
    return { ok: false, error: cleanText(err instanceof Error ? err.message : String(err), 120) };
  }
}

async function buildCtx(env: Env): Promise<PaperclipCtx | { error: string }> {
  const apiKey = await resolveApiKey(env);
  const companyId = (env.PAPERCLIP_COMPANY_ID || "").trim();
  if (!apiKey || !companyId) return { error: "paperclip_credentials_missing" };
  const ctx: PaperclipCtx = { baseUrl: env.PAPERCLIP_PUBLIC_URL.replace(/\/+$/, ""), companyId, apiKey, env };
  const agents = await listPaperclipAgents(env);
  if (agents.ok) {
    const target = agents.agents.find((a) => String(a.name || "").toLowerCase() === ASSIGNEE_AGENT_NAME);
    if (target && typeof target.id === "string") ctx.assigneeAgentId = target.id;
  }
  return ctx;
}

export interface SourceAlertInput {
  sourceKey: string;
  title: string;
  detail: string;
  priority: "high" | "medium";
  /** Unique id of the thing that triggered this call (inbox item id), to avoid duplicate comments on retry. */
  eventId?: string;
}

export interface SourceActionResult {
  action: "created" | "commented" | "duplicate" | "closed" | "noop" | "dry_run" | "error";
  identifier?: string;
  error?: string;
}

async function openOrCommentWith(ctx: PaperclipCtx, input: SourceAlertInput): Promise<SourceActionResult> {
  const env = ctx.env;
  const now = new Date().toISOString();
  const existing = await readSource(env, input.sourceKey);
  try {
    if (existing && existing.status === "open") {
      if (input.eventId && existing.seenItemIds.includes(input.eventId)) {
        return { action: "duplicate", identifier: existing.identifier };
      }
      const resp = await pcFetch(ctx, `/api/issues/${encodeURIComponent(existing.issueId)}/comments`, {
        method: "POST",
        body: JSON.stringify({ body: `Repeat at ${now}.\n${input.detail}` }),
      });
      if (!resp.ok) {
        await resp.body?.cancel?.().catch(() => {});
        return { action: "error", error: `comment_http_${resp.status}`, identifier: existing.identifier };
      }
      await resp.body?.cancel?.().catch(() => {});
      await writeSource(env, input.sourceKey, {
        ...existing,
        count: existing.count + 1,
        lastAt: now,
        seenItemIds: [...existing.seenItemIds, ...(input.eventId ? [input.eventId] : [])].slice(-MAX_SEEN_ITEMS),
      });
      return { action: "commented", identifier: existing.identifier };
    }

    const resp = await pcFetch(ctx, `/api/companies/${encodeURIComponent(ctx.companyId)}/issues`, {
      method: "POST",
      body: JSON.stringify({
        title: cleanText(input.title, 200),
        description: `${input.detail}\n\n_Source key: \`${cleanText(input.sourceKey, 160)}\`. Raised by josh-edge-hub alert bridge (JOSA-653); repeats are added as comments and the issue is closed automatically on recovery._`,
        priority: input.priority,
        status: "todo",
        ...(ctx.assigneeAgentId ? { assigneeAgentId: ctx.assigneeAgentId } : {}),
      }),
    });
    if (!resp.ok) {
      const t = await resp.text().catch(() => "");
      return { action: "error", error: `create_http_${resp.status}: ${cleanText(t, 120)}` };
    }
    const created = (await resp.json().catch(() => ({}))) as { id?: string; identifier?: string };
    if (!created.id) return { action: "error", error: "create_no_id" };
    await writeSource(env, input.sourceKey, {
      issueId: created.id,
      identifier: created.identifier || created.id,
      status: "open",
      count: 1,
      openedAt: now,
      lastAt: now,
      seenItemIds: input.eventId ? [input.eventId] : [],
    });
    return { action: "created", identifier: created.identifier || created.id };
  } catch (err) {
    return { action: "error", error: cleanText(err instanceof Error ? err.message : String(err), 160) };
  }
}

async function closeWith(ctx: PaperclipCtx, sourceKey: string, comment: string): Promise<SourceActionResult> {
  const existing = await readSource(ctx.env, sourceKey);
  if (!existing || existing.status !== "open") return { action: "noop" };
  try {
    const resp = await pcFetch(ctx, `/api/issues/${encodeURIComponent(existing.issueId)}`, {
      method: "PATCH",
      body: JSON.stringify({ status: "done", comment: cleanText(comment, 500) }),
    });
    if (!resp.ok) {
      await resp.body?.cancel?.().catch(() => {});
      return { action: "error", error: `close_http_${resp.status}`, identifier: existing.identifier };
    }
    await resp.body?.cancel?.().catch(() => {});
    await writeSource(ctx.env, sourceKey, { ...existing, status: "closed", lastAt: new Date().toISOString() });
    return { action: "closed", identifier: existing.identifier };
  } catch (err) {
    return { action: "error", error: cleanText(err instanceof Error ? err.message : String(err), 160) };
  }
}

/** Open (or comment on) the single Paperclip issue for a source. No-op "dry_run" unless the flag is on. */
export async function raiseSourceAlert(env: Env, input: SourceAlertInput): Promise<SourceActionResult> {
  if (!isAlertsToPaperclipEnabled(env)) return { action: "dry_run" };
  const ctx = await buildCtx(env);
  if ("error" in ctx) return { action: "error", error: ctx.error };
  return openOrCommentWith(ctx, input);
}

export async function resolveSourceAlert(env: Env, sourceKey: string, comment: string): Promise<SourceActionResult> {
  if (!isAlertsToPaperclipEnabled(env)) return { action: "dry_run" };
  const ctx = await buildCtx(env);
  if ("error" in ctx) return { action: "error", error: ctx.error };
  return closeWith(ctx, sourceKey, comment);
}

export interface BridgeRunResult {
  enabled: boolean;
  dryRun: boolean;
  checked: number;
  wouldBridge: number;
  recoveries: number;
  created: number;
  commented: number;
  closed: number;
  acked: number;
  failed: number;
  skipped: number;
  sources: string[];
}

/**
 * Drain bridge-worthy queued inbox items to Paperclip, then ack them. Oldest first so an alert is
 * processed before its recovery. Items are only acked after the Paperclip call succeeds.
 */
export async function bridgeInboxAlerts(env: Env, options: { dryRun?: boolean; limit?: number } = {}): Promise<BridgeRunResult> {
  const enabled = isAlertsToPaperclipEnabled(env);
  const dryRun = options.dryRun === true || !enabled;
  const limit = Math.max(1, Math.min(100, options.limit ?? BRIDGE_BATCH));
  const state = getHubState(env);
  const queued = (await state.listItems("queued", 100)).filter((i) => i.target === "inbox").reverse();
  const out: BridgeRunResult = {
    enabled, dryRun, checked: queued.length, wouldBridge: 0, recoveries: 0, created: 0, commented: 0,
    closed: 0, acked: 0, failed: 0, skipped: 0, sources: [],
  };
  const sources = new Set<string>();
  let ctx: PaperclipCtx | { error: string } | null = null;
  let processed = 0;

  for (const item of queued) {
    const c = classifyInboxAlert(item);
    if (!c) {
      out.skipped++;
      continue;
    }
    if (c.type === "alert") {
      out.wouldBridge++;
      sources.add(c.sourceKey);
    } else out.recoveries++;
    if (dryRun || processed >= limit) continue;
    processed++;

    if (!ctx) ctx = await buildCtx(env);
    if ("error" in ctx) {
      out.failed++;
      await state.markAttemptFailed(item.id, `alert_bridge_${ctx.error}`);
      continue;
    }
    const res =
      c.type === "alert"
        ? await openOrCommentWith(ctx, { sourceKey: c.sourceKey, title: c.title, detail: c.detail, priority: c.priority, eventId: item.id })
        : c.sourceKey
          ? await closeWith(ctx, c.sourceKey, `Recovered: ${c.detail}`)
          : { action: "noop" as const };
    if (res.action === "error") {
      out.failed++;
      await state.markAttemptFailed(item.id, `alert_bridge_${res.error || "failed"}`);
      continue;
    }
    if (res.action === "created") out.created++;
    else if (res.action === "commented" || res.action === "duplicate") out.commented++;
    else if (res.action === "closed") out.closed++;
    if (await state.ackItem(item.id)) out.acked++;
  }
  out.sources = Array.from(sources).slice(0, 50);
  return out;
}
