import type { Env } from "./types";
import { resolveSecret } from "./security";
import { fetchTarget } from "./monitor";
import { getHubState } from "./state";
import {
  ASSIGNEE_AGENT_NAME, buildLegacyGithubAlertEvent, cleanText, isAlertsToPaperclipEnabled, upstreamErrorCode,
} from "./alertEvents";
import type { AlertEventInput } from "./alertEvents";

export { isAlertsToPaperclipEnabled } from "./alertEvents";
export type { AlertKind } from "./alertEvents";

const BRIDGE_BATCH = 20;
const LEASE_TTL_MS = 60_000;
const PAGE = 50;
const MAX_PAGES = 10;
const PC_TIMEOUT_MS = 10_000;
const PRUNE_AFTER_MS = 30 * 24 * 3600 * 1000;

// ---------------------------------------------------------------------------------------------
// Paperclip client
// ---------------------------------------------------------------------------------------------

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
      signal: AbortSignal.timeout(PC_TIMEOUT_MS),
      headers: {
        authorization: `Bearer ${ctx.apiKey}`,
        "content-type": "application/json; charset=utf-8",
        ...(init.headers || {}),
      },
    },
    ctx.env,
  );
}

async function drop(resp: Response): Promise<void> {
  await resp.body?.cancel?.().catch(() => {});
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
      await drop(resp);
      return { ok: false, error: `upstream_http_${resp.status}` };
    }
    const data = (await resp.json()) as unknown;
    const list = Array.isArray(data) ? data : Array.isArray((data as { agents?: unknown })?.agents) ? (data as { agents: unknown[] }).agents : [];
    return { ok: true, agents: list.filter((a): a is Record<string, unknown> => !!a && typeof a === "object") };
  } catch (err) {
    return { ok: false, error: upstreamErrorCode(err) };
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

const MARKER_PREFIX = "alertbridge-intent:";

/** Find an issue created by an earlier attempt with this intent id (lost response / failed local write). */
async function findIssueByIntent(ctx: PaperclipCtx, intentId: string): Promise<{ id: string; identifier: string } | null | "unknown"> {
  try {
    const resp = await pcFetch(ctx, `/api/companies/${encodeURIComponent(ctx.companyId)}/issues?q=${encodeURIComponent(intentId)}&limit=20`);
    if (!resp.ok) {
      await drop(resp);
      return "unknown";
    }
    const data = (await resp.json().catch(() => null)) as unknown;
    const list = Array.isArray(data) ? data : Array.isArray((data as { issues?: unknown })?.issues) ? (data as { issues: unknown[] }).issues : null;
    if (!list) return "unknown";
    for (const raw of list) {
      const i = raw as { id?: unknown; identifier?: unknown; description?: unknown };
      if (typeof i?.id === "string" && typeof i.description === "string" && i.description.includes(`${MARKER_PREFIX} ${intentId}`)) {
        return { id: i.id, identifier: typeof i.identifier === "string" ? i.identifier : i.id };
      }
    }
    return null;
  } catch {
    return "unknown";
  }
}

// ---------------------------------------------------------------------------------------------
// Event processing
// ---------------------------------------------------------------------------------------------

type EventOutcome = "created" | "repeat" | "closed" | "already_closed" | "unmatched" | "error";

async function processEvent(ctx: PaperclipCtx, ev: AlertEventInput, token: string): Promise<{ outcome: EventOutcome; error?: string }> {
  const state = getHubState(ctx.env);
  const src = (await state.getAlertSource(ev.sourceKey))!;
  const now = new Date().toISOString();

  if (ev.op === "open") {
    if (src.state === "open") {
      await state.saveAlertSource(ev.sourceKey, token, { count: src.count + 1, lastAt: now });
      return { outcome: "repeat" };
    }
    // Persist the intent BEFORE the remote create so a lost response / failed write can be reconciled.
    const intentId = src.state === "creating" && src.intentId ? src.intentId : `ab_${crypto.randomUUID()}`;
    if (!(await state.saveAlertSource(ev.sourceKey, token, { state: "creating", intentId }))) return { outcome: "error", error: "lease_lost" };
    try {
      if (!(await state.renewAlertSource(ev.sourceKey, token, LEASE_TTL_MS))) return { outcome: "error", error: "lease_lost" };
      const found = await findIssueByIntent(ctx, intentId);
      if (found === "unknown" && src.state === "creating") return { outcome: "error", error: "reconcile_unavailable" };
      let issue = found && found !== "unknown" ? found : null;
      if (!issue) {
        if (!(await state.renewAlertSource(ev.sourceKey, token, LEASE_TTL_MS))) return { outcome: "error", error: "lease_lost" };
        const resp = await pcFetch(ctx, `/api/companies/${encodeURIComponent(ctx.companyId)}/issues`, {
          method: "POST",
          body: JSON.stringify({
            title: ev.title,
            description: `${ev.detail}\n\n_Raised by josh-edge-hub alert bridge (JOSA-653). One issue per problem; closed automatically on recovery._\n\n${MARKER_PREFIX} ${intentId}`,
            priority: ev.priority,
            status: "todo",
            ...(ctx.assigneeAgentId ? { assigneeAgentId: ctx.assigneeAgentId } : {}),
          }),
        });
        if (!resp.ok) {
          await drop(resp);
          return { outcome: "error", error: `create_http_${resp.status}` };
        }
        const created = (await resp.json().catch(() => ({}))) as { id?: string; identifier?: string };
        if (!created.id) return { outcome: "error", error: "create_no_id" };
        issue = { id: created.id, identifier: created.identifier || created.id };
      }
      const saved = await state.saveAlertSource(ev.sourceKey, token, {
        state: "open", issueId: issue.id, identifier: issue.identifier, count: 1, openedAt: now, lastAt: now,
      });
      return saved ? { outcome: "created" } : { outcome: "error", error: "lease_lost" };
    } catch (err) {
      return { outcome: "error", error: upstreamErrorCode(err) };
    }
  }

  // resolve
  if (src.state === "open" && src.issueId) {
    try {
      if (!(await state.renewAlertSource(ev.sourceKey, token, LEASE_TTL_MS))) return { outcome: "error", error: "lease_lost" };
      const cur = await pcFetch(ctx, `/api/issues/${encodeURIComponent(src.issueId)}`);
      let alreadyDone = false;
      if (cur.ok) {
        const j = (await cur.json().catch(() => null)) as { status?: unknown } | null;
        alreadyDone = j?.status === "done";
      } else await drop(cur);
      if (!alreadyDone) {
        if (!(await state.renewAlertSource(ev.sourceKey, token, LEASE_TTL_MS))) return { outcome: "error", error: "lease_lost" };
        const resp = await pcFetch(ctx, `/api/issues/${encodeURIComponent(src.issueId)}`, {
          method: "PATCH",
          body: JSON.stringify({ status: "done", comment: cleanText(`Recovered: ${ev.detail}`, 500) }),
        });
        if (!resp.ok) {
          await drop(resp);
          return { outcome: "error", error: `close_http_${resp.status}` };
        }
        await drop(resp);
      }
      const saved = await state.saveAlertSource(ev.sourceKey, token, { state: "closed", lastAt: now });
      return saved ? { outcome: "closed" } : { outcome: "error", error: "lease_lost" };
    } catch (err) {
      return { outcome: "error", error: upstreamErrorCode(err) };
    }
  }
  if (src.state === "closed" && src.issueId) return { outcome: "already_closed" }; // durable record of an earlier confirmed close
  if (src.state === "creating") return { outcome: "error", error: "create_unreconciled" };
  return { outcome: "unmatched" }; // never opened remotely: stays visible, never acked as a success
}

export interface BridgeRunResult {
  enabled: boolean;
  dryRun: boolean;
  imported: number;
  pending: number;
  created: number;
  repeats: number;
  closed: number;
  acked: number;
  failed: number;
  deferred: number;
  unmatched: number;
  sources: string[];
}

/**
 * Local-only: turn already-queued, webhook-verified GitHub failure rows into durable alert events. Pages by keyset until
 * the candidates are exhausted (bounded), so non-qualifying rows can never hide qualifying ones. Throws if it cannot
 * finish, so callers (the TTL drain) can refuse to expire rows that were not imported.
 */
export async function importLegacyAlertItems(env: Env): Promise<number> {
  const state = getHubState(env);
  let n = 0;
  let after: { createdAt: string; id: string } | null = null;
  for (let page = 0; page < 200; page++) {
    const rows = await state.listLegacyGithubInboxItems(100, after);
    if (!rows.length) return n;
    for (const row of rows) {
      const ev = buildLegacyGithubAlertEvent(env, row);
      if (ev && (await state.recordAlertEvent(ev)).inserted) n++;
    }
    const last = rows[rows.length - 1];
    after = { createdAt: last.createdAt, id: last.id };
    if (rows.length < 100) return n;
  }
  throw new Error("legacy_import_incomplete");
}

/**
 * Process durable alert events oldest-first. Per source: serialized by a lease; later events are deferred while an
 * earlier one is unresolved. Inbox rows are acked only after the remote effect is confirmed.
 */
export async function bridgeInboxAlerts(env: Env, options: { dryRun?: boolean; limit?: number } = {}): Promise<BridgeRunResult> {
  const enabled = isAlertsToPaperclipEnabled(env);
  const dryRun = options.dryRun === true || !enabled;
  const limit = Math.max(1, Math.min(100, options.limit ?? BRIDGE_BATCH));
  const state = getHubState(env);
  const out: BridgeRunResult = {
    enabled, dryRun, imported: await importLegacyAlertItems(env).catch(() => 0), pending: 0, created: 0, repeats: 0, closed: 0,
    acked: 0, failed: 0, deferred: 0, unmatched: 0, sources: [],
  };
  await state.ackConfirmedAlertInbox().catch(() => {});
  const counts = await state.alertEventCounts();
  out.pending = counts.pending;
  out.unmatched = counts.unmatched;
  if (dryRun) {
    out.sources = (await state.listPendingSourceHeads(50)).map((e) => e.sourceKey);
    return out;
  }

  let ctx: PaperclipCtx | { error: string } | null = null;
  const blocked = new Set<string>();
  const touched = new Set<string>();
  let processed = 0;
  const token = `tok_${crypto.randomUUID()}`;

  scan: for (let round = 0; round < MAX_PAGES; round++) {
    const heads = await state.listPendingSourceHeads(PAGE, Array.from(blocked));
    if (!heads.length) break;
    let progressed = false;
    for (const head of heads) {
      if (blocked.has(head.sourceKey)) continue;
      if (processed >= limit) break scan;
      if (!ctx) ctx = await buildCtx(env);
      if ("error" in ctx) {
        out.failed++;
        await state.failAlertEvent(head.eventId, `alert_bridge_${ctx.error}`);
        blocked.add(head.sourceKey);
        continue;
      }
      const lease = await state.acquireAlertSource(head.sourceKey, token, LEASE_TTL_MS);
      if (!lease) {
        out.deferred++;
        blocked.add(head.sourceKey);
        continue;
      }
      try {
        // Re-read under the lease: act on the source's earliest event that is STILL pending, never the page snapshot.
        const ev = await state.earliestPendingAlertEvent(head.sourceKey);
        if (!ev) continue;
        processed++;
        progressed = true;
        const res = await processEvent(ctx, ev, token);
        if (res.outcome === "error") {
          out.failed++;
          blocked.add(ev.sourceKey);
          await state.failAlertEvent(ev.eventId, `alert_bridge_${res.error || "failed"}`);
          continue;
        }
        touched.add(ev.sourceKey);
        if (res.outcome === "unmatched") {
          out.unmatched++;
          await state.finishAlertEvent(ev.eventId, "unmatched");
          continue;
        }
        if (res.outcome === "created") out.created++;
        else if (res.outcome === "repeat") out.repeats++;
        else if (res.outcome === "closed" || res.outcome === "already_closed") out.closed++;
        await state.finishAlertEvent(ev.eventId, "done");
        if (ev.inboxItemId) out.acked++;
      } finally {
        await state.releaseAlertSource(head.sourceKey, token);
      }
    }
    if (!progressed) break;
  }
  out.sources = Array.from(touched).slice(0, 50);
  await state.pruneAlertEvents(new Date(Date.now() - PRUNE_AFTER_MS).toISOString()).catch(() => {});
  return out;
}
