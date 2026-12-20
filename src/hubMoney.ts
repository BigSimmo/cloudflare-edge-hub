/**
 * Money tiles for the hub's "Money & keys" view (B12 J2, JOSA-1188). Two read-only Paperclip reads, cached in KV:
 *  1. Spend: the daily spend-meter document the VM writes to issue JOSA-770 (month to date, forecast, cap).
 *  2. Tokens and cost per agent over 7 days (Paperclip costs/by-agent).
 * Nothing is invented: a source that cannot be read stays "not connected" with the reason. Alert only; nothing here
 * ever stops anything. The cached payload keeps counts, ids, names and the summary line only.
 */
import type { Env } from "./types";
import { redactSecrets, resolveSecret } from "./security";
import { fetchTarget, readCappedText } from "./monitor";
import { isPaperclipRejection, observePaperclipAuth, PAPERCLIP_KEY_REJECTED } from "./paperclipAuth";

export const MONEY_CACHE_KEY = "cache:hub-money:v1";
export const MONEY_REFRESH_MS = 30 * 60 * 1000;
export const MONEY_MAX_AGE_MS = 6 * 60 * 60 * 1000;
const FETCH_TIMEOUT_MS = 20_000;
export const MONEY_MAX_BODY_BYTES = 1024 * 1024;
const SUMMARY_CHARS = 200;
const MAX_AGENTS = 60;
const DAY_MS = 24 * 60 * 60 * 1000;
export const DEFAULT_WARN: WeeklyBudget = { tokens: 10_000_000, usd: 5 };
export const SPEND_NOTE = "Alert only: nothing stops automatically. Going over the cap needs Josh's typed OK.";
export const AGENT_NOTE = "Token counts come from agent run reports; subscription runs show tokens with no dollar cost.";
export const ANTIGRAVITY_NOTE = "Antigravity has reported no tokens, so a missing or zero Antigravity row does not mean it did no work.";

export interface WeeklyBudget { tokens: number; usd: number }
/** Per tile freshness: as_of is the time of the last successful read; last_error is the latest failed refresh since. */
export interface TileMeta { as_of?: number; stale?: boolean; last_error?: { reason: string; at: number } }
export type SpendLevel = "ok" | "warn" | "bad" | "unknown";
export type SpendTile =
  | ({ connected: true; date: string; summary: string; forecast_aud: number | null; cap_aud: number | null; pct: number | null; level: SpendLevel; note: string } & TileMeta)
  | { connected: false; reason: string };
export interface AgentCostRow { agent: string; tokens: number; cost_usd: number; events: number; over: boolean }
export type AgentTile =
  | ({ connected: true; from: string; to: string; rows: AgentCostRow[]; budget: WeeklyBudget; note: string } & TileMeta)
  | { connected: false; reason: string };
export interface MoneyCache { built_at: number; spend: SpendTile; agents: AgentTile }

const isObj = (x: unknown): x is Record<string, unknown> => Boolean(x) && typeof x === "object" && !Array.isArray(x);
const str = (v: unknown): string | undefined => (typeof v === "string" && v.trim() ? v : undefined);

/** Non-negative finite number from a number or numeric string; anything else is undefined. */
function num(v: unknown): number | undefined {
  const n = typeof v === "number" ? v : typeof v === "string" && /^\s*\d+(\.\d+)?\s*$/.test(v) ? Number(v) : NaN;
  return Number.isFinite(n) && n >= 0 ? n : undefined;
}

/** Perth is UTC+8 with no daylight saving. */
export function perthDate(ms: number): string {
  return new Date(ms + 8 * 3600_000).toISOString().slice(0, 10);
}

export function spendLevel(pct: number | null): SpendLevel {
  if (pct === null) return "unknown";
  return pct >= 100 ? "bad" : pct >= 80 ? "warn" : "ok";
}

/** Parses only the summary line (3rd line), the forecast marker and the cap marker. Not a spend meter gives not connected. */
export function parseSpendDoc(raw: unknown, date: string): SpendTile {
  if (!isObj(raw)) return { connected: false, reason: "spend meter response was not a document" };
  if (raw.key !== `spend-meter-${date}`) return { connected: false, reason: "spend meter document key did not match" };
  const body = typeof raw.body === "string" ? raw.body : "";
  const summaryRaw = (body.split(/\r?\n/)[2] ?? "").replace(/\*\*/g, "").trim();
  if (!summaryRaw || !/AUD/i.test(summaryRaw) || summaryRaw.startsWith("<!--")) {
    return { connected: false, reason: "spend meter summary line could not be read" };
  }
  const fm = body.match(/<!--\s*spend-forecast-aud=(\d+(?:\.\d+)?|unknown)\s*-->/);
  const forecast = fm && fm[1] !== "unknown" ? Number(fm[1]) : null;
  const cm = body.match(/<!--\s*spend-cap-aud=(\d+(?:\.\d+)?)\s*-->/);
  const sm = summaryRaw.match(/\/\s*AUD\s*([\d,]+(?:\.\d+)?)/i);
  const capRaw = cm ? cm[1] : sm ? sm[1].replace(/,/g, "") : undefined;
  const cap = capRaw !== undefined && Number(capRaw) > 0 ? Number(capRaw) : null;
  const exact = forecast !== null && cap !== null ? (forecast / cap) * 100 : null;
  const pct = exact === null ? null : Math.floor(exact * 10) / 10; // floor, so 99.98% never shows as 100%
  return {
    connected: true,
    date,
    summary: redactSecrets(summaryRaw).slice(0, SUMMARY_CHARS),
    forecast_aud: forecast,
    cap_aud: cap,
    pct,
    level: spendLevel(exact),
    note: SPEND_NOTE,
  };
}

/**
 * AGENT_USAGE_SINCE: an ISO time before which per-agent cost reports are left out of the 7-day window, for example
 * when reports from a known-bad adapter version would skew the tile until they age out. Unset, unparseable or in the
 * future means no floor; a floor older than the 7-day window changes nothing.
 */
export function agentWindow(now: number, sinceRaw: string | undefined): { from: string; to: string; floored: boolean } {
  const weekAgo = now - 7 * DAY_MS;
  const since = typeof sinceRaw === "string" && sinceRaw.trim() ? Date.parse(sinceRaw.trim()) : NaN;
  const floored = Number.isFinite(since) && since > weekAgo && since < now;
  return { from: new Date(floored ? since : weekAgo).toISOString(), to: new Date(now).toISOString(), floored };
}

/** AGENT_WEEKLY_WARN: JSON like {"default":{"tokens":1e7,"usd":5},"codex":{...}}. Invalid or missing parts use the default. */
export function parseWeeklyWarn(raw: string | undefined): { fallback: WeeklyBudget; byAgent: Map<string, WeeklyBudget> } {
  const byAgent = new Map<string, WeeklyBudget>();
  let parsed: unknown;
  try { parsed = raw ? JSON.parse(raw) : undefined; } catch { parsed = undefined; }
  if (!isObj(parsed)) return { fallback: DEFAULT_WARN, byAgent };
  const budget = (v: unknown, base: WeeklyBudget): WeeklyBudget | null => {
    if (!isObj(v)) return null;
    const tokens = typeof v.tokens === "number" && Number.isFinite(v.tokens) && v.tokens > 0 ? v.tokens : base.tokens;
    const usd = typeof v.usd === "number" && Number.isFinite(v.usd) && v.usd > 0 ? v.usd : base.usd;
    return { tokens, usd };
  };
  const fallback = budget(parsed.default, DEFAULT_WARN) ?? DEFAULT_WARN;
  for (const [k, v] of Object.entries(parsed)) {
    if (k === "default") continue;
    const b = budget(v, fallback);
    if (b) byAgent.set(k.toLowerCase(), b);
  }
  return { fallback, byAgent };
}

const ROW_KEYS = ["agents", "rows", "items", "data", "results", "costs"];
function rowsFrom(raw: unknown): Array<Record<string, unknown>> | null {
  const list = Array.isArray(raw) ? raw : isObj(raw) ? ROW_KEYS.map((k) => raw[k]).find(Array.isArray) : undefined;
  if (!Array.isArray(list)) return null;
  const rows = list.filter(isObj);
  return list.length > 0 && rows.length === 0 ? null : rows;
}

/** Defensive parse: the row shape is not verified on our Paperclip version. Unknown shape gives not connected. */
export function parseAgentCosts(raw: unknown, warnRaw: string | undefined, window: { from: string; to: string }): AgentTile {
  const rows = rowsFrom(raw);
  if (!rows) return { connected: false, reason: "costs response was not a list of agent rows" };
  const warn = parseWeeklyWarn(warnRaw);
  const out: AgentCostRow[] = [];
  for (const r of rows) {
    const id = str(r.agentId) ?? str(r.agent_id);
    const nested = isObj(r.agent) ? r.agent : undefined;
    const named = str(r.agentName) ?? str(r.agent_name) ?? str(r.name) ?? (nested ? str(nested.name) : undefined);
    const agent = !id && !named ? "Paperclip services" : redactSecrets(named && !named.includes("@") ? named : id ? `Agent ${id.slice(0, 8)}` : "Paperclip services").slice(0, 40);
    const cents = num(r.costCents) ?? num(r.spendCents) ?? num(r.cost_cents) ?? num(r.spend_cents) ?? 0;
    const tokens = (num(r.inputTokens) ?? 0) + (num(r.cachedInputTokens) ?? 0) + (num(r.outputTokens) ?? 0);
    const cost_usd = Math.round(cents) / 100;
    const budget = warn.byAgent.get(agent.toLowerCase()) ?? (id ? warn.byAgent.get(id.toLowerCase()) : undefined) ?? warn.fallback;
    out.push({ agent, tokens, cost_usd, events: num(r.eventCount) ?? 0, over: tokens > budget.tokens || cost_usd > budget.usd });
  }
  out.sort((a, b) => b.tokens - a.tokens || b.cost_usd - a.cost_usd);
  // Show the Antigravity caveat only while no Antigravity row has reported any usage.
  const antigravityReported = out.some((r) => /antigravity/i.test(r.agent) && (r.tokens > 0 || r.cost_usd > 0));
  const note = antigravityReported ? AGENT_NOTE : `${AGENT_NOTE} ${ANTIGRAVITY_NOTE}`;
  return { connected: true, from: window.from, to: window.to, rows: out.slice(0, MAX_AGENTS), budget: warn.fallback, note };
}

async function getJson(env: Env, apiKey: string, url: string): Promise<{ status: number; json?: unknown; tooLarge?: boolean }> {
  const resp = await fetchTarget("paperclip-hub", url, {
    method: "GET",
    redirect: "manual",
    headers: { authorization: `Bearer ${apiKey}`, accept: "application/json" },
    signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
  }, env);
  if (!resp.ok) return { status: resp.status };
  const text = await readCappedText(resp, MONEY_MAX_BODY_BYTES);
  if (text === null) return { status: resp.status, tooLarge: true };
  return { status: resp.status, json: JSON.parse(text) };
}

export async function buildMoney(env: Env, now = Date.now()): Promise<MoneyCache> {
  const base = env.PAPERCLIP_PUBLIC_URL?.replace(/\/+$/, "");
  const company = env.PAPERCLIP_COMPANY_ID?.trim();
  const apiKey = base ? await resolveSecret(env.PAPERCLIP_API_KEY, env.SS_PAPERCLIP_API_KEY) : null;
  if (!base || !apiKey) {
    const reason = "Paperclip URL or credentials not configured";
    return { built_at: now, spend: { connected: false, reason }, agents: { connected: false, reason } };
  }
  const issueId = env.PAPERCLIP_SPEND_HUB_ISSUE_ID?.trim();
  const spendTask = async (): Promise<SpendTile> => {
    if (!issueId) return { connected: false, reason: "spend issue id not configured" };
    let last = "spend meter document not found for today or yesterday";
    for (const date of [perthDate(now), perthDate(now - DAY_MS)]) {
      try {
        const r = await getJson(env, apiKey, `${base}/api/issues/${encodeURIComponent(issueId)}/documents/spend-meter-${date}`);
        if (isPaperclipRejection(r.status)) return { connected: false, reason: PAPERCLIP_KEY_REJECTED };
        if (r.status === 404) continue;
        if (r.tooLarge) { last = "spend meter response too large"; continue; }
        if (r.json === undefined) { last = `spend meter read failed (HTTP ${r.status})`; continue; }
        const tile = parseSpendDoc(r.json, date);
        if (tile.connected) return { ...tile, as_of: now };
        last = tile.reason;
      } catch { last = "spend meter read failed"; }
    }
    return { connected: false, reason: last };
  };
  const agentTask = async (): Promise<AgentTile> => {
    if (!company) return { connected: false, reason: "Paperclip company not configured" };
    const { floored, ...window } = agentWindow(now, env.AGENT_USAGE_SINCE);
    try {
      const r = await getJson(env, apiKey, `${base}/api/companies/${encodeURIComponent(company)}/costs/by-agent?from=${encodeURIComponent(window.from)}&to=${encodeURIComponent(window.to)}`);
      if (isPaperclipRejection(r.status)) return { connected: false, reason: PAPERCLIP_KEY_REJECTED };
      if (r.tooLarge) return { connected: false, reason: "costs response too large" };
      if (r.json === undefined) return { connected: false, reason: `costs read failed (HTTP ${r.status})` };
      const tile = parseAgentCosts(r.json, env.AGENT_WEEKLY_WARN, window);
      if (!tile.connected) return tile;
      const note = floored ? `${tile.note} Reports before ${window.from.slice(0, 16).replace("T", " ")} UTC are left out.` : tile.note;
      return { ...tile, note, as_of: now };
    } catch { return { connected: false, reason: "costs read failed" }; }
  };
  const [spend, agents] = await Promise.all([spendTask(), agentTask()]);
  return { built_at: now, spend, agents };
}

export async function readMoneyCache(env: Env): Promise<MoneyCache | null> {
  if (!env.OAUTH_KV) return null;
  const raw = await env.OAUTH_KV.get(MONEY_CACHE_KEY);
  if (!raw) return null;
  try {
    const p = JSON.parse(raw) as MoneyCache;
    return typeof p?.built_at === "number" && isObj(p.spend) && isObj(p.agents) ? p : null;
  } catch { return null; }
}

/**
 * A failed read must not wipe a good cached tile. Per tile: a new good read wins (as_of = now); a failed read keeps the
 * cached tile if it was connected and records why the latest refresh failed; otherwise the honest not-connected tile.
 */
function mergeTile<T extends SpendTile | AgentTile>(prev: T | undefined, next: T, now: number): T {
  if (next.connected) return { ...next, as_of: now, last_error: undefined } as T;
  const previousReason = prev?.connected ? prev.last_error?.reason : prev?.reason;
  if (prev && previousReason === PAPERCLIP_KEY_REJECTED && next.reason !== PAPERCLIP_KEY_REJECTED) return prev;
  if (prev && prev.connected) return { ...prev, last_error: { reason: redactSecrets(next.reason).slice(0, SUMMARY_CHARS), at: now } } as T;
  return next;
}

export function mergeMoney(prev: MoneyCache | null, next: MoneyCache): MoneyCache {
  return { built_at: next.built_at, spend: mergeTile(prev?.spend, next.spend, next.built_at), agents: mergeTile(prev?.agents, next.agents, next.built_at) };
}

const withStale = <T extends SpendTile | AgentTile>(t: T, fallbackAsOf: number, now: number): T =>
  t.connected ? { ...t, stale: now - (t.as_of ?? fallbackAsOf) > MONEY_MAX_AGE_MS } : t;

/** What the hub data endpoint serves: the cached copy with each tile marked stale by its own as_of, or an honest not-connected pair. */
export async function moneyForHub(env: Env, now = Date.now()): Promise<MoneyCache & { stale?: boolean }> {
  const c = await readMoneyCache(env);
  if (!c) {
    const reason = "no spend or cost data cached yet";
    return { built_at: now, spend: { connected: false, reason }, agents: { connected: false, reason } };
  }
  const spend = withStale(c.spend, c.built_at, now);
  const agents = withStale(c.agents, c.built_at, now);
  const stale = (spend.connected && spend.stale) || (agents.connected && agents.stale) || now - c.built_at > MONEY_MAX_AGE_MS;
  return { ...c, spend, agents, ...(stale ? { stale: true } : {}) };
}

/** Cron hook: refreshes at most every 30 minutes. Skips with no fetch when config is missing. */
export async function refreshMoneyIfDue(env: Env, now = Date.now()): Promise<"skipped" | "fresh" | "refreshed"> {
  if (!env.PAPERCLIP_PUBLIC_URL || !env.OAUTH_KV || !(env.PAPERCLIP_SPEND_HUB_ISSUE_ID || env.PAPERCLIP_COMPANY_ID)) return "skipped";
  const current = await readMoneyCache(env);
  if (current && now - current.built_at < MONEY_REFRESH_MS) return "fresh";
  const next = await buildMoney(env, now);
  const auth = (["spend", "costs"] as const).map((source) => {
    const tile = source === "spend" ? next.spend : next.agents;
    if (tile.connected) return observePaperclipAuth(env, source, false, now);
    if (tile.reason === PAPERCLIP_KEY_REJECTED) return observePaperclipAuth(env, source, true, now);
  });
  await Promise.all([env.OAUTH_KV.put(MONEY_CACHE_KEY, JSON.stringify(mergeMoney(current, next))), ...auth]);
  return "refreshed";
}
