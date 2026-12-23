/**
 * Compact agent-facing brief (plan B7): one small JSON instead of paging through the hub summary.
 * Read-only. Reuses buildHubSummary + collectHealth; adds no fetch logic. No issue titles, no detail text.
 */
import { buildHubSummary } from "./hub";
import { collectHealth, type HealthReport } from "./health";
import { redactSecrets } from "./security";
import type { Env } from "./types";

export const BRIEF_MAX_ITEMS = 10;

type Summary = Awaited<ReturnType<typeof buildHubSummary>>;

const s = (v: unknown, n = 80): string => redactSecrets(String(v ?? "")).replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, n);

function cap<T>(list: readonly T[]): { items: T[]; more: number } {
  return { items: list.slice(0, BRIEF_MAX_ITEMS), more: Math.max(0, list.length - BRIEF_MAX_ITEMS) };
}

/** Pure: shrink a hub summary + health report into the brief. */
export function buildAgentBrief(summary: Summary, health: Pick<HealthReport, "ok" | "problems">) {
  const t = summary.tiles;
  const all = t.agents.items;
  const notable = all.filter((a) => a.observed === "stale" || a.observed === "fail");
  const agents = cap(notable.map((a) => ({ id: s(a.agent, 48), observed: a.observed, age_min: a.age_min, lane: s(a.lane, 16) })));
  const needs = cap(summary.needs_you.items.map((n) => ({ title: n.kind === "waiting_you" && n.id !== "waiting-unknown" ? "Task waiting on you" : s(n.title, 80), kind: n.kind, sev: n.sev, since: n.since })));
  const problems = cap(health.problems.map((p) => s(p, 120)));
  const kinds = cap(t.backups.kinds.map((k) => ({ kind: s(k.kind, 40), age_hours: k.age_hours })));
  const rules = t.rules;
  return {
    generated_at: summary.generated_at,
    ok: Boolean(summary.ok && health.ok),
    problems: problems.items,
    problems_more: problems.more,
    agents: {
      ok: all.filter((a) => a.observed === "ok").length,
      warn: all.filter((a) => a.observed === "warn").length,
      stale: all.filter((a) => a.observed === "stale").length,
      fail: all.filter((a) => a.observed === "fail").length,
      list: agents.items,
      more: agents.more,
    },
    needs_you: { total: summary.needs_you.total, items: needs.items, more: needs.more + summary.needs_you.hidden },
    paperclip: { total: t.paperclip.total, by_status: t.paperclip.by_status },
    backups: { newest_age_hours: t.backups.age_hours, kinds: kinds.items, more: kinds.more },
    estop: { stopped: t.estop.stopped, reason: t.estop.reason },
    rules: {
      ok: rules.ok,
      aligned: rules.items.filter((i) => i.state === "aligned").length,
      drift: rules.items.filter((i) => i.state === "drift").length,
    },
  };
}

export type AgentBrief = ReturnType<typeof buildAgentBrief>;

export async function getAgentBrief(env: Env, nowMs = Date.now()): Promise<AgentBrief> {
  const [summary, health] = await Promise.all([buildHubSummary(env, nowMs), collectHealth(env, { nowMs, persist: false })]);
  return buildAgentBrief(summary, health);
}
