/**
 * Hub v3 extras (JOSA-942 item 4). Anything without a data source is marked "Not connected yet"; nothing is invented.
 * Counts and status only. Thread titles come from the Paperclip issue cache, which already withholds patient-like text.
 */
import type { CachedIssue } from "./paperclipIssueCache";
import type { RulesReport } from "./hubRules";
import type { DocsReport } from "./hubDocs";
import { redactSecrets } from "./security";

export interface Connectable { connected: false; will_show: string }
const nc = (will_show: string): Connectable => ({ connected: false, will_show });

/** "What breaks if this is down", keyed by a lower-case fragment of the connection / monitor name. */
export const BREAKS_IF_DOWN: Array<{ match: string; breaks: string }> = [
  { match: "paperclip", breaks: "Task board, agent hand-offs and the overdue-docs task go quiet; agents cannot claim or finish tasks." },
  { match: "openclaw", breaks: "OpenClaw agent runs and its phone/PC node stop; cloud chats that rely on it cannot act." },
  { match: "mail-mcp", breaks: "Agents cannot read or draft mail; the inbox view and mail-driven reminders stop. Nothing is sent either way." },
  { match: "clinical-rag", breaks: "Clinical library answers stop for cloud agents; PC agents still use the local copy." },
  { match: "zotero", breaks: "Citation and PDF search through Zotero stops; reading lists are unaffected." },
  { match: "psychiatry-tools", breaks: "Calculators and clinical helper tools stop; nothing is stored there." },
  { match: "bedchart", breaks: "The bed chart site is unreachable for ward users." },
  { match: "ward-flow", breaks: "Ward Flow (synthetic only) is unreachable; no clinical data is held there." },
  { match: "communication", breaks: "The Communication project site is unreachable." },
  { match: "hermes", breaks: "Hermes cloud coordination and phone messaging stop; local agents keep working." },
  { match: "edge", breaks: "This hub, check-ins, ESTOP and the inbox queue stop being visible or recorded." },
];

export function breaksIfDown(name: string): string | null {
  const n = name.toLowerCase();
  return BREAKS_IF_DOWN.find((b) => n.includes(b.match))?.breaks ?? null;
}

export interface ThreadItem { id: string; title: string; status: string; owner: string | null; updated_at: string | null }

/** Open threads = issues that are in progress, blocked or in review. Owner only when the cache carries it. */
export function openThreads(issues: CachedIssue[], limit = 40): { total: number; items: ThreadItem[]; owners_connected: boolean } {
  const open = issues.filter((i) => i.status === "in_progress" || i.status === "blocked" || i.status === "in_review");
  const rank: Record<string, number> = { blocked: 0, in_review: 1, in_progress: 2 };
  open.sort((a, b) => (rank[a.status ?? ""] ?? 9) - (rank[b.status ?? ""] ?? 9) || String(b.updatedAt ?? "").localeCompare(String(a.updatedAt ?? "")));
  const items = open.slice(0, limit).map((i) => ({
    id: i.identifier ?? i.id,
    title: redactSecrets(i.title).slice(0, 100),
    status: i.status ?? "unknown",
    owner: i.assignee ?? null,
    updated_at: i.updatedAt ?? null,
  }));
  return { total: open.length, items, owners_connected: issues.some((i) => Boolean(i.assignee)) };
}

export interface WeeklyReview {
  as_of: string;
  headline: "ok" | "attention";
  lines: Array<{ area: string; status: "ok" | "warn" | "bad" | "off"; text: string }>;
}

/** One page: the state of rules, docs, tasks and the rest, from data already on the hub. */
export function weeklyReview(input: {
  nowIso: string;
  rules: RulesReport;
  docs: DocsReport;
  threads: ReturnType<typeof openThreads>;
  agentsStale: number;
  agentsFailing: number;
  backupAgeHours: number | null;
  estopStopped: boolean;
}): WeeklyReview {
  const { rules, docs, threads } = input;
  const lines: WeeklyReview["lines"] = [];
  lines.push({
    area: "Rules",
    status: rules.source.state === "waiting" ? "off" : rules.totals.problems === 0 && rules.source.state === "ok" ? "ok" : "warn",
    text:
      rules.source.state === "waiting"
        ? "Waiting for source: the read-only GitHub token is not bound on Cloudflare yet."
        : `${rules.totals.files} files tracked across ${rules.totals.agents} reporting agents; ${rules.totals.problems} problem${rules.totals.problems === 1 ? "" : "s"}${rules.source.version ? ` (source ${rules.source.version})` : ""}.`,
  });
  lines.push({
    area: "Docs",
    status: docs.total === 0 ? "off" : docs.overdue > 0 ? "warn" : "ok",
    text: docs.total === 0 ? "No documents registered yet." : `${docs.total} documents; ${docs.overdue} overdue, ${docs.due_soon} due within 14 days.`,
  });
  lines.push({ area: "Agents", status: input.agentsFailing ? "bad" : input.agentsStale ? "warn" : "ok", text: `${input.agentsFailing} failing, ${input.agentsStale} stale.` });
  lines.push({ area: "Open threads", status: threads.items.some((t) => t.status === "blocked") ? "warn" : "ok", text: `${threads.total} open (blocked first).` });
  lines.push({ area: "Backups", status: input.backupAgeHours === null ? "off" : input.backupAgeHours <= 36 ? "ok" : "bad", text: input.backupAgeHours === null ? "No backup record found." : `Newest backup ${input.backupAgeHours} h old.` });
  lines.push({ area: "ESTOP", status: input.estopStopped ? "bad" : "ok", text: input.estopStopped ? "Stop is ON." : "Clear." });
  return { as_of: input.nowIso, headline: lines.some((l) => l.status === "bad" || l.status === "warn") ? "attention" : "ok", lines };
}

export const NOT_CONNECTED = {
  pending_prompts: nc("Prompts agents are waiting on you for, by agent, oldest first."),
  shift_mode: nc("Quiet hours and alert filtering while you are on shift (needs the work calendar feed)."),
  cost_per_agent: nc("Tokens and cost per agent per day against the monthly cap (needs usage check-ins)."),
};
