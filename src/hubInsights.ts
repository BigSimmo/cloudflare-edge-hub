/**
 * Pure shaping for four hub views: reason lines (F206), the decide-in-one-sitting batch (F204),
 * the PC health tile (F175) and the host-grouped system map (F58).
 * Only data the hub already holds goes in. Every string is cleaned and secret-redacted; no task or mail text.
 */
import type { CheckinView } from "./hub";
import type { NeedItem } from "./hubPanels";
import { redactSecrets } from "./security";

const clean = (s: unknown, n = 120): string => redactSecrets(String(s ?? "")).replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, n);
const human = (id: string): string => String(id).replace(/[._-]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());

const perthDate = new Intl.DateTimeFormat("en-AU", { timeZone: "Australia/Perth", day: "numeric", month: "short", year: "numeric" });
function dateOf(iso: string | null | undefined): string | null {
  const t = iso ? Date.parse(iso) : NaN;
  return Number.isFinite(t) ? perthDate.format(new Date(t)) : null;
}

/** F206: one line saying which rule or source produced the item. Falls back to "source: <origin>". */
export function reasonFor(i: NeedItem): string {
  const since = dateOf(i.since);
  switch (i.kind) {
    case "estop": return i.title.includes("unavailable") ? "ESTOP rule: the hub could not read the ESTOP state" : "ESTOP rule: the safety switch is on";
    case "fault": return `Check-in rule: ${clean(i.id.replace(/^(agent|cn-checkin)-/, ""), 40)} reported a failure${since ? ` on ${since}` : ""}`;
    case "stale": return `Heartbeat rule: check-in overdue${since ? `, last seen ${since}` : ""}`;
    case "waiting_you": return i.id === "waiting-unknown" ? "Paperclip assignment read failed; the hub cannot tell what waits on you" : `Paperclip task assigned to you and not closed${since ? `, waiting since ${since}` : ""}`;
    case "prompt": return i.id === "prompts-unknown" ? "Paperclip approvals read failed; the hub cannot tell what waits on you" : `Paperclip approval pending${since ? ` since ${since}` : ""}`;
    case "rules": return "Rules check: an agent's rule files differ from the canonical set";
    case "backup": return "Backup rule: newest backup is missing or older than 36 h";
    default: return `source: ${clean(i.kind || i.id, 40) || "unknown"}`;
  }
}

export type NeedWithReason = NeedItem & { reason: string };
export const withReasons = (items: readonly NeedItem[]): NeedWithReason[] => items.map((i) => ({ ...i, reason: reasonFor(i) }));

export interface DecisionBatch { count: number; items: NeedWithReason[] }
/** F204: open questions for josh (waiting_you and prompt items), oldest first; undated items last. */
export function decisionBatch(items: readonly NeedItem[]): DecisionBatch {
  const t = (i: NeedItem): number => { const n = i.since ? Date.parse(i.since) : NaN; return Number.isFinite(n) ? n : Number.POSITIVE_INFINITY; };
  const list = withReasons(items.filter((i) => (i.kind === "waiting_you" || i.kind === "prompt") && i.sev === "need"))
    .sort((a, b) => t(a) - t(b) || a.id.localeCompare(b.id));
  return { count: list.length, items: list };
}

export type HostGroup = "PC" | "VM" | "Cloud" | "Unplaced";
/** Host text from a check-in -> where it runs. Anything unrecognised is "Unplaced" rather than guessed. */
export function hostGroup(host: string | null | undefined): HostGroup {
  const h = String(host ?? "").toLowerCase();
  if (!h) return "Unplaced";
  if (/(^|[^a-z])(pc|windows|desktop|laptop|local)([^a-z]|$)/.test(h)) return "PC";
  if (/(^|[^a-z])(vm|vps|hostinger|linux|ubuntu)([^a-z]|$)/.test(h)) return "VM";
  if (/(fly|cloud|railway|cloudflare|worker|edge|vercel|render|github)/.test(h)) return "Cloud";
  return "Unplaced";
}

export interface PcField { key: string; label: string; value: string | null }
export interface PcHealth {
  known: boolean;
  hosts: string[];
  last_seen_at: string | null;
  observed: CheckinView["observed"] | null;
  fields: PcField[];
  helpers: Array<{ agent: string; version: string | null; observed: CheckinView["observed"] }>;
  /** Fields the PC does not report yet; each needs a PC-side addition to POST /api/checkin. */
  not_reported: string[];
}

/** F175: PC tile from existing check-ins only. Disk, CPU and sleep are not in the check-in body yet, so they read null. */
export function pcHealth(checkins: readonly CheckinView[]): PcHealth {
  const pc = checkins.filter((c) => c.kind !== "source" && hostGroup(c.host) === "PC");
  const newest = [...pc].sort((a, b) => Date.parse(b.last_seen_at) - Date.parse(a.last_seen_at))[0];
  const order = { fail: 0, stale: 1, warn: 2, ok: 3 } as const;
  const worst = pc.length ? [...pc].sort((a, b) => order[a.observed] - order[b.observed])[0].observed : null;
  const fields: PcField[] = [
    { key: "heartbeat", label: "Last check-in", value: newest ? (dateOf(newest.last_seen_at) ? newest.last_seen_at : null) : null },
    { key: "disk", label: "Disk", value: null },
    { key: "cpu", label: "CPU", value: null },
    { key: "sleep", label: "Sleep state", value: null },
  ];
  return {
    known: pc.length > 0,
    hosts: [...new Set(pc.map((c) => clean(c.host, 40)).filter(Boolean))],
    last_seen_at: newest?.last_seen_at ?? null,
    observed: worst,
    fields,
    helpers: pc.map((c) => ({ agent: clean(c.agent, 48), version: c.version ? clean(c.version, 40) : null, observed: c.observed })).sort((a, b) => a.agent.localeCompare(b.agent)),
    not_reported: fields.filter((f) => f.value === null && f.key !== "heartbeat").map((f) => f.key),
  };
}

export interface MapEntry { id: string; name: string; kind: string; status: "ok" | "warn" | "bad" | "off"; detail: string }
export type SystemMap = Record<HostGroup, MapEntry[]>;
type MonitorLite = { target: string; status: string };

const MAP_KINDS = ["agents", "servers", "connections", "browser-routes"] as const;
const statusOf = (s: string): MapEntry["status"] => (s === "ok" || s === "up" ? "ok" : s === "fail" || s === "down" ? "bad" : s === "warn" || s === "degraded" || s === "stale" ? "warn" : "off");

/** F58: every registry agent/service, placed by the host its check-in reports, coloured by existing health data. */
export function systemMap(registry: Record<string, unknown>, checkins: readonly CheckinView[], monitors: readonly MonitorLite[]): SystemMap {
  const out: SystemMap = { Cloud: [], PC: [], VM: [], Unplaced: [] };
  const byId = new Map(checkins.map((c) => [c.agent, c]));
  const mon = new Map(monitors.map((m) => [m.target, m]));
  for (const kind of MAP_KINDS) {
    const list = (registry as Record<string, unknown>)[kind];
    if (!Array.isArray(list)) continue;
    for (const raw of list) {
      const it = raw as { id?: unknown; name?: unknown };
      const id = clean(it?.id, 60);
      if (!id) continue;
      const c = byId.get(id), m = mon.get(id);
      const group = c ? hostGroup(c.host) : m ? "Cloud" : "Unplaced";
      const status = c ? statusOf(c.observed) : m ? statusOf(m.status) : "off";
      const detail = c ? `${c.host ? clean(c.host, 40) : "host not reported"} · ${c.observed}` : m ? `edge monitor · ${m.status}` : "no health data";
      out[group].push({ id, name: it?.name && it.name !== it.id ? clean(it.name, 60) : human(id), kind, status, detail });
    }
  }
  const rank = { bad: 0, warn: 1, off: 2, ok: 3 } as const;
  for (const g of Object.keys(out) as HostGroup[]) out[g].sort((a, b) => rank[a.status] - rank[b.status] || a.name.localeCompare(b.name));
  return out;
}
