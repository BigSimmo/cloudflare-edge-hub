// Docs register light (agent-estate PR 257). A weekly agent-estate job posts a kind "source" check-in
// with agent "docs-register" whose note is a compact JSON count string. It is only a Rules-area row:
// it never feeds compareRules, the Agents tile, or any alert/incident.
export const DOCS_REGISTER_ID = "docs-register";
export const DOCS_REGISTER_STALE_MS = 8 * 24 * 3600 * 1000;
const COUNT_KEYS = ["missing", "gap", "behind", "broken-links", "review-due", "unchecked", "ok"] as const;
const AS_OF = /^\d{4}-\d{2}-\d{2}$/;
const MAX_COUNT = 100000;

export type DocsRegisterLight = "red" | "amber" | "green" | "grey";
export interface DocsRegisterCounts { missing: number; gap: number; behind: number; "broken-links": number; "review-due": number; unchecked: number; ok: number }
export interface DocsRegisterView {
  light: DocsRegisterLight;
  state: "connected" | "stale" | "not_connected" | "unreadable";
  as_of: string | null;
  areas: number | null;
  counts: DocsRegisterCounts | null;
  summary: string;
  version: string | null;
  last_seen_at: string | null;
}

export const isDocsRegisterCheckin = (c: { agent: string; kind: string }): boolean => c.kind === "source" && c.agent === DOCS_REGISTER_ID;

/** Defensive parse: plain JSON object, bounded integers, seven counts summing to areas. Never returns raw text. */
export function parseDocsRegisterNote(note: string | null | undefined): { as_of: string; areas: number; counts: DocsRegisterCounts } | null {
  if (typeof note !== "string" || note.length === 0 || note.length > 400) return null;
  let value: unknown;
  try { value = JSON.parse(note); } catch { return null; }
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const o = value as Record<string, unknown>;
  const asOf = o.asOf;
  if (typeof asOf !== "string" || !AS_OF.test(asOf) || Number.isNaN(Date.parse(asOf + "T00:00:00Z"))) return null;
  const int = (v: unknown): number | null => (typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= MAX_COUNT ? v : null);
  const areas = int(o.areas);
  if (areas === null) return null;
  const counts = {} as DocsRegisterCounts;
  let sum = 0;
  for (const key of COUNT_KEYS) {
    const n = int(o[key]);
    if (n === null) return null;
    counts[key] = n;
    sum += n;
  }
  if (sum !== areas) return null;
  return { as_of: asOf, areas, counts };
}

export function docsRegisterLight(counts: DocsRegisterCounts, areas: number): DocsRegisterLight {
  if (counts.missing > 0) return "red";
  if (counts.gap > 0 || counts.behind > 0 || counts["broken-links"] > 0 || counts["review-due"] > 0 || counts.unchecked > 0) return "amber";
  return counts.ok === areas && areas > 0 ? "green" : "amber";
}

const plural = (n: number, one: string, many = one + "s") => `${n} ${n === 1 ? one : many}`;

export function docsRegisterSummary(c: DocsRegisterCounts): string {
  const parts = [
    c.missing && `${c.missing} missing`,
    c.gap && plural(c.gap, "gap"),
    c.behind && `${c.behind} behind`,
    c["broken-links"] && plural(c["broken-links"], "broken link"),
    c["review-due"] && `${c["review-due"]} due for review`,
    c.unchecked && `${c.unchecked} unchecked`,
  ].filter(Boolean) as string[];
  return parts.length ? parts.join(" · ") : "All areas up to date";
}

export function buildDocsRegisterView(
  row: { note: string | null; version: string | null; last_seen_at: string } | null | undefined,
  nowMs = Date.now(),
): DocsRegisterView {
  const empty = { as_of: null, areas: null, counts: null, version: null, last_seen_at: null };
  if (!row || !row.last_seen_at) return { ...empty, light: "grey", state: "not_connected", summary: "Not connected yet" };
  const seen = Date.parse(row.last_seen_at);
  const base = { version: row.version ? row.version.slice(0, 64) : null, last_seen_at: row.last_seen_at };
  const parsed = parseDocsRegisterNote(row.note);
  if (!Number.isFinite(seen) || nowMs - seen > DOCS_REGISTER_STALE_MS) {
    return { ...base, as_of: parsed?.as_of ?? null, areas: parsed?.areas ?? null, counts: parsed?.counts ?? null, light: "grey", state: "stale", summary: "No check-in for over 8 days" };
  }
  if (!parsed) return { ...base, as_of: null, areas: null, counts: null, light: "grey", state: "unreadable", summary: "Latest check-in could not be read" };
  return { ...base, ...parsed, light: docsRegisterLight(parsed.counts, parsed.areas), state: "connected", summary: docsRegisterSummary(parsed.counts) };
}
