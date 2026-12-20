/**
 * "Merged vs live" (plan gap item 16): fixes get merged but not deployed, and nobody could see that.
 * Pure: takes change_feed rows (GitHub merge and deploy events the worker already records) plus this worker's own
 * build info, and says per deploy target how many merges into the default branch are not live yet.
 * Unknown is shown as unknown, never as up to date.
 */
import type { ChangeRow } from "./hubChanges";

export interface DeployTarget {
  name: string;
  /** As change_feed stores it: GitHub full_name (owner/name). */
  repo: string;
  branch: string;
  /** "build" = this worker's own build info is exact; "deploy_event" = last deploy row for the repo, if any. */
  live: "build" | "deploy_event";
  note?: string;
}

/** Small constant on purpose: add a line here to track another deploy target. */
export const DEPLOY_TARGETS: DeployTarget[] = [
  { name: "cloudflare-edge-hub", repo: "BigSimmo/cloudflare-edge-hub", branch: "phaseA-estop", live: "build" },
  { name: "agent-estate", repo: "BigSimmo/agent-estate", branch: "review-base", live: "deploy_event", note: "Paperclip VM + PC" },
  { name: "clinical-rag-mcp", repo: "BigSimmo/clinical-rag-mcp", branch: "main", live: "deploy_event" },
  { name: "josh-mcp-gateway", repo: "BigSimmo/josh-mcp-gateway", branch: "main", live: "deploy_event" },
  { name: "ai-rules", repo: "BigSimmo/ai-rules", branch: "main", live: "deploy_event" },
];

/** A merge this close to (or before) the live time counts as already live (merge commit time vs merged_at skew). */
export const LIVE_GRACE_MS = 120_000;
const MAX_LISTED = 5;

export interface LiveBuild {
  commit?: string;
  at?: string;
}

export interface DeployGapMerge {
  title: string;
  at: string;
}

export interface DeployGapRow {
  target: string;
  repo: string;
  branch: string;
  note?: string;
  status: "up_to_date" | "behind" | "unknown";
  live_commit: string | null;
  live_at: string | null;
  /** Plain-words reason when status is unknown, or how the live point was found. */
  live_source: string;
  count: number;
  merges: DeployGapMerge[];
}

const ts = (v: string | undefined | null): number | null => {
  if (!v) return null;
  const n = Date.parse(v);
  return Number.isFinite(n) ? n : null;
};
const sameRepo = (a: string, b: string) => a.trim().toLowerCase() === b.trim().toLowerCase();

/**
 * @param rows change_feed rows (any order)
 * @param build this worker's own build info (HUB_BUILD_COMMIT / HUB_BUILD_COMMIT_AT)
 * @param feedSince oldest time the feed can still hold (retention start); merges before it may be missing
 */
export function computeDeployGap(
  rows: ChangeRow[],
  build: LiveBuild,
  feedSince?: string,
  targets: DeployTarget[] = DEPLOY_TARGETS,
): DeployGapRow[] {
  const feedFrom = ts(feedSince);
  return targets.map((t) => {
    let liveAtMs: number | null = null;
    let liveCommit: string | null = null;
    let liveSource = "";
    if (t.live === "build") {
      liveAtMs = ts(build.at);
      const c = (build.commit ?? "").trim();
      liveCommit = /^[0-9a-f]{7,40}$/i.test(c) ? c.slice(0, 7).toLowerCase() : null;
      if (liveAtMs === null) liveSource = "build time not reported (deploy from a git checkout)";
      else liveSource = "this hub's build";
    } else {
      const deploys = rows
        .filter((r) => r.kind === "deploy" && sameRepo(r.repo, t.repo))
        .map((r) => ts(r.at))
        .filter((n): n is number => n !== null);
      if (deploys.length) {
        liveAtMs = Math.max(...deploys);
        liveSource = "last deploy event";
      } else liveSource = "no deploy event recorded";
    }
    const base = {
      target: t.name,
      repo: t.repo,
      branch: t.branch,
      ...(t.note ? { note: t.note } : {}),
      live_commit: liveCommit,
      live_at: liveAtMs === null ? null : new Date(liveAtMs).toISOString(),
      live_source: liveSource,
    };
    if (liveAtMs === null) return { ...base, status: "unknown" as const, count: 0, merges: [] };
    const newer = rows
      .filter((r) => r.kind === "merge" && sameRepo(r.repo, t.repo) && r.ref === t.branch)
      .filter((r) => {
        const at = ts(r.at);
        return at !== null && at > liveAtMs! + LIVE_GRACE_MS;
      })
      .sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
    if (newer.length) {
      return {
        ...base,
        status: "behind" as const,
        count: newer.length,
        merges: newer.slice(0, MAX_LISTED).map((r) => ({ title: r.title, at: r.at })),
      };
    }
    // Nothing newer. If the live point is older than the feed can see, merges may have been pruned: say unknown.
    if (feedFrom !== null && liveAtMs < feedFrom) {
      return { ...base, status: "unknown" as const, live_source: `${liveSource}; older than the change feed history`, count: 0, merges: [] };
    }
    return { ...base, status: "up_to_date" as const, count: 0, merges: [] };
  });
}
