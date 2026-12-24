import type { Env } from "./types";
import { DEPLOY_TARGETS, isProductionDeploy, repoMatchesTarget } from "./hubDeployGap";
import { listChangeFeedWindow, type ChangeRow } from "./hubChanges";
import { cleanText } from "./alertEvents";

/**
 * "What changed last, and how do I undo it" for an outage message. Reads only the change feed the hub already keeps
 * (7 days of merges and deploys, titles already checked for patient details). It says what came last, never that the
 * change caused the outage. Checks with no single source of changes get no line.
 */
interface ChangeSource { repo: string; aliases?: string[]; branch: string; undo: string }

const known = (name: string, undo: string): ChangeSource => {
  const t = DEPLOY_TARGETS.find((d) => d.name === name)!;
  return { repo: t.repo, aliases: t.aliases, branch: t.branch, undo };
};
const PC_UNDO = "put back the backup named in that change's record on the PC";
const SOURCES: Record<string, ChangeSource> = {
  "paperclip-hub": known("agent-estate", "put back the backup named in that change's record on the Paperclip server"),
  "mail-mcp": { repo: "BigSimmo/mcp-servers", branch: "main", undo: PC_UNDO },
  "zotero-mcp": { repo: "BigSimmo/mcp-servers", branch: "main", undo: PC_UNDO },
  "clinical-rag": known("clinical-rag-mcp", PC_UNDO),
  "ward-flow-backend": { repo: "BigSimmo/Ward-Flow", branch: "live", undo: "in Railway, redeploy the previous successful version" },
  "ai-rules": known("ai-rules", "revert that change with a new pull request"),
};

const perth = (iso: string) =>
  new Intl.DateTimeFormat("en-AU", { timeZone: "Australia/Perth", day: "numeric", month: "short", hour: "2-digit", minute: "2-digit", hour12: false })
    .format(new Date(iso));

/** One line for the alert, or "" when there is nothing reliable to say. Never throws. */
export async function lastChangeLine(env: Env, key: string, outageAt: number, nowMs = Date.now()): Promise<string> {
  try {
    const id = key.slice(key.indexOf(":") + 1).replace(/-tools$/, "");
    const src = Object.prototype.hasOwnProperty.call(SOURCES, id) ? SOURCES[id] : undefined;
    if (!src) return "";
    const feed = await listChangeFeedWindow(env, nowMs, [src]);
    if (feed.error) return "";
    const last = feed.items
      .filter((r) => repoMatchesTarget(r.repo, src) && Date.parse(r.at) <= outageAt && (r.kind === "merge" || isProductionDeploy(r)))
      .sort((a, b) => Date.parse(b.at) - Date.parse(a.at))[0] as ChangeRow | undefined;
    if (!last) return "Last change: none recorded in the past 7 days.";
    const pr = /#(\d+)$/.exec(last.id)?.[1];
    const what = `${last.kind === "merge" ? "merged" : "deployed"} "${cleanText(last.title, 60)}"${pr ? ` (${src.repo.split("/")[1]} ${pr})` : ""}`;
    return `Last change: ${what}, ${perth(last.at)} Perth${last.kind === "merge" ? ", may not be live" : ""}. To undo: ${src.undo}.`;
  } catch {
    return "";
  }
}
