import type { Env, InboxItem } from "./types";
import { matchesClinicalPolicy, redactSecrets } from "./security";

/** Pure classification for the inbox -> Paperclip alert bridge and the 48h drain (JOSA-653). */

export const ASSIGNEE_AGENT_NAME = "hermes-cloud";
const MAIN_BRANCHES = new Set(["main", "master"]);
const RECOVERY_ACTIONS = new Set(["fixed", "resolved", "dismissed", "auto_dismissed", "closed_by_user"]);
const SECURITY_EVENTS = new Set(["dependabot_alert", "code_scanning_alert", "secret_scanning_alert"]);

export type AlertKind = "ci_failure" | "security" | "monitor_down";

export type BridgeClassification =
  | { type: "alert"; kind: AlertKind; sourceKey: string; title: string; detail: string; priority: "high" | "medium" }
  | { type: "recovery"; sourceKey: string | null; detail: string };

export function isAlertsToPaperclipEnabled(env: Env): boolean {
  return (env.ALERTS_TO_PAPERCLIP || "").trim().toLowerCase() === "true";
}

export function cleanText(input: string, max: number): string {
  return redactSecrets(input)
    .replace(/[\u0000-\u001f\u007f]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, max);
}

function extractUrl(text: string): string {
  const m = /https:\/\/github\.com\/[A-Za-z0-9_.\-/#?=&]+/.exec(text);
  return m ? m[0].slice(0, 300) : "";
}

/**
 * Decide whether a queued inbox item is a bridge-worthy alert, a recovery signal, or neither (null).
 * Pure function: also used by the 48h drain to protect failures/security items.
 */
export function classifyInboxAlert(item: Pick<InboxItem, "source" | "title" | "body" | "target">): BridgeClassification | null {
  if (item.target !== "inbox") return null;
  const hay = `${item.title}\n${item.body}`;
  if (matchesClinicalPolicy(hay)) return null;

  const title = item.title || "";
  const gh = /^\[github\]\s+([a-z_]+)\.([a-z_]+)\s+on\s+(\S+)/i.exec(title);
  if (gh) {
    const event = gh[1].toLowerCase();
    const action = gh[2].toLowerCase();
    const repo = cleanText(gh[3], 120);
    const body = item.body || "";
    const branch = (/\bbranch=([^\s|]+)/.exec(body)?.[1] || "").toLowerCase();
    const url = extractUrl(body);

    if (event === "workflow_run" || event === "check_run" || event === "check_suite") {
      if (!["failure", "timed_out", "action_required"].includes(action)) return null;
      if (branch && !MAIN_BRANCHES.has(branch)) return null; // known non-main branch: not an alert that matters
      // Live bodies look like "AI Triage (...): summary\n\n<workflow> | repo=... | by=... | <url>": take the line holding the first " | ".
      const firstSeg = body.split(" | ")[0] || "";
      const workflow = cleanText(firstSeg.split("\n").pop() || "", 80) || "unknown-workflow";
      return {
        type: "alert",
        kind: "ci_failure",
        sourceKey: `ci:${repo}:${workflow}`.toLowerCase(),
        title: `CI failing on main: ${repo} / ${workflow}`,
        detail: [`Repo: ${repo}`, `Workflow: ${workflow}`, `Conclusion: ${action}`, branch ? `Branch: ${branch}` : "Branch: unknown (older notice)", url && `Link: ${url}`]
          .filter(Boolean)
          .join("\n"),
        priority: "high",
      };
    }

    if (SECURITY_EVENTS.has(event)) {
      const num = /\balert=#(\d+)/.exec(body)?.[1] || "";
      const keyBase = `sec:${repo}:${event}${num ? `:${num}` : ""}`.toLowerCase();
      if (RECOVERY_ACTIONS.has(action)) {
        return { type: "recovery", sourceKey: num ? keyBase : null, detail: `GitHub reports ${event} ${action}.${url ? ` ${url}` : ""}` };
      }
      return {
        type: "alert",
        kind: "security",
        sourceKey: keyBase,
        title: `Security alert: ${event.replace(/_/g, " ")} on ${repo}${num ? ` #${num}` : ""}`,
        detail: [`Repo: ${repo}`, `Event: ${event}.${action}`, num && `Alert: #${num}`, url && `Link: ${url}`].filter(Boolean).join("\n"),
        priority: "high",
      };
    }
    return null;
  }

  if (item.source === "monitor") {
    const m = /^RED:\s+(\S+)\s+unreachable/i.exec(title);
    if (m) {
      const target = cleanText(m[1], 60);
      return {
        type: "alert",
        kind: "monitor_down",
        sourceKey: `monitor:${target}`.toLowerCase(),
        title: `Monitor down: ${target}`,
        detail: `Edge monitor reports ${target} unreachable.\n${cleanText(item.body, 400)}`,
        priority: "high",
      };
    }
  }
  return null;
}

/** True when the 48h drain must leave this item queued (it is a live failure/security/monitor alert). */
export function isProtectedFromDrain(item: Pick<InboxItem, "source" | "title" | "body" | "target">): boolean {
  const c = classifyInboxAlert(item);
  return c !== null && c.type === "alert";
}
