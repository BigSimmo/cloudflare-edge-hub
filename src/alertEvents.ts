import type { Env } from "./types";
import { matchesClinicalPolicy, redactSecrets } from "./security";

/**
 * Structured alert events for the Paperclip bridge (JOSA-653, review round 1).
 *
 * Events are built only by trusted producers (HMAC-verified GitHub webhooks, the monitor transition handler,
 * and a provenance-checked import of already-queued webhook items). Every Paperclip payload is rendered from a
 * fixed template over validated identifiers: inbox/body text is never copied through.
 */

export const ASSIGNEE_AGENT_NAME = "hermes-cloud";
const DEFAULT_GITHUB_OWNERS = ["bigsimmo"];
const MAIN_BRANCHES = new Set(["main", "master"]);
const FAILURE_CONCLUSIONS = new Set(["failure", "timed_out", "action_required"]);
const SECURITY_EVENTS = new Set(["dependabot_alert", "code_scanning_alert", "secret_scanning_alert"]);
const SECURITY_OPEN = new Set(["created", "reopened", "reintroduced", "auto_reopened", "appeared_in_branch", "reopened_by_user", "publicly_leaked", "validated"]);
const SECURITY_RESOLVE = new Set(["fixed", "resolved", "dismissed", "auto_dismissed", "closed_by_user", "revoked", "resolved_by_push"]);

export type AlertKind = "ci_failure" | "security" | "monitor_down" | "health";

export interface AlertEventInput {
  eventId: string;
  sourceKey: string;
  op: "open" | "resolve";
  kind: AlertKind;
  title: string;
  detail: string;
  priority: "high" | "medium";
  /** Inbox row this event was imported from (acked once the event is confirmed). */
  inboxItemId?: string | null;
}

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

/** Stable, non-leaky error codes for anything that came from an upstream system. */
export function upstreamErrorCode(err: unknown): string {
  const msg = err instanceof Error ? err.message : String(err ?? "");
  const http = /\bhttp_(\d{3})\b/i.exec(msg);
  if (http) return `upstream_http_${http[1]}`;
  if (/timeout|timed out|abort/i.test(msg)) return "upstream_timeout";
  return "upstream_error";
}

function ownersAllowed(env: Env | undefined): Set<string> {
  const extra = ((env as unknown as { ALERT_GITHUB_OWNERS?: string } | undefined)?.ALERT_GITHUB_OWNERS || "")
    .split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  return new Set([...DEFAULT_GITHUB_OWNERS, ...extra]);
}

const REPO_RE = /^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/;

export function validRepo(repo: unknown, env?: Env): string | null {
  if (typeof repo !== "string" || !REPO_RE.test(repo)) return null;
  if (!ownersAllowed(env).has(repo.split("/")[0].toLowerCase())) return null;
  return repo;
}

function safeLabel(raw: unknown, fallback: string): string {
  if (typeof raw !== "string") return fallback;
  const s = raw.replace(/[^A-Za-z0-9 ._()\-/:+]/g, "").replace(/\s+/g, " ").trim().slice(0, 80);
  if (!s || matchesClinicalPolicy(s)) return fallback;
  return s;
}

function posInt(v: unknown): number | null {
  return typeof v === "number" && Number.isSafeInteger(v) && v > 0 ? v : null;
}

function rec(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

/** Build a structured event from a signature-verified GitHub delivery. Returns null when it is not alert-relevant. */
export function buildGithubAlertEvent(
  env: Env,
  ghEvent: string,
  body: Record<string, unknown>,
  eventId: string,
): AlertEventInput | null {
  const event = ghEvent.toLowerCase();
  const action = str(body.action).toLowerCase();
  const repo = validRepo(str(rec(body.repository)?.full_name), env);
  if (!repo) return null;

  if (event === "workflow_run" || event === "check_run" || event === "check_suite") {
    const nested = rec(body[event]);
    if (!nested) return null;
    const suite = event === "check_run" ? rec(nested.check_suite) : nested;
    const branch = str(event === "workflow_run" ? nested.head_branch : suite?.head_branch).toLowerCase();
    if (!MAIN_BRANCHES.has(branch)) return null;
    if (str(nested.status).toLowerCase() !== "completed") return null;
    const conclusion = str(nested.conclusion).toLowerCase();
    const workflow = safeLabel(event === "workflow_run" ? nested.name : event === "check_run" ? nested.name : rec(nested.app)?.name, "workflow");
    const runId = posInt(nested.id);
    const link = event === "workflow_run" && runId ? `https://github.com/${repo}/actions/runs/${runId}` : `https://github.com/${repo}/actions`;
    const sourceKey = `ci:${repo}:${event}:${workflow}:${branch}`.toLowerCase();
    if (FAILURE_CONCLUSIONS.has(conclusion)) {
      return {
        eventId, sourceKey, op: "open", kind: "ci_failure", priority: "high",
        title: `CI failing on ${branch}: ${repo} / ${workflow}`,
        detail: [`Repo: ${repo}`, `Workflow: ${workflow}`, `Branch: ${branch}`, `Conclusion: ${conclusion}`, `Link: ${link}`].join("\n"),
      };
    }
    if (conclusion === "success") {
      return {
        eventId, sourceKey, op: "resolve", kind: "ci_failure", priority: "high",
        title: `CI recovered on ${branch}: ${repo} / ${workflow}`,
        detail: `${workflow} on ${branch} in ${repo} now passes. ${link}`,
      };
    }
    return null;
  }

  if (SECURITY_EVENTS.has(event)) {
    const num = posInt(rec(body.alert)?.number);
    if (!num) return null;
    const sourceKey = `sec:${repo}:${event}:${num}`.toLowerCase();
    const link = `https://github.com/${repo}/security`;
    if (SECURITY_OPEN.has(action)) {
      return {
        eventId, sourceKey, op: "open", kind: "security", priority: "high",
        title: `Security alert: ${event.replace(/_/g, " ")} #${num} on ${repo}`,
        detail: [`Repo: ${repo}`, `Event: ${event}.${action}`, `Alert: #${num}`, `Link: ${link}`].join("\n"),
      };
    }
    if (SECURITY_RESOLVE.has(action)) {
      return {
        eventId, sourceKey, op: "resolve", kind: "security", priority: "high",
        title: `Security alert resolved: ${event.replace(/_/g, " ")} #${num} on ${repo}`,
        detail: `GitHub reports ${event} #${num} ${action} on ${repo}. ${link}`,
      };
    }
  }
  return null;
}

/** Monitor transition -> structured event. Same source key for down and recovered. */
export function buildMonitorAlertEvent(
  target: string,
  transition: "down_alert" | "recovered_alert",
  failures: number,
  seq: string,
): AlertEventInput | null {
  if (!/^[A-Za-z0-9_.-]{1,60}$/.test(target)) return null;
  const sourceKey = `monitor:${target}`.toLowerCase();
  if (transition === "down_alert") {
    return {
      eventId: `mon:${target}:down:${seq}`, sourceKey, op: "open", kind: "monitor_down", priority: "high",
      title: `Monitor down: ${target}`,
      detail: `Edge monitor reports ${target} unreachable from Cloudflare Edge (${Math.max(0, Math.floor(failures))} consecutive failures).`,
    };
  }
  return {
    eventId: `mon:${target}:up:${seq}`, sourceKey, op: "resolve", kind: "monitor_down", priority: "high",
    title: `Monitor recovered: ${target}`,
    detail: `Edge monitor reports ${target} reachable again.`,
  };
}

/**
 * One-time import of webhook-origin inbox items queued before structured events existed. The item must have a
 * webhook_events row (written only after HMAC verification), so a client-supplied inbox id or title cannot qualify.
 * Only validated identifiers are carried over; the rest is a fixed template.
 */
export function buildLegacyGithubAlertEvent(
  env: Env,
  item: { id: string; title: string; body: string },
): AlertEventInput | null {
  const m = /^\[github\]\s+(workflow_run|check_run|check_suite)\.(failure|timed_out|action_required)\s+on\s+(\S+)$/i.exec(item.title.trim());
  if (!m) return null;
  const repo = validRepo(m[3], env);
  if (!repo) return null;
  const conclusion = m[2].toLowerCase();
  const event = m[1].toLowerCase();
  const branch = (/\bbranch=([^\s|]+)/.exec(item.body)?.[1] || "").toLowerCase();
  if (branch && !MAIN_BRANCHES.has(branch)) return null;
  const firstSeg = item.body.split(" | ")[0] || "";
  const workflow = safeLabel(firstSeg.split("\n").pop() || "", "workflow");
  const runUrl = new RegExp(`https://github\\.com/${repo.replace(/[.]/g, "\\.")}/actions/runs/(\\d{1,15})`, "i").exec(item.body);
  const link = runUrl ? `https://github.com/${repo}/actions/runs/${runUrl[1]}` : `https://github.com/${repo}/actions`;
  return {
    eventId: `legacy:${item.id}`.slice(0, 200),
    sourceKey: `ci:${repo}:${event}:${workflow}:${branch || "main"}`.toLowerCase(),
    op: "open", kind: "ci_failure", priority: "high",
    title: `CI failing on ${branch || "main"}: ${repo} / ${workflow}`,
    detail: [`Repo: ${repo}`, `Workflow: ${workflow}`, `Branch: ${branch || "main (inferred from older notice)"}`, `Conclusion: ${conclusion}`, `Link: ${link}`].join("\n"),
    inboxItemId: item.id,
  };
}
