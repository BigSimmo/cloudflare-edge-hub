import type { Env, InboxItem, PcMailCommand, ProbeResult, ProbeStatus, ProbeTarget } from "./types";
import { matchesClinicalPolicy, redactSecrets, resolveSecret, validatePcMailCommand } from "./security";
import { getHubState } from "./state";
import { logMonitorHistory } from "./opsDb";
import { readEstopState } from "./estop";
import { bridgeInboxAlerts, type BridgeRunResult } from "./alertBridge";
import { collectHealth, evaluateHealthAlerts, type HealthAlertRun } from "./health";

const PROBE_TIMEOUT_MS = 12000;
export const DEADMAN_KV_KEY = "monitor:deadman:v1";
export const DEADMAN_DEFAULT_MAX_STALE_MS = 15 * 60 * 1000;
export const INBOX_TTL_HOURS = 48;

/** Q79 / L8-13 hard deferral: prescribing.tools must NEVER be probed or monitored until explicitly lifted. */
const BLOCKED_MONITOR_HOSTS = new Set(["prescribing.tools", "www.prescribing.tools"]);

const TUNNEL_UPSTREAM_UNKNOWN_CODES = new Set([0, 502, 503, 504, 520, 521, 522, 523, 524, 525, 526, 530]);

function isBlockedMonitorUrl(rawUrl: string): boolean {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase().replace(/\.+$/, "");
    return BLOCKED_MONITOR_HOSTS.has(host) || host.endsWith(".prescribing.tools");
  } catch {
    return false;
  }
}

export interface MonitorAuthHeaders {
  accessClientId?: string;
  accessClientSecret?: string;
  mailMcpToken?: string;
}

function buildAccessHeaders(auth?: MonitorAuthHeaders): Record<string, string> {
  const headers: Record<string, string> = {};
  if (auth?.accessClientId) headers["CF-Access-Client-Id"] = auth.accessClientId;
  if (auth?.accessClientSecret) headers["CF-Access-Client-Secret"] = auth.accessClientSecret;
  return headers;
}

export function buildMonitorTargets(env: Env, auth?: MonitorAuthHeaders): ProbeTarget[] {
  const accessClientId = auth?.accessClientId ?? (env.CF_ACCESS_CLIENT_ID || "").trim();
  const accessClientSecret = auth?.accessClientSecret ?? (env.CF_ACCESS_CLIENT_SECRET || "").trim();
  const mailMcpToken = auth?.mailMcpToken ?? (env.MAIL_MCP_TOKEN || "").trim();
  const resolvedAuth: MonitorAuthHeaders = { accessClientId, accessClientSecret, mailMcpToken };

  const accessHeaders = buildAccessHeaders(resolvedAuth);
  const mailHeaders: Record<string, string> = { ...accessHeaders };
  if (mailMcpToken) {
    mailHeaders["Authorization"] = `Bearer ${mailMcpToken}`;
  }

  const mailMcpBase = (env.MAIL_MCP_URL || "https://mail-mcp.joshsimpson.me").replace(/\/+$/, "");
  const clinicalRagBase = (env.CLINICAL_RAG_URL || "https://clinical-rag.joshsimpson.me").replace(/\/+$/, "");
  const zoteroMcpBase = (env.ZOTERO_MCP_URL || "https://zotero-mcp.joshsimpson.me").replace(/\/+$/, "");

  const targets: ProbeTarget[] = [
    {
      name: "paperclip-hub",
      url: `${env.PAPERCLIP_PUBLIC_URL.replace(/\/+$/, "")}/api/health`,
      expectedStatuses: [200],
      expectJsonStatusOk: true,
    },
    {
      name: "openclaw-cloud",
      url: env.OPENCLAW_PUBLIC_URL,
      expectedStatuses: [200],
      expectBodyIncludes: "OpenClaw",
    },
    {
      name: "mail-mcp",
      url: `${mailMcpBase}/health/deep`,
      expectedStatuses: [200],
      expectDeepHealth: true,
      tunneled: true,
      headers: mailHeaders,
    },
    {
      name: "clinical-rag",
      url: `${clinicalRagBase}/health`,
      expectedStatuses: [200],
      expectJsonOk: true,
      tunneled: true,
      headers: accessHeaders,
    },
    {
      name: "zotero-mcp",
      url: `${zoteroMcpBase}/health`,
      expectedStatuses: [200],
      expectJsonOk: true,
      tunneled: true,
      headers: accessHeaders,
    },
    {
      name: "psychiatry-tools",
      url: "https://psychiatry.tools",
      expectedStatuses: [200],
    },
    {
      name: "bedchart",
      url: "https://bedchart.com/sign-in",
      expectedStatuses: [200],
    },
  ];

  const optionalTargets: Array<{ name: string; url?: string; expectJsonOk?: boolean }> = [
    { name: "crosswalk-relay", url: env.CROSSWALK_RELAY_URL },
    { name: "ward-flow", url: env.WARD_FLOW_URL },
    { name: "communication", url: env.COMMUNICATION_URL },
    { name: "hermes-agent", url: env.HERMES_AGENT_HEALTH_URL, expectJsonOk: true },
  ];
  for (const opt of optionalTargets) {
    const trimmed = (opt.url || "").trim();
    if (trimmed && !isBlockedMonitorUrl(trimmed)) {
      targets.push({
        name: opt.name,
        url: trimmed,
        expectedStatuses: [200],
        ...(opt.expectJsonOk ? { expectJsonOk: true } : {}),
      });
    }
  }

  return targets.filter((t) => !isBlockedMonitorUrl(t.url));
}

export async function resolveAccessAndBridgeAuth(env: Env): Promise<MonitorAuthHeaders> {
  const [accessClientId, accessClientSecret, mailMcpToken] = await Promise.all([
    resolveSecret(env.CF_ACCESS_CLIENT_ID, env.SS_CF_ACCESS_CLIENT_ID),
    resolveSecret(env.CF_ACCESS_CLIENT_SECRET, env.SS_CF_ACCESS_CLIENT_SECRET),
    resolveSecret(env.MAIL_MCP_TOKEN, env.SS_MAIL_MCP_TOKEN),
  ]);
  return { accessClientId, accessClientSecret, mailMcpToken };
}

export async function buildMonitorTargetsAsync(env: Env): Promise<ProbeTarget[]> {
  const auth = await resolveAccessAndBridgeAuth(env);
  return buildMonitorTargets(env, auth);
}

function getServiceFetcher(targetName: string, env?: Env): Fetcher | undefined {
  if (targetName === "paperclip-hub") return env?.PAPERCLIP_SERVICE;
  if (targetName === "crosswalk-relay") return env?.CROSSWALK_SERVICE;
  return undefined;
}

/** Route sibling Worker calls via Service Binding when available so same-account *.workers.dev fetches do not 404. */
export function fetchTarget(targetName: string, url: string, init: RequestInit, env?: Env): Promise<Response> {
  const fetcher = getServiceFetcher(targetName, env);
  return fetcher ? fetcher.fetch(url, init) : fetch(url, init);
}

export async function probeEndpoint(target: ProbeTarget, env?: Env): Promise<ProbeResult> {
  if (isBlockedMonitorUrl(target.url)) {
    return {
      target: target.name,
      url: target.url,
      ok: false,
      status: "unknown",
      code: 0,
      latencyMs: 0,
      error: "Blocked deferred monitor host (Q79)",
    };
  }
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS);
  try {
    const resp = await fetchTarget(
      target.name,
      target.url,
      {
        method: "GET",
        redirect: "manual",
        signal: controller.signal,
        headers: {
          "user-agent": "josh-edge-hub-monitor/1.0",
          "cache-control": "no-cache, no-store",
          pragma: "no-cache",
          ...(target.headers || {}),
        },
      },
      env,
    );
    const latencyMs = Date.now() - started;
    // L3-12: strictly HTTP 200 only as UP (405 and non-200 are never UP).
    let ok = resp.status === 200 && target.expectedStatuses.includes(200);
    let error: string | null = ok ? null : `Unexpected HTTP ${resp.status}`;

    const needsJson = Boolean(target.expectJsonStatusOk || target.expectJsonOk || target.expectDeepHealth);
    if (ok && needsJson) {
      try {
        const body = (await resp.json()) as { status?: string; ok?: boolean; com_ok?: boolean };
        if (target.expectJsonStatusOk && body?.status !== "ok") {
          ok = false;
          error = `Health JSON status=${String(body?.status ?? "missing")}`;
        } else if (target.expectDeepHealth && (body?.ok !== true || body?.com_ok !== true)) {
          ok = false;
          error = `Deep health ok=${String(body?.ok ?? "missing")} com_ok=${String(body?.com_ok ?? "missing")}`;
        } else if (target.expectJsonOk && body?.ok !== true) {
          ok = false;
          error = `Health JSON ok=${String(body?.ok ?? "missing")}`;
        }
      } catch {
        ok = false;
        error = "Invalid JSON health body";
      }
    } else if (ok && target.expectBodyIncludes) {
      try {
        const bodyText = await resp.text();
        if (!bodyText.includes(target.expectBodyIncludes)) {
          ok = false;
          error = `Missing expected marker '${target.expectBodyIncludes}'`;
        }
      } catch {
        ok = false;
        error = "Failed to read response body";
      }
    } else {
      await resp.body?.cancel?.().catch(() => {});
    }

    const status: ProbeStatus = ok
      ? "up"
      : target.tunneled && TUNNEL_UPSTREAM_UNKNOWN_CODES.has(resp.status)
        ? "unknown"
        : "down";
    return { target: target.name, url: target.url, ok, status, code: resp.status, latencyMs, error };
  } catch (err) {
    const latencyMs = Date.now() - started;
    const msg = err instanceof Error ? err.message : String(err);
    const status: ProbeStatus = target.tunneled ? "unknown" : "down";
    return { target: target.name, url: target.url, ok: false, status, code: 0, latencyMs, error: msg };
  } finally {
    clearTimeout(timer);
  }
}

export interface DeadManState {
  last_seen_ms: number;
  last_seen_at: string;
  source: string;
  alerted: boolean;
  last_alerted_at?: string | null;
}

export async function recordCloudHeartbeat(
  env: Env,
  source = "scheduled-monitor",
  nowMs = Date.now(),
): Promise<DeadManState | null> {
  if (!env.OAUTH_KV || typeof env.OAUTH_KV.put !== "function") return null;
  const state: DeadManState = {
    last_seen_ms: nowMs,
    last_seen_at: new Date(nowMs).toISOString(),
    source,
    alerted: false,
    last_alerted_at: null,
  };
  await env.OAUTH_KV.put(DEADMAN_KV_KEY, JSON.stringify(state));
  return state;
}

export async function evaluateCloudDeadManAlarm(
  env: Env,
  options: { nowMs?: number; maxStaleMs?: number; notify?: boolean } = {},
): Promise<{
  ok: boolean;
  triggered: boolean;
  staleMs: number | null;
  alerted: boolean;
  lastSeenAt: string | null;
  reason?: string;
}> {
  const nowMs = options.nowMs ?? Date.now();
  const maxStaleMs = options.maxStaleMs ?? DEADMAN_DEFAULT_MAX_STALE_MS;
  if (!env.OAUTH_KV || typeof env.OAUTH_KV.get !== "function") {
    return { ok: false, triggered: true, staleMs: null, alerted: false, lastSeenAt: null, reason: "kv_unavailable" };
  }
  const raw = await env.OAUTH_KV.get(DEADMAN_KV_KEY);
  if (!raw) {
    return { ok: true, triggered: false, staleMs: null, alerted: false, lastSeenAt: null, reason: "no_baseline_yet" };
  }
  let parsed: DeadManState;
  try {
    parsed = JSON.parse(raw) as DeadManState;
  } catch {
    return { ok: false, triggered: true, staleMs: null, alerted: false, lastSeenAt: null, reason: "corrupt_deadman_state" };
  }
  const staleMs = Math.max(0, nowMs - Number(parsed.last_seen_ms || 0));
  if (staleMs <= maxStaleMs) {
    return { ok: true, triggered: false, staleMs, alerted: false, lastSeenAt: parsed.last_seen_at };
  }
  let alerted = false;
  if (options.notify !== false && !parsed.alerted) {
    const mins = Math.round(staleMs / 60000);
    const msg = `RED: Cloud dead-man alarm triggered. No heartbeat recorded for ${mins}m (last_seen=${parsed.last_seen_at}, source=${parsed.source}).`;
    alerted = await sendTelegramAlert(env, msg);
    if (alerted && typeof env.OAUTH_KV.put === "function") {
      await env.OAUTH_KV.put(
        DEADMAN_KV_KEY,
        JSON.stringify({ ...parsed, alerted: true, last_alerted_at: new Date(nowMs).toISOString() }),
      );
    }
  }
  return {
    ok: false,
    triggered: true,
    staleMs,
    alerted,
    lastSeenAt: parsed.last_seen_at,
    reason: "stale_heartbeat",
  };
}

export async function getApprovalTelegramToken(env: Env): Promise<string> {
  const approvalToken = await resolveSecret(undefined, env.SS_TELEGRAM_APPROVAL_BOT_TOKEN);
  if (approvalToken) return approvalToken;
  return await resolveSecret(env.TELEGRAM_BOT_TOKEN, env.SS_TELEGRAM_BOT_TOKEN);
}

export function getApprovalTelegramChatId(env: Env): string {
  return (env.TELEGRAM_APPROVAL_CHAT_ID || "").trim() || (env.TELEGRAM_CHAT_ID || "").trim();
}

export async function sendTelegramMessage(
  env: Env,
  text: string,
  options: { replyMarkup?: Record<string, unknown>; botToken?: string; chatId?: string } = {},
): Promise<{ ok: boolean; messageId?: number; error?: string }> {
  const token = options.botToken ?? (await resolveSecret(env.TELEGRAM_BOT_TOKEN, env.SS_TELEGRAM_BOT_TOKEN));
  const chatId = (options.chatId ?? env.TELEGRAM_CHAT_ID ?? "").trim();
  if (!token || !chatId) {
    return { ok: false, error: "TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID not configured" };
  }
  const safeText = redactSecrets(text).slice(0, 3800);
  try {
    const payload: Record<string, unknown> = { chat_id: chatId, text: safeText };
    if (options.replyMarkup) {
      payload.reply_markup = options.replyMarkup;
    }
    const resp = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
      method: "POST",
      headers: { "content-type": "application/json; charset=utf-8" },
      body: JSON.stringify(payload),
    });
    if (!resp.ok) {
      const errText = await resp.text().catch(() => "");
      return { ok: false, error: `Telegram HTTP ${resp.status}: ${errText.slice(0, 160)}` };
    }
    const data = (await resp.json().catch(() => null)) as { ok?: boolean; result?: { message_id?: number } } | null;
    return { ok: data?.ok === true, messageId: data?.result?.message_id };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function sendApprovalTelegramMessage(
  env: Env,
  text: string,
  options: { replyMarkup?: Record<string, unknown> } = {},
): Promise<{ ok: boolean; messageId?: number; error?: string }> {
  const botToken = await getApprovalTelegramToken(env);
  const chatId = getApprovalTelegramChatId(env);
  return await sendTelegramMessage(env, text, { ...options, botToken, chatId });
}

export async function answerTelegramCallback(
  env: Env,
  callbackQueryId: string,
  text?: string,
): Promise<boolean> {
  const token = await getApprovalTelegramToken(env);
  if (!token || !callbackQueryId) return false;
  try {
    const resp = await fetch(`https://api.telegram.org/bot${token}/answerCallbackQuery`, {
      method: "POST",
      headers: { "content-type": "application/json; charset=utf-8" },
      body: JSON.stringify({
        callback_query_id: callbackQueryId,
        ...(text ? { text: redactSecrets(text).slice(0, 180) } : {}),
      }),
    });
    await resp.body?.cancel?.().catch(() => {});
    return resp.ok;
  } catch {
    return false;
  }
}

export async function editApprovalTelegramMessage(
  env: Env,
  chatId: string,
  messageId: number,
  text: string,
  replyMarkup: Record<string, unknown> = { inline_keyboard: [] },
): Promise<boolean> {
  const token = await getApprovalTelegramToken(env);
  if (!token || !chatId || !Number.isFinite(messageId)) return false;
  try {
    const resp = await fetch(`https://api.telegram.org/bot${token}/editMessageText`, {
      method: "POST",
      headers: { "content-type": "application/json; charset=utf-8" },
      body: JSON.stringify({
        chat_id: chatId,
        message_id: Math.trunc(messageId),
        text: redactSecrets(text).slice(0, 3800),
        reply_markup: replyMarkup,
      }),
    });
    await resp.body?.cancel?.().catch(() => {});
    return resp.ok;
  } catch {
    return false;
  }
}

export async function sendTelegramAlert(env: Env, text: string): Promise<boolean> {
  const res = await sendTelegramMessage(env, text);
  return res.ok;
}

export async function notifyGithubWorkflow(env: Env, id: string, alertText: string): Promise<string> {
  const state = getHubState(env);
  const { token, status } = await state.claimGithubWorkflowEffect(id, "telegram");
  if (!token) return status;
  const receipt = await sendTelegramMessage(env, alertText);
  const outcome = receipt.ok && Number.isSafeInteger(receipt.messageId) ? "sent" : "uncertain";
  await state.finishGithubWorkflowEffect(id, "telegram", token, outcome);
  return outcome;
}

export async function deliverItemToPaperclip(
  env: Env,
  item: InboxItem,
): Promise<{ delivered: boolean; remoteId?: string; error?: string; effectRecorded?: boolean }> {
  if (!/^wh_(?:github_workflow|(?:github|generic|sentry|railway)_del)_/.test(item.id)) return createPaperclipIssue(env, item);
  const state = getHubState(env);
  if (!(await state.getGithubWorkflowEffect(item.id, "paperclip"))) return createPaperclipIssue(env, item);
  const { token } = await state.claimGithubWorkflowEffect(item.id, "paperclip");
  if (!token) return { delivered: false, effectRecorded: true };
  const result = await createPaperclipIssue(env, item);
  const confirmed = result.delivered && result.remoteId !== "created";
  if (confirmed) {
    await state.markDelivered(item.id, result.remoteId ?? null);
  } else {
    await state.markAttemptFailed(item.id, "paperclip_delivery_unconfirmed");
  }
  await state.finishGithubWorkflowEffect(item.id, "paperclip", token, confirmed ? "sent" : "uncertain");
  return { ...result, delivered: confirmed, effectRecorded: true,
    error: confirmed ? undefined : result.error || "paperclip_delivery_unconfirmed" };
}

/**
 * Shared Paperclip delivery boundary (JOSA-653): email content never leaves the hub. Applies to anything already
 * queued, whatever its age: the body is withheld and the subject only passes when it clears the clinical policy.
 */
function isEmailItem(item: InboxItem): boolean {
  return item.source === "email" || item.id.startsWith("em_");
}

function paperclipTitle(item: InboxItem): string {
  if (!isEmailItem(item)) return item.title;
  const subject = redactSecrets(item.title || "").replace(/\s+/g, " ").trim().slice(0, 120);
  return subject && !matchesClinicalPolicy(subject) ? `Email received: ${subject}` : "Email received (details withheld)";
}

function paperclipDescription(item: InboxItem): string {
  if (isEmailItem(item)) {
    return `An email was received by the Edge Hub inbox. The body is not forwarded to Paperclip; read it in the inbox.\n\n_Queued via josh-edge-hub (email, id=${item.id})_`;
  }
  return `${item.body}\n\n_Queued via josh-edge-hub (${item.source}, id=${item.id})_`;
}

async function createPaperclipIssue(
  env: Env,
  item: InboxItem,
): Promise<{ delivered: boolean; remoteId?: string; error?: string }> {
  const apiKey = await resolveSecret(env.PAPERCLIP_API_KEY, env.SS_PAPERCLIP_API_KEY);
  const companyId = (env.PAPERCLIP_COMPANY_ID || "").trim();
  const baseUrl = env.PAPERCLIP_PUBLIC_URL.replace(/\/+$/, "");
  if (!apiKey || !companyId) {
    return { delivered: false, error: "Paperclip credentials not configured in Worker secrets" };
  }

  try {
    const resp = await fetchTarget(
      "paperclip-hub",
      `${baseUrl}/api/companies/${encodeURIComponent(companyId)}/issues`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${apiKey}`,
          "content-type": "application/json; charset=utf-8",
        },
        body: JSON.stringify({
          title: paperclipTitle(item),
          description: paperclipDescription(item),
          priority: item.priority === "critical" || item.priority === "high" ? "high" : "medium",
          status: "todo",
        }),
      },
      env,
    );
    if (!resp.ok) {
      const errText = await resp.text().catch(() => "");
      return { delivered: false, error: `HTTP ${resp.status}: ${errText.slice(0, 180)}` };
    }
    const created = (await resp.json()) as { id?: string; identifier?: string };
    return { delivered: true, remoteId: created.identifier || created.id || "created" };
  } catch (err) {
    return { delivered: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function flushPaperclipInbox(env: Env): Promise<{
  checked: number;
  delivered: number;
  failed: number;
}> {
  const state = getHubState(env);
  const queued = (await state.listItems("queued", 25)).filter((i) => i.target === "paperclip");
  let delivered = 0;
  let failed = 0;

  for (const item of queued) {
    const res = await deliverItemToPaperclip(env, item);
    if (!res.effectRecorded) {
      if (res.delivered) await state.markDelivered(item.id, res.remoteId ?? null);
      else await state.markAttemptFailed(item.id, res.error || "delivery_failed");
    }
    if (res.delivered) delivered++;
    else if (!res.effectRecorded || res.error) failed++;
  }
  return { checked: queued.length, delivered, failed };
}

export async function deliverPcMailCommand(
  env: Env,
  item: InboxItem,
): Promise<{ delivered: boolean; remoteId?: string; error?: string }> {
  let cmd: PcMailCommand;
  try {
    const parsed = JSON.parse(item.body);
    cmd = validatePcMailCommand(parsed);
  } catch (err) {
    return { delivered: false, error: err instanceof Error ? err.message : "Invalid pc-mail-cmd payload" };
  }

  const auth = await resolveAccessAndBridgeAuth(env);
  if (!auth.mailMcpToken) {
    return { delivered: false, error: "MAIL_MCP_TOKEN not configured" };
  }

  const baseUrl = (env.MAIL_MCP_URL || "https://mail-mcp.joshsimpson.me").replace(/\/+$/, "");
  const headers: Record<string, string> = {
    "content-type": "application/json; charset=utf-8",
    authorization: `Bearer ${auth.mailMcpToken}`,
    ...buildAccessHeaders(auth),
  };

  try {
    const resp = await fetch(`${baseUrl}/api/pc-cmd`, {
      method: "POST",
      redirect: "manual",
      headers,
      body: JSON.stringify(cmd),
    });
    if (!resp.ok) {
      const errText = await resp.text().catch(() => "");
      return { delivered: false, error: `HTTP ${resp.status}: ${errText.slice(0, 180)}` };
    }
    const body = (await resp.json().catch(() => null)) as { ok?: boolean; id?: string; cmd?: string; error?: string } | null;
    if (body && body.ok === false) {
      return { delivered: false, error: body.error || "pc-cmd rejected by mail-mcp" };
    }
    return { delivered: true, remoteId: body?.id || body?.cmd || cmd.cmd };
  } catch (err) {
    return { delivered: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function flushPcMailCommandQueue(env: Env): Promise<{
  checked: number;
  delivered: number;
  failed: number;
}> {
  const state = getHubState(env);
  const queued = (await state.listItems("queued", 25))
    .filter((i) => i.target === "pc-mail-cmd")
    .reverse();
  let delivered = 0;
  let failed = 0;

  for (const item of queued) {
    const res = await deliverPcMailCommand(env, item);
    if (res.delivered) {
      await state.markDelivered(item.id, res.remoteId ?? null);
      delivered++;
    } else {
      await state.markAttemptFailed(item.id, res.error || "pc_cmd_delivery_failed");
      failed++;
    }
  }
  return { checked: queued.length, delivered, failed };
}

export async function drainExpiredInboxItems(
  env: Env,
  ttlHours = INBOX_TTL_HOURS,
  options: { limit?: number; nowMs?: number; dryRun?: boolean } = {},
): Promise<{ checked: number; drained: number; protected: number; dryRun: boolean; cutoffIso: string }> {
  const state = getHubState(env);
  if (typeof state.drainExpiredInboxItems === "function") {
    const res = await state.drainExpiredInboxItems({
      ttlHours,
      limit: options.limit,
      nowMs: options.nowMs,
      dryRun: options.dryRun,
    });
    if (res.drained > 0 && !res.dryRun) {
      console.log(
        `[inbox-ttl] Drained ${res.drained} expired inbox item(s) older than ${ttlHours}h (cutoff=${res.cutoffIso})`,
      );
    }
    return res;
  }
  const nowMs = options.nowMs ?? Date.now();
  return {
    checked: 0,
    drained: 0,
    protected: 0,
    dryRun: options.dryRun === true,
    cutoffIso: new Date(nowMs - ttlHours * 3600 * 1000).toISOString(),
  };
}

export async function runMonitorCycle(
  env: Env,
  options: { flushInboxIfHealthy?: boolean; notifyOnTransition?: boolean; scheduledHeartbeat?: boolean } = {},
): Promise<{
  results: ProbeResult[];
  alertsSent: string[];
  inboxFlush: { checked: number; delivered: number; failed: number } | null;
  pcCmdFlush: { checked: number; delivered: number; failed: number } | null;
  inboxDrain: { checked: number; drained: number; protected: number; dryRun: boolean; cutoffIso: string } | null;
  alertBridge: BridgeRunResult | null;
  healthAlerts: HealthAlertRun | null;
}> {
  if (options.scheduledHeartbeat) {
    await evaluateCloudDeadManAlarm(env, { notify: true }).catch((err) => {
      console.error("Dead-man evaluation failed", redactSecrets(String(err)));
    });
  }
  const targets = await buildMonitorTargetsAsync(env);
  const results = await Promise.all(targets.map((t) => probeEndpoint(t, env)));
  const state = getHubState(env);
  const alertsSent: string[] = [];

  for (const r of results) {
    const { row, transition } = await state.updateMonitorResult(r);
    if (options.notifyOnTransition !== false) {
      if (transition === "down_alert") {
        const msg = `RED: ${r.target} unreachable from Cloudflare Edge. Where: ${r.url} (code=${r.code}, err=${r.error || "timeout"}, failures=${row.consecutive_failures}).`;
        if (await sendTelegramAlert(env, msg)) alertsSent.push(msg);
      } else if (transition === "recovered_alert") {
        const msg = `OK: ${r.target} recovered. Where: ${r.url} (HTTP ${r.code}, ${r.latencyMs}ms).`;
        if (await sendTelegramAlert(env, msg)) alertsSent.push(msg);
      }
    }
  }

  await logMonitorHistory(env, results);
  if (options.scheduledHeartbeat) {
    await recordCloudHeartbeat(env).catch((err) => {
      console.error("Heartbeat update failed", redactSecrets(String(err)));
    });
  }

  let inboxFlush: { checked: number; delivered: number; failed: number } | null = null;
  let pcCmdFlush: { checked: number; delivered: number; failed: number } | null = null;
  let inboxDrain: { checked: number; drained: number; protected: number; dryRun: boolean; cutoffIso: string } | null = null;
  let alertBridge: BridgeRunResult | null = null;
  let healthAlerts: HealthAlertRun | null = null;
  const paperclipOk = results.find((r) => r.target === "paperclip-hub")?.ok === true;
  const mailMcpOk = results.find((r) => r.target === "mail-mcp")?.ok === true;
  if (options.flushInboxIfHealthy !== false) {
    const estop = await readEstopState(env);
    if (estop.stopped || estop.corrupt) {
      console.log(
        `[estop] Skipping monitor inbox/pc-cmd flush (${estop.corrupt ? "corrupt_fail_closed" : estop.reason || "active"})`,
      );
    } else {
      // Health transitions become events first, then the bridge drains events (oldest first), then the TTL drain.
      healthAlerts = await collectHealth(env, { persist: true })
        .then((report) => evaluateHealthAlerts(env, report))
        .catch((err) => {
          console.log(`[health-alerts] failed: ${err instanceof Error ? err.message : String(err)}`);
          return null;
        });
      alertBridge = await bridgeInboxAlerts(env).catch((err) => {
        console.log(`[alert-bridge] failed: ${err instanceof Error ? err.message : String(err)}`);
        return null;
      });
      inboxDrain = await drainExpiredInboxItems(env, INBOX_TTL_HOURS);
      if (inboxDrain.drained > 0 && options.notifyOnTransition !== false) {
        const message = `Edge inbox expired ${inboxDrain.drained} unacknowledged item(s) after ${INBOX_TTL_HOURS} hours. ${inboxDrain.protected} item(s) linked to pending alerts were kept.`;
        const receipt = await sendTelegramMessage(env, message);
        if (receipt.ok && Number.isSafeInteger(receipt.messageId) && (receipt.messageId ?? 0) > 0) {
          alertsSent.push(message);
        } else {
          console.warn("[inbox-ttl] Expiry notification unconfirmed. Check expired records before any manual recovery.");
        }
      }
      if (paperclipOk) {
        inboxFlush = await flushPaperclipInbox(env);
      }
      if (mailMcpOk) {
        pcCmdFlush = await flushPcMailCommandQueue(env);
      }
    }
  }

  return { results, alertsSent, inboxFlush, pcCmdFlush, inboxDrain, alertBridge, healthAlerts };
}
