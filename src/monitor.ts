import type { Env, InboxItem, PcMailCommand, ProbeResult, ProbeTarget } from "./types";
import { redactSecrets, resolveSecret, validatePcMailCommand } from "./security";
import { getHubState } from "./state";
import { logMonitorHistory } from "./opsDb";
import { readEstopState } from "./estop";

const PROBE_TIMEOUT_MS = 12000;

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

  return [
    {
      name: "paperclip-hub",
      url: `${env.PAPERCLIP_PUBLIC_URL.replace(/\/+$/, "")}/api/health`,
      expectedStatuses: [200],
      expectJsonStatusOk: true,
    },
    {
      name: "openclaw-cloud",
      url: env.OPENCLAW_PUBLIC_URL,
      expectedStatuses: [200, 302],
    },
    {
      name: "crosswalk-relay",
      url: env.CROSSWALK_RELAY_URL,
      expectedStatuses: [200, 405],
    },
    {
      name: "mail-mcp",
      url: `${mailMcpBase}/health/deep`,
      expectedStatuses: [200],
      expectDeepHealth: true,
      headers: mailHeaders,
    },
    {
      name: "clinical-rag",
      url: `${clinicalRagBase}/health`,
      expectedStatuses: [200],
      expectJsonOk: true,
      headers: accessHeaders,
    },
    {
      name: "zotero-mcp",
      url: `${zoteroMcpBase}/health`,
      expectedStatuses: [200],
      expectJsonOk: true,
      headers: accessHeaders,
    },
  ];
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
function fetchTarget(targetName: string, url: string, init: RequestInit, env?: Env): Promise<Response> {
  const fetcher = getServiceFetcher(targetName, env);
  return fetcher ? fetcher.fetch(url, init) : fetch(url, init);
}

export async function probeEndpoint(target: ProbeTarget, env?: Env): Promise<ProbeResult> {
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
          ...(target.headers || {}),
        },
      },
      env,
    );
    const latencyMs = Date.now() - started;
    let ok = target.expectedStatuses.includes(resp.status);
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
    } else {
      await resp.body?.cancel?.().catch(() => {});
    }

    return { target: target.name, url: target.url, ok, code: resp.status, latencyMs, error };
  } catch (err) {
    const latencyMs = Date.now() - started;
    const msg = err instanceof Error ? err.message : String(err);
    return { target: target.name, url: target.url, ok: false, code: 0, latencyMs, error: msg };
  } finally {
    clearTimeout(timer);
  }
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
    return { ok: data?.ok !== false, messageId: data?.result?.message_id };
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
  if (!item.id.startsWith("wh_github_workflow_")) return createPaperclipIssue(env, item);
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
          title: item.title,
          description: `${item.body}\n\n_Queued via josh-edge-hub (${item.source}, id=${item.id})_`,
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

export async function runMonitorCycle(
  env: Env,
  options: { flushInboxIfHealthy?: boolean; notifyOnTransition?: boolean } = {},
): Promise<{
  results: ProbeResult[];
  alertsSent: string[];
  inboxFlush: { checked: number; delivered: number; failed: number } | null;
  pcCmdFlush: { checked: number; delivered: number; failed: number } | null;
}> {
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

  let inboxFlush: { checked: number; delivered: number; failed: number } | null = null;
  let pcCmdFlush: { checked: number; delivered: number; failed: number } | null = null;
  const paperclipOk = results.find((r) => r.target === "paperclip-hub")?.ok === true;
  const mailMcpOk = results.find((r) => r.target === "mail-mcp")?.ok === true;
  if (options.flushInboxIfHealthy !== false) {
    const estop = await readEstopState(env);
    if (estop.stopped || estop.corrupt) {
      console.log(
        `[estop] Skipping monitor inbox/pc-cmd flush (${estop.corrupt ? "corrupt_fail_closed" : estop.reason || "active"})`,
      );
    } else {
      if (paperclipOk) {
        inboxFlush = await flushPaperclipInbox(env);
      }
      if (mailMcpOk) {
        pcCmdFlush = await flushPcMailCommandQueue(env);
      }
    }
  }

  return { results, alertsSent, inboxFlush, pcCmdFlush };
}
