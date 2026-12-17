import { buildGithubAlertEvents } from "./alertEvents";
import type { Env, IntakeMessage, WebhookEventRecord } from "./types";
import {
  PayloadTooLargeError,
  jsonResponse,
  matchesClinicalPolicy,
  readBoundedBytes,
  redactSecrets,
  resolveSecret,
  timingSafeEqualStr,
  verifyHmacSha256,
} from "./security";
import { getHubState } from "./state";
import { answerTelegramCallback, editApprovalTelegramMessage, getApprovalTelegramChatId, notifyGithubWorkflow, sendTelegramAlert } from "./monitor";
import { logWebhookAudit } from "./opsDb";
import { summarizeNonClinicalTriage } from "./triage";
import { handleBotCallbackQuery, handleBotMessage } from "./botCommands";

type WebhookSource = "github" | "sentry" | "railway" | "generic";

const ALLOWED_SOURCES = new Set<string>(["github", "sentry", "railway", "generic"]);

interface ClassifiedWebhook {
  accepted: boolean;
  eventType: string;
  priority: IntakeMessage["priority"];
  title: string;
  summary: string;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function asString(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function hasEdgeSecret(request: Request, secret: string): boolean {
  if (!secret) return false;
  const header = (request.headers.get("x-edge-secret") || "").trim();
  return header.length > 0 && timingSafeEqualStr(header, secret);
}

function hasBearerSecret(request: Request, secret: string): boolean {
  if (!secret) return false;
  const auth = (request.headers.get("authorization") || "").trim();
  const match = /^Bearer\s+(.+)$/i.exec(auth);
  return Boolean(match && timingSafeEqualStr(match[1].trim(), secret));
}

async function isAuthorized(
  request: Request,
  env: Env,
  source: WebhookSource,
  rawBytes: ArrayBuffer,
): Promise<boolean> {
  const secret = await resolveSecret(env.WEBHOOK_SECRET, env.SS_WEBHOOK_SECRET);
  switch (source) {
    case "github":
      return verifyHmacSha256(secret, rawBytes, request.headers.get("x-hub-signature-256"), "sha256=");
    case "sentry":
      return (
        (await verifyHmacSha256(secret, rawBytes, request.headers.get("sentry-hook-signature"), "")) ||
        hasEdgeSecret(request, secret)
      );
    case "railway":
    case "generic":
      return hasEdgeSecret(request, secret) || hasBearerSecret(request, secret);
  }
}

function classifyGithub(request: Request, body: Record<string, unknown>): ClassifiedWebhook {
  const ghEvent = (request.headers.get("x-github-event") || "").trim().toLowerCase() || "unknown";
  const action = asString(body.action).toLowerCase();
  const repoObj = asRecord(body.repository);
  const repo = asString(repoObj?.full_name) || asString(repoObj?.name);
  const sender = asString(asRecord(body.sender)?.login);

  let accepted = false;
  let priority: IntakeMessage["priority"] = "normal";
  let detail = action;

  if (ghEvent === "ping" || ghEvent === "star" || ghEvent === "fork" || ghEvent === "watch") {
    accepted = false;
  } else if (ghEvent === "workflow_run" || ghEvent === "check_run" || ghEvent === "check_suite") {
    const nested = asRecord(body[ghEvent]);
    const conclusion = (asString(nested?.conclusion) || asString(body.conclusion)).toLowerCase();
    detail = conclusion || action;
    accepted = conclusion === "failure" || conclusion === "timed_out" || conclusion === "action_required";
    priority = "high";
  } else if (ghEvent === "pull_request") {
    accepted =
      action === "opened" ||
      action === "reopened" ||
      action === "review_requested" ||
      action === "changes_requested";
  } else if (ghEvent === "issues") {
    accepted = action === "opened";
  } else if (
    ghEvent === "dependabot_alert" ||
    ghEvent === "code_scanning_alert" ||
    ghEvent === "secret_scanning_alert"
  ) {
    accepted = true;
    priority = "high";
  }

  const pr = asRecord(body.pull_request);
  const issue = asRecord(body.issue);
  const workflowRun = asRecord(body.workflow_run);
  const checkRun = asRecord(body.check_run);
  const alert = asRecord(body.alert);
  const advisory = asRecord(alert?.security_advisory);
  const subject =
    asString(pr?.title) ||
    asString(issue?.title) ||
    asString(workflowRun?.name) ||
    asString(checkRun?.name) ||
    asString(advisory?.summary) ||
    asString(asRecord(alert?.rule)?.description);
  const url =
    asString(pr?.html_url) ||
    asString(issue?.html_url) ||
    asString(workflowRun?.html_url) ||
    asString(checkRun?.html_url) ||
    asString(alert?.html_url) ||
    asString(repoObj?.html_url);

  const eventType = detail ? `${ghEvent}.${detail}` : ghEvent;
  const title = `[github] ${eventType}${repo ? ` on ${repo}` : ""}`;
  const summaryParts = [
    subject || `GitHub ${eventType}`,
    repo ? `repo=${repo}` : "",
    sender ? `by=${sender}` : "",
    url,
  ].filter(Boolean);

  return {
    accepted,
    eventType,
    priority,
    title,
    summary: summaryParts.join(" | "),
  };
}

function githubWorkflowCompletionId(request: Request, body: Record<string, unknown>): string | null {
  if (request.headers.get("x-github-event")?.trim().toLowerCase() !== "workflow_run" ||
      asString(body.action).toLowerCase() !== "completed") return null;
  const workflow = asRecord(body.workflow_run);
  const status = asString(workflow?.status).toLowerCase();
  const conclusion = asString(workflow?.conclusion).toLowerCase();
  const identity = [asRecord(body.repository)?.id, workflow?.id, workflow?.run_attempt];
  if (status !== "completed" || !["failure", "timed_out", "action_required"].includes(conclusion) ||
      !identity.every((value) => typeof value === "number" && Number.isSafeInteger(value) && value > 0)) {
    return null;
  }
  return `wh_github_workflow_${identity.join("_")}_${status}_${conclusion}`;
}

function classifySentry(request: Request, body: Record<string, unknown>): ClassifiedWebhook {
  const resource = (request.headers.get("sentry-hook-resource") || "").trim().toLowerCase();
  const action = asString(body.action).toLowerCase();
  const data = asRecord(body.data);
  const issue = asRecord(data?.issue);
  const eventObj = asRecord(data?.event) || asRecord(body.event);

  const level = (
    asString(body.level) ||
    asString(body.severity) ||
    asString(eventObj?.level) ||
    asString(issue?.level)
  ).toLowerCase();

  let accepted = false;
  if (level !== "debug" && level !== "info") {
    accepted =
      level === "error" ||
      level === "fatal" ||
      level === "critical" ||
      action === "created" ||
      action === "triggered";
  }

  let priority: IntakeMessage["priority"] = "normal";
  if (level === "fatal" || level === "critical") {
    priority = "critical";
  } else if (level === "error" || action === "created" || action === "triggered") {
    priority = "high";
  }

  const project = asString(body.project_slug) || asString(asRecord(issue?.project)?.slug);
  const rawTitle =
    asString(issue?.title) ||
    asString(eventObj?.title) ||
    asString(body.title) ||
    asString(body.message) ||
    `Sentry ${resource || action || level || "event"}`;
  const url = asString(body.url) || asString(issue?.permalink) || asString(eventObj?.web_url);

  const eventType = [resource || "sentry", action || level || "event"].filter(Boolean).join(".");
  const title = `[sentry] ${rawTitle}`;
  const summaryParts = [
    rawTitle,
    level ? `level=${level}` : "",
    action ? `action=${action}` : "",
    project ? `project=${project}` : "",
    url,
  ].filter(Boolean);

  return {
    accepted,
    eventType,
    priority,
    title,
    summary: summaryParts.join(" | "),
  };
}

function classifyGenericOrRailway(
  source: "railway" | "generic",
  body: Record<string, unknown>,
): ClassifiedWebhook {
  const level = (asString(body.level) || asString(body.severity)).toLowerCase();
  const status = asString(body.status).toUpperCase();
  const evName = asString(body.event) || asString(body.type);

  const isNoise = level === "debug" || level === "info" || status === "SUCCESS" || status === "HEALTHY";
  const accepted = !isNoise;

  const signalText = `${level} ${status} ${evName} ${asString(body.title)}`;
  const priority: IntakeMessage["priority"] = /(error|critical|fail|crash)/i.test(signalText)
    ? "high"
    : "normal";

  const rawTitle =
    asString(body.title) ||
    asString(body.name) ||
    evName ||
    (status ? `${source} ${status}` : `${source} event`);
  const message =
    asString(body.message) ||
    asString(body.summary) ||
    asString(body.description) ||
    asString(body.body);
  const service =
    asString(asRecord(body.service)?.name) ||
    asString(body.service_name) ||
    asString(body.service);
  const url = asString(body.url);

  const eventType = evName || (status ? status.toLowerCase() : "") || level || "webhook";
  const title = `[${source}] ${rawTitle}`;
  const summaryParts = [
    message || rawTitle,
    status ? `status=${status}` : "",
    level ? `level=${level}` : "",
    service ? `service=${service}` : "",
    url,
  ].filter(Boolean);

  return {
    accepted,
    eventType,
    priority,
    title,
    summary: summaryParts.join(" | "),
  };
}

function classifyWebhook(
  source: WebhookSource,
  request: Request,
  body: Record<string, unknown>,
): ClassifiedWebhook {
  switch (source) {
    case "github":
      return classifyGithub(request, body);
    case "sentry":
      return classifySentry(request, body);
    case "railway":
    case "generic":
      return classifyGenericOrRailway(source, body);
  }
}

export async function handleTelegramWebhook(request: Request, env: Env): Promise<Response> {
  const expectedSecret = await resolveSecret(env.TELEGRAM_WEBHOOK_SECRET, env.SS_TELEGRAM_WEBHOOK_SECRET);
  const genericSecret = await resolveSecret(env.WEBHOOK_SECRET, env.SS_WEBHOOK_SECRET);
  if (!expectedSecret || timingSafeEqualStr(expectedSecret, genericSecret)) {
    return jsonResponse({ error: "server_misconfigured", detail: "Telegram requires a dedicated webhook secret" }, 500);
  }

  const suppliedSecret = (request.headers.get("x-telegram-bot-api-secret-token") || "").trim();
  if (!suppliedSecret || !timingSafeEqualStr(suppliedSecret, expectedSecret)) {
    return jsonResponse({ error: "unauthorized", detail: "Invalid X-Telegram-Bot-Api-Secret-Token" }, 401);
  }

  let body: Record<string, unknown>;
  try {
    const bounded = await readBoundedBytes(request, 131072);
    const rawText = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bounded);
    const parsed: unknown = JSON.parse(rawText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return jsonResponse({ error: "invalid_json", detail: "Expected JSON object" }, 400);
    }
    body = parsed as Record<string, unknown>;
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return jsonResponse({ error: "payload_too_large", detail: err.message }, 413);
    }
    return jsonResponse({ error: "invalid_json" }, 400);
  }

  const cq = asRecord(body.callback_query);
  if (cq) {
    if (asString(cq.data).startsWith("bot:")) {
      return await handleBotCallbackQuery(env, cq);
    }
  } else {
    const incomingMsg = asRecord(body.message);
    if (incomingMsg) {
      return await handleBotMessage(env, incomingMsg);
    }
    return jsonResponse({ ok: true, ignored: true, reason: "no_callback_query" });
  }

  const approvalChatId = getApprovalTelegramChatId(env);
  const opsChatId = (env.TELEGRAM_CHAT_ID || "").trim();
  const explicitApprovalChatId = (env.TELEGRAM_APPROVAL_CHAT_ID || "").trim();
  const msgObj = asRecord(cq.message);
  const chatObj = asRecord(msgObj?.chat);
  const rawChatId = chatObj?.id;
  const chatId =
    typeof rawChatId === "number" && Number.isFinite(rawChatId)
      ? String(Math.trunc(rawChatId))
      : typeof rawChatId === "string"
        ? rawChatId.trim()
        : "";

  const eventId = `wh_telegram_${crypto.randomUUID()}`;
  const chatAllowed =
    Boolean(chatId) &&
    ((Boolean(approvalChatId) && timingSafeEqualStr(chatId, approvalChatId)) ||
      (Boolean(opsChatId) && timingSafeEqualStr(chatId, opsChatId)));
  if (!chatAllowed) {
    await getHubState(env).recordWebhook({
      id: eventId,
      received_at: new Date().toISOString(),
      source: "telegram",
      event_type: "callback_query.forbidden_chat",
      accepted: 0,
      reason: "forbidden_chat",
      summary: `Rejected Telegram callback from unexpected chat_id=${chatId || "missing"}`,
    });
    return jsonResponse({ error: "forbidden_chat", detail: "Chat ID mismatch" }, 403);
  }

  const fromObj = asRecord(cq.from);
  const rawFromId = fromObj?.id;
  const fromId =
    typeof rawFromId === "number" && Number.isFinite(rawFromId)
      ? String(Math.trunc(rawFromId))
      : typeof rawFromId === "string"
        ? rawFromId.trim()
        : "";
  if (explicitApprovalChatId) {
    const allowedApproverId = explicitApprovalChatId.startsWith("-") ? "7094862245" : explicitApprovalChatId;
    if (!fromId || !timingSafeEqualStr(fromId, allowedApproverId)) {
      await getHubState(env).recordWebhook({
        id: eventId,
        received_at: new Date().toISOString(),
        source: "telegram",
        event_type: "callback_query.forbidden_user",
        accepted: 0,
        reason: "forbidden_user",
        summary: `Rejected Telegram callback from unauthorized from.id=${fromId || "missing"}`,
      });
      return jsonResponse({ error: "forbidden_user", detail: "Approver user ID mismatch" }, 403);
    }
  }

  const data = asString(cq.data);
  const match = /^wf:(approve|reject):([A-Za-z0-9_-]{4,100})$/.exec(data);
  if (!match) {
    await getHubState(env).recordWebhook({
      id: eventId,
      received_at: new Date().toISOString(),
      source: "telegram",
      event_type: "callback_query.ignored",
      accepted: 0,
      reason: "invalid_callback_data",
      summary: "Ignored unrecognized callback_data",
    });
    return jsonResponse({ ok: true, ignored: true, reason: "invalid_callback_data" });
  }

  const decision = match[1] as "approve" | "reject";
  const instanceId = match[2];
  const callbackQueryId = asString(cq.id);
  const by =
    asString(fromObj?.username) ||
    (fromId ? `tg:${fromId}` : "") ||
    "telegram";

  try {
    const inst = await env.EDGE_WORKFLOW.get(instanceId);
    await inst.sendEvent({
      type: "telegram-approval",
      payload: {
        decision,
        by,
        callbackQueryId: callbackQueryId || undefined,
        chatId,
        receivedAt: new Date().toISOString(),
      },
    });
  } catch (err) {
    const detail = redactSecrets(err instanceof Error ? err.message : String(err)).slice(0, 240);
    await getHubState(env).recordWebhook({
      id: eventId,
      received_at: new Date().toISOString(),
      source: "telegram",
      event_type: `callback_query.${decision}`,
      accepted: 0,
      reason: "workflow_not_found",
      summary: `instance=${instanceId} error=${detail}`.slice(0, 300),
    });
    return jsonResponse({ error: "workflow_not_found", instanceId, detail }, 404);
  }

  const callbackAnswered = callbackQueryId
    ? await answerTelegramCallback(env, callbackQueryId, decision === "approve" ? "Approved" : "Rejected")
    : false;
  const rawMessageId = msgObj?.message_id;
  const origText = asString(msgObj?.text);
  const messageEdited =
    typeof rawMessageId === "number" && Number.isFinite(rawMessageId)
      ? await editApprovalTelegramMessage(
          env,
          chatId,
          rawMessageId,
          `${origText ? `${origText}\n\n` : ""}Decision: ${decision === "approve" ? "Approved" : "Rejected"} by ${by}`,
        )
      : false;

  const receivedAt = new Date().toISOString();
  await getHubState(env).recordWebhook({
    id: eventId,
    received_at: receivedAt,
    source: "telegram",
    event_type: `callback_query.${decision}`,
    accepted: 1,
    reason: "workflow_event_sent",
    summary: `instance=${instanceId} decision=${decision} by=${by}`.slice(0, 300),
  });
  await logWebhookAudit(env, {
    id: eventId,
    received_at: receivedAt,
    source: "telegram",
    event_type: `callback_query.${decision}`,
    accepted: 1,
    reason: "workflow_event_sent",
    triage_urgency: "normal",
    triage_summary: `Telegram workflow ${decision} (${instanceId})`.slice(0, 200),
  });

  return jsonResponse({
    ok: true,
    instanceId,
    decision,
    eventSent: true,
    callbackAnswered,
    messageEdited,
    eventId,
  });
}

async function resolveCloudflareWebhookSecret(env: Env): Promise<string> {
  const dedicated = await resolveSecret(env.CF_WEBHOOK_AUTH_SECRET, env.SS_CF_WEBHOOK_AUTH_SECRET);
  if (dedicated) return dedicated;
  const edgeAlias = (env.EDGE_WEBHOOK_SECRET || "").trim();
  if (edgeAlias) return edgeAlias;
  return await resolveSecret(env.WEBHOOK_SECRET, env.SS_WEBHOOK_SECRET);
}

/**
 * Handles Cloudflare Alerting v3 webhook notifications (`POST /webhooks/cloudflare`).
 * Authenticates `cf-webhook-auth` header (timing-safe) against CF_WEBHOOK_AUTH_SECRET (fallback WEBHOOK_SECRET/SS_WEBHOOK_SECRET).
 */
export async function handleCloudflareWebhook(request: Request, env: Env): Promise<Response> {
  const expectedSecret = await resolveCloudflareWebhookSecret(env);
  const supplied = (request.headers.get("cf-webhook-auth") || "").trim();
  if (!expectedSecret || !supplied || !timingSafeEqualStr(supplied, expectedSecret)) {
    return jsonResponse({ error: "unauthorized" }, 401);
  }

  let rawBuffer: ArrayBuffer;
  try {
    const bounded = await readBoundedBytes(request, 131072);
    rawBuffer = bounded.buffer.slice(bounded.byteOffset, bounded.byteOffset + bounded.byteLength) as ArrayBuffer;
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return jsonResponse({ error: "payload_too_large", detail: err.message }, 413);
    }
    return jsonResponse({ error: "invalid_request" }, 400);
  }

  let body: Record<string, unknown>;
  try {
    const rawText = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(rawBuffer);
    const parsed: unknown = JSON.parse(rawText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return jsonResponse({ error: "invalid_json", detail: "Expected JSON object" }, 400);
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return jsonResponse({ error: "invalid_json" }, 400);
  }

  const name = asString(body.name);
  const text = asString(body.text);
  const alertType = asString(body.alert_type);
  const ts = body.ts !== undefined && body.ts !== null ? String(body.ts).trim() : "";
  const isVerification =
    alertType === "real_test" ||
    (!name && !alertType && /hello world|test message/i.test(text));

  const eventId = `wh_cloudflare_${crypto.randomUUID()}`;
  const receivedAt = new Date().toISOString();
  const eventType = (alertType || (isVerification ? "verification_test" : "alert")).slice(0, 80);

  const rawSummary = [
    name ? `name=${name}` : "",
    alertType ? `type=${alertType}` : "",
    text || "Cloudflare notification",
    ts ? `ts=${ts}` : "",
  ]
    .filter(Boolean)
    .join(" | ");
  const safeSummary = matchesClinicalPolicy(rawSummary)
    ? "[REDACTED_CLINICAL_POLICY]"
    : redactSecrets(rawSummary).slice(0, 2000);

  const state = getHubState(env);
  const record = async (reason: string, accepted: number) => {
    await state.recordWebhook({
      id: eventId,
      received_at: receivedAt,
      source: "cloudflare",
      event_type: eventType,
      accepted,
      reason,
      summary: safeSummary.slice(0, 300),
    });
    await logWebhookAudit(env, {
      id: eventId,
      received_at: receivedAt,
      source: "cloudflare",
      event_type: eventType,
      accepted,
      reason,
      triage_urgency: isVerification ? "low" : "high",
      triage_summary: safeSummary.slice(0, 200),
    });
  };

  if (isVerification) {
    await record("verification_test", 1);
    return jsonResponse({ ok: true, accepted: true, verification: true, eventId }, 200);
  }

  const headerTitle = name || alertType || "Cloudflare Alert";
  // Never echo the title/name when clinical policy matches: it may carry patient identifiers.
  const safeMsg = matchesClinicalPolicy(`${headerTitle}\n${text}`) || matchesClinicalPolicy(rawSummary)
    ? "[CLOUDFLARE] [REDACTED_CLINICAL_POLICY]"
    : redactSecrets(`[CLOUDFLARE] ${headerTitle}\n${text || safeSummary}`).slice(0, 3500);
  const alertSent = await sendTelegramAlert(env, safeMsg);
  if (!alertSent) {
    await record("alert_forward_failed", 0);
    return jsonResponse({ ok: false, accepted: false, verification: false, alertSent: false, eventId, error: "telegram_forward_failed" }, 502);
  }
  await record("alert_forwarded", 1);
  return jsonResponse({ ok: true, accepted: true, verification: false, alertSent: true, eventId }, 200);
}

/**
 * Authenticates, filters, logs, and optionally queues incoming webhooks from supported sources.
 */
export async function handleWebhook(request: Request, env: Env, source: string): Promise<Response> {
  if (source === "telegram") {
    return await handleTelegramWebhook(request, env);
  }
  if (source === "cloudflare") {
    return await handleCloudflareWebhook(request, env);
  }
  if (!ALLOWED_SOURCES.has(source)) {
    return jsonResponse({ error: "unsupported_source", source }, 400);
  }
  const typedSource = source as WebhookSource;

  let rawBuffer: ArrayBuffer;
  try {
    const bounded = await readBoundedBytes(request, 131072);
    rawBuffer = bounded.buffer.slice(bounded.byteOffset, bounded.byteOffset + bounded.byteLength) as ArrayBuffer;
  } catch (err) {
    if (err instanceof PayloadTooLargeError) {
      return jsonResponse({ error: "payload_too_large", detail: err.message }, 413);
    }
    return jsonResponse({ error: "invalid_request" }, 400);
  }

  if (!(await isAuthorized(request, env, typedSource, rawBuffer))) {
    return jsonResponse({ error: "unauthorized" }, 401);
  }

  let body: Record<string, unknown>;
  try {
    const rawText = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(rawBuffer);
    const parsed: unknown = JSON.parse(rawText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return jsonResponse({ error: "invalid_json", detail: "Expected JSON object" }, 400);
    }
    body = parsed as Record<string, unknown>;
  } catch {
    return jsonResponse({ error: "invalid_json" }, 400);
  }

  const dryRun =
    (request.headers.get("x-dry-run") || "").trim().toLowerCase() === "true" || body.dry_run === true;
  const classified = classifyWebhook(typedSource, request, body);
  // GitHub notices (PR opened, issue opened, ...) are logged only unless GITHUB_NOTICES_TO_INBOX=true.
  // Failures and security alerts (classified priority "high") keep the queue + Telegram path.
  const githubLogOnly = typedSource === "github" && classified.accepted && !dryRun &&
    classified.priority !== "high" && (env.GITHUB_NOTICES_TO_INBOX || "").trim().toLowerCase() !== "true";
  const githubId = typedSource === "github" && classified.accepted && !dryRun
    ? githubWorkflowCompletionId(request, body) : null;
  const rawDeliveryId =
    (request.headers.get("x-github-delivery") || request.headers.get("x-idempotency-key") || "").trim();
  const safeDeliveryId = rawDeliveryId.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64);
  const deliveryEventId = !githubId && !dryRun && classified.accepted && safeDeliveryId ? `wh_${typedSource}_del_${safeDeliveryId}` : null;
  const eventId = githubId ?? deliveryEventId ?? `wh_${typedSource}_${crypto.randomUUID()}`;

  const state = getHubState(env);

  // Structured alert event from the HMAC-verified delivery (JOSA-653): failures AND recoveries, with stable
  // repo/workflow/branch or alert-number keys. Built from validated fields only; never from free text.
  if (typedSource === "github" && !dryRun) {
    const ghName = (request.headers.get("x-github-event") || "").trim();
    const alertEvs = buildGithubAlertEvents(env, ghName, body, `gh:${eventId}`);
    for (const alertEv of alertEvs) {
      if (alertEv.op === "open" && classified.accepted) alertEv.inboxItemId = eventId;
      try {
        await state.recordAlertEvent(alertEv);
      } catch (err) {
        // Keep the delivery eligible for redelivery until the alert has been recorded.
        // Event IDs derive from the delivery ID, so retries are idempotent.
        console.log(`[alert-event] record failed: ${err instanceof Error ? err.message : String(err)}`);
        return jsonResponse({ ok: false, accepted: classified.accepted, queued: false, eventId, reason: "alert_event_unrecorded" }, 503);
      }
    }
  }

  if (deliveryEventId && await state.hasWebhookEvent?.(deliveryEventId, !githubLogOnly)) {
    return jsonResponse({ ok: true, accepted: true, duplicate: true, queued: false, eventId }, 200);
  }
  const durableDelivery = Boolean(githubId || (deliveryEventId && !githubLogOnly));

  const safeTitle = redactSecrets(classified.title).slice(0, 200);
  const safeSummary = redactSecrets(classified.summary).slice(0, 2000);
  const reason = !classified.accepted ? "filtered_noise" : dryRun ? "dry_run" : githubLogOnly ? "logged_only" : "queued";
  const receivedAt = new Date().toISOString();

  let triage: { urgency: IntakeMessage["priority"]; summary: string; model: string } | null = null;
  async function tryTriage(input: { source: string; title: string; text: string }) {
    try {
      return await summarizeNonClinicalTriage(env, input);
    } catch {
      return null;
    }
  }
  if (classified.accepted && !durableDelivery && !githubLogOnly) {
    triage = await tryTriage({ source: typedSource, title: safeTitle, text: safeSummary });
  }

  const webhookRecord: WebhookEventRecord = {
    id: eventId,
    received_at: receivedAt,
    source: typedSource,
    event_type: classified.eventType.slice(0, 80),
    accepted: classified.accepted ? 1 : 0,
    reason,
    summary: (triage ? `[${triage.urgency}] ${triage.summary} | ${safeSummary}` : safeSummary).slice(0, 300),
  };
  if (!durableDelivery) await state.recordWebhook(webhookRecord);

  const writeAudit = (fallbackSummary = safeSummary) => logWebhookAudit(env, {
    id: eventId,
    received_at: receivedAt,
    source: typedSource,
    event_type: classified.eventType.slice(0, 80),
    accepted: classified.accepted ? 1 : 0,
    reason: githubId ? "workflow_completion" : reason,
    triage_urgency: triage?.urgency ?? classified.priority,
    triage_summary: triage?.summary ?? fallbackSummary.slice(0, 200),
  });
  // Skip persisting filtered_noise rows to D1 webhook_audit (emit Workers Log instead to bound D1 growth).
  if (classified.accepted && !durableDelivery) {
    await writeAudit();
  } else if (!classified.accepted) {
    console.log(JSON.stringify({ event: "webhook_filtered_noise", source: typedSource, eventType: classified.eventType, eventId }));
  }

  if (!classified.accepted) {
    return jsonResponse({ ok: true, accepted: false, reason: "filtered_noise", eventId });
  }

  if (dryRun) {
    return jsonResponse({ ok: true, accepted: true, dryRun: true, queued: false, eventId, triage }, 202);
  }

  if (githubLogOnly) {
    return jsonResponse({ ok: true, accepted: true, queued: false, logOnly: true, eventId });
  }

  const initialItem: IntakeMessage = {
    id: eventId, source: typedSource, title: safeTitle, body: safeSummary, priority: classified.priority,
    target: body.target === "paperclip" ? "paperclip" : "inbox",
  };
  function buildDispatch(assessment: typeof triage, base: IntakeMessage) {
    const priority = assessment?.urgency || base.priority;
    const enrichedBody = assessment
      ? `AI Triage (${assessment.urgency}, ${assessment.model}): ${assessment.summary}\n\n${base.body}`.slice(0, 3500)
      : base.body;
    const item: IntakeMessage = { ...base, body: enrichedBody, priority };
    const notify = priority === "high" || priority === "critical";
    const alertText = `[${base.source.toUpperCase()}] ${base.title}\n${assessment?.summary || base.body}`;
    return { item, notify, alertText };
  }

  const { item, notify, alertText } = buildDispatch(triage, initialItem);
  // All stable delivery IDs use the original workflow ledger, including consumer-side receipts.
  if (durableDelivery) {
    // Non-workflow retries must supply the same redacted content. Store only its digest,
    // the first destination, and priority. The queue receives the actual message.
    let digest: string | null = null;
    if (deliveryEventId) {
      const content = new TextEncoder().encode(JSON.stringify([safeTitle, safeSummary]));
      const hash = await crypto.subtle.digest("SHA-256", content);
      digest = btoa(String.fromCharCode(...new Uint8Array(hash)));
    }
    function queueRecord(message: IntakeMessage): IntakeMessage {
      if (!digest) return message;
      return {
        id: eventId, source: typedSource, title: "", body: digest, priority: message.priority,
        target: message.target, githubWorkflowAlert: message.githubWorkflowAlert ? "required" : undefined,
      };
    }
    let admission: { duplicate: boolean; message: IntakeMessage | null };
    let ownsQueueAttempt = false;
    let auditSummary = safeSummary;
    try {
      admission = await state.admitGithubWorkflow(
        digest ? { ...webhookRecord, summary: "", event_type: "keyed_delivery" } : webhookRecord,
        queueRecord({ ...item, githubWorkflowCompletion: true, githubWorkflowAlert: notify ? alertText : undefined }),
      );
      if (digest && admission.message && admission.message.body !== digest) {
        return jsonResponse({ ok: false, queued: false, eventId, reason: "delivery_content_changed" }, 409);
      }
      // A concurrent sender can finish between admission and claim. Only the actual owner may notify.
      if (digest) admission.message = null;
      const claim = await state.claimGithubWorkflowEffect(eventId, "queue");
      if (claim.token) {
        ownsQueueAttempt = true;
        try {
          if (!claim.message) throw new Error("Queue retry message is unavailable");
          if (digest && claim.message.body !== digest) throw new Error("Delivery content changed");
          const original = digest
            ? { ...initialItem, target: claim.message.target, priority: claim.message.priority }
            : claim.message;
          auditSummary = original.body;
          admission.message = original;
          if (claim.plan || digest) {
            if (claim.plan) triage = await tryTriage({ source: original.source, title: original.title, text: original.body });
            const plan = buildDispatch(triage, original);
            const message: IntakeMessage = {
              ...plan.item, githubWorkflowCompletion: true,
              githubWorkflowAlert: plan.notify ? plan.alertText : undefined,
            };
            if (!await state.saveGithubWorkflowPlan(eventId, claim.token, queueRecord(message))) {
              throw new Error("Queue planning claim expired");
            }
            admission.message = message;
          }
          await env.INTAKE_QUEUE.send(admission.message);
        } catch {
          // A queue submission can be accepted before the response is lost. The stable ID and
          // downstream effect claims make a later queue submission safe.
          await state.finishGithubWorkflowEffect(eventId, "queue", claim.token, "pending");
          throw new Error("Queue admission unconfirmed");
        }
        await state.finishGithubWorkflowEffect(eventId, "queue", claim.token, "sent");
      } else if (claim.status !== "sent") {
        throw new Error("Queue admission unconfirmed");
      }
    } catch {
      if (ownsQueueAttempt && githubId) await writeAudit(auditSummary);
      return jsonResponse({ ok: false, accepted: true, queued: false, eventId, reason: "queue_admission_unconfirmed" }, 503);
    }
    if (ownsQueueAttempt) await writeAudit(auditSummary);
    let alert: string;
    try {
      if (admission.message?.githubWorkflowAlert) {
        alert = await notifyGithubWorkflow(env, eventId, admission.message.githubWorkflowAlert);
      } else {
        // The queue now owns the retained message. A duplicate without its body only reads the effect.
        alert = (await state.getGithubWorkflowEffect(eventId, "telegram")) ?? "uncertain";
      }
    } catch {
      alert = "uncertain";
    }
    const confirmed = alert === "sent" || alert === "not_required";
    return jsonResponse({ ok: confirmed, accepted: true, queued: true, eventId, triage,
      duplicate: admission.duplicate, alert }, confirmed ? 202 : 503);
  }

  await env.INTAKE_QUEUE.send(item);
  if (notify) await sendTelegramAlert(env, alertText);

  return jsonResponse({ ok: true, accepted: true, queued: true, eventId, triage }, 202);
}
