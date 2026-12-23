import type { EmailEventRow, EmailIngestInput, EmailIngestResult, Env, IntakeMessage } from "./types";
import { matchesClinicalPolicy, redactSecrets } from "./security";
import { getHubState } from "./state";
import { sendTelegramAlert } from "./monitor";
import { applyPriorityFloor, classifyWebhookAlertCategory } from "./alertBudget";
import { summarizeNonClinicalTriage } from "./triage";

const MARKETING_NOISE_PATTERNS: RegExp[] = [
  /\bunsubscribe\b/i,
  /\bmanage\s+(?:your\s+)?(?:email\s+)?preferences\b/i,
  /\bopt[\s-]*out\b/i,
  /\bview\s+(?:this\s+email\s+)?in\s+(?:your\s+)?browser\b/i,
  /\bpromotional\b/i,
  /\bnewsletter\b/i,
  /\bspecial\s+offer\b/i,
  /\bdiscount\s+code\b/i,
];

const ACTIONABLE_ALERT_PATTERNS: RegExp[] = [
  /\b(error|fail|failed|failure|down|outage|alert|critical|urgent|warning|exception|crash|timeout)\b/i,
  /\b(500|502|503|504|429)\b/,
  /\b(security|vulnerability|cve-|dependabot|expired|expiring|quota|rate[\s-]*limit|incident|suspended)\b/i,
  /\b(deploy|deployment|workflow|build|sentry|railway|cloudflare|github|paperclip|openclaw|hermes|cron|backup|ssl|tls|dns)\b/i,
  /\b(action\s+required|billing|invoice)\b/i,
];

function normalizeHeaders(headers?: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headers) return out;
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v === "string") {
      out[k.toLowerCase().trim()] = v.trim();
    }
  }
  return out;
}

function stripHtml(html: string): string {
  return html
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function maskBlockedAddress(addr: string): string {
  const at = addr.indexOf("@");
  if (at <= 0) return "[REDACTED]";
  return `[REDACTED]@${addr.slice(at + 1).slice(0, 80)}`;
}

function hasClinicalPolicyViolation(
  from: string,
  to: string,
  subject: string,
  bodyText: string,
  headers: Record<string, string>,
): boolean {
  const combined = [from, to, subject, bodyText, ...Object.values(headers)].join("\n");
  return matchesClinicalPolicy(combined);
}

function isMarketingNoise(subject: string, bodyText: string, headers: Record<string, string>): boolean {
  if (headers["list-unsubscribe"] || headers["list-unsubscribe-post"]) {
    return true;
  }
  const precedence = (headers["precedence"] || "").toLowerCase();
  if (precedence === "bulk" || precedence === "list" || precedence === "junk") {
    return true;
  }
  const combined = `${subject}\n${bodyText}`;
  return MARKETING_NOISE_PATTERNS.some((re) => re.test(combined));
}

function determinePriority(subject: string, bodyText: string): IntakeMessage["priority"] {
  const text = `${subject}\n${bodyText}`;
  if (/\b(critical|fatal|outage|down|breach|502|503|504)\b/i.test(text)) {
    return "critical";
  }
  if (/\b(error|fail|failed|failure|crash|urgent|alert|exception|timeout|security|cve-)\b/i.test(text)) {
    return "high";
  }
  return "normal";
}

export async function ingestStructuredEmail(env: Env, input: EmailIngestInput): Promise<EmailIngestResult> {
  const from = typeof input.from === "string" ? input.from.trim() : "";
  const to = typeof input.to === "string" && input.to.trim() ? input.to.trim() : "edge@joshsimpson.me";
  const subject = typeof input.subject === "string" ? input.subject.trim() : "";
  const textBody = typeof input.text === "string" ? input.text.trim() : "";
  const htmlBodyText = typeof input.html === "string" ? stripHtml(input.html) : "";
  const rawBody = textBody || htmlBodyText || "";
  const policyBody = [textBody, htmlBodyText].filter(Boolean).join("\n");
  const headers = normalizeHeaders(input.headers);
  const dryRun = input.dryRun === true;
  const target: IntakeMessage["target"] = input.target === "inbox" ? "inbox" : "paperclip";
  const id = `em_${crypto.randomUUID()}`;
  const receivedAt = new Date().toISOString();
  const state = getHubState(env);

  if (hasClinicalPolicyViolation(from, to, subject, policyBody, headers)) {
    const event: EmailEventRow = {
      id,
      received_at: receivedAt,
      from_addr: maskBlockedAddress(from),
      to_addr: maskBlockedAddress(to),
      subject: "[BLOCKED_CLINICAL_POLICY]",
      accepted: 0,
      reason: "blocked_clinical_policy",
      summary: "Blocked by WA Health / clinical privacy policy",
    };
    await state.recordEmailEvent(event);
    return {
      ok: true,
      id,
      accepted: false,
      reason: "blocked_clinical_policy",
      queued: false,
      dryRun,
      alertSent: false,
      event,
    };
  }

  const safeFrom = redactSecrets(from || "unknown@sender").slice(0, 160);
  const safeTo = redactSecrets(to).slice(0, 160);
  const safeSubject = redactSecrets(subject || "(no subject)").slice(0, 200);
  const safeBody = redactSecrets(rawBody || safeSubject).slice(0, 3500);

  if (isMarketingNoise(subject, rawBody, headers)) {
    const event: EmailEventRow = {
      id,
      received_at: receivedAt,
      from_addr: safeFrom,
      to_addr: safeTo,
      subject: safeSubject,
      accepted: 0,
      reason: "filtered_marketing_noise",
      summary: `Dropped marketing/list email from ${safeFrom}`.slice(0, 300),
    };
    await state.recordEmailEvent(event);
    return {
      ok: true,
      id,
      accepted: false,
      reason: "filtered_marketing_noise",
      queued: false,
      dryRun,
      alertSent: false,
      event,
    };
  }

  const isActionable = ACTIONABLE_ALERT_PATTERNS.some((re) => re.test(`${subject}\n${rawBody}`));
  if (!isActionable) {
    const event: EmailEventRow = {
      id,
      received_at: receivedAt,
      from_addr: safeFrom,
      to_addr: safeTo,
      subject: safeSubject,
      accepted: 0,
      reason: "filtered_non_actionable",
      summary: `Dropped non-actionable email from ${safeFrom}: ${safeSubject}`.slice(0, 300),
    };
    await state.recordEmailEvent(event);
    return {
      ok: true,
      id,
      accepted: false,
      reason: "filtered_non_actionable",
      queued: false,
      dryRun,
      alertSent: false,
      event,
    };
  }

  const triage = await summarizeNonClinicalTriage(env, {
    source: "email",
    title: safeSubject,
    text: safeBody,
  });
  const priority = triage.urgency || determinePriority(subject, rawBody);
  const reason = dryRun ? "dry_run" : "queued";
  const summaryText = `[${priority}] from=${safeFrom} | ${safeSubject} | ${triage.summary}`.slice(0, 300);

  const event: EmailEventRow = {
    id,
    received_at: receivedAt,
    from_addr: safeFrom,
    to_addr: safeTo,
    subject: safeSubject,
    accepted: 1,
    reason,
    summary: summaryText,
  };
  await state.recordEmailEvent(event);

  if (dryRun) {
    return {
      ok: true,
      id,
      accepted: true,
      reason: "dry_run",
      queued: false,
      dryRun: true,
      alertSent: false,
      event,
    };
  }

  await env.INTAKE_QUEUE.send({
    id,
    source: "email",
    title: `[email] ${safeSubject}`.slice(0, 200),
    body: `From: ${safeFrom}\nTo: ${safeTo}\nSubject: ${safeSubject}\nAI Triage (${priority}, ${triage.model}): ${triage.summary}\n\n${safeBody}`.slice(
      0,
      4000,
    ),
    priority,
    target,
  });

  let alertSent = false;
  if (priority === "high" || priority === "critical") {
    // Only `high` may be ROUTINE; critical, or content that reads as an outage / leak /
    // failed backup or restore, is INSTANT. Unclear content stays routine only at `high`.
    const contentCategory = classifyWebhookAlertCategory("email", "email", `${safeSubject} ${triage.summary}`);
    const category = applyPriorityFloor(
      contentCategory === "unknown" ? "email_notice" : contentCategory,
      priority === "high" ? "high" : null,
    );
    alertSent = await sendTelegramAlert(
      env,
      `[EMAIL:${priority.toUpperCase()}] ${safeSubject}\nFrom: ${safeFrom}\n${triage.summary}`,
      {
        category,
        digestText: `${priority === "critical" ? "Critical" : "High-priority"} inbound email queued in inbox`,
        // The subject above is cut at 200 characters; protected wording anywhere in it still counts.
        fullText: `${subject ?? ""} ${triage.summary}`,
      },
    );
  }

  return {
    ok: true,
    id,
    accepted: true,
    reason: "queued",
    queued: true,
    dryRun: false,
    alertSent,
    event,
  };
}

function decodeBase64Utf8(encoded: string): string {
  const clean = encoded.replace(/\s+/g, "");
  if (!clean) return "";
  try {
    const bin = atob(clean.slice(0, 65536));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder("utf-8", { fatal: false, ignoreBOM: false }).decode(bytes);
  } catch {
    return encoded;
  }
}

function decodeQuotedPrintableUtf8(encoded: string): string {
  const unfolded = encoded.replace(/=\r?\n/g, "");
  const bytes: number[] = [];
  for (let i = 0; i < unfolded.length; i++) {
    if (unfolded[i] === "=" && /^[0-9A-Fa-f]{2}$/.test(unfolded.slice(i + 1, i + 3))) {
      bytes.push(Number.parseInt(unfolded.slice(i + 1, i + 3), 16));
      i += 2;
    } else {
      const ch = unfolded.charCodeAt(i);
      if (ch < 128) {
        bytes.push(ch);
      } else {
        for (const b of new TextEncoder().encode(unfolded[i])) bytes.push(b);
      }
    }
  }
  return new TextDecoder("utf-8", { fatal: false, ignoreBOM: false }).decode(new Uint8Array(bytes));
}

function decodePartContent(partHeaders: string, partBody: string): string {
  const cteMatch = /^content-transfer-encoding:\s*([^\r\n;]+)/im.exec(partHeaders);
  const cte = cteMatch ? cteMatch[1].trim().toLowerCase() : "";
  const ctMatch = /^content-type:\s*([^\r\n;]+)/im.exec(partHeaders);
  const ct = ctMatch ? ctMatch[1].trim().toLowerCase() : "text/plain";
  if (ct && !ct.startsWith("text/") && !ct.startsWith("multipart/")) {
    return "";
  }
  let decoded = partBody;
  if (cte === "base64") {
    decoded = decodeBase64Utf8(partBody);
  } else if (cte === "quoted-printable") {
    decoded = decodeQuotedPrintableUtf8(partBody);
  }
  return ct === "text/html" ? stripHtml(decoded) : decoded;
}

export function extractPlainTextFromRawEmail(rawEmail: string): string {
  const splitIdx = rawEmail.search(/\r?\n\r?\n/);
  const topHeaders = splitIdx >= 0 ? rawEmail.slice(0, splitIdx) : "";
  const body = splitIdx >= 0 ? rawEmail.slice(splitIdx).replace(/^\r?\n\r?\n/, "") : rawEmail;

  const boundaryMatch = /boundary\s*=\s*"?([^"\r\n;]+)"?/i.exec(topHeaders);
  if (boundaryMatch) {
    const boundary = boundaryMatch[1].trim();
    const rawParts = body.split(`--${boundary}`);
    const decodedChunks: string[] = [];
    for (const rawPart of rawParts) {
      const trimmed = rawPart.trim();
      if (!trimmed || trimmed === "--") continue;
      const pSplit = trimmed.search(/\r?\n\r?\n/);
      const pHeaders = pSplit >= 0 ? trimmed.slice(0, pSplit) : "";
      const pBody = pSplit >= 0 ? trimmed.slice(pSplit).replace(/^\r?\n\r?\n/, "") : trimmed;
      const chunk = decodePartContent(pHeaders, pBody);
      if (chunk.trim()) decodedChunks.push(chunk.trim());
    }
    if (decodedChunks.length > 0) {
      return decodedChunks.join("\n").replace(/\s+/g, " ").trim().slice(0, 16000);
    }
  }

  return decodePartContent(topHeaders, body)
    .replace(/--[A-Za-z0-9'()+_,-./:=? ]+\r?\n/g, "\n")
    .replace(/Content-[A-Za-z-]+:[^\r\n]+\r?\n/gi, "")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 16000);
}

export async function handleIncomingEmail(message: ForwardableEmailMessage, env: Env): Promise<EmailIngestResult> {
  const headersObj: Record<string, string> = {};
  message.headers.forEach((value, key) => {
    headersObj[key.toLowerCase()] = value;
  });

  const subject = message.headers.get("subject") || "(no subject)";
  const rawBytes = await new Response(message.raw).arrayBuffer();
  const rawSlice = new Uint8Array(rawBytes.slice(0, 65536));
  const rawText = new TextDecoder("utf-8", { fatal: false, ignoreBOM: false }).decode(rawSlice);
  const text = extractPlainTextFromRawEmail(rawText);

  const result = await ingestStructuredEmail(env, {
    from: message.from,
    to: message.to,
    subject,
    text,
    headers: headersObj,
    target: "paperclip",
  });

  if (result.reason === "blocked_clinical_policy") {
    message.setReject("Blocked by clinical/WA Health privacy policy");
  }

  return result;
}
