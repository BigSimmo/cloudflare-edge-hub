import { WorkflowEntrypoint, type WorkflowEvent, type WorkflowStep } from "cloudflare:workers";
import type { Env, JobPayload, ProbeResult } from "./types";
import {
  assertSafePublicUrl,
  matchesClinicalPolicy,
  redactSecrets,
  validateApprovalGatedAction,
  validatePcMailCommand,
} from "./security";
import { getHubState } from "./state";
import { renderMarkdownText } from "./browser";
import {
  buildMonitorTargetsAsync,
  flushPaperclipInbox,
  flushPcMailCommandQueue,
  probeEndpoint,
  runMonitorCycle,
  sendApprovalTelegramMessage,
  sendTelegramAlert,
} from "./monitor";

export interface TelegramApprovalEvent {
  decision: "approve" | "reject";
  by?: string;
  callbackQueryId?: string;
  chatId?: string;
  receivedAt?: string;
}

/**
 * Durable multi-step edge workflow entrypoint for health audits, URL research, inbox/pc-cmd delivery, and Telegram approval jobs.
 */
export class EdgeJobWorkflow extends WorkflowEntrypoint<Env, JobPayload> {
  async run(event: WorkflowEvent<JobPayload>, step: WorkflowStep) {
    const payload = event.payload;

    switch (payload.kind) {
      case "health-audit":
        return this.runHealthAudit(payload, step);
      case "url-research":
        return this.runUrlResearch(event.instanceId, payload, step);
      case "inbox-deliver":
        return this.runInboxDeliver(payload, step);
      case "pc-cmd-deliver":
        return this.runPcCmdDeliver(payload, step);
      case "approval-gated-job":
        return this.runApprovalGatedJob(event.instanceId, payload, step);
    }
  }

  private async runHealthAudit(
    payload: Extract<JobPayload, { kind: "health-audit" }>,
    step: WorkflowStep,
  ) {
    const results: ProbeResult[] = await step.do("probe-endpoints", async () => {
      const targets = await buildMonitorTargetsAsync(this.env);
      return Promise.all(targets.map((t) => probeEndpoint(t, this.env)));
    });

    const alertsSent = await step.do("persist-monitor", async () => {
      const state = getHubState(this.env);
      const sent: string[] = [];

      for (const r of results) {
        const { row, transition } = await state.updateMonitorResult(r);
        if (payload.notify === true) {
          if (transition === "down_alert") {
            const msg = `RED: ${r.target} unreachable from Cloudflare Edge. Where: ${r.url} (code=${r.code}, err=${r.error || "timeout"}, failures=${row.consecutive_failures}).`;
            if (await sendTelegramAlert(this.env, msg)) sent.push(msg);
          } else if (transition === "recovered_alert") {
            const msg = `OK: ${r.target} recovered. Where: ${r.url} (HTTP ${r.code}, ${r.latencyMs}ms).`;
            if (await sendTelegramAlert(this.env, msg)) sent.push(msg);
          }
        }
      }

      if (payload.notify === true && sent.length === 0) {
        const okCount = results.filter((r) => r.ok).length;
        const summary = results
          .map((r) => `${r.target}:${r.ok ? "OK" : "DOWN"}(${r.code},${r.latencyMs}ms)`)
          .join(", ");
        const msg = `Health audit: ${okCount}/${results.length} healthy [${summary}]`;
        if (await sendTelegramAlert(this.env, msg)) sent.push(msg);
      }

      return sent;
    });

    return { kind: "health-audit" as const, results, alertsSent };
  }

  private async runUrlResearch(
    instanceId: string,
    payload: Extract<JobPayload, { kind: "url-research" }>,
    step: WorkflowStep,
  ) {
    const rawUrls = Array.isArray(payload.urls) ? payload.urls : [];
    if (rawUrls.length < 1 || rawUrls.length > 5) {
      throw new Error("url-research requires between 1 and 5 URLs");
    }
    const urls = rawUrls.map((raw) => {
      if (typeof raw !== "string") {
        throw new Error("Each URL must be a string");
      }
      return assertSafePublicUrl(raw).toString();
    });

    const pages: Array<{ url: string; content: string }> = [];
    for (let idx = 0; idx < urls.length; idx++) {
      const safeUrl = urls[idx];
      const content = await step.do(
        `fetch-url-${idx}`,
        { retries: { limit: 2, delay: "5 seconds" } },
        async () => (await renderMarkdownText(this.env, safeUrl)).slice(0, 1200),
      );
      pages.push({ url: safeUrl, content });
    }

    const title = redactSecrets((payload.title || `URL Research (${urls.length})`).trim()).slice(0, 200);
    const body = redactSecrets(
      pages.map((p, i) => `## ${i + 1}. ${p.url}\n${p.content}`).join("\n\n"),
    ).slice(0, 4000);

    await step.do("store-digest", async () => {
      await getHubState(this.env).enqueueItem({
        id: `wf-${instanceId}`,
        source: "workflow",
        title,
        body,
        priority: "normal",
        target: "inbox",
      });

      if (payload.notify === true) {
        const preview = redactSecrets(`URL research digest ready: ${title}\n${urls.join("\n")}`).slice(
          0,
          1000,
        );
        await sendTelegramAlert(this.env, preview);
      }
    });

    return { kind: "url-research" as const, count: urls.length, urls };
  }

  private async runInboxDeliver(
    payload: Extract<JobPayload, { kind: "inbox-deliver" }>,
    step: WorkflowStep,
  ) {
    const rawAttempts =
      typeof payload.maxAttempts === "number" && Number.isFinite(payload.maxAttempts)
        ? Math.trunc(payload.maxAttempts)
        : 3;
    const maxAttempts = Math.max(1, Math.min(5, rawAttempts));

    let lastOutcome = { healthy: false, checked: 0, delivered: 0, failed: 0 };

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      lastOutcome = await step.do(`deliver-attempt-${attempt}`, async () => {
        const paperclipTarget = (await buildMonitorTargetsAsync(this.env)).find(
          (t) => t.name === "paperclip-hub",
        );
        if (!paperclipTarget) {
          return { healthy: false, checked: 0, delivered: 0, failed: 1 };
        }
        const probe = await probeEndpoint(paperclipTarget, this.env);
        if (!probe.ok) {
          return { healthy: false, checked: 0, delivered: 0, failed: 1 };
        }
        const flush = await flushPaperclipInbox(this.env);
        return { healthy: true, ...flush };
      });

      if (lastOutcome.healthy && (lastOutcome.checked === 0 || lastOutcome.failed === 0)) {
        return { kind: "inbox-deliver" as const, attempts: attempt, ...lastOutcome };
      }

      if (attempt < maxAttempts) {
        await step.sleep(`wait-pc-${attempt}`, "2 minutes");
      }
    }

    return { kind: "inbox-deliver" as const, attempts: maxAttempts, ...lastOutcome };
  }

  private async runPcCmdDeliver(
    payload: Extract<JobPayload, { kind: "pc-cmd-deliver" }>,
    step: WorkflowStep,
  ) {
    const rawAttempts =
      typeof payload.maxAttempts === "number" && Number.isFinite(payload.maxAttempts)
        ? Math.trunc(payload.maxAttempts)
        : 3;
    const maxAttempts = Math.max(1, Math.min(5, rawAttempts));

    let lastOutcome = { healthy: false, checked: 0, delivered: 0, failed: 0 };

    for (let attempt = 1; attempt <= maxAttempts; attempt++) {
      lastOutcome = await step.do(`pc-cmd-attempt-${attempt}`, async () => {
        const mailTarget = (await buildMonitorTargetsAsync(this.env)).find((t) => t.name === "mail-mcp");
        if (!mailTarget) {
          return { healthy: false, checked: 0, delivered: 0, failed: 1 };
        }
        const probe = await probeEndpoint(mailTarget, this.env);
        if (!probe.ok) {
          return { healthy: false, checked: 0, delivered: 0, failed: 1 };
        }
        const flush = await flushPcMailCommandQueue(this.env);
        return { healthy: true, ...flush };
      });

      if (lastOutcome.healthy && (lastOutcome.checked === 0 || lastOutcome.failed === 0)) {
        return { kind: "pc-cmd-deliver" as const, attempts: attempt, ...lastOutcome };
      }

      if (attempt < maxAttempts) {
        await step.sleep(`wait-pc-cmd-${attempt}`, "2 minutes");
      }
    }

    return { kind: "pc-cmd-deliver" as const, attempts: maxAttempts, ...lastOutcome };
  }

  private async runApprovalGatedJob(
    instanceId: string,
    payload: Extract<JobPayload, { kind: "approval-gated-job" }>,
    step: WorkflowStep,
  ) {
    const rawTitle = typeof payload.title === "string" ? payload.title.trim() : "";
    if (!rawTitle) {
      throw new Error("approval-gated-job requires a non-empty title");
    }
    if (matchesClinicalPolicy(rawTitle)) {
      throw new Error("Blocked by WA Health / clinical privacy policy");
    }
    const safeTitle = redactSecrets(rawTitle).slice(0, 200);
    const action = validateApprovalGatedAction(payload.action);

    await step.do("send-approval-request", async () => {
      const actionSummary =
        action.kind === "pc-cmd"
          ? `pc-cmd: ${action.command.cmd}${action.command.ref ? ` ${action.command.ref}` : ""}`
          : action.kind;
      const msg = `Approval requested: ${safeTitle}\nAction: ${actionSummary}\nJob: ${instanceId}`;
      const cloudUrl = `https://edge.joshsimpson.me/dashboard?wf=${encodeURIComponent(instanceId)}`;
      const sent = await sendApprovalTelegramMessage(this.env, msg, {
        replyMarkup: {
          inline_keyboard: [
            [
              { text: "Approve", callback_data: `wf:approve:${instanceId}` },
              { text: "Reject", callback_data: `wf:reject:${instanceId}` },
            ],
            [{ text: "☁️ Approve / Reject on Cloud (PC off)", url: cloudUrl }],
          ],
        },
      });
      if (!sent.ok) {
        throw new Error(sent.error || "Failed to send Telegram approval prompt");
      }
      return { messageId: sent.messageId ?? null };
    });

    let approval: TelegramApprovalEvent | null = null;
    try {
      const ev = await step.waitForEvent<TelegramApprovalEvent>("telegram-approval", {
        type: "telegram-approval",
        timeout: "24 hours",
      });
      approval = ev.payload;
    } catch {
      if (payload.notify !== false) {
        await step.do("notify-timeout", async () => {
          await sendApprovalTelegramMessage(this.env, `Timed out (24h): ${safeTitle} (${instanceId})`);
        });
      }
      return { kind: "approval-gated-job" as const, status: "timed_out" as const, title: safeTitle };
    }

    if (!approval || approval.decision !== "approve") {
      if (payload.notify !== false) {
        await step.do("notify-rejected", async () => {
          await sendApprovalTelegramMessage(this.env, `Cancelled by ${approval?.by || "reviewer"}: ${safeTitle}`);
        });
      }
      return {
        kind: "approval-gated-job" as const,
        status: "rejected" as const,
        by: approval?.by || null,
        title: safeTitle,
      };
    }

    const result = await step.do("execute-approved-action", async () => {
      switch (action.kind) {
        case "health-audit": {
          const cycle = await runMonitorCycle(this.env, {
            flushInboxIfHealthy: false,
            notifyOnTransition: action.notify === true,
          });
          return { executed: "health-audit", healthy: cycle.results.filter((r) => r.ok).length, total: cycle.results.length };
        }
        case "inbox-flush": {
          const paperclip = await flushPaperclipInbox(this.env);
          const pcCmd = await flushPcMailCommandQueue(this.env);
          return { executed: "inbox-flush", paperclip, pcCmd };
        }
        case "pc-cmd": {
          const validCmd = validatePcMailCommand(action.command);
          const item = await getHubState(this.env).enqueueItem({
            id: `wf-cmd-${instanceId}`,
            source: "approval-workflow",
            title: `pc-cmd: ${validCmd.cmd}`,
            body: JSON.stringify(validCmd),
            priority: "high",
            target: "pc-mail-cmd",
          });
          const flush = await flushPcMailCommandQueue(this.env);
          return { executed: "pc-cmd", itemId: item.id, flush };
        }
        case "noop":
          return { executed: "noop", note: action.note || "approved" };
      }
    });

    if (payload.notify !== false) {
      await step.do("notify-approved", async () => {
        await sendApprovalTelegramMessage(
          this.env,
          `Approved and executed (${approval?.by || "reviewer"}): ${safeTitle}`,
        );
      });
    }

    return {
      kind: "approval-gated-job" as const,
      status: "approved" as const,
      by: approval.by || null,
      title: safeTitle,
      result,
    };
  }
}
