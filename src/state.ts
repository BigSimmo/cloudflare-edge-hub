import { DurableObject } from "cloudflare:workers";
import type {
  BackupSnapshotMeta,
  EdgeHubStateRpc,
  EmailEventRow,
  Env,
  GithubWorkflowEffect,
  GithubWorkflowEffectStatus,
  InboxItem,
  IntakeMessage,
  MonitorRow,
  ProbeResult,
  WebhookEventRecord,
} from "./types";
import { matchesClinicalPolicy, redactSecrets, validatePcMailCommand } from "./security";
import { isProtectedFromDrain } from "./alertClassify";

export class EdgeHubState extends DurableObject<Env> implements EdgeHubStateRpc {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.ctx.blockConcurrencyWhile(async () => {
      this.ctx.storage.sql.exec(`
        CREATE TABLE IF NOT EXISTS inbox_items (
          id TEXT PRIMARY KEY,
          created_at TEXT NOT NULL,
          source TEXT NOT NULL,
          title TEXT NOT NULL,
          body TEXT NOT NULL,
          priority TEXT NOT NULL DEFAULT 'normal',
          target TEXT NOT NULL DEFAULT 'inbox',
          status TEXT NOT NULL DEFAULT 'queued',
          attempts INTEGER NOT NULL DEFAULT 0,
          last_error TEXT,
          delivered_at TEXT,
          remote_id TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_inbox_status ON inbox_items (status, created_at);

        CREATE TABLE IF NOT EXISTS monitor_state (
          target TEXT PRIMARY KEY,
          url TEXT NOT NULL,
          last_ok INTEGER NOT NULL DEFAULT 1,
          last_code INTEGER NOT NULL DEFAULT 0,
          last_latency_ms INTEGER NOT NULL DEFAULT 0,
          consecutive_failures INTEGER NOT NULL DEFAULT 0,
          alerted_down INTEGER NOT NULL DEFAULT 0,
          last_checked_at TEXT NOT NULL,
          last_error TEXT
        );

        CREATE TABLE IF NOT EXISTS webhook_events (
          id TEXT PRIMARY KEY,
          received_at TEXT NOT NULL,
          source TEXT NOT NULL,
          event_type TEXT NOT NULL,
          accepted INTEGER NOT NULL,
          reason TEXT NOT NULL,
          summary TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_webhooks_time ON webhook_events (received_at);

        CREATE TABLE IF NOT EXISTS github_workflow_effects (
          id TEXT NOT NULL,
          effect TEXT NOT NULL,
          status TEXT NOT NULL,
          token TEXT,
          queue_lease_until INTEGER,
          message_json TEXT,
          updated_at_ms INTEGER NOT NULL,
          plan_started INTEGER NOT NULL DEFAULT 0,
          PRIMARY KEY (id, effect)
        );

        CREATE TABLE IF NOT EXISTS backup_snapshots (
          id TEXT PRIMARY KEY,
          label TEXT NOT NULL,
          created_at TEXT NOT NULL,
          size_bytes INTEGER NOT NULL,
          sha256 TEXT NOT NULL,
          storage_backend TEXT NOT NULL,
          key_version TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_backups_time ON backup_snapshots (created_at);

        CREATE TABLE IF NOT EXISTS email_events (
          id TEXT PRIMARY KEY,
          received_at TEXT NOT NULL,
          from_addr TEXT NOT NULL,
          to_addr TEXT NOT NULL,
          subject TEXT NOT NULL,
          accepted INTEGER NOT NULL,
          reason TEXT NOT NULL,
          summary TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_emails_time ON email_events (received_at);
      `);
    });
  }

  async enqueueItem(
    input: Partial<InboxItem> & { id: string; source: string; title: string; body: string },
  ): Promise<InboxItem> {
    const now = new Date().toISOString();
    const target =
      input.target === "paperclip" || input.target === "pc-mail-cmd" ? input.target : "inbox";
    let safeTitle = redactSecrets(input.title).slice(0, 200);
    let safeBody = redactSecrets(input.body).slice(0, 4000);
    if (target === "pc-mail-cmd") {
      if (matchesClinicalPolicy(`${input.title}\n${input.body}`)) {
        throw new Error("Blocked by WA Health / clinical privacy policy");
      }
      let parsedBody: unknown;
      try {
        parsedBody = JSON.parse(input.body);
      } catch {
        throw new Error("pc-mail-cmd body must be valid JSON");
      }
      const cmd = validatePcMailCommand(parsedBody);
      safeBody = JSON.stringify(cmd);
      safeTitle = `pc-cmd: ${cmd.cmd}${cmd.ref ? ` ${cmd.ref}` : ""}${cmd.when ? ` (${cmd.when})` : ""}`.slice(0, 200);
    }
    const item: InboxItem = {
      id: input.id,
      created_at: now,
      source: input.source.slice(0, 64),
      title: safeTitle,
      body: safeBody,
      priority: input.priority || "normal",
      target,
      status: "queued",
      attempts: 0,
      last_error: null,
      delivered_at: null,
      remote_id: null,
    };
    this.ctx.storage.sql.exec(
      `INSERT OR IGNORE INTO inbox_items (id, created_at, source, title, body, priority, target, status, attempts)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      item.id,
      item.created_at,
      item.source,
      item.title,
      item.body,
      item.priority,
      item.target,
      item.status,
      item.attempts,
    );
    const rows = this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>("SELECT * FROM inbox_items WHERE id = ?", item.id)
      .toArray();
    return (rows[0] as unknown as InboxItem) || item;
  }

  async listItems(status?: string, limit = 25): Promise<InboxItem[]> {
    const capped = Math.max(1, Math.min(100, limit));
    if (status && status !== "all") {
      return this.ctx.storage.sql
        .exec<Record<string, SqlStorageValue>>(
          "SELECT * FROM inbox_items WHERE status = ? ORDER BY created_at DESC LIMIT ?",
          status,
          capped,
        )
        .toArray() as unknown as InboxItem[];
    }
    return this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>("SELECT * FROM inbox_items ORDER BY created_at DESC LIMIT ?", capped)
      .toArray() as unknown as InboxItem[];
  }

  async markDelivered(id: string, remoteId: string | null = null): Promise<boolean> {
    const now = new Date().toISOString();
    this.ctx.storage.sql.exec(
      `UPDATE inbox_items
       SET status = 'delivered', attempts = attempts + 1, delivered_at = ?, remote_id = ?, last_error = NULL
       WHERE id = ?`,
      now,
      remoteId,
      id,
    );
    const changes = this.ctx.storage.sql.exec<{ c: number }>("SELECT changes() AS c").one();
    return Number(changes.c) > 0;
  }

  async markAttemptFailed(id: string, errorText: string): Promise<boolean> {
    const safeErr = redactSecrets(errorText).slice(0, 300);
    this.ctx.storage.sql.exec(
      "UPDATE inbox_items SET attempts = attempts + 1, last_error = ? WHERE id = ?",
      safeErr,
      id,
    );
    const changes = this.ctx.storage.sql.exec<{ c: number }>("SELECT changes() AS c").one();
    return Number(changes.c) > 0;
  }

  async ackItem(id: string): Promise<boolean> {
    this.ctx.storage.sql.exec("UPDATE inbox_items SET status = 'acked' WHERE id = ?", id);
    const changes = this.ctx.storage.sql.exec<{ c: number }>("SELECT changes() AS c").one();
    return Number(changes.c) > 0;
  }

  async drainExpiredInboxItems(options: {
    ttlHours?: number;
    limit?: number;
    nowMs?: number;
    dryRun?: boolean;
  } = {}): Promise<{ checked: number; drained: number; protected: number; dryRun: boolean; cutoffIso: string }> {
    const ttlHours =
      typeof options.ttlHours === "number" && Number.isFinite(options.ttlHours) && options.ttlHours > 0
        ? options.ttlHours
        : 48;
    const limit =
      typeof options.limit === "number" && Number.isFinite(options.limit) && options.limit >= 1
        ? Math.min(1000, Math.floor(options.limit))
        : 1000;
    const nowMs =
      typeof options.nowMs === "number" && Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
    const cutoffMs = nowMs - ttlHours * 3600 * 1000;
    const cutoffIso = new Date(cutoffMs).toISOString();

    return this.ctx.storage.transactionSync(() => {
      const candidates = this.ctx.storage.sql
        .exec<{ id: string; created_at: string; source: string; title: string; body: string }>(
          `SELECT id, created_at, source, title, body FROM inbox_items
           WHERE status = 'queued' AND target = 'inbox'
           ORDER BY created_at ASC
           LIMIT ?`,
          limit,
        )
        .toArray();

      const expiredIds: string[] = [];
      let protectedCount = 0;
      for (const row of candidates) {
        const parsed = Date.parse(row.created_at);
        if (Number.isFinite(parsed) && parsed < cutoffMs) {
          // Live failures / security / monitor alerts are never drained: the Paperclip bridge owns them.
          if (isProtectedFromDrain({ source: row.source, title: row.title, body: row.body, target: "inbox" })) {
            protectedCount++;
          } else {
            expiredIds.push(row.id);
          }
        }
      }

      const dryRun = options.dryRun === true;
      for (const id of dryRun ? [] : expiredIds) {
        this.ctx.storage.sql.exec(
          `UPDATE inbox_items
           SET status = 'expired_ttl', last_error = COALESCE(last_error, 'expired_48h_ttl')
           WHERE id = ? AND status = 'queued' AND target = 'inbox'`,
          id,
        );
      }

      return { checked: candidates.length, drained: expiredIds.length, protected: protectedCount, dryRun, cutoffIso };
    });
  }

  async updateMonitorResult(res: ProbeResult): Promise<{
    row: MonitorRow;
    transition: "down_alert" | "recovered_alert" | "none";
  }> {
    const now = new Date().toISOString();
    const existing = this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>("SELECT * FROM monitor_state WHERE target = ?", res.target)
      .toArray()[0] as unknown as MonitorRow | undefined;

    let consecutiveFailures = res.ok ? 0 : (existing?.consecutive_failures ?? 0) + 1;
    let alertedDown = existing?.alerted_down ?? 0;
    let transition: "down_alert" | "recovered_alert" | "none" = "none";

    if (!res.ok && consecutiveFailures >= 2 && alertedDown === 0) {
      alertedDown = 1;
      transition = "down_alert";
    } else if (res.ok && alertedDown === 1) {
      alertedDown = 0;
      transition = "recovered_alert";
    }

    const row: MonitorRow = {
      target: res.target,
      url: res.url,
      last_ok: res.ok ? 1 : 0,
      last_code: res.code,
      last_latency_ms: res.latencyMs,
      consecutive_failures: consecutiveFailures,
      alerted_down: alertedDown,
      last_checked_at: now,
      last_error: res.error ? redactSecrets(res.error).slice(0, 240) : null,
    };

    this.ctx.storage.sql.exec(
      `INSERT INTO monitor_state (target, url, last_ok, last_code, last_latency_ms, consecutive_failures, alerted_down, last_checked_at, last_error)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(target) DO UPDATE SET
         url = excluded.url,
         last_ok = excluded.last_ok,
         last_code = excluded.last_code,
         last_latency_ms = excluded.last_latency_ms,
         consecutive_failures = excluded.consecutive_failures,
         alerted_down = excluded.alerted_down,
         last_checked_at = excluded.last_checked_at,
         last_error = excluded.last_error`,
      row.target,
      row.url,
      row.last_ok,
      row.last_code,
      row.last_latency_ms,
      row.consecutive_failures,
      row.alerted_down,
      row.last_checked_at,
      row.last_error,
    );

    return { row, transition };
  }

  async getMonitorSnapshot(): Promise<MonitorRow[]> {
    return this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>("SELECT * FROM monitor_state ORDER BY target ASC")
      .toArray() as unknown as MonitorRow[];
  }

  async recordWebhook(ev: WebhookEventRecord): Promise<void> {
    this.storeWebhook(ev);
  }

  async hasWebhookEvent(id: string): Promise<boolean> {
    const rows = this.ctx.storage.sql
      .exec<{ id: string }>("SELECT id FROM webhook_events WHERE id = ? LIMIT 1", id)
      .toArray();
    return rows.length > 0;
  }

  async getGithubWorkflowEffectSummary(
    id: string,
  ): Promise<Record<GithubWorkflowEffect, GithubWorkflowEffectStatus | null>> {
    return {
      queue: this.workflowEffect(id, "queue"),
      telegram: this.workflowEffect(id, "telegram"),
      paperclip: this.workflowEffect(id, "paperclip"),
    };
  }

  private storeWebhook(ev: WebhookEventRecord): void {
    this.ctx.storage.sql.exec(
      `INSERT OR IGNORE INTO webhook_events (id, received_at, source, event_type, accepted, reason, summary)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      ev.id,
      ev.received_at,
      ev.source,
      ev.event_type,
      ev.accepted,
      ev.reason,
      redactSecrets(ev.summary).slice(0, 300),
    );
    this.ctx.storage.sql.exec(
      `DELETE FROM webhook_events
       WHERE id NOT IN (SELECT id FROM webhook_events ORDER BY received_at DESC LIMIT 100)`,
    );
  }

  private workflowEffect(id: string, effect: GithubWorkflowEffect): GithubWorkflowEffectStatus | null {
    return this.ctx.storage.sql.exec<{ status: GithubWorkflowEffectStatus }>(
      "SELECT status FROM github_workflow_effects WHERE id = ? AND effect = ?", id, effect,
    ).toArray()[0]?.status ?? null;
  }

  async getGithubWorkflowEffect(id: string, effect: GithubWorkflowEffect): Promise<GithubWorkflowEffectStatus | null> {
    return this.workflowEffect(id, effect);
  }

  async admitGithubWorkflow(ev: WebhookEventRecord, message: IntakeMessage): Promise<{
    duplicate: boolean; message: IntakeMessage | null;
  }> {
    return this.ctx.storage.transactionSync(() => {
      const previous = this.ctx.storage.sql.exec<{ message_json: string | null }>(
        "SELECT message_json FROM github_workflow_effects WHERE id = ? AND effect = 'queue'", ev.id,
      ).toArray()[0];
      if (previous) return {
        duplicate: true,
        message: previous.message_json === null ? null : JSON.parse(previous.message_json) as IntakeMessage,
      };
      this.storeWebhook({ ...ev, reason: "queue_admission_unconfirmed" });
      const now = Date.now();
      this.ctx.storage.sql.exec(
        `INSERT INTO github_workflow_effects (id, effect, status, message_json, updated_at_ms)
         VALUES (?, 'queue', 'pending', ?, ?), (?, 'telegram', ?, NULL, ?), (?, 'paperclip', ?, NULL, ?)`,
        ev.id, JSON.stringify(message), now, ev.id, message.githubWorkflowAlert ? "pending" : "not_required", now,
        ev.id, message.target === "paperclip" ? "pending" : "not_required", now,
      );
      return { duplicate: false, message };
    });
  }

  async claimGithubWorkflowEffect(id: string, effect: GithubWorkflowEffect): Promise<{
    token: string | null; status: GithubWorkflowEffectStatus; plan: boolean; message: IntakeMessage | null;
  }> {
    return this.ctx.storage.transactionSync(() => {
      const token = crypto.randomUUID();
      const now = Date.now();
      const claimed = this.ctx.storage.sql.exec<{ plan_started: number; message_json: string | null }>(
        `UPDATE github_workflow_effects SET status = 'sending', token = ?, queue_lease_until = ?, updated_at_ms = ?
         WHERE id = ? AND effect = ? AND (status = 'pending'
           OR (effect = 'queue' AND status = 'sending' AND queue_lease_until <= ?))
           AND (effect != 'paperclip' OR EXISTS (
             SELECT 1 FROM inbox_items i WHERE i.id = github_workflow_effects.id AND i.status = 'queued'))
         RETURNING plan_started, message_json`, token, effect === "queue" ? now + 60_000 : null, now, id, effect, now,
      ).toArray();
      const plan = effect === "queue" && claimed[0]?.plan_started === 0;
      if (plan) this.ctx.storage.sql.exec(
        "UPDATE github_workflow_effects SET plan_started = 1 WHERE id = ? AND effect = 'queue'", id,
      );
      const status = this.workflowEffect(id, effect);
      if (!status) throw new Error("GitHub workflow effect is not admitted");
      if (claimed.length && effect === "paperclip") {
        this.ctx.storage.sql.exec(
          // v22 also skips acked items. Keep its rollback flusher from replaying an unconfirmed POST.
          "UPDATE inbox_items SET status = 'acked', last_error = 'paperclip_delivery_unconfirmed' WHERE id = ?", id,
        );
      }
      const saved = effect === "queue" ? claimed[0]?.message_json : null;
      return {
        token: claimed.length ? token : null, status, plan,
        message: saved ? JSON.parse(saved) as IntakeMessage : null,
      };
    });
  }

  async saveGithubWorkflowPlan(id: string, token: string, message: IntakeMessage): Promise<boolean> {
    return this.ctx.storage.transactionSync(() => {
      const rows = this.ctx.storage.sql.exec<{ id: string }>(
        `UPDATE github_workflow_effects SET message_json = ?
         WHERE id = ? AND effect = 'queue' AND status = 'sending' AND token = ? RETURNING id`,
        JSON.stringify(message), id, token,
      ).toArray();
      if (!rows.length) return false;
      this.ctx.storage.sql.exec(
        `UPDATE github_workflow_effects SET status = ?, updated_at_ms = ?
         WHERE id = ? AND effect = 'telegram' AND status IN ('pending', 'not_required')`,
        message.githubWorkflowAlert ? "pending" : "not_required", Date.now(), id,
      );
      return true;
    });
  }

  async finishGithubWorkflowEffect(
    id: string, effect: GithubWorkflowEffect, token: string, status: "sent" | "uncertain" | "pending",
  ): Promise<void> {
    if (status === "pending" && effect !== "queue") throw new Error("External sends cannot be replayed automatically");
    this.ctx.storage.transactionSync(() => {
      const result = this.ctx.storage.sql.exec<{ status: string }>(
        `UPDATE github_workflow_effects SET status = ?, token = NULL, queue_lease_until = NULL, updated_at_ms = ?,
           message_json = CASE WHEN effect = 'queue' AND ? = 'sent' THEN NULL ELSE message_json END
         WHERE id = ? AND effect = ? AND token = ? AND status = 'sending' RETURNING status`,
        status, Date.now(), status, id, effect, token,
      ).toArray();
      if (!result.length) return;
      if (effect === "queue" && status === "sent") {
        this.ctx.storage.sql.exec(
          "UPDATE webhook_events SET reason = 'queued' WHERE id = ? AND reason = 'queue_admission_unconfirmed'", id,
        );
      } else if (effect === "telegram" && status === "uncertain") {
        this.ctx.storage.sql.exec(
          "UPDATE webhook_events SET reason = 'alert_delivery_uncertain' WHERE id = ?", id,
        );
      }
    });
  }

  async confirmGithubWorkflowQueued(id: string): Promise<void> {
    this.ctx.storage.transactionSync(() => {
      this.ctx.storage.sql.exec(
        `UPDATE github_workflow_effects SET status = 'sent', token = NULL, queue_lease_until = NULL,
           message_json = NULL, updated_at_ms = ?
         WHERE id = ? AND effect = 'queue' AND status != 'sent'`, Date.now(), id,
      );
      this.ctx.storage.sql.exec(
        "UPDATE webhook_events SET reason = 'queued' WHERE id = ? AND reason = 'queue_admission_unconfirmed'", id,
      );
    });
  }

  async getUnresolvedGithubWorkflowEffects(id: string): Promise<{
    effect: GithubWorkflowEffect;
    status: "pending" | "sending" | "uncertain";
    ageMs: number;
  }[]> {
    const now = Date.now();
    return this.ctx.storage.sql.exec<{
      effect: GithubWorkflowEffect;
      status: "pending" | "sending" | "uncertain";
      age_ms: number;
    }>(
      `SELECT effect, status, MAX(0, ? - updated_at_ms) AS age_ms
       FROM github_workflow_effects WHERE id = ? AND status IN ('pending', 'sending', 'uncertain')
       ORDER BY effect LIMIT 3`, now, id,
    ).toArray().map(({ effect, status, age_ms }) => ({ effect, status, ageMs: age_ms }));
  }

  async getRecentWebhooks(limit = 20): Promise<WebhookEventRecord[]> {
    const capped = Math.max(1, Math.min(100, limit));
    return this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>("SELECT * FROM webhook_events ORDER BY received_at DESC LIMIT ?", capped)
      .toArray() as unknown as WebhookEventRecord[];
  }

  async recordBackupSnapshot(meta: BackupSnapshotMeta): Promise<BackupSnapshotMeta> {
    const clean: BackupSnapshotMeta = {
      id: meta.id,
      label: redactSecrets(meta.label).slice(0, 120),
      created_at: meta.created_at,
      size_bytes: meta.size_bytes,
      sha256: meta.sha256,
      storage_backend: meta.storage_backend,
      key_version: meta.key_version.slice(0, 32),
    };
    this.ctx.storage.sql.exec(
      `INSERT INTO backup_snapshots (id, label, created_at, size_bytes, sha256, storage_backend, key_version)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET
         label = excluded.label,
         created_at = excluded.created_at,
         size_bytes = excluded.size_bytes,
         sha256 = excluded.sha256,
         storage_backend = excluded.storage_backend,
         key_version = excluded.key_version`,
      clean.id,
      clean.label,
      clean.created_at,
      clean.size_bytes,
      clean.sha256,
      clean.storage_backend,
      clean.key_version,
    );
    return clean;
  }

  async listBackupSnapshots(limit = 20): Promise<BackupSnapshotMeta[]> {
    const capped = Math.max(1, Math.min(100, limit));
    return this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>("SELECT * FROM backup_snapshots ORDER BY created_at DESC LIMIT ?", capped)
      .toArray() as unknown as BackupSnapshotMeta[];
  }

  async getBackupSnapshot(id: string): Promise<BackupSnapshotMeta | null> {
    const rows = this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>("SELECT * FROM backup_snapshots WHERE id = ?", id)
      .toArray();
    return (rows[0] as unknown as BackupSnapshotMeta) ?? null;
  }

  async deleteBackupSnapshot(id: string): Promise<boolean> {
    this.ctx.storage.sql.exec("DELETE FROM backup_snapshots WHERE id = ?", id);
    const changes = this.ctx.storage.sql.exec<{ c: number }>("SELECT changes() AS c").one();
    return Number(changes.c) > 0;
  }

  async recordEmailEvent(ev: EmailEventRow): Promise<void> {
    this.ctx.storage.sql.exec(
      `INSERT OR IGNORE INTO email_events (id, received_at, from_addr, to_addr, subject, accepted, reason, summary)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      ev.id,
      ev.received_at,
      redactSecrets(ev.from_addr).slice(0, 160),
      redactSecrets(ev.to_addr).slice(0, 160),
      redactSecrets(ev.subject).slice(0, 200),
      ev.accepted,
      ev.reason.slice(0, 80),
      redactSecrets(ev.summary).slice(0, 300),
    );
    this.ctx.storage.sql.exec(
      `DELETE FROM email_events
       WHERE id NOT IN (SELECT id FROM email_events ORDER BY received_at DESC LIMIT 100)`,
    );
  }

  async listEmailEvents(limit = 20): Promise<EmailEventRow[]> {
    const capped = Math.max(1, Math.min(100, limit));
    return this.ctx.storage.sql
      .exec<Record<string, SqlStorageValue>>("SELECT * FROM email_events ORDER BY received_at DESC LIMIT ?", capped)
      .toArray() as unknown as EmailEventRow[];
  }

  async getSummary(): Promise<{
    inboxQueued: number;
    inboxDelivered: number;
    inboxAcked: number;
    monitors: MonitorRow[];
    recentWebhooks: WebhookEventRecord[];
    recentEmails: EmailEventRow[];
    backupCount: number;
  }> {
    const countStatus = (st: string) =>
      Number(
        this.ctx.storage.sql
          .exec<{ c: number }>("SELECT COUNT(*) AS c FROM inbox_items WHERE status = ?", st)
          .one().c,
      );
    const backupCount = Number(
      this.ctx.storage.sql.exec<{ c: number }>("SELECT COUNT(*) AS c FROM backup_snapshots").one().c,
    );
    return {
      inboxQueued: countStatus("queued"),
      inboxDelivered: countStatus("delivered"),
      inboxAcked: countStatus("acked"),
      monitors: await this.getMonitorSnapshot(),
      recentWebhooks: await this.getRecentWebhooks(10),
      recentEmails: await this.listEmailEvents(10),
      backupCount,
    };
  }
}

export function getHubState(env: Env): DurableObjectStub & EdgeHubStateRpc {
  return env.HUB_STATE.get(env.HUB_STATE.idFromName("primary")) as unknown as DurableObjectStub & EdgeHubStateRpc;
}
