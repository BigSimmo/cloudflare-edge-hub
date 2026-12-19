import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  PAPERCLIP_BACKUP_STATE_KEY,
  checkHubSnapshotFreshness,
  checkPaperclipBackupFreshness,
} from "../src/paperclipBackups.ts";
import type { Env } from "../src/types.ts";

const HOUR = 3_600_000;
const NOW = Date.parse("2026-12-13T01:00:00Z");

function memoryKV() {
  const store = new Map<string, string>();
  return {
    store,
    kv: {
      async get(k: string) {
        return store.get(k) ?? null;
      },
      async put(k: string, v: string) {
        store.set(k, String(v));
      },
      async delete(k: string) {
        store.delete(k);
      },
    } as unknown as KVNamespace,
  };
}

function bucket(objects: Array<{ key: string; hoursAgo: number; size: number }>, pageSize = 1000) {
  const calls: Array<{ prefix?: string; cursor?: string }> = [];
  const all = objects.map((o) => ({ key: o.key, uploaded: new Date(NOW - o.hoursAgo * HOUR), size: o.size }));
  return {
    calls,
    r2: {
      async list(opts: { prefix?: string; cursor?: string; limit?: number }) {
        calls.push({ prefix: opts.prefix, cursor: opts.cursor });
        const filtered = all.filter((o) => o.key.startsWith(opts.prefix || ""));
        const start = opts.cursor ? Number(opts.cursor) : 0;
        const slice = filtered.slice(start, start + pageSize);
        const next = start + pageSize;
        return next < filtered.length
          ? { objects: slice, truncated: true, cursor: String(next), delimitedPrefixes: [] }
          : { objects: slice, truncated: false, delimitedPrefixes: [] };
      },
      async get() {
        throw new Error("contents must never be read");
      },
    } as unknown as R2Bucket,
  };
}

function withTelegram<T>(fn: (sent: string[]) => Promise<T>, ok = true): Promise<T> {
  const orig = globalThis.fetch;
  const sent: string[] = [];
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    assert.match(url, /^https:\/\/api\.telegram\.org\//);
    sent.push(JSON.parse(String(init?.body)).text);
    return ok
      ? new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 })
      : new Response("nope", { status: 500 });
  }) as typeof fetch;
  return fn(sent).finally(() => {
    globalThis.fetch = orig;
  });
}

function env(r2: R2Bucket | undefined, kv: KVNamespace): Env {
  return {
    PAPERCLIP_BACKUPS_R2: r2,
    OAUTH_KV: kv,
    TELEGRAM_BOT_TOKEN: "test-token",
    TELEGRAM_CHAT_ID: "123",
  } as unknown as Env;
}

describe("Edge Hub weekly snapshot alarm", () => {
  it("alerts once for a missed upload and reports recovery after a fresh upload", async () => {
    const { kv } = memoryKV();
    const deps = env(undefined, kv);
    let createdAt = new Date(NOW - 169 * HOUR).toISOString();
    deps.HUB_STATE = {
      idFromName: () => "primary",
      get: () => ({
        listBackupSnapshots: async (limit: number) => {
          assert.equal(limit, 1);
          return [{ created_at: createdAt }];
        },
      }),
    } as unknown as Env["HUB_STATE"];

    await withTelegram(async (sent) => {
      await checkHubSnapshotFreshness(deps, NOW);
      assert.equal(sent.length, 0);
    });

    createdAt = new Date(NOW - 171 * HOUR).toISOString();
    await withTelegram(async (sent) => {
      await checkHubSnapshotFreshness(deps, NOW);
      assert.equal(sent.length, 1);
    }, false);

    await withTelegram(async (sent) => {
      await checkHubSnapshotFreshness(deps, NOW);
      await checkHubSnapshotFreshness(deps, NOW + HOUR);
      createdAt = new Date(NOW).toISOString();
      await checkHubSnapshotFreshness(deps, NOW + HOUR);
      await checkHubSnapshotFreshness(deps, NOW + 2 * HOUR);
      assert.equal(sent.length, 2);
      assert.match(sent[0], /^RED: Edge Hub/);
      assert.match(sent[1], /^OK: A fresh encrypted Edge Hub/);
    });
  });
});

const healthy = [
  { key: "daily/paperclip-cloud-20261211-182525.tar.gz.age", hoursAgo: 30.5, size: 21_517_129 },
  { key: "daily/paperclip-cloud-20261212-030000.tar.gz.age", hoursAgo: 6, size: 22_876_232 },
  { key: "daily/paperclip-cloud-20261211-030012.tar.gz.age", hoursAgo: 46, size: 384_736 },
];

describe("Paperclip missed-backup alarm", () => {
  it("passes for a fresh, normal-sized backup and sends nothing", async () => {
    const { kv } = memoryKV();
    const b = bucket(healthy);
    await withTelegram(async (sent) => {
      const r = await checkPaperclipBackupFreshness(env(b.r2, kv), { nowMs: NOW });
      assert.equal(r.ok, true);
      assert.equal(r.problem, null);
      assert.equal(r.newestKey, "daily/paperclip-cloud-20261212-030000.tar.gz.age");
      assert.equal(r.ageHours, 6);
      assert.equal(sent.length, 0);
    });
    assert.ok(b.calls.every((c) => c.prefix === "daily/"));
  });

  it("alerts once when the newest backup is older than 26 hours, then stays quiet", async () => {
    const { kv } = memoryKV();
    const stale = healthy.map((o) => ({ ...o, hoursAgo: o.hoursAgo + 24 }));
    const b = bucket(stale);
    await withTelegram(async (sent) => {
      const r1 = await checkPaperclipBackupFreshness(env(b.r2, kv), { nowMs: NOW });
      assert.equal(r1.problem, "stale");
      assert.equal(r1.alertSent, true);
      const r2 = await checkPaperclipBackupFreshness(env(b.r2, kv), { nowMs: NOW + HOUR });
      assert.equal(r2.problem, "stale");
      assert.equal(r2.alertSent, false);
      assert.equal(sent.length, 1);
      assert.match(sent[0], /Paperclip backup missed/);
    });
  });

  it("sends a recovery message once a fresh backup lands after an alert", async () => {
    const { kv } = memoryKV();
    const staleB = bucket(healthy.map((o) => ({ ...o, hoursAgo: o.hoursAgo + 24 })));
    const freshB = bucket(healthy);
    await withTelegram(async (sent) => {
      await checkPaperclipBackupFreshness(env(staleB.r2, kv), { nowMs: NOW });
      const r = await checkPaperclipBackupFreshness(env(freshB.r2, kv), { nowMs: NOW });
      assert.equal(r.ok, true);
      assert.equal(r.recoverySent, true);
      const r3 = await checkPaperclipBackupFreshness(env(freshB.r2, kv), { nowMs: NOW });
      assert.equal(r3.recoverySent, false);
      assert.equal(sent.length, 2);
      assert.match(sent[1], /^OK: Paperclip backups recovered/);
    });
  });

  it("flags a newest backup under half the recent largest as too small", async () => {
    const { kv } = memoryKV();
    const b = bucket([
      ...healthy,
      { key: "daily/paperclip-cloud-20261213-030000.tar.gz.age", hoursAgo: 1, size: 400_000 },
    ]);
    await withTelegram(async (sent) => {
      const r = await checkPaperclipBackupFreshness(env(b.r2, kv), { nowMs: NOW });
      assert.equal(r.problem, "too_small");
      assert.equal(sent.length, 1);
      assert.match(sent[0], /too small/);
    });
  });

  it("reports a missing binding and an empty bucket as problems", async () => {
    const { kv } = memoryKV();
    await withTelegram(async (sent) => {
      const r1 = await checkPaperclipBackupFreshness(env(undefined, kv), { nowMs: NOW });
      assert.equal(r1.problem, "binding_missing");
      const r2 = await checkPaperclipBackupFreshness(env(bucket([]).r2, memoryKV().kv), { nowMs: NOW });
      assert.equal(r2.problem, "no_backups");
      assert.equal(sent.length, 2);
    });
  });

  it("dry run (notify:false) never sends and never writes state", async () => {
    const { kv, store } = memoryKV();
    const b = bucket(healthy.map((o) => ({ ...o, hoursAgo: o.hoursAgo + 48 })));
    await withTelegram(async (sent) => {
      const r = await checkPaperclipBackupFreshness(env(b.r2, kv), { nowMs: NOW, notify: false });
      assert.equal(r.problem, "stale");
      assert.equal(r.dryRun, true);
      assert.equal(sent.length, 0);
    });
    assert.equal(store.has(PAPERCLIP_BACKUP_STATE_KEY), false);
  });

  it("retries the alert next run if Telegram refused it", async () => {
    const { kv } = memoryKV();
    const b = bucket(healthy.map((o) => ({ ...o, hoursAgo: o.hoursAgo + 24 })));
    await withTelegram(async () => {
      const r = await checkPaperclipBackupFreshness(env(b.r2, kv), { nowMs: NOW });
      assert.equal(r.alertSent, false);
    }, false);
    await withTelegram(async (sent) => {
      const r = await checkPaperclipBackupFreshness(env(b.r2, kv), { nowMs: NOW });
      assert.equal(r.alertSent, true);
      assert.equal(sent.length, 1);
    });
  });

  it("follows R2 list pagination to find the newest object", async () => {
    const { kv } = memoryKV();
    const many = Array.from({ length: 25 }, (_, i) => ({
      key: `daily/paperclip-cloud-${String(i).padStart(3, "0")}.tar.gz.age`,
      hoursAgo: 200 - i * 8,
      size: 22_000_000,
    }));
    const b = bucket(many, 10);
    await withTelegram(async () => {
      const r = await checkPaperclipBackupFreshness(env(b.r2, kv), { nowMs: NOW });
      assert.equal(r.objectCount, 25);
      assert.equal(r.newestKey, "daily/paperclip-cloud-024.tar.gz.age");
      assert.equal(r.ok, true);
    });
    assert.equal(b.calls.length, 3);
  });
});
