import { WorkerEntrypoint } from "cloudflare:workers";
import {
  recordSwitchboardHeartbeat, switchboardBackupKey, switchboardBackupVerified, switchboardBackupVerifiedKey,
} from "./switchboardMonitor";
import type { Env } from "./types";

const base = "https://switchboard.internal";
const dayMs = 86_400_000;
const maxBytes = 1024 * 1024;
const maxReceipts = 4096;
const roles = new Set(["openclaw-cloud", "hermes-local"]);
const statuses = new Set(["answered", "unresolved", "cancelled"]);
const receiptId = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function record(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function epoch(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

async function readBounded(body: ReadableStream<Uint8Array> | null, limit: number): Promise<string> {
  if (!body) return "";
  const reader = body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
  let bytes = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) return text + decoder.decode();
      bytes += value.byteLength;
      if (bytes > limit) throw new Error("Too large");
      text += decoder.decode(value, { stream: true });
    }
  } catch (error) {
    void reader.cancel().catch(() => {});
    throw error;
  } finally {
    reader.releaseLock();
  }
}

function snapshot(text: string, nowMs: number): { asOfMs: number; count: number } | null {
  const value: unknown = JSON.parse(text);
  const asOfMs = nowMs - nowMs % dayMs;
  const cutoffMs = asOfMs - 90 * dayMs;
  if (!record(value) || value.version !== 1 || value.asOfMs !== asOfMs || value.cutoffMs !== cutoffMs ||
      !Array.isArray(value.receipts) || value.count !== value.receipts.length || value.receipts.length > maxReceipts) return null;

  const receipts = [];
  let previous = "";
  for (const item of value.receipts as unknown[]) {
    if (!record(item)) return null;
    const { id, from, to, by, at, startAt, ended, status } = item;
    if (typeof id !== "string" || id.length !== 36 || !receiptId.test(id) || id <= previous ||
        typeof from !== "string" || !roles.has(from) || typeof to !== "string" || !roles.has(to) || from === to ||
        (by !== undefined && (typeof by !== "string" || !roles.has(by))) ||
        typeof status !== "string" || !statuses.has(status) || !epoch(ended) || ended < cutoffMs || ended >= asOfMs ||
        !epoch(at) || at > ended || (startAt !== undefined && (!epoch(startAt) || startAt < at || startAt > ended))) return null;
    previous = id;
    receipts.push({ id, from, to, ...(by === undefined ? {} : { by }), at,
      ...(startAt === undefined ? {} : { startAt }), ended, status });
  }

  const count = receipts.length;
  // Reconstruct exactly what the exporter emits. A second field of the same name,
  // extra content, and unknown fields cannot survive the original-byte comparison.
  return text === JSON.stringify({ version: 1, asOfMs, cutoffMs, count, receipts }) ? { asOfMs, count } : null;
}

// Null: nothing stored. Otherwise the stored version, and whether it equals the accepted snapshot.
async function restoredVersion(bucket: R2Bucket, key: string, input: string): Promise<{ etag: string; matches: boolean } | null> {
  const restored = await bucket.get(key);
  if (!restored) return null;
  if (restored.size > maxBytes) {
    void restored.body.cancel().catch(() => {});
    return { etag: restored.etag, matches: false };
  }
  return { etag: restored.etag, matches: await readBounded(restored.body, maxBytes) === input };
}

// Export the WorkerEntrypoint only through the hub's private service binding.
export class SwitchboardObserver extends WorkerEntrypoint<Env> {
  async fetch(request: Request): Promise<Response> {
    if (request.method !== "POST" || (request.url !== base + "/heartbeat" && request.url !== base + "/backup"))
      return new Response(null, { status: 404 });

    const nowMs = Date.now();
    if (request.url === base + "/heartbeat") {
      try { await readBounded(request.body, 0); }
      catch { return new Response(null, { status: 400 }); }
      const bucket = this.env.BACKUPS_R2;
      if (!bucket) return new Response(null, { status: 503 });
      try {
        await recordSwitchboardHeartbeat(this.env, nowMs);
        // Only a backup that passed readback counts. An unverified object is requested again.
        return new Response(null, { status: await switchboardBackupVerified(bucket, nowMs) ? 204 : 202 });
      } catch {
        return new Response(null, { status: 503 });
      }
    }

    let input: string;
    let accepted: ReturnType<typeof snapshot>;
    try {
      input = await readBounded(request.body, maxBytes);
      accepted = snapshot(input, nowMs);
    } catch {
      return new Response(null, { status: 400 });
    }
    if (!accepted) return new Response(null, { status: 400 });
    const bucket = this.env.BACKUPS_R2;
    if (!bucket) return new Response(null, { status: 503 });

    const { asOfMs, count } = accepted;
    const key = switchboardBackupKey(asOfMs);
    try {
      let created = Boolean(await bucket.put(key, input, { onlyIf: { etagDoesNotMatch: "*" } }));
      let restored = await restoredVersion(bucket, key, input);
      if (restored && !restored.matches && !created && !(await switchboardBackupVerified(bucket, asOfMs))) {
        // The stored object never passed readback, so it is not a backup. Replace exactly the
        // version that was read, once: an overlapping request that stored another version first
        // makes this write fail instead of being overwritten.
        created = Boolean(await bucket.put(key, input, { onlyIf: { etagMatches: restored.etag } }));
        if (!created) return new Response(null, { status: 409 });
        restored = await restoredVersion(bucket, key, input);
      }
      if (restored === null) return new Response(null, { status: 503 });
      if (!restored.matches) return new Response(null, { status: created ? 503 : 409 });
      // The marker names the version that was read back. Success is reported only if that version
      // is still the stored one afterwards, so an overlapping replacement can never be counted
      // as this request's verified backup. A marker naming a replaced version verifies nothing.
      await bucket.put(switchboardBackupVerifiedKey(asOfMs), "", { customMetadata: { etag: restored.etag } });
      const [marker, stored] = await Promise.all([bucket.head(switchboardBackupVerifiedKey(asOfMs)), bucket.head(key)]);
      if (marker?.customMetadata?.etag !== restored.etag || stored?.etag !== restored.etag)
        return new Response(null, { status: 503 });
      return Response.json({ ok: true, count, asOfMs });
    } catch {
      return new Response(null, { status: 503 });
    }
  }
}
