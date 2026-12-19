/**
 * B8 F78 repair playbooks (JOSA-1115, narrowed). One bounded, read/refresh-only repair per incident key.
 *
 * Which incident keys can occur (src/incidents.ts): `monitor:<target>` (handled in createDefaultDeps, unchanged)
 * and `checkin:<id>` for check-ins of kind connection/service only. The one Paperclip-related check-in id is
 * `paperclip` (see src/impacts.ts), so `checkin:paperclip` is the only key mapped here. The `monitor:paperclip-hub`
 * key keeps its plain re-probe.
 *
 * Not mapped on purpose: ai-rules. Its refresh path deletes rows (no-delete rule) and `source` check-ins never
 * reach the incident collector. See HUB.md "Repair playbooks".
 *
 * Safety: unknown key = no calls; one attempt; bounded by REPAIR_TIMEOUT_MS; throws and timeouts = not repaired.
 * The Paperclip playbook only rebuilds the existing issue cache (a read of Paperclip, one overwrite of its own KV
 * cache key). No deletes, no other writes, no secrets in results.
 */
import type { Env } from "./types";
import {
  PAPERCLIP_CACHE_MAX_AGE_MS,
  readPaperclipIssueCache,
  refreshPaperclipIssueCacheIfDue,
} from "./paperclipIssueCache";

export const REPAIR_TIMEOUT_MS = 8_000;

export interface RepairOutcome { result: string; ok?: boolean }
export type RepairPlaybook = (env: Env) => Promise<RepairOutcome>;

/** Refresh the Paperclip issue cache once, then report ok only if the cache reads back fresh. */
export const paperclipCacheRepair: RepairPlaybook = async (env) => {
  const did = await refreshPaperclipIssueCacheIfDue(env);
  if (did === "skipped") return { result: "paperclip cache refresh skipped (not configured)", ok: false };
  const cache = await readPaperclipIssueCache(env);
  const fresh = Boolean(cache) && Date.now() - cache!.built_at < PAPERCLIP_CACHE_MAX_AGE_MS;
  return { result: fresh ? `paperclip cache ${did}, fresh` : `paperclip cache ${did}, still stale`, ok: fresh };
};

export const REPAIR_PLAYBOOKS: Readonly<Record<string, RepairPlaybook>> = Object.freeze({
  "checkin:paperclip": paperclipCacheRepair,
});

const NOT_REPAIRED_UNKNOWN: RepairOutcome = { result: "no in-worker repair for this key" };

/** Runs the playbook for `key` once. Never throws; unknown key makes no calls and leaves `ok` unset (engine behaviour unchanged). */
export async function runRepairPlaybook(
  env: Env,
  key: string,
  playbooks: Readonly<Record<string, RepairPlaybook>> = REPAIR_PLAYBOOKS,
  timeoutMs = REPAIR_TIMEOUT_MS,
): Promise<RepairOutcome> {
  if (!Object.prototype.hasOwnProperty.call(playbooks, key)) return NOT_REPAIRED_UNKNOWN;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const timeout = new Promise<RepairOutcome>((resolve) => {
      timer = setTimeout(() => resolve({ result: "repair timed out", ok: false }), timeoutMs);
    });
    const out = await Promise.race([playbooks[key](env), timeout]);
    return { result: out.result, ok: out.ok === true };
  } catch (err) {
    return { result: `repair error: ${err instanceof Error ? err.message.slice(0, 80) : "unknown"}`, ok: false };
  } finally {
    if (timer) clearTimeout(timer);
  }
}
