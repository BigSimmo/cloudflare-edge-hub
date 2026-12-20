import type { Env } from "./types";

/** Where the Paperclip API key came from. Never carries the key value. */
export type PaperclipKeySource = "secrets_store" | "worker_secret" | "none";

/**
 * Explicit source order for PAPERCLIP_API_KEY (matches resolveSecret in security.ts):
 *   1. Secrets Store binding SS_PAPERCLIP_API_KEY (if it reads a non-empty value)
 *   2. Worker secret PAPERCLIP_API_KEY (if non-empty)
 *   3. none
 * An empty, whitespace-only or unreadable store entry falls through to the Worker secret.
 * Returns the source NAME only, never the value.
 */
export async function resolvePaperclipKeySource(
  env: Pick<Env, "PAPERCLIP_API_KEY" | "SS_PAPERCLIP_API_KEY">,
): Promise<PaperclipKeySource> {
  const store = env.SS_PAPERCLIP_API_KEY;
  if (store && typeof store.get === "function") {
    try {
      if ((await store.get()).trim()) return "secrets_store";
    } catch {
      // Unreadable store entry: fall through to the Worker secret.
    }
  }
  if ((env.PAPERCLIP_API_KEY || "").trim()) return "worker_secret";
  return "none";
}
