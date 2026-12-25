import type { Env, PaperclipReadSource } from "./types";
import { getHubState } from "./state";
import { sendTelegramAlert } from "./monitor";

export const PAPERCLIP_KEY_REJECTED = "Paperclip key rejected";
export const PAPERCLIP_AUTH_ERROR = "paperclip_key_rejected";

export function isPaperclipRejection(status: number): boolean {
  return status === 401 || status === 403;
}

export class PaperclipKeyRejected extends Error {
  constructor() { super(PAPERCLIP_KEY_REJECTED); }
}

export async function observePaperclipAuth(
  env: Env, source: PaperclipReadSource, rejected: boolean, startedAt: number,
): Promise<void> {
  try {
    if (await getHubState(env).recordPaperclipAuth(source, rejected, startedAt)) {
      // A refused key is a security warning, so silencing "Something is down" can't hide it.
      if (!await sendTelegramAlert(env, PAPERCLIP_KEY_REJECTED, { category: "guard_trip", retryRefused: true })) {
        console.warn("[paperclip-auth] alert delivery unconfirmed");
      }
    }
  } catch {
    console.warn("[paperclip-auth] could not record authentication state or dispatch alert");
  }
}
