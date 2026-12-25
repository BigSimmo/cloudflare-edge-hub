import type { Env } from "./types";
import { redactSecrets } from "./security";
import { getHubState } from "./state";
import { sendTelegramMessage } from "./telegram";

/** Keeps an alert Telegram refused, for one more try on the next 5-minute run. Only for alerts nothing else sends again. */
export async function queueTelegramRetry(env: Env, text: string): Promise<void> {
  try {
    // The same cleaning as sendTelegramMessage, so only what would have been sent is stored.
    await getHubState(env).queueTelegramRetry(redactSecrets(text).slice(0, 3800));
  } catch {
    console.error("[telegram-retry] a refused alert could not be kept");
  }
}

const SEND_TIMEOUT_MS = 5_000;
const RUN_CAP_MS = 30_000;

/**
 * False when an alert is now lost: refused twice, or there was no room to keep it. Each is taken off the list first, so it
 * is tried once. Any not reached within the time limit go back on the list for the next run.
 */
export async function resendRefusedAlerts(env: Env, limits = { sendMs: SEND_TIMEOUT_MS, runMs: RUN_CAP_MS }): Promise<boolean> {
  const state = getHubState(env);
  const kept = await state.takeTelegramRetries();
  const startedAt = performance.now();
  let lost = kept.dropped;
  for (const [i, text] of kept.texts.entries()) {
    if (performance.now() - startedAt >= limits.runMs) {
      const left = kept.texts.slice(i);
      await state.requeueTelegramRetries(left).catch(() => { lost += left.length; });
      break;
    }
    if (!(await sendTelegramMessage(env, text, { timeoutMs: limits.sendMs })).ok) lost++;
  }
  if (lost) console.error(`[telegram-retry] ${lost} alert(s) lost after one retry`);
  return lost === 0;
}
