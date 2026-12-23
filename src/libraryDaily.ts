// F70 daily library test. One search of the public library through the hub's existing binding (no key).
// The result goes out as a "service" check-in, so a failed run alerts and a missed run goes stale.
// The check-in note carries counts and fixed words only: never the question, a title or result text.
import { readStopGate } from "./estop";
import { recordCheckin, validateCheckin } from "./hub";
import { buildCloudSearchAdapters } from "./searchEverywhere";
import type { Env } from "./types";

export const LIBRARY_DAILY_ID = "library-daily-test";
/** OAUTH_KV value: {"query":"...","title":"..."}. The title must appear in the top 5 for the query. */
export const LIBRARY_DAILY_KEY = "library-daily:expected";
const TOP = 5;
const TIMEOUT_MS = 20_000;

async function search(env: Env, timeoutMs: number): Promise<{ ok: boolean; note: string }> {
  const fail = (note: string) => ({ ok: false, note });
  const raw = await env.OAUTH_KV?.get(LIBRARY_DAILY_KEY, "json") as { query?: unknown; title?: unknown } | null | undefined;
  const query = typeof raw?.query === "string" ? raw.query.trim() : "";
  const title = typeof raw?.title === "string" ? raw.title.trim().toLowerCase() : "";
  if (!query || !title) return fail("not configured; no search made");
  const run = buildCloudSearchAdapters(env).adapters.clinical_rag;
  if (!run) return fail("library binding missing; no search made");
  let timer: number | null = null;
  try {
    const rows = await Promise.race([
      run({ query, limit: TOP, since: null, live: true }),
      new Promise<null>((resolve) => { timer = setTimeout(() => resolve(null), timeoutMs) as unknown as number; }),
    ]);
    if (rows === null) return fail("search timed out");
    if (rows.length === 0) return fail("no results");
    const rank = rows.slice(0, TOP).findIndex((row) => String(row.title ?? "").trim().toLowerCase() === title);
    return rank < 0 ? fail(`expected document not in top ${TOP}`) : { ok: true, note: `found at rank ${rank + 1}` };
  } catch {
    return fail("search failed");
  } finally {
    clearTimeout(timer);
  }
}

export async function runLibraryDaily(env: Env, nowMs: number, timeoutMs = TIMEOUT_MS): Promise<void> {
  // The full stop gate, not the KV read alone: a stop pressed moments ago (or one that cannot be checked)
  // must also hold the search. No check-in while stopped: the last one goes stale, so a skipped run never reads as a pass.
  const estop = await readStopGate(env, nowMs);
  if (estop.stopped || estop.corrupt) return;
  const attempt = () => search(env, timeoutMs).catch(() => ({ ok: false, note: "test could not run" }));
  let result = await attempt();
  // One brief failure should not page: ask once more before recording it.
  if (!result.ok) {
    // A stop pressed during the first attempt must hold the retry too.
    const again = await readStopGate(env, Date.now());
    if (again.stopped || again.corrupt) return;
    result = await attempt();
  }
  await recordCheckin(env, validateCheckin({
    agent: LIBRARY_DAILY_ID, kind: "service", status: result.ok ? "ok" : "fail", interval_min: 1440, note: result.note,
  }), nowMs);
}
