import { getAgentBrief } from "./agentBrief";
import { readEstopState, setGlobalEstop } from "./estop";
import { listOpenIncidents } from "./incidents";
import { jsonResponse } from "./security";
import { sendApprovalTelegramMessage } from "./telegram";
import type { Env } from "./types";

/**
 * What the Hermes text key can do (see authorizeTextKey). The caller has already checked the key and the route.
 * Nothing the request says is used: a stop always holds until Josh lifts it, and its reason is fixed.
 */
export async function handleTextKey(env: Env, path: string, agent: string, ctx: Pick<ExecutionContext, "waitUntil">): Promise<Response> {
  switch (path) {
    case "/api/brief":
      return jsonResponse(await getAgentBrief(env));
    case "/api/incidents":
      return await incidentsResponse(env);
    case "/api/estop/stop":
      return await pressStop(env, agent, ctx);
    default:
      return jsonResponse({ error: "not_found" }, 404);
  }
}

/** Open incidents by name, start and state only. An unreadable list is an error, never "nothing open". */
export async function incidentsResponse(env: Env): Promise<Response> {
  try {
    if (!env.OAUTH_KV) throw new Error("no store");
    const { open } = await listOpenIncidents(env);
    return jsonResponse({ open: open.map(({ key, since, state }) => ({ key, since, state })) });
  } catch {
    return jsonResponse({ error: "incidents_unavailable" }, 503);
  }
}

/** Always writes the stop, even over a standing one: this read can be out of date, and a real stop is never skipped. */
async function pressStop(env: Env, agent: string, ctx: Pick<ExecutionContext, "waitUntil">): Promise<Response> {
  const before = readEstopState(env).catch(() => null);
  let error: string;
  try {
    const res = await setGlobalEstop(env, { reason: "Emergency stop sent by text", setBy: `text:${agent}`, source: "edge-api" });
    if (res.ok) {
      // So a stop Josh didn't send can't pass unnoticed. Once, not for every repeat.
      if (!(await before)?.stopped) {
        ctx.waitUntil(sendApprovalTelegramMessage(env, "🛑 Emergency stop pressed by text, through Hermes. It holds until you lift it: send /go here.").catch(() => {}));
      }
      return jsonResponse({ ok: true, stopped: true, state: res.state });
    }
    error = res.error;
  } catch {
    error = "The stop could not be saved";
  }
  return jsonResponse({ ok: false, error: "estop_set_failed", detail: error }, 500);
}
