import { getAgentBrief } from "./agentBrief";
import { setGlobalEstop } from "./estop";
import { listEveryOpenIncident } from "./incidents";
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
    return jsonResponse({ open: await listEveryOpenIncident(env) });
  } catch {
    return jsonResponse({ error: "incidents_unavailable" }, 503);
  }
}

/**
 * Always writes the stop and always tells Josh, even over a standing one: what this could read first may be out of date,
 * and a stop he didn't send must not pass unnoticed. It carries on if the caller hangs up.
 */
async function pressStop(env: Env, agent: string, ctx: Pick<ExecutionContext, "waitUntil">): Promise<Response> {
  const stop = setGlobalEstop(env, { reason: "Emergency stop sent by text", setBy: `text:${agent}`, source: "edge-api" })
    .catch(() => ({ ok: false as const, error: "The stop may not be fully saved" }));
  ctx.waitUntil(stop.then((res) => sendApprovalTelegramMessage(env, res.ok
    ? "🛑 Emergency stop pressed by text, through Hermes. It holds until you lift it: send /go here."
    : "🛑 An emergency stop was sent by text, through Hermes, but it isn't confirmed. Send /stop here to be sure.")).catch(() => {}));
  const res = await stop;
  return res.ok
    ? jsonResponse({ ok: true, stopped: true, state: res.state })
    : jsonResponse({ ok: false, error: "estop_set_failed", detail: res.error }, 500);
}
