import { WorkerEntrypoint } from "cloudflare:workers";
import { readAgentStops, readEstopState } from "./estop";
import type { Env } from "./types";

// Private service binding only. The public handler does not route to this reader.
export class SwitchboardStops extends WorkerEntrypoint<Env> {
  async fetch(request: Request): Promise<Response> {
    if (request.url !== "https://switchboard.internal/status" || request.method !== "GET") {
      return new Response(null, { status: 404 });
    }
    const flags = { global: true, openclaw: false, hermes: false };
    try {
      const [state, list] = await Promise.all([readEstopState(this.env), readAgentStops(this.env)]);
      const ids = new Set(list.agents.map(entry => entry.agent.toLowerCase()));
      flags.openclaw = ids.has("openclaw") || ids.has("openclaw-cloud");
      flags.hermes = ids.has("hermes") || ids.has("hermes-local");
      // The hub represents a damaged individual record as a stopped placeholder.
      flags.global = state.ok !== true || state.stopped !== false || state.corrupt !== false ||
        list.ok !== true || list.corrupt !== false ||
        list.agents.some(entry => entry.reason === "corrupt_entry" && entry.set_by === "system") ||
        ["pc", "codex", "switchboard", "switchboard-pc"].some(id => ids.has(id));
    } catch {
      flags.global = true;
    }
    return Response.json({ ...flags, at: Date.now() }, { headers: { "Cache-Control": "no-store" } });
  }
}
