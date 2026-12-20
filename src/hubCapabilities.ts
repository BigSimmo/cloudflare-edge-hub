import { hostGroup } from "./hubInsights";
import type { CheckinView } from "./hub";

/**
 * F67: capability map with PC-asleep routing. Pure functions only.
 *
 * The registry (src/estate-registry.generated.json) carries agent ids and names but no capability field, so the
 * capability -> agents mapping is the small static table below. Edit it here when an agent gains or loses a skill.
 * Order inside `agents` is the routing preference: the first agent that is available now is the "route to".
 * Agent ids are registry/check-in ids. An id with no check-in is treated as unavailable (no health data).
 *
 * "pc: true" marks an agent that runs on the owner's PC. Those agents are unavailable whenever no PC check-in is
 * fresh (the PC is asleep or off), even if their own last check-in is still inside its window.
 */
export interface CapabilityDef {
  id: string;
  label: string;
  agents: Array<{ agent: string; pc?: boolean }>;
}

export const CAPABILITIES: readonly CapabilityDef[] = [
  { id: "repo-write", label: "Write to a code repository", agents: [{ agent: "claude-cli" }, { agent: "codex-cloud" }, { agent: "codex", pc: true }, { agent: "cursor", pc: true }, { agent: "vscode", pc: true }] },
  { id: "browser", label: "Use a web browser", agents: [{ agent: "claude-ai" }, { agent: "chatgpt-work" }, { agent: "claude-desktop", pc: true }, { agent: "openclaw-local", pc: true }] },
  { id: "pc-files", label: "Read or change files on the PC", agents: [{ agent: "claude-desktop", pc: true }, { agent: "codex", pc: true }, { agent: "hermes-local", pc: true }, { agent: "openclaw-local", pc: true }] },
  { id: "mail-read", label: "Read mail", agents: [{ agent: "joshmail" }, { agent: "claude-ai" }, { agent: "hermes-cloud" }] },
  { id: "clinical-search", label: "Search the clinical library", agents: [{ agent: "claude-ai" }, { agent: "claude-desktop", pc: true }, { agent: "codex-local-mcp-hub", pc: true }] },
];

export interface CapabilityAgentView { agent: string; available: boolean; pc: boolean; reason: string }
export interface CapabilityView {
  id: string;
  label: string;
  available: boolean;
  route_to: string | null;
  pc_asleep_blocks: boolean;
  agents: CapabilityAgentView[];
}
export interface CapabilityMap { as_of: string; pc_asleep: boolean; pc_known: boolean; items: CapabilityView[] }

const PC_FRESH = new Set(["ok", "warn"]);

/** The PC counts as awake when at least one PC-hosted check-in is currently fresh (ok or warn). */
export function pcAwake(checkins: readonly CheckinView[]): { known: boolean; awake: boolean } {
  const pc = checkins.filter((c) => c.kind !== "source" && hostGroup(c.host) === "PC");
  return { known: pc.length > 0, awake: pc.some((c) => PC_FRESH.has(c.observed)) };
}

export function buildCapabilityMap(checkins: readonly CheckinView[], nowIso: string, defs: readonly CapabilityDef[] = CAPABILITIES): CapabilityMap {
  const byId = new Map(checkins.map((c) => [c.agent, c]));
  const pc = pcAwake(checkins);
  const items = defs.map((def): CapabilityView => {
    const agents = def.agents.map(({ agent, pc: needsPc }): CapabilityAgentView => {
      const c = byId.get(agent);
      const pcFlag = Boolean(needsPc) || (c ? hostGroup(c.host) === "PC" : false);
      let available = false;
      let reason: string;
      if (!c) reason = "no check-in";
      else if (!PC_FRESH.has(c.observed)) reason = c.observed === "stale" ? "check-in is stale" : "reported a failure";
      else if (pcFlag && !pc.awake) reason = "PC is asleep or off";
      else { available = true; reason = "checking in"; }
      return { agent, available, pc: pcFlag, reason };
    });
    const first = agents.find((a) => a.available);
    return {
      id: def.id,
      label: def.label,
      available: Boolean(first),
      route_to: first?.agent ?? null,
      pc_asleep_blocks: !pc.awake && agents.some((a) => a.pc && a.reason === "PC is asleep or off"),
      agents,
    };
  });
  return { as_of: nowIso, pc_asleep: !pc.awake, pc_known: pc.known, items };
}
