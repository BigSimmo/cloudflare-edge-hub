/**
 * Build-plan progress for the hub (read-only). Static plan text (no secrets); gate status comes only from
 * check-ins: a check-in of kind "source" with id "phase-N" and status "ok" means phase N's gate test passed.
 * Anything else shows "gate: not yet passed". Nothing here is invented.
 */
import type { CheckinView } from "./hub";

export interface PlanPhase {
  n: number;
  name: string;
  goal: string;
  builds: string[];
  /** The one pass/fail test that closes the phase. */
  gate: string;
  /** True while the phase is being worked on (phase 1 today). */
  started: boolean;
}

export const PLAN_PHASES: readonly PlanPhase[] = [
  { n: 1, name: "Make it safe", goal: "Stop the urgent risks and prove the basics.", builds: ["B1", "B2", "B3", "B4", "B5"], started: true,
    gate: "One restore per backup opens, no exposed key still works, and a test PR cannot be approved by its own author on any repo." },
  { n: 2, name: "Cloud works while the PC sleeps", goal: "Cloud agents work with the PC off.", builds: ["B6"], started: false,
    gate: "With the PC asleep for 4 hours, a test task given to each cloud agent is finished and reported." },
  { n: 3, name: "One list, one contract, honest lights", goal: "Every agent on current rules and honestly reporting.", builds: ["B7", "B8", "B9", "B10"], started: false,
    gate: "Every host shows the same rule fingerprint within 2 hours of a change, and a deliberately silenced agent turns red." },
  { n: 4, name: "Dashboard you trust (read-only)", goal: "One page you trust, on your phone.", builds: ["B11", "B12"], started: false,
    gate: "For 3 days running the Needs-you tile matches Paperclip exactly and a signed tap is accepted by the PC." },
  { n: 5, name: "Daily rhythm and memory", goal: "Mail, calendar, tasks, money and memory show up in the right lane.", builds: ["B13", "B14"], started: false,
    gate: "The 07:30 brief arrives 5 days in a row with correct counts, and the recall test scores at least 28 of 33." },
  { n: 6, name: "Doors, library and files", goal: "One tool door, one PC door, everything findable.", builds: ["B15", "B16"], started: false,
    gate: "One search finds a known item in the library, Drive, Notion and mail with the PC off." },
  { n: 7, name: "Learn, lock down and rehearse", goal: "Self-maintaining, private, and rehearsed.", builds: ["B17"], started: false,
    gate: "A lost-phone drill gets you back into everything using only 1Password and the printed kit." },
];

/** Agents that are deliberately parked (not expected to check in). Shown as "Parked", never as a fault. */
export const PARKED_AGENTS: readonly string[] = ["grokbot", "antigravity"];

export type GateState = "passed" | "not_passed" | "failing" | "stale";
export interface PhaseView {
  n: number;
  name: string;
  goal: string;
  builds: string[];
  gate: string;
  /** "done" only when the gate check-in reports ok and is fresh. */
  status: "done" | "in_progress" | "not_started";
  gate_state: GateState;
  gate_label: string;
  /** ISO time of the gate check-in, when there is one. */
  gate_as_of: string | null;
}

type PhaseCheckin = Pick<CheckinView, "agent" | "kind" | "status" | "observed" | "last_seen_at">;

const GATE_LABEL: Record<GateState, string> = {
  passed: "gate: passed",
  not_passed: "gate: not yet passed",
  failing: "gate: failing",
  stale: "gate: not yet passed (last report is old)",
};

/** Pure: phases 1-7 with status. Only a fresh "source" check-in "phase-N" with status ok passes a gate. */
export function phaseStatus(checkins: readonly PhaseCheckin[], phases: readonly PlanPhase[] = PLAN_PHASES): PhaseView[] {
  return phases.map((p) => {
    const c = checkins.find((x) => x.kind === "source" && x.agent === `phase-${p.n}`);
    let gate_state: GateState = "not_passed";
    if (c) gate_state = c.observed === "stale" ? "stale" : c.status === "ok" ? "passed" : c.status === "fail" ? "failing" : "not_passed";
    const status: PhaseView["status"] = gate_state === "passed" ? "done" : p.started ? "in_progress" : "not_started";
    return {
      n: p.n, name: p.name, goal: p.goal, builds: [...p.builds], gate: p.gate, status,
      gate_state, gate_label: GATE_LABEL[gate_state], gate_as_of: c?.last_seen_at || null,
    };
  });
}

/** Check-ins that carry a phase gate result are not agents; keep them out of agent lists. */
export const isPhaseCheckin = (c: { agent: string; kind: string }): boolean => c.kind === "source" && /^phase-[1-7]$/.test(c.agent);
