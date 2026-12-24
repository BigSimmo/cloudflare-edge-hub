import type { Env, ProbeResult } from "./types";
import { PC_LINK_TARGETS, pcLinkDown, serviceOf } from "./pcLink";

/**
 * One message per outage. Several checks failing for one reason share one "down" message and one "back" message:
 *  - "pc": two or more PC services unreachable together (see pcLink.ts);
 *  - "<service>": a service and its own "-tools" check.
 * Every incident is still recorded on its own; only the Telegram message is shared. Unrelated failures never share one.
 * State: KV `incident-group:v1:<id>`. Anything unreadable falls back to a message for each check, never to silence.
 */
const PREFIX = "incident-group:v1:";
const TTL_SECONDS = 7 * 24 * 3600;
const PC = "pc";

interface Group {
  /** Members whose own "back" message this group covers. */
  open: string[];
  /** Everything the group has named, for the "back" message. */
  all: string[];
  /** Set once the "back" message is out; members still in `open` then close without another message. */
  closed_at: number | null;
}

export interface GroupedAlert {
  incidentAt: number | null;
  /** Sends one message; false means it was not sent. */
  send(text: string): Promise<boolean>;
  /** Extra text for the first "down" message. */
  detail?: string;
}

const targetOf = (key: string) => (key.startsWith("monitor:") ? key.slice("monitor:".length) : null);

async function read(env: Env, id: string): Promise<Group | null> {
  try {
    const g = JSON.parse((await env.OAUTH_KV?.get(PREFIX + id)) || "null") as Group | null;
    return g && Array.isArray(g.open) && Array.isArray(g.all) ? g : null;
  } catch {
    return null;
  }
}

const write = (env: Env, id: string, g: Group) =>
  env.OAUTH_KV!.put(PREFIX + id, JSON.stringify(g), { expirationTtl: TTL_SECONDS });

const isDown = (byTarget: Map<string, ProbeResult>, name: string) => byTarget.get(name)?.ok === false;

/** True when this failure is covered by a shared message (sent now or earlier in the same outage). */
export async function groupedDown(env: Env, byTarget: Map<string, ProbeResult>, key: string, a: GroupedAlert): Promise<boolean> {
  const name = targetOf(key);
  if (!name || !env.OAUTH_KV) return false;

  const pcDown = pcLinkDown([...byTarget.values()].map((p) => ({ target: p.target, ok: p.ok, code: p.code })));
  const svc = serviceOf(name);
  const pair = [svc, `${svc}-tools`].filter((n) => isDown(byTarget, n));
  const candidates: Array<{ id: string; members: string[]; starts: boolean }> = [];
  if (PC_LINK_TARGETS.has(name)) candidates.push({ id: PC, members: pcDown, starts: pcDown.includes(name) });
  candidates.push({ id: svc, members: pair, starts: pair.length === 2 });

  for (const c of candidates) {
    const prior = await read(env, c.id);
    // Still running only while another member is failing right now, so an old record can never hide a new outage.
    const running = prior && prior.closed_at === null && prior.open.some((n) => n !== name && isDown(byTarget, n)) ? prior : null;
    if (running) {
      await write(env, c.id, { ...running, open: [...new Set([...running.open, name])], all: [...new Set([...running.all, name])] });
      return true;
    }
    if (!c.starts) continue;
    const text = c.id === PC
      ? `RED: the PC looks off or its link is down. Not answering: ${c.members.join(", ")}. If you turned it off, no action is needed.`
      : `RED: ${svc} is down (${c.members.length} checks failing).${a.detail ? ` ${a.detail}` : ""}`;
    if (!(await a.send(text))) return false;
    await write(env, c.id, { open: c.members, all: c.members, closed_at: null });
    return true;
  }
  return false;
}

/** True when a shared message covers this recovery: silent while others are still down, one "back" with the last. */
export async function groupedRecovered(env: Env, byTarget: Map<string, ProbeResult>, key: string, a: GroupedAlert, nowMs = Date.now()): Promise<boolean> {
  const name = targetOf(key);
  if (!name || !env.OAUTH_KV) return false;
  for (const id of PC_LINK_TARGETS.has(name) ? [PC, serviceOf(name)] : [serviceOf(name)]) {
    const g = await read(env, id);
    if (!g?.open.includes(name)) continue;
    const open = g.open.filter((n) => n !== name);
    if (g.closed_at !== null) {
      // The shared "back" already spoke for this one, unless it has gone down again since.
      if (a.incidentAt === null || a.incidentAt > g.closed_at) continue;
      await write(env, id, { ...g, open });
      return true;
    }
    if (open.some((n) => isDown(byTarget, n))) {
      await write(env, id, { ...g, open });
      return true;
    }
    if (!(await a.send(`OK: ${id === PC ? "the PC services are" : `${id} is`} back${id === PC ? `: ${g.all.join(", ")}` : ""}.`))) return false;
    await write(env, id, { ...g, open, closed_at: nowMs });
    return true;
  }
  return false;
}
