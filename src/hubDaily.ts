import type { CheckinView } from "./hub";
import { readEstopState } from "./estop";
import { resolveAccessAndBridgeAuth } from "./monitor";
import { buildCloudSearchAdapters } from "./searchEverywhere";
import { redactSecrets, resolveSecret } from "./security";
import type { Env } from "./types";

const REPORT_KEY = "hub-daily:report";
const DAY = 86_400_000;
const ID = /^[a-z][a-z0-9_-]{0,47}$/;
const EXPIRY_ID = /^(agents|automations|connections|servers|mailboxes|projects|browser-routes|credentials|renewals):[a-z][a-z0-9_-]{0,95}$/;
const AGENT_UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const VERSION = /^[A-Za-z0-9][A-Za-z0-9._+:/-]{0,63}$/;

interface RegistryChecks {
  agents: { id: string; expectedVersion: string }[];
  connections: string[];
  expiries: { id: string; expiresOn: string; ownerAgentId?: string }[];
}

interface Task { key: string; title: string; description: string; assigneeAgentId?: string; requiresOwner?: boolean }

function registryChecks(raw: string): RegistryChecks {
  const value = JSON.parse(raw) as RegistryChecks;
  if (!value || !Array.isArray(value.agents) || !Array.isArray(value.connections) || !Array.isArray(value.expiries) ||
      value.agents.length > 200 || value.connections.length > 200 || value.expiries.length > 500 ||
      value.agents.some((row) => !row || typeof row.id !== "string" || !ID.test(row.id) ||
        typeof row.expectedVersion !== "string" || !VERSION.test(row.expectedVersion) || redactSecrets(row.expectedVersion) !== row.expectedVersion) ||
      value.connections.some((id) => typeof id !== "string" || !ID.test(id)) ||
      value.expiries.some((row) => !row || typeof row.id !== "string" || !EXPIRY_ID.test(row.id) ||
        (row.ownerAgentId !== undefined && (typeof row.ownerAgentId !== "string" || !AGENT_UUID.test(row.ownerAgentId))) ||
        typeof row.expiresOn !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(row.expiresOn) ||
        !Number.isFinite(Date.parse(row.expiresOn)) || new Date(row.expiresOn).toISOString().slice(0, 10) !== row.expiresOn)) {
    throw new Error("invalid_hub_registry_checks");
  }
  return value;
}

export function perthDay(nowMs: number): string {
  return new Date(nowMs + 8 * 60 * 60 * 1000).toISOString().slice(0, 10);
}

function daysToExpiry(expiresOn: string, day: string): number {
  return (Date.parse(expiresOn) - Date.parse(day)) / DAY;
}

export function expiryTasks(rows: RegistryChecks["expiries"], day: string): Task[] {
  return rows.flatMap(({ id, expiresOn, ownerAgentId }) => {
    const days = daysToExpiry(expiresOn, day);
    if (days > 30) return [];
    const threshold = days < 0 ? "expired" : days <= 14 ? 14 : 30;
    return [{
      key: `expiry:${id}:${expiresOn}:${threshold}`,
      title: days < 0 ? "Hub registry item expired" : `Hub expiry reminder (${threshold} days)`,
      description: `Registry item ${id}. Expiry ${expiresOn}. Verify the renewal in the originating service.`,
      assigneeAgentId: ownerAgentId,
      requiresOwner: days < 0,
    }];
  });
}

export function versionReport(agents: RegistryChecks["agents"], rows: CheckinView[]) {
  const byId = new Map(rows.filter((row) => row.kind === "agent").map((row) => [row.agent, row]));
  return agents.map(({ id, expectedVersion }) => {
    const row = byId.get(id);
    const reported = row?.observed !== "stale" && row?.version && VERSION.test(row.version) && redactSecrets(row.version) === row.version ? row.version : null;
    const state = reported === null ? "unreported" : reported === expectedVersion ? "current" : "drift";
    return { id, expectedVersion, reported, state };
  });
}

async function paperclip(env: Env) {
  const binding = env.PAPERCLIP_SERVICE;
  const token = env.PAPERCLIP_ALERTS_API_KEY?.trim();
  const shared = await resolveSecret(env.PAPERCLIP_API_KEY, env.SS_PAPERCLIP_API_KEY);
  if (!binding || !token || token === shared?.trim() || !env.PAPERCLIP_COMPANY_ID || !env.PAPERCLIP_PUBLIC_URL) return null;
  const route = `${env.PAPERCLIP_PUBLIC_URL.replace(/\/+$/, "")}/api/companies/${encodeURIComponent(env.PAPERCLIP_COMPANY_ID)}`;
  return (path: string, init?: RequestInit) => binding.fetch(route + path, {
    ...init, redirect: "manual", signal: AbortSignal.timeout(10_000),
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
  });
}

async function outlookProbe(env: Env) {
  const base = env.MAIL_MCP_URL?.trim().replace(/\/+$/, "");
  if (!base) return undefined;
  const { mailMcpToken, accessClientId, accessClientSecret } = await resolveAccessAndBridgeAuth(env);
  if (!mailMcpToken || !accessClientId || !accessClientSecret) return undefined;
  return async () => {
    const response = await fetch(`${base}/mcp`, {
      method: "POST",
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
      headers: {
        accept: "application/json, text/event-stream",
        "content-type": "application/json",
        authorization: `Bearer ${mailMcpToken}`,
        "CF-Access-Client-Id": accessClientId,
        "CF-Access-Client-Secret": accessClientSecret,
      },
      body: JSON.stringify({
        jsonrpc: "2.0", id: 1, method: "tools/call",
        params: { name: "outlook_stores", arguments: {} },
      }),
    });
    if (!response.ok) {
      await response.body?.cancel();
      throw new Error("outlook_read_failed");
    }
    const { id, error, result } = await response.json() as {
      id?: unknown;
      error?: unknown;
      result?: { isError?: boolean; content?: { type?: string; text?: string }[] };
    };
    const stores = result?.content;
    if (id !== 1 || error || result?.isError || !Array.isArray(stores) ||
        !stores.length || !stores.every((store) =>
          store?.type === "text" && typeof store.text === "string" && store.text.trim())) {
      throw new Error("outlook_read_unverified");
    }
  };
}

export async function readHubDailyReport(env: Env) {
  return env.HUB_REGISTRY_CHECKS ? env.OAUTH_KV?.get(REPORT_KEY, "json") ?? null : null;
}

// Daily schedule, generic traffic only. A missing real read stays unconfigured.
export async function runHubDailyChecks(env: Env, loadCheckins: () => Promise<CheckinView[] | null>, nowMs: number) {
  if (!env.HUB_REGISTRY_CHECKS || !env.OAUTH_KV) return;
  const estop = await readEstopState(env, nowMs);
  if (estop.stopped || estop.corrupt) return;
  const registry = registryChecks(env.HUB_REGISTRY_CHECKS);
  const day = perthDay(nowMs);
  const existing = await env.OAUTH_KV.get<{ day: string; taskErrors: number }>(REPORT_KEY, "json");
  if (existing?.day === day && existing.taskErrors === 0) return;

  const pc = await paperclip(env);
  const outlook = registry.connections.includes("outlook-local") ? await outlookProbe(env) : undefined;
  const { adapters } = buildCloudSearchAdapters(env);
  const probes: Partial<Record<string, () => Promise<void>>> = {
    "outlook-local": outlook,
    ...(pc ? { paperclip: async () => {
      const response = await pc("/agents");
      if (!response.ok) {
        await response.body?.cancel();
        throw new Error("paperclip_read_failed");
      }
      const data: unknown = await response.json();
      if (!Array.isArray(data)) throw new Error("paperclip_read_unverified");
    } } : {}),
    ...(adapters.clinical_rag ? { "clinical-rag": async () => {
      await adapters.clinical_rag!({ query: "public clinical guidelines", limit: 1, since: null });
    } } : {}),
  };
  const connections = await Promise.all([...new Set(registry.connections)].map(async (id) => {
    const probe = Object.hasOwn(probes, id) ? probes[id] : undefined;
    if (!probe) return { id, state: "unconfigured" };
    try {
      await probe();
      return { id, state: "ok" };
    } catch {
      return { id, state: "failed" };
    }
  }));
  const versions = versionReport(registry.agents, await loadCheckins() ?? []);
  const expiryRadar = registry.expiries
    .map(({ id, expiresOn }) => ({ id, days: daysToExpiry(expiresOn, day) }))
    .filter(({ days }) => days <= 30)
    .sort((a, b) => a.days - b.days || a.id.localeCompare(b.id))
    .map(({ id, days }) => ({ id, days, state: days < 0 ? "expired" : "due" }));
  const reminders = expiryTasks(registry.expiries, day);
  const tasks = [...reminders];
  for (const { id, state } of versions) {
    if (state === "drift") tasks.push({
      key: `version:${id}`, title: `Hub version drift: ${id}`, description: "Compare the agent check-in with the expected version in the registry.",
    });
  }
  for (const { id, state } of connections) {
    if (state === "failed") tasks.push({
      key: `reconnect:${id}`, title: `Reconnect Hub connection: ${id}`, description: "The daily read-only tool call failed. Verify the connection before closing this task.",
    });
  }

  let taskErrors = 0;
  for (const task of new Map(tasks.map((item) => [item.key, item])).values()) {
    const receipt = `hub-daily:task:${task.key}`;
    if (await env.OAUTH_KV.get(receipt)) continue;
    const state = await readEstopState(env);
    if (state.stopped || state.corrupt) return;
    try {
      if (!pc || (task.requiresOwner && !task.assigneeAgentId)) {
        throw new Error("paperclip_write_unavailable");
      }
      const response = await pc("/issues", {
        method: "POST",
        body: JSON.stringify({ title: task.title, description: task.description, assigneeAgentId: task.assigneeAgentId, status: "todo", priority: "medium", idempotencyKey: `josa-951:${task.key}` }),
      });
      if (!response.ok || response.status === 202) {
        await response.body?.cancel();
        throw new Error("paperclip_write_unconfirmed");
      }
      const result = await response.json() as { id?: string };
      if (!result.id) throw new Error("paperclip_write_unconfirmed");
      await env.OAUTH_KV.put(receipt, result.id);
    } catch {
      taskErrors++;
    }
  }
  await env.OAUTH_KV.put(REPORT_KEY, JSON.stringify({ day, connections, versions, expiryRadar, expiryThresholds: reminders.length, taskErrors }));
}
