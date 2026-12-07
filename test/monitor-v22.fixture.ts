// Deployed v22 delivery/flush logic used only to exercise rollback compatibility.
import type { Env, InboxItem } from "../src/types.ts";
import { getHubState } from "../src/state.ts";
import { resolveSecret } from "../src/security.ts";
const fetchTarget = (_id: string, url: string, init: RequestInit, _env: Env) => fetch(url, init);
async function deliverItemToPaperclip(
  env: Env,
  item: InboxItem,
): Promise<{ delivered: boolean; remoteId?: string; error?: string }> {
  const apiKey = await resolveSecret(env.PAPERCLIP_API_KEY, env.SS_PAPERCLIP_API_KEY);
  const companyId = (env.PAPERCLIP_COMPANY_ID || "").trim();
  const baseUrl = env.PAPERCLIP_PUBLIC_URL.replace(/\/+$/, "");
  if (!apiKey || !companyId) {
    return { delivered: false, error: "Paperclip credentials not configured in Worker secrets" };
  }

  try {
    const resp = await fetchTarget(
      "paperclip-hub",
      `${baseUrl}/api/companies/${encodeURIComponent(companyId)}/issues`,
      {
        method: "POST",
        headers: {
          authorization: `Bearer ${apiKey}`,
          "content-type": "application/json; charset=utf-8",
        },
        body: JSON.stringify({
          title: item.title,
          description: `${item.body}\n\n_Queued via josh-edge-hub (${item.source}, id=${item.id})_`,
          priority: item.priority === "critical" || item.priority === "high" ? "high" : "medium",
          status: "todo",
        }),
      },
      env,
    );
    if (!resp.ok) {
      const errText = await resp.text().catch(() => "");
      return { delivered: false, error: `HTTP ${resp.status}: ${errText.slice(0, 180)}` };
    }
    const created = (await resp.json()) as { id?: string; identifier?: string };
    return { delivered: true, remoteId: created.identifier || created.id || "created" };
  } catch (err) {
    return { delivered: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function flushPaperclipInbox(env: Env): Promise<{
  checked: number;
  delivered: number;
  failed: number;
}> {
  const state = getHubState(env);
  const queued = (await state.listItems("queued", 25)).filter((i) => i.target === "paperclip");
  let delivered = 0;
  let failed = 0;

  for (const item of queued) {
    const res = await deliverItemToPaperclip(env, item);
    if (res.delivered) {
      await state.markDelivered(item.id, res.remoteId ?? null);
      delivered++;
    } else {
      await state.markAttemptFailed(item.id, res.error || "delivery_failed");
      failed++;
    }
  }
  return { checked: queued.length, delivered, failed };
}
