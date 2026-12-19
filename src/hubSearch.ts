import type { DashboardAuthResult } from "./dashboard";
import { buildCloudSearchAdapters, normaliseSearchArgs, runSearchEverywhere } from "./searchEverywhere";
import { checkStoreSendPatientData, jsonResponse, parseBoundedJsonObject } from "./security";
import type { Env } from "./types";

const SOURCES = ["clinical_rag", "drive", "notion"] as const;

function safeLink(value: string | undefined): string | undefined {
  if (!value) return;
  try {
    const url = new URL(value);
    if (url.protocol === "https:" && !url.username && !url.password) return url.href;
  } catch {
    // Keep the text when a source returns a malformed link.
  }
}

export async function handleHubSearch(request: Request, env: Env, auth: DashboardAuthResult): Promise<Response> {
  if (request.method !== "POST") return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "POST" });
  if (auth.via !== "access") return jsonResponse({ error: "owner_access_required" }, 403);
  if (request.headers.get("content-type")?.split(";")[0].trim() !== "application/json") {
    return jsonResponse({ error: "json_required" }, 415);
  }
  let query: string;
  try {
    const body = await parseBoundedJsonObject(request, 4096);
    query = normaliseSearchArgs({ query: body?.query }).query;
  } catch {
    return jsonResponse({ error: "invalid_query" }, 400);
  }
  if (checkStoreSendPatientData(query).blocked) return jsonResponse({ error: "patient_data_refused" }, 422);

  const { adapters, unavailable } = buildCloudSearchAdapters(env, { reportPcStatus: true });
  const out = await runSearchEverywhere(env, { query, sources: SOURCES, limit: 20 }, { client: "hub-owner", adapters, unavailable });
  const sources = Object.fromEntries(SOURCES.map((name) => [name, {
    status: out.sources[name]?.status ?? "unavailable",
    items: out.results.filter(({ source }) => source === name).flatMap((result) => {
      const item = { title: result.title, link: safeLink(result.link), date: result.date?.slice(0, 10) };
      return checkStoreSendPatientData(Object.values(item).filter(Boolean).join("\n")).blocked ? [] : [item];
    }),
  }]));
  // The mixed-mail endpoint cannot serve this Hub. A PC-side metadata-only route is required before adding mail.
  return jsonResponse({
    sources: { ...sources, mail_personal: { status: "unavailable", items: [] } },
    estop: out.estop ?? false,
  }, 200, { "cache-control": "no-store" });
}
