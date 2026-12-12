import type { Env, McpToolDef } from "./types.ts";
import { resolveSecret } from "./security.ts";

export const PUBLIC_RAG_TOOLS: readonly McpToolDef[] = [
  {
    name: "public_rag_search",
    description:
      "Search the 24/7 cloud Public Clinical Reference RAG (Cloudflare AI Search instance josh-public-rag). Only public/non-confidential guidelines are ever indexed here.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Clinical reference query" },
        limit: { type: "integer", minimum: 1, maximum: 20, default: 6 },
        match_threshold: {
          type: "number",
          minimum: 0,
          maximum: 1,
          description: "Optional similarity score threshold (0-1)",
        },
      },
      required: ["query"],
      additionalProperties: false,
    },
  },
  {
    name: "public_rag_answer",
    description:
      "Generate a grounded answer with citations from the 24/7 cloud Public Clinical Reference RAG (josh-public-rag AI Search).",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Clinical reference question" },
        limit: { type: "integer", minimum: 1, maximum: 15, default: 6 },
        match_threshold: {
          type: "number",
          minimum: 0,
          maximum: 1,
          description: "Optional similarity score threshold (0-1)",
        },
      },
      required: ["query"],
      additionalProperties: false,
    },
  },
] as const;

interface RawChunk {
  id?: string;
  type?: string;
  score?: number;
  text?: string;
  filename?: string;
  item?: {
    timestamp?: number;
    key?: string;
    metadata?: Record<string, unknown>;
  };
  scoring_details?: Record<string, unknown>;
}

export interface PublicRagCitation {
  rank: number;
  id: string;
  key: string;
  title: string | null;
  score: number;
  metadata: Record<string, unknown>;
  excerpt: string;
}

function isEmptyOrPausedError(err: unknown): boolean {
  const msg = err instanceof Error ? err.message : String(err);
  return /not.?found|empty|no.?chunks|no.?vectors|paused|no.?items|404|index/i.test(msg);
}

function extractCitations(chunks: RawChunk[]): PublicRagCitation[] {
  return chunks.map((chunk, idx) => {
    const metadata =
      chunk.item?.metadata && typeof chunk.item.metadata === "object" && !Array.isArray(chunk.item.metadata)
        ? chunk.item.metadata
        : {};
    const key =
      (typeof chunk.item?.key === "string" && chunk.item.key) ||
      (typeof chunk.filename === "string" && chunk.filename) ||
      "";
    const title =
      typeof metadata.title === "string" && metadata.title.trim()
        ? metadata.title.trim()
        : typeof metadata.doc_id === "string" && metadata.doc_id.trim()
          ? metadata.doc_id.trim()
          : key || null;
    return {
      rank: idx + 1,
      id: typeof chunk.id === "string" ? chunk.id : `chunk_${idx + 1}`,
      key,
      title,
      score: typeof chunk.score === "number" ? chunk.score : 0,
      metadata,
      excerpt: typeof chunk.text === "string" ? chunk.text.slice(0, 800) : "",
    };
  });
}

function formatSearchResponse(
  instanceName: string,
  paused: boolean,
  completedCount: number | null,
  fallbackQuery: string,
  raw: Record<string, unknown>,
) {
  const chunks = Array.isArray(raw.chunks) ? (raw.chunks as RawChunk[]) : [];
  const citations = extractCitations(chunks);
  return {
    ok: true,
    instance: instanceName,
    status: chunks.length > 0 ? "ok" : paused ? "sync_paused_or_no_matches" : "no_matches",
    paused,
    completed_items: completedCount,
    result_count: chunks.length,
    search_query: typeof raw.search_query === "string" && raw.search_query ? raw.search_query : fallbackQuery,
    citations,
    chunks,
    ...(chunks.length === 0
      ? {
          note: paused
            ? "No results returned; Public RAG sync is currently paused."
            : "No matching chunks found in josh-public-rag.",
        }
      : {}),
  };
}

function formatAnswerResponse(
  instanceName: string,
  paused: boolean,
  completedCount: number | null,
  raw: Record<string, unknown>,
) {
  const chunks = Array.isArray(raw.chunks) ? (raw.chunks as RawChunk[]) : [];
  const citations = extractCitations(chunks);
  const choices = Array.isArray(raw.choices) ? (raw.choices as Array<{ message?: { content?: unknown } }>) : [];
  const choiceContent = typeof choices[0]?.message?.content === "string" ? choices[0].message.content : "";
  const directResponse = typeof raw.response === "string" ? raw.response : "";
  const answerText = (choiceContent || directResponse).trim();

  return {
    ok: true,
    instance: instanceName,
    status: answerText || chunks.length > 0 ? "ok" : paused ? "sync_paused_or_no_matches" : "no_matches",
    paused,
    completed_items: completedCount,
    model: typeof raw.model === "string" ? raw.model : null,
    result_count: chunks.length,
    answer:
      answerText ||
      (paused
        ? "Public RAG index is currently empty / sync paused; no answer generated."
        : "No matching public guidelines found."),
    citations,
    chunks,
  };
}

async function callAiSearchRestFallback(
  env: Env,
  mode: "search" | "chat",
  query: string,
  limit: number,
  matchThreshold?: number,
): Promise<{ ok: true; data: Record<string, unknown> } | { ok: false; detail: string; status: number }> {
  const accountId = (env.CF_ACCOUNT_ID || "").trim();
  const instanceId = (env.PUBLIC_RAG_INSTANCE || "josh-public-rag").trim();
  const apiToken = await resolveSecret(env.CF_AI_SEARCH_API_TOKEN);
  if (!accountId || !apiToken) {
    return {
      ok: false,
      status: 503,
      detail: "PUBLIC_RAG_SEARCH binding not configured and CF_AI_SEARCH_API_TOKEN unavailable",
    };
  }
  const endpoint =
    mode === "search"
      ? `https://api.cloudflare.com/client/v4/accounts/${accountId}/ai-search/namespaces/default/instances/${instanceId}/search`
      : `https://api.cloudflare.com/client/v4/accounts/${accountId}/ai-search/namespaces/default/instances/${instanceId}/chat/completions`;
  const retrieval: Record<string, unknown> = { max_num_results: limit, return_on_failure: true };
  if (matchThreshold !== undefined) {
    retrieval.match_threshold = matchThreshold;
  }
  const body =
    mode === "search"
      ? { query, ai_search_options: { retrieval } }
      : { messages: [{ role: "user", content: query }], ai_search_options: { retrieval } };
  const resp = await fetch(endpoint, {
    method: "POST",
    headers: {
      authorization: `Bearer ${apiToken}`,
      "content-type": "application/json",
    },
    body: JSON.stringify(body),
  });
  if (!resp.ok) {
    const errText = await resp.text().catch(() => "");
    return { ok: false, status: resp.status, detail: `AI Search API ${resp.status}: ${errText.slice(0, 200)}` };
  }
  const json = (await resp.json()) as Record<string, unknown>;
  const unwrapped =
    json.result && typeof json.result === "object" && !Array.isArray(json.result)
      ? (json.result as Record<string, unknown>)
      : json;
  return { ok: true, data: unwrapped };
}

export async function executePublicRagTool(
  env: Env,
  toolName: string,
  args: Record<string, unknown>,
): Promise<unknown> {
  const query = typeof args.query === "string" ? args.query.trim() : "";
  if (!query) {
    throw new Error("query is required and must be a non-empty string");
  }
  const limit =
    typeof args.limit === "number" && Number.isFinite(args.limit)
      ? Math.max(1, Math.min(20, Math.floor(args.limit)))
      : 6;
  const matchThreshold =
    typeof args.match_threshold === "number" && Number.isFinite(args.match_threshold)
      ? Math.max(0, Math.min(1, args.match_threshold))
      : undefined;

  const instanceName = (env.PUBLIC_RAG_INSTANCE || "josh-public-rag").trim();

  if (!env.PUBLIC_RAG_SEARCH) {
    const mode = toolName === "public_rag_answer" ? "chat" : "search";
    const rest = await callAiSearchRestFallback(env, mode, query, limit, matchThreshold);
    if (!rest.ok) {
      return {
        ok: true,
        instance: instanceName,
        status: "empty_or_sync_paused",
        result_count: 0,
        message: `Public RAG index (${instanceName}) is currently unindexed / sync paused (${rest.detail}).`,
        citations: [],
        chunks: [],
      };
    }
    return mode === "chat"
      ? formatAnswerResponse(instanceName, false, null, rest.data)
      : formatSearchResponse(instanceName, false, null, query, rest.data);
  }

  let paused = false;
  let completedCount: number | null = null;
  try {
    const [info, stats] = await Promise.all([
      env.PUBLIC_RAG_SEARCH.info().catch(() => null),
      env.PUBLIC_RAG_SEARCH.stats().catch(() => null),
    ]);
    paused = Boolean(info?.paused);
    completedCount = typeof stats?.completed === "number" ? stats.completed : null;
    if (completedCount === 0 && (stats?.running ?? 0) === 0) {
      return {
        ok: true,
        instance: instanceName,
        status: paused ? "sync_paused_empty" : "index_empty",
        paused,
        completed_items: 0,
        result_count: 0,
        message: `Public RAG index (${instanceName}) currently has 0 indexed items${paused ? " (sync is paused)" : ""}.`,
        citations: [],
        chunks: [],
      };
    }
  } catch {
    // Proceed to search call if info/stats is unsupported locally
  }

  const retrieval: { max_num_results: number; match_threshold?: number; return_on_failure: boolean } = {
    max_num_results: limit,
    return_on_failure: true,
  };
  if (matchThreshold !== undefined) {
    retrieval.match_threshold = matchThreshold;
  }

  try {
    if (toolName === "public_rag_search") {
      const res = await env.PUBLIC_RAG_SEARCH.search({
        query,
        ai_search_options: { retrieval },
      });
      return formatSearchResponse(instanceName, paused, completedCount, query, res as unknown as Record<string, unknown>);
    }

    if (toolName === "public_rag_answer") {
      const res = await env.PUBLIC_RAG_SEARCH.chatCompletions({
        messages: [{ role: "user", content: query }],
        ai_search_options: { retrieval },
      });
      return formatAnswerResponse(instanceName, paused, completedCount, res as unknown as Record<string, unknown>);
    }
  } catch (err) {
    if (isEmptyOrPausedError(err)) {
      return {
        ok: true,
        instance: instanceName,
        status: "empty_or_sync_paused",
        paused,
        result_count: 0,
        message: `Public RAG index (${instanceName}) is currently empty or sync paused.`,
        citations: [],
        chunks: [],
      };
    }
    throw err;
  }

  throw new Error(`Unsupported Public RAG tool: ${toolName}`);
}
