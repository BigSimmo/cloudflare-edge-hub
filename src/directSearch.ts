/**
 * Direct cloud routes for search_everywhere, used only when the PC search door is unavailable (src/searchEverywhere.ts
 * decides that). Read-only. Every result still goes through that file's exclusions, patient filter and secret
 * redaction; the checks here are the ones the PC would otherwise have made. A route whose key is unset is off.
 */
import { isRecord, type RawSearchItem, type SearchAdapterArgs } from "./searchEverywhere";
import type { Env } from "./types";

/** Each upstream request gets this long. */
const REQUEST_TIMEOUT_MS = 4000;

/** Null when it is not JSON: a parser error quotes the text, and upstream text must never reach a reason. */
function parseJson(raw: string): unknown {
  try {
    return JSON.parse(raw);
  } catch {
    return null;
  }
}

async function requestJson(label: string, url: string, init: RequestInit): Promise<Record<string, unknown>> {
  // Fixed messages only: a network error can name the URL, which carries the query.
  const unreachable = (): never => {
    throw new Error(`${label} unreachable`);
  };
  const resp = await fetch(url, { ...init, redirect: "manual", signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) }).catch(unreachable);
  // Status only: an upstream error body can echo the query.
  if (!resp.ok) throw new Error(`${label} HTTP ${resp.status}`);
  const body = parseJson(await resp.text().catch(unreachable));
  if (!isRecord(body)) throw new Error(`${label} sent an unexpected reply`);
  return body;
}

const records = (v: unknown): Array<Record<string, unknown>> => (Array.isArray(v) ? v.filter(isRecord) : []);
const text = (v: unknown): string => (typeof v === "string" ? v : "");

// ---------------------------------------------------------------------------------------------------------------------
// Notion: POST /v1/search (matches titles, like the PC door's Notion search). The connection sees only shared pages.

const NOTION_VERSION = "2026-03-11";

function notionTitle(o: Record<string, unknown>): string {
  const parts = Array.isArray(o.title)
    ? o.title
    : Object.values(isRecord(o.properties) ? o.properties : {}).filter(isRecord).find((p) => p.type === "title")?.title;
  return records(parts).map((t) => text(t.plain_text)).join("");
}

export async function searchNotionDirect(env: Env, { query, limit }: SearchAdapterArgs): Promise<RawSearchItem[]> {
  const body = await requestJson("Notion", "https://api.notion.com/v1/search", {
    method: "POST",
    headers: {
      authorization: `Bearer ${(env.NOTION_SEARCH_TOKEN || "").trim()}`,
      "content-type": "application/json",
      "notion-version": NOTION_VERSION,
    },
    body: JSON.stringify({ query, page_size: limit }),
  });
  return records(body.results)
    .filter((o) => o.in_trash !== true)
    .map((o) => ({
      title: notionTitle(o) || "(untitled Notion page)",
      snippet: "",
      date: text(o.last_edited_time),
      link: text(o.url) || undefined,
      id: text(o.id) || undefined,
    }));
}

// ---------------------------------------------------------------------------------------------------------------------
// Drive: files.list by file name only, as a service account that sees nothing until a folder is shared with it.

/**
 * The only folders a result may sit under. Narrower than the `drive` scope in searchExclusions.ts, never wider: the
 * library folder is not listed yet, and My Drive's top level cannot be shared with a service account.
 */
const DRIVE_ROOTS: ReadonlyMap<string, string> = new Map([["1zPC7wt0BMqbJRE-SekxEaxUrNMnS_ckq", "AI-Agent-Storage"]]);
const DRIVE_FILES_URL = "https://www.googleapis.com/drive/v3/files";
const DRIVE_SCOPE = "https://www.googleapis.com/auth/drive.metadata.readonly";
const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
const FOLDER_MIME = "application/vnd.google-apps.folder";
/** A shortcut carries the name of, and opens, a file that may sit outside the allowed folder. */
const SHORTCUT_MIME = "application/vnd.google-apps.shortcut";
const MAX_FOLDER_PAGES = 5;
const MAX_FOLDER_DEPTH = 20;

const base64Url = (bytes: Uint8Array): string =>
  btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join("")).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function driveAccessToken(rawKey: string): Promise<string> {
  let email = "";
  let key: CryptoKey;
  try {
    const parsed = JSON.parse(rawKey) as Record<string, unknown>;
    email = text(parsed.client_email);
    const der = atob(text(parsed.private_key).replace(/-----[A-Z ]+-----|\s/g, ""));
    key = await crypto.subtle.importKey(
      "pkcs8",
      Uint8Array.from(der, (c) => c.charCodeAt(0)),
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["sign"],
    );
  } catch {
    throw new Error("DRIVE_SEARCH_SA_KEY is not a service account key");
  }
  const now = Math.floor(Date.now() / 1000);
  const encode = (o: object) => base64Url(new TextEncoder().encode(JSON.stringify(o)));
  const signed = `${encode({ alg: "RS256", typ: "JWT" })}.${encode({ iss: email, scope: DRIVE_SCOPE, aud: GOOGLE_TOKEN_URL, iat: now, exp: now + 600 })}`;
  const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(signed));
  const reply = await requestJson("Google sign-in", GOOGLE_TOKEN_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
      assertion: `${signed}.${base64Url(new Uint8Array(signature))}`,
    }),
  });
  const token = text(reply.access_token);
  if (!token) throw new Error("Google sign-in gave no token");
  return token;
}

/**
 * Folder path from an allowed root down to `file`, or null when any step is unknown or outside the roots. The path lets
 * the excluded-folder patterns see every ancestor, so a file inside an excluded subfolder is still dropped.
 */
function drivePath(file: Record<string, unknown>, folders: ReadonlyMap<string, Record<string, unknown>>): string | null {
  const names = [text(file.name)];
  let node = file;
  for (let depth = 0; depth < MAX_FOLDER_DEPTH; depth += 1) {
    const parents = Array.isArray(node.parents) ? node.parents : [];
    if (parents.length !== 1) return null;
    const parentId = String(parents[0]);
    const root = DRIVE_ROOTS.get(parentId);
    if (root) return [root, ...names].join("/");
    const parent = folders.get(parentId);
    if (!parent) return null;
    names.unshift(text(parent.name));
    node = parent;
  }
  return null;
}

export async function searchDriveDirect(env: Env, { query, since, until }: SearchAdapterArgs): Promise<RawSearchItem[]> {
  const headers = { authorization: `Bearer ${await driveAccessToken((env.DRIVE_SEARCH_SA_KEY || "").trim())}` };
  const list = (params: Record<string, string>) =>
    requestJson("Drive", `${DRIVE_FILES_URL}?${new URLSearchParams({ spaces: "drive", corpora: "user", ...params })}`, { headers });

  // Names only: with a content match, a document about a patient under a harmless name would give the filter nothing to see.
  const quote = (s: string) => `'${s.replace(/\\/g, "\\\\").replace(/'/g, "\\'")}'`;
  const clauses = query.split(/\s+/).filter(Boolean).map((word) => `name contains ${quote(word)}`);
  clauses.push("trashed = false", `mimeType != '${FOLDER_MIME}'`, `mimeType != '${SHORTCUT_MIME}'`);
  if (since) clauses.push(`modifiedTime >= '${since}'`);
  if (until) clauses.push(`modifiedTime <= '${until}'`);

  const listFolders = async () => {
    const folders = new Map<string, Record<string, unknown>>();
    let pageToken = "";
    for (let page = 0; page < MAX_FOLDER_PAGES; page += 1) {
      const reply = await list({
        q: `mimeType = '${FOLDER_MIME}' and trashed = false`,
        fields: "nextPageToken,files(id,name,parents)",
        pageSize: "1000",
        ...(pageToken ? { pageToken } : {}),
      });
      for (const f of records(reply.files)) folders.set(text(f.id), f);
      pageToken = text(reply.nextPageToken);
      if (!pageToken) return folders;
    }
    throw new Error("Drive has too many folders to check");
  };

  // Google may send an empty page with more to come, so an empty page is not yet "no matches".
  const listMatches = async () => {
    let pageToken = "";
    for (let page = 0; page < MAX_FOLDER_PAGES; page += 1) {
      const reply = await list({
        q: clauses.join(" and "),
        fields: "nextPageToken,files(id,name,parents,modifiedTime,webViewLink)",
        orderBy: "modifiedTime desc",
        pageSize: "100",
        ...(pageToken ? { pageToken } : {}),
      });
      const files = records(reply.files);
      pageToken = text(reply.nextPageToken);
      if (files.length || !pageToken) return files;
    }
    throw new Error("Drive search did not finish");
  };

  const [found, folders] = await Promise.all([listMatches(), listFolders()]);
  return found.flatMap((f): RawSearchItem[] => {
    const path = drivePath(f, folders);
    if (!path) return [];
    return [{ title: text(f.name), snippet: "", date: text(f.modifiedTime), link: text(f.webViewLink) || undefined, id: text(f.id), path }];
  });
}
