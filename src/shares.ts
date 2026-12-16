import type { Env, ShareLinkRow } from "./types";
import { ensureOpsSchema } from "./opsDb";
import { jsonResponse, matchesClinicalPolicy } from "./security";

export const MAX_SHARE_BYTES = 5 * 1024 * 1024; // 5 MiB limit
const TOKEN_RE = /^[A-Za-z0-9_-]{12,80}$/;

function generateShareToken(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function sanitizeFilename(raw: string): string {
  const base = raw.split(/[/\\]/).pop() || "";
  const clean = base.replace(/[^A-Za-z0-9._ -]/g, "_").trim().slice(0, 120);
  if (!clean || clean === "." || clean === "..") {
    throw new Error("filename must be a valid non-empty filename");
  }
  return clean;
}

function decodeBase64Bytes(b64: string): Uint8Array {
  const cleaned = b64.replace(/\s+/g, "");
  if (!cleaned || !/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned) || cleaned.length % 4 !== 0) {
    throw new Error("content_base64 must be valid base64");
  }
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

function isTextContentType(contentType: string, filename: string): boolean {
  const ct = contentType.toLowerCase();
  if (
    ct.startsWith("text/") ||
    ct.includes("json") ||
    ct.includes("xml") ||
    ct.includes("yaml") ||
    ct.includes("csv") ||
    ct.includes("javascript")
  ) {
    return true;
  }
  return /\.(txt|md|json|csv|ya?ml|html?|xml|log|ts|js|py|ps1)$/i.test(filename);
}

export interface CreateShareInput {
  filename: string;
  content?: string;
  content_base64?: string;
  content_type?: string;
  ttlHours?: number;
}

export async function createShareLink(env: Env, input: CreateShareInput) {
  if (!env.BACKUPS_R2) {
    throw new Error("BACKUPS_R2 binding is not configured");
  }
  const db = await ensureOpsSchema(env);
  if (!db) {
    throw new Error("OPS_DB binding is not configured");
  }

  const rawFilename = typeof input.filename === "string" ? input.filename.trim() : "";
  if (!rawFilename) {
    throw new Error("filename is required");
  }
  const safeFilename = sanitizeFilename(rawFilename);
  if (matchesClinicalPolicy(safeFilename)) {
    throw new Error("Blocked by WA Health / clinical privacy policy");
  }

  const hasText = typeof input.content === "string" && input.content.length > 0;
  const hasB64 = typeof input.content_base64 === "string" && input.content_base64.trim().length > 0;
  if (!hasText && !hasB64) {
    throw new Error("Either content or content_base64 is required");
  }

  const bytes = hasText
    ? new TextEncoder().encode(input.content!)
    : decodeBase64Bytes(input.content_base64!);

  if (bytes.byteLength === 0) {
    throw new Error("Share payload cannot be empty");
  }
  if (bytes.byteLength > MAX_SHARE_BYTES) {
    throw new Error(`Share payload exceeds ${MAX_SHARE_BYTES} byte limit`);
  }

  const contentType =
    typeof input.content_type === "string" && input.content_type.trim()
      ? input.content_type.trim().slice(0, 120)
      : "text/plain; charset=utf-8";

  let decodedText: string;
  try {
    decodedText = hasText ? input.content! : new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes);
  } catch {
    throw new Error("Public shares require screenable UTF-8 text");
  }
  if ((!isTextContentType(contentType, safeFilename) && input.content_type)
      || /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(decodedText)
      || /^\s*%PDF-/i.test(decodedText)) {
    throw new Error("Public shares require screenable UTF-8 text");
  }
  if (matchesClinicalPolicy(decodedText)) {
    throw new Error("Blocked by WA Health / clinical privacy policy");
  }

  const rawTtl =
    typeof input.ttlHours === "number" && Number.isFinite(input.ttlHours) ? input.ttlHours : 24;
  if (rawTtl < 1 || rawTtl > 72) {
    throw new Error("ttlHours must be between 1 and 72");
  }

  const token = generateShareToken();
  const r2Key = `shares/${token}/${safeFilename}`;
  const createdAt = new Date();
  const expiresAt = new Date(createdAt.getTime() + rawTtl * 3600 * 1000);

  await env.BACKUPS_R2.put(r2Key, bytes, {
    httpMetadata: { contentType },
  });

  await db
    .prepare(
      `INSERT INTO share_links (token, r2_key, filename, content_type, size_bytes, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      token,
      r2Key,
      safeFilename,
      contentType,
      bytes.byteLength,
      createdAt.toISOString(),
      expiresAt.toISOString(),
    )
    .run();

  return {
    ok: true,
    token,
    url: `https://edge.joshsimpson.me/s/${token}`,
    filename: safeFilename,
    contentType,
    sizeBytes: bytes.byteLength,
    ttlHours: rawTtl,
    createdAt: createdAt.toISOString(),
    expiresAt: expiresAt.toISOString(),
  };
}

export async function servePublicShare(env: Env, token: string): Promise<Response> {
  if (!TOKEN_RE.test(token)) {
    return jsonResponse({ error: "not_found" }, 404);
  }
  if (!env.BACKUPS_R2) {
    return jsonResponse({ error: "r2_unavailable" }, 503);
  }
  const db = await ensureOpsSchema(env);
  if (!db) {
    return jsonResponse({ error: "ops_db_unavailable" }, 503);
  }

  const row = await db
    .prepare("SELECT * FROM share_links WHERE token = ?")
    .bind(token)
    .first<ShareLinkRow>();

  if (!row) {
    return jsonResponse({ error: "not_found" }, 404);
  }

  const expired = Date.now() >= Date.parse(row.expires_at);
  if (row.revoked_at || expired) {
    return jsonResponse(
      { error: "share_gone", detail: row.revoked_at ? "Share link was revoked" : "Share link expired" },
      410,
    );
  }

  const obj = await env.BACKUPS_R2.get(row.r2_key);
  if (!obj) {
    return jsonResponse({ error: "share_gone", detail: "Share object is no longer available" }, 410);
  }

  await db.prepare("UPDATE share_links SET downloads = downloads + 1 WHERE token = ?").bind(token).run();

  const headerFilename = row.filename.replace(/["\\\r\n]/g, "_");
  return new Response(obj.body, {
    status: 200,
    headers: {
      "content-type": row.content_type || "application/octet-stream",
      "content-disposition": `attachment; filename="${headerFilename}"`,
      "cache-control": "no-store, no-cache, must-revalidate",
      pragma: "no-cache",
      "x-content-type-options": "nosniff",
    },
  });
}

export async function revokeShareLink(
  env: Env,
  token: string,
): Promise<{ ok: boolean; revoked: boolean; token: string }> {
  if (!TOKEN_RE.test(token)) {
    throw new Error("Invalid share token");
  }
  const db = await ensureOpsSchema(env);
  if (!db) {
    throw new Error("OPS_DB binding is not configured");
  }

  const row = await db
    .prepare("SELECT * FROM share_links WHERE token = ?")
    .bind(token)
    .first<ShareLinkRow>();

  if (!row) {
    return { ok: false, revoked: false, token };
  }

  if (env.BACKUPS_R2) {
    await env.BACKUPS_R2.delete(row.r2_key).catch(() => {});
  }
  const now = new Date().toISOString();
  await db
    .prepare("UPDATE share_links SET revoked_at = COALESCE(revoked_at, ?) WHERE token = ?")
    .bind(now, token)
    .run();

  return { ok: true, revoked: true, token };
}
