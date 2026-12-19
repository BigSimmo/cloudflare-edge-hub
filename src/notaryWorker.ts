// Approval notary (JOSA-993, B4): the one place that holds the owner-approval signing key.
//
// Agents point their Telegram bot at this Worker as the Bot API base URL (Hermes: telegram extra.base_url).
// Every Bot API call passes through unchanged to api.telegram.org. On the way back the notary reads:
//   - the bot's own sent or edited messages: an ask carries one "Approval ref: target=... step=..." line;
//   - updates fetched with getUpdates: a reply from the owner's allowlisted account, in his private chat, to the ask
//     exactly as the notary recorded it, is checked with the channel_approval rules and signed into ONE record.
// The owner must reply to the ask (agents send asks with force_reply, so he just types). The reply carries the
// message he answered, so the notary checks that it is the same bot message, text and edit it recorded: an agent
// cannot pin his yes on something he did not see. Records go to the shared OPS_DB approvals table, where agents
// read them through the hub's /api/approvals. The notary only signs what it fetched from Telegram itself.
// It never changes or delays the agent's Telegram traffic: notarising runs after the response is returned.
// Invocation logs are off for this Worker because Bot API paths carry the bot token.

import { canonicalJson } from "./approvals";
import {
  AGENTS, awst, checkTelegramEvent, Declined, HARD_TTL_MS, isoUtc, LOW_TTL_MS, parseAsk,
  type Ask, type OwnerEvent,
} from "./notaryRules";

export interface NotaryEnv {
  OPS_DB: D1Database;
  /** base64 of the raw 32-byte Ed25519 private seed. Secret; set once, never stored anywhere else. */
  NOTARY_SIGNING_KEY?: string;
  NOTARY_KEY_ID?: string;
  /** JSON {"<bot numeric id>": "<agent name>"}: bots whose traffic is notarised. Others pass through untouched. */
  NOTARY_BOTS?: string;
  /** Comma-separated numeric Telegram user ids of the owner. */
  NOTARY_OWNER_TELEGRAM_IDS?: string;
}

// Fixed upstream: no variable or secret can point the notary at another server.
const TELEGRAM_API = "https://api.telegram.org";
const ASK_TTL_MS = 24 * 3600_000;
const PURGE_AFTER_MS = 30 * 24 * 3600_000;
const MAX_PARSE_BYTES = 4 * 1024 * 1024;
const BOT_PATH = /^\/(file\/)?bot(\d{3,20}):([A-Za-z0-9_-]{20,80})(\/[A-Za-z0-9_./-]*)?$/;
// getUpdates (owner replies) and the bot's own text sends and edits (asks).
const WATCHED = /^(getupdates|sendmessage|editmessagetext)$/;
// Formatting that cannot hide text. Spoilers, (expandable) blockquotes, text links and custom emoji can, so an ask
// using them is not registered.
const VISIBLE_ENTITIES = new Set(["bold", "italic", "underline", "code", "pre", "url", "mention", "hashtag", "cashtag",
  "bot_command", "email", "phone_number"]);

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY NOT NULL, expires_at_us INTEGER NOT NULL, record_json TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS notary_asks (
    bot_id TEXT NOT NULL, chat_id TEXT NOT NULL, message_id TEXT NOT NULL, asked_by TEXT NOT NULL,
    target TEXT NOT NULL, step TEXT NOT NULL, question TEXT NOT NULL, hard_line TEXT, ask_text TEXT NOT NULL,
    edit_date INTEGER NOT NULL DEFAULT 0, asked_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'open', record_id TEXT, PRIMARY KEY (bot_id, chat_id, message_id))`,
  `CREATE TABLE IF NOT EXISTS notary_events (at_ms INTEGER NOT NULL, bot_id TEXT NOT NULL, code TEXT NOT NULL)`,
];
const schemaReady = new WeakMap<D1Database, Promise<void>>();

function ensureSchema(db: D1Database): Promise<void> {
  let ready = schemaReady.get(db);
  if (!ready) {
    ready = db.batch(SCHEMA.map((sql) => db.prepare(sql))).then(() => undefined);
    ready.catch(() => schemaReady.delete(db));
    schemaReady.set(db, ready);
  }
  return ready;
}

function jsonParse(value: string | undefined): Record<string, unknown> {
  try {
    const parsed = JSON.parse(value || "{}");
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function botAgents(env: NotaryEnv): Map<string, string> {
  const out = new Map<string, string>();
  for (const [id, agent] of Object.entries(jsonParse(env.NOTARY_BOTS))) {
    if (/^\d{3,20}$/.test(id) && typeof agent === "string" && AGENTS.has(agent)) out.set(id, agent);
  }
  return out;
}

function ownerIds(env: NotaryEnv): Set<string> {
  return new Set((env.NOTARY_OWNER_TELEGRAM_IDS || "").split(",").map((s) => s.trim()).filter((s) => /^\d{3,20}$/.test(s)));
}

async function signingKey(env: NotaryEnv): Promise<CryptoKey | null> {
  try {
    const seed = Uint8Array.from(atob((env.NOTARY_SIGNING_KEY || "").trim()), (c) => c.charCodeAt(0));
    if (seed.length !== 32) return null;
    const prefix = [0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    return await crypto.subtle.importKey("pkcs8", new Uint8Array([...prefix, ...seed]), "Ed25519", false, ["sign"]);
  } catch {
    return null;
  }
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function logEvent(db: D1Database, botId: string, code: string, nowMs: number): Promise<void> {
  await db.prepare("INSERT INTO notary_events (at_ms, bot_id, code) VALUES (?, ?, ?)").bind(nowMs, botId, code).run();
}

type TgMessage = Record<string, any>;

function hidesText(msg: TgMessage): boolean {
  const entities = msg?.entities;
  if (entities === undefined) return false;
  return !Array.isArray(entities) || entities.some((e) => !VISIBLE_ENTITIES.has(String(e?.type)));
}

/** A message the bot sent or edited. An ask is registered or re-read (streamed replies arrive as edits) with its exact
 * text and edit date; an edit that drops the ref line, or hides text, voids it. A used ask never reopens. */
async function noteOutbound(db: D1Database, botId: string, agent: string, msg: TgMessage, owners: Set<string>,
                            nowMs: number, edited: boolean): Promise<void> {
  const chatId = String(msg?.chat?.id ?? "");
  const messageId = Number(msg?.message_id);
  if (!owners.has(chatId) || msg?.chat?.type !== "private" || !Number.isSafeInteger(messageId)) return;
  if (String(msg?.from?.id ?? "") !== botId) return;
  const text = typeof msg.text === "string" ? msg.text : "";
  const hidden = hidesText(msg);
  const ask = hidden ? null : parseAsk(text);
  if (!ask) {
    if (edited) {
      await db.prepare("UPDATE notary_asks SET status = 'void' WHERE bot_id = ? AND chat_id = ? AND message_id = ? AND status = 'open'")
        .bind(botId, chatId, String(messageId)).run();
    }
    if (hidden && parseAsk(text)) await logEvent(db, botId, "ask-hides-text", nowMs);
    return;
  }
  const editDate = edited ? Number(msg.edit_date) : 0;
  const askedAtMs = (edited ? editDate : Number(msg.date)) * 1000;
  if (!Number.isFinite(askedAtMs) || !Number.isSafeInteger(editDate)) return;
  await db.prepare(`INSERT INTO notary_asks (bot_id, chat_id, message_id, asked_by, target, step, question, hard_line,
      ask_text, edit_date, asked_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(bot_id, chat_id, message_id) DO UPDATE SET target = excluded.target, step = excluded.step,
      question = excluded.question, hard_line = excluded.hard_line, ask_text = excluded.ask_text,
      edit_date = excluded.edit_date, asked_at_ms = excluded.asked_at_ms, expires_at_ms = excluded.expires_at_ms,
      status = 'open' WHERE notary_asks.status IN ('open', 'void')`)
    .bind(botId, chatId, String(messageId), agent, ask.target, ask.step, ask.question, ask.hardLine,
      text, editDate, askedAtMs, nowMs + ASK_TTL_MS).run();
  await logEvent(db, botId, edited ? "ask-updated" : "ask-registered", nowMs);
}

interface AskRow {
  message_id: string; asked_by: string; target: string; step: string; question: string; hard_line: string | null;
  ask_text: string; edit_date: number; asked_at_ms: number;
}

/** The open ask this owner message replies to, checked against the replied-to message Telegram itself attached. */
async function bindAsk(db: D1Database, botId: string, chatId: string, msg: TgMessage, nowMs: number): Promise<AskRow | string> {
  const replied = msg?.reply_to_message;
  if (!replied || typeof replied !== "object") return "not-a-reply";
  const row = await db.prepare(`SELECT * FROM notary_asks WHERE bot_id = ? AND chat_id = ? AND message_id = ?
    AND status = 'open' AND expires_at_ms > ?`).bind(botId, chatId, String(replied.message_id), nowMs).first<AskRow>();
  if (!row) return "reply-to-not-an-open-ask";
  if (String(replied?.from?.id ?? "") !== botId) return "reply-to-not-this-bot";
  if (replied.text !== row.ask_text) return "reply-to-text-differs";
  if (Number(replied.edit_date ?? 0) !== Number(row.edit_date)) return "reply-to-edit-differs";
  if (hidesText(replied)) return "ask-hides-text";
  return row;
}

async function signRecord(key: CryptoKey, unsigned: Record<string, unknown>): Promise<Record<string, unknown>> {
  const sig = await crypto.subtle.sign("Ed25519", key, new TextEncoder().encode(canonicalJson(unsigned)));
  return { ...unsigned, sig: btoa(String.fromCharCode(...new Uint8Array(sig))) };
}

/** An update fetched from Telegram: if it is the owner answering an open ask, sign and store one record. */
async function noteInbound(db: D1Database, env: NotaryEnv, botId: string, agent: string, update: TgMessage,
                           owners: Set<string>, nowMs: number): Promise<void> {
  const edited = update?.edited_message;
  const msg = update?.message ?? edited;
  if (!msg || !owners.has(String(msg?.from?.id ?? ""))) return;
  const chatId = String(msg?.chat?.id ?? "");
  const messageId = Number(msg?.message_id);
  if (!Number.isSafeInteger(messageId)) return;
  const bound = await bindAsk(db, botId, chatId, msg, nowMs);
  if (typeof bound === "string") {
    if (bound !== "not-a-reply") await logEvent(db, botId, bound, nowMs);
    return;
  }
  const ask: Ask = {
    requestId: `telegram:${botId}:${chatId}:${bound.message_id}`, chatId, askedAtMs: Number(bound.asked_at_ms),
    target: bound.target, step: bound.step, question: bound.question, askedBy: bound.asked_by, hardLine: bound.hard_line,
  };
  const ev: OwnerEvent = {
    chatId, chatType: String(msg?.chat?.type ?? ""), senderId: String(msg?.from?.id ?? ""), messageId: String(messageId),
    text: typeof msg.text === "string" ? msg.text : "", sentAtMs: Number(msg.date) * 1000,
    forwarded: Boolean(msg.forward_origin || msg.forward_from || msg.forward_from_chat || msg.forward_date || msg.forward_sender_name),
    viaBot: Boolean(msg.via_bot || msg?.from?.is_bot || msg.sender_business_bot || msg.business_connection_id),
    edited: Boolean(edited || msg.edit_date),
  };
  let risk: "low" | "hard_line";
  try {
    risk = checkTelegramEvent(ev, ask, owners, nowMs);
  } catch (err) {
    await logEvent(db, botId, err instanceof Declined ? err.code : "check-error", nowMs);
    return;
  }
  const key = await signingKey(env);
  if (!key) {
    await logEvent(db, botId, "signing-key-unavailable", nowMs);
    return;
  }
  // The record runs from when he said it, not from when the agent let the notary see it.
  const expiresMs = Math.min(nowMs, ev.sentAtMs) + (risk === "hard_line" ? HARD_TTL_MS : LOW_TTL_MS);
  const recId = "ch-" + (await sha256Hex(`telegram|${botId}:${chatId}|${messageId}`)).slice(0, 20);
  const unsigned = {
    v: 1, id: recId, kind: "typed", claude_msg_id: "", said_at: isoUtc(ev.sentAtMs), issued_at: isoUtc(nowMs),
    expires_at: isoUtc(expiresMs), scope: { targets: [ask.target], steps: [ask.step] }, risk,
    key_id: env.NOTARY_KEY_ID || "notary-1", words: ev.text,
    channel: "telegram", chat: "telegram:private", msg_ref: `telegram:${botId}:${messageId}`,
    request_id: ask.requestId, taken_by: agent, asked_by: ask.askedBy, said_at_awst: awst(ev.sentAtMs),
    expires_at_awst: awst(expiresMs), question: ask.question,
  };
  const record = await signRecord(key, unsigned);
  // Claim the ask and store the record together: either both happen or neither does.
  const [claimed] = await db.batch([
    db.prepare(`UPDATE notary_asks SET status = 'used', record_id = ?
      WHERE bot_id = ? AND chat_id = ? AND message_id = ? AND status = 'open'`).bind(recId, botId, chatId, bound.message_id),
    db.prepare(`INSERT INTO approvals (id, expires_at_us, record_json)
      SELECT ?, ?, ? WHERE changes() > 0 ON CONFLICT(id) DO NOTHING`).bind(recId, expiresMs * 1000, canonicalJson(record)),
  ]) as { meta?: { changes?: number } }[];
  await logEvent(db, botId, claimed?.meta?.changes ? (risk === "hard_line" ? "signed-hard-line" : "signed") : "ask-already-used", nowMs);
}

async function purgeOld(db: D1Database, nowMs: number): Promise<void> {
  await db.prepare("DELETE FROM notary_events WHERE at_ms < ?").bind(nowMs - PURGE_AFTER_MS).run();
  await db.prepare("DELETE FROM notary_asks WHERE expires_at_ms < ?").bind(nowMs - PURGE_AFTER_MS).run();
}

/** Read a Bot API JSON response and notarise what it shows. Never throws; one bad item never stops the rest. */
export async function notarise(env: NotaryEnv, botId: string, method: string, body: string, nowMs = Date.now()): Promise<void> {
  const agent = botAgents(env).get(botId);
  const owners = ownerIds(env);
  const m = method.toLowerCase();
  if (!agent || owners.size === 0 || !env.OPS_DB || body.length > MAX_PARSE_BYTES || !WATCHED.test(m)) return;
  let parsed: any;
  try {
    parsed = JSON.parse(body);
    if (parsed?.ok !== true) return;
    await ensureSchema(env.OPS_DB);
  } catch {
    return;
  }
  const items = m === "getupdates" ? (Array.isArray(parsed.result) ? parsed.result : []) : [parsed.result];
  for (const item of items) {
    if (!item || typeof item !== "object") continue;
    try {
      if (m === "getupdates") await noteInbound(env.OPS_DB, env, botId, agent, item, owners, nowMs);
      else await noteOutbound(env.OPS_DB, botId, agent, item, owners, nowMs, m === "editmessagetext");
    } catch {
      await logEvent(env.OPS_DB, botId, "item-error", nowMs).catch(() => undefined);
    }
  }
  if (m === "getupdates" && Math.random() < 0.01) await purgeOld(env.OPS_DB, nowMs).catch(() => undefined);
}

export default {
  async fetch(request: Request, env: NotaryEnv, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/health") return new Response(JSON.stringify({ ok: true, service: "approval-notary" }), {
      headers: { "content-type": "application/json" },
    });
    const match = BOT_PATH.exec(url.pathname);
    if (!match) return new Response(JSON.stringify({ ok: false, error_code: 404, description: "Not Found" }), {
      status: 404, headers: { "content-type": "application/json" },
    });
    const [, isFile, botId, , rest = ""] = match;
    const upstream = new URL(url.pathname + url.search, TELEGRAM_API);
    const headers = new Headers(request.headers);
    for (const name of [...headers.keys()]) if (name === "host" || name.startsWith("cf-") || name.startsWith("x-forwarded")) headers.delete(name);
    const init: RequestInit = { method: request.method, headers, redirect: "manual" };
    if (request.method !== "GET" && request.method !== "HEAD") init.body = request.body;
    const response = await fetch(upstream.toString(), init);
    const method = rest.replace(/^\//, "").split("/")[0];
    const type = response.headers.get("content-type") || "";
    if (isFile || !type.includes("application/json") || !WATCHED.test(method.toLowerCase())) return response;
    const body = await response.text();
    ctx.waitUntil(notarise(env, botId, method, body));
    // The body was decoded once; drop length and encoding headers so the client does not decode it again.
    const out = new Headers(response.headers);
    out.delete("content-length");
    out.delete("content-encoding");
    return new Response(body, { status: response.status, statusText: response.statusText, headers: out });
  },
};
