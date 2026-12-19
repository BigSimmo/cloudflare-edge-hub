// Approval notary (JOSA-993, B4): the one place that holds the owner-approval signing key.
//
// Agents point their Telegram bot at this Worker as the Bot API base URL (Hermes: telegram extra.base_url).
// Every Bot API call passes through unchanged to api.telegram.org. On the way back the notary reads:
//   - the bot's own sent messages (sendMessage results): an ask carries one "Approval ref: target=... step=..." line;
//   - updates fetched with getUpdates: a reply from the owner's allowlisted account, in his private chat, that
//     answers an open ask, is checked with the channel_approval rules and signed into ONE record.
// Records go to the shared OPS_DB approvals table, where every agent reads them through the hub's /api/approvals.
// The notary only signs what it fetched from Telegram itself, so an agent can carry an approval but never forge one.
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
  /** Test hook only. */
  TELEGRAM_API?: string;
}

const ASK_TTL_MS = 24 * 3600_000;
const MAX_PARSE_BYTES = 4 * 1024 * 1024;
// getUpdates (owner replies), every send* / copy / forward (the chat's latest bot message) and text edits (asks).
const WATCHED = /^(getupdates|send[a-z]*|copymessages?|forwardmessages?|editmessagetext)$/;
const BOT_PATH = /^\/(file\/)?bot(\d{3,20}):([A-Za-z0-9_-]{20,80})(\/[A-Za-z0-9_./-]*)?$/;

const SCHEMA = [
  `CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY NOT NULL, expires_at_us INTEGER NOT NULL, record_json TEXT NOT NULL)`,
  `CREATE TABLE IF NOT EXISTS notary_asks (
    bot_id TEXT NOT NULL, chat_id TEXT NOT NULL, message_id TEXT NOT NULL, asked_by TEXT NOT NULL,
    target TEXT NOT NULL, step TEXT NOT NULL, question TEXT NOT NULL, hard_line TEXT,
    asked_at_ms INTEGER NOT NULL, expires_at_ms INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'open',
    record_id TEXT, PRIMARY KEY (bot_id, chat_id, message_id))`,
  `CREATE TABLE IF NOT EXISTS notary_chats (
    bot_id TEXT NOT NULL, chat_id TEXT NOT NULL, last_out_message_id INTEGER NOT NULL DEFAULT 0,
    last_owner_message_id INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (bot_id, chat_id))`,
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
    const pkcs8 = new Uint8Array([...prefix, ...seed]);
    return await crypto.subtle.importKey("pkcs8", pkcs8, "Ed25519", false, ["sign"]);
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

/** A message the bot itself sent or edited: it becomes the chat's latest outbound message, and an ask if it has a ref line.
 * An edit re-reads the ask (streamed replies arrive as edits): the ask then dates from the edit, so only an answer sent
 * after the owner could see the final wording counts. An edit that drops the ref line voids the ask. */
async function noteOutbound(db: D1Database, botId: string, agent: string, msg: TgMessage, owners: Set<string>,
                            nowMs: number, edited: boolean, canAsk: boolean): Promise<void> {
  const chatId = String(msg?.chat?.id ?? "");
  const messageId = Number(msg?.message_id);
  if (!owners.has(chatId) || msg?.chat?.type !== "private" || !Number.isSafeInteger(messageId)) return;
  if (!edited) {
    await db.prepare(`INSERT INTO notary_chats (bot_id, chat_id, last_out_message_id) VALUES (?, ?, ?)
      ON CONFLICT(bot_id, chat_id) DO UPDATE SET last_out_message_id = MAX(last_out_message_id, excluded.last_out_message_id)`)
      .bind(botId, chatId, messageId).run();
  }
  if (!canAsk) return;
  const ask = parseAsk(typeof msg.text === "string" ? msg.text : "");
  if (!ask) {
    if (edited) {
      await db.prepare("UPDATE notary_asks SET status = 'void' WHERE bot_id = ? AND chat_id = ? AND message_id = ? AND status = 'open'")
        .bind(botId, chatId, String(messageId)).run();
    }
    return;
  }
  const askedAtMs = Number(edited ? msg.edit_date : msg.date) * 1000;
  if (!Number.isFinite(askedAtMs)) return;
  await db.prepare(`INSERT INTO notary_asks (bot_id, chat_id, message_id, asked_by, target, step, question, hard_line,
      asked_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    ON CONFLICT(bot_id, chat_id, message_id) DO UPDATE SET target = excluded.target, step = excluded.step,
      question = excluded.question, hard_line = excluded.hard_line, asked_at_ms = excluded.asked_at_ms,
      expires_at_ms = excluded.expires_at_ms WHERE notary_asks.status = 'open'`)
    .bind(botId, chatId, String(messageId), agent, ask.target, ask.step, ask.question, ask.hardLine,
      askedAtMs, nowMs + ASK_TTL_MS).run();
  await logEvent(db, botId, edited ? "ask-updated" : "ask-registered", nowMs);
}

interface AskRow {
  message_id: string; asked_by: string; target: string; step: string; question: string; hard_line: string | null;
  asked_at_ms: number;
}

/** Find the one open ask this owner message answers, or explain why there is none. */
async function bindAsk(db: D1Database, botId: string, chatId: string, msg: TgMessage, nowMs: number): Promise<AskRow | string> {
  const replyTo = msg?.reply_to_message?.message_id;
  if (replyTo !== undefined) {
    const row = await db.prepare(`SELECT * FROM notary_asks WHERE bot_id = ? AND chat_id = ? AND message_id = ?
      AND status = 'open' AND expires_at_ms > ?`).bind(botId, chatId, String(replyTo), nowMs).first<AskRow>();
    return row ?? "reply-to-not-an-open-ask";
  }
  // No reply: only when the ask is the bot's latest message AND this is the owner's first message since it.
  const chat = await db.prepare("SELECT last_out_message_id, last_owner_message_id FROM notary_chats WHERE bot_id = ? AND chat_id = ?")
    .bind(botId, chatId).first<{ last_out_message_id: number; last_owner_message_id: number }>();
  if (!chat) return "no-open-ask";
  const { results } = await db.prepare(`SELECT * FROM notary_asks WHERE bot_id = ? AND chat_id = ? AND status = 'open'
    AND expires_at_ms > ?`).bind(botId, chatId, nowMs).all<AskRow>();
  if (results.length === 0) return "no-open-ask";
  if (results.length > 1) return "ambiguous-ask";
  const row = results[0];
  if (Number(row.message_id) !== Number(chat.last_out_message_id)) return "ask-not-latest-message";
  if (Number(chat.last_owner_message_id) > Number(row.message_id)) return "owner-spoke-since-ask";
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
  // Every owner message counts as "spoken since" for later non-reply answers, whether or not it binds.
  await db.prepare(`INSERT INTO notary_chats (bot_id, chat_id, last_owner_message_id) VALUES (?, ?, ?)
    ON CONFLICT(bot_id, chat_id) DO UPDATE SET last_owner_message_id = MAX(last_owner_message_id, excluded.last_owner_message_id)`)
    .bind(botId, chatId, messageId).run();
  if (typeof bound === "string") {
    if (bound !== "no-open-ask") await logEvent(db, botId, bound, nowMs);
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
    viaBot: Boolean(msg.via_bot || msg?.from?.is_bot), edited: Boolean(edited || msg.edit_date),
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
  const ttl = risk === "hard_line" ? HARD_TTL_MS : LOW_TTL_MS;
  const recId = "ch-" + (await sha256Hex(`telegram|${botId}:${chatId}|${messageId}`)).slice(0, 20);
  const unsigned = {
    v: 1, id: recId, kind: "typed", claude_msg_id: "", said_at: isoUtc(ev.sentAtMs), issued_at: isoUtc(nowMs),
    expires_at: isoUtc(nowMs + ttl), scope: { targets: [ask.target], steps: [ask.step] }, risk,
    key_id: env.NOTARY_KEY_ID || "notary-1", words: ev.text,
    channel: "telegram", chat: "telegram:private", msg_ref: `telegram:${botId}:${messageId}`,
    request_id: ask.requestId, taken_by: agent, asked_by: ask.askedBy, said_at_awst: awst(ev.sentAtMs),
    expires_at_awst: awst(nowMs + ttl), question: ask.question,
  };
  const record = await signRecord(key, unsigned);
  const claimed = await db.prepare(`UPDATE notary_asks SET status = 'used', record_id = ?
    WHERE bot_id = ? AND chat_id = ? AND message_id = ? AND status = 'open'`).bind(recId, botId, chatId, bound.message_id).run();
  if (!claimed.meta?.changes) {
    await logEvent(db, botId, "ask-already-used", nowMs);
    return;
  }
  await db.prepare("INSERT INTO approvals (id, expires_at_us, record_json) VALUES (?, ?, ?) ON CONFLICT(id) DO NOTHING")
    .bind(recId, (nowMs + ttl) * 1000, canonicalJson(record)).run();
  await logEvent(db, botId, risk === "hard_line" ? "signed-hard-line" : "signed", nowMs);
}

/** Read a Bot API JSON response and notarise what it shows. Never throws. */
export async function notarise(env: NotaryEnv, botId: string, method: string, body: string, nowMs = Date.now()): Promise<void> {
  const agent = botAgents(env).get(botId);
  const owners = ownerIds(env);
  if (!agent || owners.size === 0 || !env.OPS_DB || body.length > MAX_PARSE_BYTES) return;
  const m = method.toLowerCase();
  if (!WATCHED.test(m)) return;
  try {
    const parsed = JSON.parse(body);
    if (parsed?.ok !== true) return;
    await ensureSchema(env.OPS_DB);
    if (m === "getupdates") {
      if (!Array.isArray(parsed.result)) return;
      for (const update of parsed.result) await noteInbound(env.OPS_DB, env, botId, agent, update, owners, nowMs);
    } else {
      const sent = Array.isArray(parsed.result) ? parsed.result : [parsed.result];
      for (const msg of sent) {
        if (msg && typeof msg === "object") {
          await noteOutbound(env.OPS_DB, botId, agent, msg, owners, nowMs, m === "editmessagetext",
            m === "sendmessage" || m === "editmessagetext");
        }
      }
    }
  } catch {
    // Notarising is best-effort; the agent's traffic has already been answered.
  }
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
    const upstream = new URL(url.pathname + url.search, env.TELEGRAM_API || "https://api.telegram.org");
    const headers = new Headers(request.headers);
    for (const name of [...headers.keys()]) if (name === "host" || name.startsWith("cf-") || name.startsWith("x-forwarded")) headers.delete(name);
    const init: RequestInit = { method: request.method, headers, redirect: "manual" };
    if (request.method !== "GET" && request.method !== "HEAD") init.body = request.body;
    const response = await fetch(upstream.toString(), init);
    const method = rest.replace(/^\//, "").split("/")[0];
    const type = response.headers.get("content-type") || "";
    if (isFile || !type.includes("application/json") || !WATCHED.test(method.toLowerCase())) {
      return response;
    }
    const body = await response.text();
    ctx.waitUntil(notarise(env, botId, method, body));
    return new Response(body, { status: response.status, statusText: response.statusText, headers: response.headers });
  },
};
