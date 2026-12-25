// Pure helpers shared by the relay: signing, reply tokens, text splitting, webhook signatures.
const enc = new TextEncoder();

export type BotId = "grok" | "dot" | "claude";
export const BOT_IDS: readonly BotId[] = ["grok", "dot", "claude"];
export const LABELS: Record<BotId, string> = { grok: "Grok Bot", dot: "Dot", claude: "Claude" };

export function isBotId(v: unknown): v is BotId {
  return typeof v === "string" && (BOT_IDS as readonly string[]).includes(v);
}

export function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function randomToken(bytes = 32): string {
  return b64url(crypto.getRandomValues(new Uint8Array(bytes)));
}

export async function sha256(text: string): Promise<string> {
  return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text))));
}

async function hmacBytes(key: Uint8Array, data: string): Promise<Uint8Array> {
  const k = await crypto.subtle.importKey("raw", key as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, enc.encode(data)));
}

export async function hmac(secret: string, data: string): Promise<string> {
  if (!secret || secret.length < 32) throw new Error("relay secret missing");
  return b64url(await hmacBytes(enc.encode(secret), data));
}

export function safeEqual(a: string, b: string): boolean {
  const x = enc.encode(a);
  const y = enc.encode(b);
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

/** Short-lived token that lets one agent answer one message, and nothing else. */
export async function makeReplyToken(secret: string, bot: BotId, messageId: number, expiresMs: number): Promise<string> {
  const head = `${bot}.${messageId}.${expiresMs}`;
  return `${head}.${await hmac(secret, "reply:" + head)}`;
}

export async function readReplyToken(
  secret: string,
  token: string,
  nowMs = Date.now(),
): Promise<{ bot: BotId; messageId: number } | null> {
  const m = /^(grok|dot|claude)\.(\d{1,12})\.(\d{13})\.([A-Za-z0-9_-]{43})$/.exec(token);
  if (!m) return null;
  if (!safeEqual(m[4], await hmac(secret, `reply:${m[1]}.${m[2]}.${m[3]}`))) return null;
  if (nowMs >= Number(m[3])) return null;
  return { bot: m[1] as BotId, messageId: Number(m[2]) };
}

/** Splits at paragraph, line or word breaks. Telegram's limit is 4096 UTF-16 units. */
export function splitText(text: string, max = 4000): string[] {
  const out: string[] = [];
  let rest = text.trim();
  while (rest.length > max) {
    let cut = Math.max(rest.lastIndexOf("\n\n", max), 0);
    if (cut < max / 2) cut = rest.lastIndexOf("\n", max);
    if (cut < max / 2) cut = rest.lastIndexOf(" ", max);
    if (cut < max / 2) {
      cut = max;
      const c = rest.charCodeAt(cut - 1);
      if (c >= 0xd800 && c <= 0xdbff) cut--;
    }
    out.push(rest.slice(0, cut).trimEnd());
    rest = rest.slice(cut).trimStart();
  }
  if (rest) out.push(rest);
  return out;
}

export function decodeWebhookSecret(secret: unknown): Uint8Array | null {
  if (typeof secret !== "string" || !secret.startsWith("whsec_")) return null;
  try {
    const raw = Uint8Array.from(atob(secret.slice(6)), (c) => c.charCodeAt(0));
    return raw.length >= 24 && raw.length <= 64 ? raw : null;
  } catch {
    return null;
  }
}

/** Standard Webhooks signature, as MCP Events requires. */
export async function signedHeaders(
  secret: string,
  subscriptionId: string,
  eventId: string,
  body: string,
  nowMs = Date.now(),
): Promise<Record<string, string>> {
  const key = decodeWebhookSecret(secret);
  if (!key) throw new Error("bad signing secret");
  const ts = String(Math.floor(nowMs / 1000));
  const sig = await hmacBytes(key, `${eventId}.${ts}.${body}`);
  let s = "";
  for (const b of sig) s += String.fromCharCode(b);
  return {
    "content-type": "application/json",
    "webhook-id": eventId,
    "webhook-timestamp": ts,
    "webhook-signature": "v1," + btoa(s),
    "X-MCP-Subscription-Id": subscriptionId,
  };
}

function hostIn(host: string, roots: readonly string[]): boolean {
  return roots.some((r) => host === r || host.endsWith("." + r));
}

/** Where ChatGPT may ask us to deliver a wake-up. */
export function allowedCallback(raw: unknown): URL | null {
  if (typeof raw !== "string" || raw.length > 2048) return null;
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" || u.port || u.username || u.password || u.hash) return null;
    return hostIn(u.hostname, ["openai.com", "chatgpt.com"]) ? u : null;
  } catch {
    return null;
  }
}

const REDIRECT_ROOTS: Record<BotId, readonly string[]> = {
  dot: ["chatgpt.com", "openai.com"],
  claude: ["claude.ai", "claude.com"],
  grok: ["grok.com", "x.ai"],
};

/** Only the assistant's own site may receive a sign-in for its bot. */
export function allowedRedirect(bot: BotId, raw: unknown): URL | null {
  if (typeof raw !== "string" || raw.length > 1024) return null;
  try {
    const u = new URL(raw);
    if (u.protocol !== "https:" || u.port || u.username || u.password || u.hash) return null;
    return hostIn(u.hostname, REDIRECT_ROOTS[bot]) ? u : null;
  } catch {
    return null;
  }
}

// ---- Richer replies: formatting, quick-reply buttons -----------------------------------------------------------

const esc = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/** Inline Markdown on one line of already-escaped text: code, links, bold, italic, strikethrough. */
function inline(line: string): string {
  const kept: string[] = [];
  const keep = (html: string) => `\u0000${kept.push(html) - 1}\u0000`;
  let s = line.replace(/`([^`\n]+)`/g, (_m, c: string) => keep(`<code>${c}</code>`));
  s = s.replace(/\[([^\]\n]+)\]\((https?:\/\/[^\s)]+)\)/g, (_m, t: string, u: string) => keep(`<a href="${u.replace(/"/g, "&quot;")}">${t}</a>`));
  s = s
    .replace(/\*\*(?!\s)([^*\n]+?)(?<!\s)\*\*/g, "<b>$1</b>")
    .replace(/(^|[^\w])__(?!\s)([^_\n]+?)(?<!\s)__(?!\w)/g, "$1<b>$2</b>")
    .replace(/~~(?!\s)([^~\n]+?)(?<!\s)~~/g, "<s>$1</s>")
    .replace(/(^|[^\w*])\*(?![\s*])([^*\n]+?)(?<![\s*])\*(?![\w*])/g, "$1<i>$2</i>")
    .replace(/(^|[^\w])_(?![\s_])([^_\n]+?)(?<![\s_])_(?!\w)/g, "$1<i>$2</i>");
  return s.replace(/\u0000(\d+)\u0000/g, (_m, i: string) => kept[Number(i)]);
}

/**
 * Turns the Markdown that assistants usually write into Telegram's HTML: bold, italics, strikethrough, inline code,
 * code blocks, links, headings (as bold), bullets and quotes. Long quotes fold away (expandable).
 * Anything it doesn't know stays as plain, escaped text, so the worst case is the original text.
 */
export function markdownToTelegramHtml(md: string): string {
  const out: string[] = [];
  const lines = md.replace(/\r\n?/g, "\n").split("\n");
  let quote: string[] = [];
  const flushQuote = () => {
    if (!quote.length) return;
    const body = quote.join("\n");
    out.push(`<blockquote${quote.length > 6 || body.length > 600 ? " expandable" : ""}>${body}</blockquote>`);
    quote = [];
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const fence = /^\s*```\s*([\w+#.-]{0,20})\s*$/.exec(line);
    if (fence) {
      flushQuote();
      const code: string[] = [];
      for (i++; i < lines.length && !/^\s*```\s*$/.test(lines[i]); i++) code.push(lines[i]);
      const lang = fence[1] ? ` class="language-${fence[1]}"` : "";
      out.push(`<pre><code${lang}>${esc(code.join("\n"))}</code></pre>`);
      continue;
    }
    const q = /^\s*>\s?(.*)$/.exec(line);
    if (q) {
      quote.push(inline(esc(q[1])));
      continue;
    }
    flushQuote();
    const h = /^\s*#{1,6}\s+(.+?)\s*#*\s*$/.exec(line);
    if (h) {
      out.push(`<b>${inline(esc(h[1]))}</b>`);
      continue;
    }
    const b = /^(\s*)[-*+]\s+(.*)$/.exec(line);
    if (b) {
      out.push(`${b[1]}• ${inline(esc(b[2]))}`);
      continue;
    }
    out.push(/^\s*(?:-{3,}|\*{3,}|_{3,})\s*$/.test(line) ? "──────" : inline(esc(line)));
  }
  flushQuote();
  return out.join("\n");
}

/** When a split lands inside a code block, close it at the end of one part and reopen it at the start of the next. */
export function balanceFences(parts: string[]): string[] {
  const out = [...parts];
  for (let i = 0; i < out.length; i++) {
    const fences = out[i].split("\n").filter((l) => /^\s*```/.test(l)).length;
    if (fences % 2 === 1) {
      out[i] += "\n```";
      if (i + 1 < out.length) out[i + 1] = "```\n" + out[i + 1];
    }
  }
  return out;
}

export const MAX_BUTTONS = 6;

/** Quick replies an assistant may offer: 1 to 6 short, single-line labels. Returns null when they aren't usable. */
export function cleanButtons(v: unknown): string[] | null {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v) || v.length > MAX_BUTTONS) return null;
  const labels = v.map((x) => (typeof x === "string" ? x.trim() : ""));
  if (labels.some((l) => !l || l.length > 40 || /[\n\r]/.test(l))) return null;
  return [...new Set(labels)];
}
