/**
 * Patient-detail warning for PDF and Word files shared by hub link. It only warns: the link is made either way, and a
 * file that cannot be read in full also gets a warning. The warning is fixed wording, never text from the file.
 * Word files are unzipped here, headers, footers and comments included. PDFs are read by Cloudflare's own converter
 * (env.AI.toMarkdown, free for PDFs) with pictures left out, so a scanned page counts as unread.
 */
import type { Env } from "./types";
import { matchesClinicalPolicy } from "./security";

export const SHARE_WARNING_FOUND =
  "This file may contain patient details. The link still works: check the file, and revoke the link if it does.";
export const SHARE_WARNING_UNREAD =
  "Some or all of this file couldn't be read, so it wasn't fully checked for patient details. The link still works: check the file yourself.";

const READ_TIMEOUT_MS = 15_000;
/** Text beyond this is not checked, and the file counts as partly unread. */
const MAX_TEXT = 400_000;
const MAX_XML_BYTES = 8 * 1024 * 1024;
const WORD_PART = /^word\/(document\d*|header\d*|footer\d*|footnotes|endnotes|comments)\.xml$/;

type Kind = "pdf" | "docx" | "doc";
interface ReadText { text: string; complete: boolean }

export function documentKind(bytes: Uint8Array, filename: string, contentType: string): Kind | null {
  const head = new TextDecoder("latin1").decode(bytes.subarray(0, 1024));
  const type = contentType.toLowerCase();
  if (head.includes("%PDF-") || /\.pdf$/i.test(filename) || type.includes("application/pdf")) return "pdf";
  if (/\.(docx|docm|dotx|dotm)$/i.test(filename) || type.includes("wordprocessingml") || type.includes("ms-word.")) return "docx";
  if (/\.(doc|dot)$/i.test(filename) || type.includes("application/msword")) return "doc";
  return null;
}

/** Word files in the shared-zip format: list the entries from the central directory at the end of the file. */
function zipEntries(bytes: Uint8Array): { name: string; method: number; size: number; offset: number }[] {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  let end = bytes.length - 22;
  while (end >= 0 && view.getUint32(end, true) !== 0x06054b50) end--;
  if (end < 0) throw new Error("not_a_zip");
  const entries = [];
  let at = view.getUint32(end + 16, true);
  for (let i = view.getUint16(end + 10, true); i > 0; i--) {
    if (view.getUint32(at, true) !== 0x02014b50) throw new Error("bad_zip");
    const nameLength = view.getUint16(at + 28, true);
    entries.push({
      name: new TextDecoder().decode(bytes.subarray(at + 46, at + 46 + nameLength)),
      method: view.getUint16(at + 10, true),
      size: view.getUint32(at + 20, true),
      offset: view.getUint32(at + 42, true),
    });
    at += 46 + nameLength + view.getUint16(at + 30, true) + view.getUint16(at + 32, true);
  }
  return entries;
}

async function inflate(data: Uint8Array, limit: number): Promise<Uint8Array> {
  const reader = new Response(data as BodyInit).body!.pipeThrough(new DecompressionStream("deflate-raw")).getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel().catch(() => {});
      throw new Error("too_large");
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    out.set(chunk, at);
    at += chunk.byteLength;
  }
  return out;
}

/** Word splits one word across several tags, so tags vanish and only real breaks become spaces. */
function wordXmlToText(xml: string): string {
  return xml
    .replace(/<\/w:p>|<w:(?:br|cr)\b[^<>]*>/g, "\n")
    .replace(/<\/w:tc>|<w:tab\/>/g, " ")
    .replace(/<[^<>]*>/g, "")
    .replace(/&#(x[0-9a-f]+|\d+);/gi, (_, n: string) => {
      const code = /^x/i.test(n) ? parseInt(n.slice(1), 16) : Number(n);
      return code <= 0x10ffff ? String.fromCodePoint(code) : " ";
    })
    .replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");
}

async function readWord(bytes: Uint8Array): Promise<ReadText> {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const parts = zipEntries(bytes).filter((e) => WORD_PART.test(e.name));
  if (!parts.some((e) => e.name.startsWith("word/document"))) throw new Error("no_document");
  let left = MAX_XML_BYTES;
  const texts: string[] = [];
  for (const { method, size, offset } of parts) {
    const start = offset + 30 + view.getUint16(offset + 26, true) + view.getUint16(offset + 28, true);
    const data = bytes.subarray(start, start + size);
    if (method !== 0 && method !== 8) throw new Error("unsupported_zip");
    const xml = method === 0 ? data : await inflate(data, left);
    left -= xml.byteLength;
    if (left < 0) throw new Error("too_large");
    texts.push(wordXmlToText(new TextDecoder().decode(xml)));
  }
  return { text: texts.join("\n"), complete: true };
}

async function readPdf(env: Env, bytes: Uint8Array): Promise<ReadText> {
  if (!env.AI) throw new Error("no_reader");
  // A fixed name: the converter repeats it in its output, and the real one is checked separately.
  const result = await env.AI.toMarkdown(
    { name: "document.pdf", blob: new Blob([bytes as Uint8Array<ArrayBuffer>], { type: "application/pdf" }) },
    { conversionOptions: { pdf: { metadata: false, images: { convert: false } } } },
  );
  if (result.format === "error" || typeof result.data !== "string") throw new Error("unreadable");
  const pages = result.data.split(/^### Page \d+[ \t]*$/m).slice(1);
  const body = pages.length ? pages : [result.data.replace(/^# document\.pdf\s*$|^## Contents\s*$/gm, "")];
  return { text: body.join("\n"), complete: body.every((page) => /[\p{L}\p{N}]/u.test(page)) };
}

/** Markdown marks ("**UMRN** | A1") can hide a match, so the text is checked with and without them. */
const mayHoldPatientDetails = (text: string) =>
  matchesClinicalPolicy(text) || matchesClinicalPolicy(text.replace(/[*_#|`\\>]+/g, " ").replace(/[ \t]+/g, " "));

/** The warning to return with a share link, or null. Never throws. */
export async function sharedDocumentWarning(
  env: Env, bytes: Uint8Array, filename: string, contentType: string, timeoutMs = READ_TIMEOUT_MS,
): Promise<string | null> {
  const kind = documentKind(bytes, filename, contentType);
  if (!kind) return null;
  let timer: number | null = null;
  try {
    if (kind === "doc") return SHARE_WARNING_UNREAD;
    const { text, complete } = await Promise.race([
      kind === "pdf" ? readPdf(env, bytes) : readWord(bytes),
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error("timeout")), timeoutMs) as unknown as number; }),
    ]);
    if (mayHoldPatientDetails(text.slice(0, MAX_TEXT))) return SHARE_WARNING_FOUND;
    return complete && text.length <= MAX_TEXT && text.trim() ? null : SHARE_WARNING_UNREAD;
  } catch {
    return SHARE_WARNING_UNREAD;
  } finally {
    clearTimeout(timer);
  }
}
