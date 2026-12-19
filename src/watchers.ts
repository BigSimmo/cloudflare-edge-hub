import type { Env, WatcherSnapshotRow } from "./types";
import { ensureOpsSchema } from "./opsDb";
import { renderMarkdownText } from "./browser";
import { sendTelegramAlert } from "./monitor";
import { redactSecrets } from "./security";

const WATCHER_TIMEOUT_MS = 10000;

/**
 * Hash-format version. Bump when the normalisation below changes so stored hashes from the
 * old format are silently re-baselined instead of firing a false "guideline update" alert.
 */
export const WATCHER_HASH_VERSION = "v2";

/**
 * Keep only the page's main content. Site chrome (menus, header and footer, site-wide notice
 * banners, share widgets, per-session portal links) changes far more often than the guidance
 * itself and was making the watchers report a "change" almost daily.
 */
export function extractMainContent(raw: string): string {
  const html = raw
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, " ")
    .replace(/<template[\s\S]*?<\/template>/gi, " ");
  const open = html.search(/<main[\s>]/i);
  const close = html.toLowerCase().lastIndexOf("</main>");
  if (open >= 0 && close > open) {
    // Inside <main>, <header> and <form> are content, not chrome: HTML5/Drupal listings put each
    // item's title in <article><header><h2>, and filtered listings sit inside a <form>. Only
    // menus and asides (share widgets, related links) are dropped here.
    return html
      .slice(open, close)
      .replace(/<(nav|aside)[\s>][\s\S]*?<\/\1>/gi, " ")
      .replace(/<[^>]+>/g, " ");
  }
  // No <main>: strip the site chrome from the whole page.
  return html
    .replace(/<(header|nav|footer|aside|form)[\s>][\s\S]*?<\/\1>/gi, " ")
    .replace(/<[^>]+>/g, " ");
}

export function normalizePageText(raw: string): string {
  return extractMainContent(raw)
    .replace(/&nbsp;|&#160;/gi, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 200000);
}

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

async function fetchWatcherContent(
  env: Env,
  url: string,
): Promise<{ status: number; text: string; via: "fetch" | "browser" }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), WATCHER_TIMEOUT_MS);
  try {
    const resp = await fetch(url, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: {
        "user-agent": "Mozilla/5.0 (compatible; josh-edge-hub-watcher/1.0)",
        accept: "text/html,application/xhtml+xml,text/plain",
      },
    });
    const html = await resp.text();
    const normalized = normalizePageText(html);
    if (resp.ok && normalized.length >= 200) {
      return { status: resp.status, text: normalized, via: "fetch" };
    }
    if (env.BROWSER && typeof env.BROWSER.quickAction === "function") {
      try {
        const rendered = await renderMarkdownText(env, url);
        const cleanRendered = rendered.replace(/\s+/g, " ").trim().slice(0, 200000);
        if (cleanRendered.length >= 100) {
          return { status: 200, text: cleanRendered, via: "browser" };
        }
      } catch {
        // Fall back to direct fetch result if browser rendering fails.
      }
    }
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    return { status: resp.status, text: normalized, via: "fetch" };
  } finally {
    clearTimeout(timer);
  }
}

export async function listWatchers(env: Env): Promise<WatcherSnapshotRow[]> {
  const db = await ensureOpsSchema(env);
  if (!db) {
    throw new Error("OPS_DB binding is not configured");
  }
  const res = await db
    .prepare("SELECT * FROM watcher_snapshots ORDER BY id ASC")
    .all<WatcherSnapshotRow>();
  return Array.isArray(res.results) ? res.results : [];
}

export interface WatcherCheckResult {
  id: string;
  name: string;
  url: string;
  ok: boolean;
  changed: boolean;
  baseline: boolean;
  status: number;
  via?: "fetch" | "browser";
  sha256?: string;
  error?: string;
}

/**
 * Checks public Australian psychiatry/health guideline pages stored in D1 and alerts Telegram on post-baseline changes.
 */
export async function checkWatchers(
  env: Env,
  options: { ids?: string[]; notify?: boolean } = {},
): Promise<{ ok: boolean; checked: number; changed: number; results: WatcherCheckResult[] }> {
  const db = await ensureOpsSchema(env);
  if (!db) {
    throw new Error("OPS_DB binding is not configured");
  }

  let watchers = await listWatchers(env);
  if (Array.isArray(options.ids) && options.ids.length > 0) {
    const idSet = new Set(options.ids.map((s) => s.trim()).filter(Boolean));
    watchers = watchers.filter((w) => idSet.has(w.id));
  }

  const results: WatcherCheckResult[] = [];
  let changedCount = 0;

  for (const w of watchers) {
    const now = new Date().toISOString();
    try {
      const fetched = await fetchWatcherContent(env, w.url);
      const hash = `${WATCHER_HASH_VERSION}:${await sha256Hex(fetched.text)}`;
      const snippet = redactSecrets(fetched.text.slice(0, 200));
      // A missing hash, or one stored in an older format, is a (re)baseline: record it, no alert.
      const isBaseline = !w.content_sha256 || !w.content_sha256.startsWith(`${WATCHER_HASH_VERSION}:`);
      const changed = !isBaseline && w.content_sha256 !== hash;
      const lastChangedAt = isBaseline || changed ? now : w.last_changed_at;

      await db
        .prepare(
          `UPDATE watcher_snapshots
           SET last_checked_at = ?, last_changed_at = ?, content_sha256 = ?, last_status = ?, last_error = NULL, snippet = ?
           WHERE id = ?`,
        )
        .bind(now, lastChangedAt, hash, fetched.status, snippet, w.id)
        .run();

      if (changed) {
        changedCount++;
        if (options.notify !== false) {
          await sendTelegramAlert(
            env,
            `Guideline update detected: ${w.name}\nURL: ${w.url}\nSHA-256: ${hash.slice(WATCHER_HASH_VERSION.length + 1, WATCHER_HASH_VERSION.length + 13)}...`,
            {
              category: "guideline_update",
              digestText: `Guideline update: ${w.name}`,
            },
          );
        }
      }

      results.push({
        id: w.id,
        name: w.name,
        url: w.url,
        ok: true,
        changed,
        baseline: isBaseline,
        status: fetched.status,
        via: fetched.via,
        sha256: hash,
      });
    } catch (err) {
      const errMsg = redactSecrets(err instanceof Error ? err.message : String(err)).slice(0, 240);
      await db
        .prepare("UPDATE watcher_snapshots SET last_checked_at = ?, last_status = 0, last_error = ? WHERE id = ?")
        .bind(now, errMsg, w.id)
        .run();
      results.push({
        id: w.id,
        name: w.name,
        url: w.url,
        ok: false,
        changed: false,
        baseline: false,
        status: 0,
        error: errMsg,
      });
    }
  }

  return {
    ok: results.every((r) => r.ok),
    checked: results.length,
    changed: changedCount,
    results,
  };
}
