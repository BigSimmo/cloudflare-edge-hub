/**
 * Central hub v1 (josh, 19 Dec 2026 "Yes to all recommendations" on the central hub design).
 *
 * Two pieces, both read-only for people:
 *  1. Agent check-ins: each agent, timer or service POSTs a small heartbeat to /api/checkin
 *     (Bearer EDGE_HUB_TOKEN). One row per agent in D1 (upsert), so the table never grows.
 *     Observed state lives here, never in the GitHub registry files.
 *  2. The hub page at hub.joshsimpson.me (and /hub on the edge host), behind Cloudflare Access.
 *     It shows only status: no mail text, no patient details, no secrets, no shift times.
 *     Every tile carries an "as of" time and greys out when stale.
 */
import type { Env } from "./types";
import { checkStoreSendPatientData, jsonResponse, parseBoundedJsonObject, redactSecrets } from "./security";
import { ensureOpsSchema } from "./opsDb";
import { getHubState } from "./state";
import { observedMonitorStatus } from "./monitorStatus";
import { readEstopState } from "./estop";
import { listBackups } from "./backups";
import { readPaperclipIssueCache } from "./paperclipIssueCache";
import type { DashboardAuthResult } from "./dashboard";

export const HUB_HOST = "hub.joshsimpson.me";
export const CHECKIN_MAX_AGENTS = 200;
export const CHECKIN_NOTE_MAX = 200;
const CHECKIN_STATUSES = new Set(["ok", "warn", "fail"]);
const CHECKIN_KINDS = new Set(["agent", "service", "timer", "host", "connection", "source"]);
const CHECKIN_LANES = new Set(["system", "personal", "work", "projects"]);
export const RULES_MAX_FILES = 24;
const RULE_KEY_RE = /^[A-Za-z0-9._-]{1,48}$/;
const RULE_HASH_RE = /^[a-f0-9]{7,64}$/i;
/** The canonical rules source posts kind "source" under this id (e.g. a GitHub Action on ai-rules main). */
export const RULES_SOURCE_ID = "ai-rules";
const ID_RE = /^[a-z0-9][a-z0-9._-]{0,47}$/;
const SHORT_RE = /^[A-Za-z0-9][A-Za-z0-9 ._:+@/-]{0,63}$/;

export const CHECKIN_SCHEMA = `CREATE TABLE IF NOT EXISTS agent_checkins (
    agent TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    host TEXT,
    version TEXT,
    rules_version TEXT,
    status TEXT NOT NULL,
    note TEXT,
    interval_min INTEGER NOT NULL,
    lane TEXT NOT NULL DEFAULT 'system',
    rules_json TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL
  )`;

export interface CheckinInput {
  agent: string;
  kind: string;
  host: string | null;
  version: string | null;
  rules_version: string | null;
  status: "ok" | "warn" | "fail";
  note: string | null;
  interval_min: number;
  lane: string;
  /** File name -> short content hash, e.g. {"global-rules.md":"a1b2c3d","SOUL.md":"..."}. JSON text in D1. */
  rules_json: string | null;
}

export interface CheckinRow extends CheckinInput {
  first_seen_at: string;
  last_seen_at: string;
}

export interface CheckinView extends CheckinRow {
  observed: "ok" | "warn" | "fail" | "stale";
  age_min: number | null;
}

function optShort(body: Record<string, unknown>, key: string): string | null {
  const v = body[key];
  if (v === undefined || v === null || v === "") return null;
  if (typeof v !== "string" || !SHORT_RE.test(v.trim())) throw new Error(`invalid_${key}`);
  return v.trim();
}

/** Validates a check-in body. Throws Error("invalid_<field>") or Error("patient_data_refused"). */
export function validateCheckin(body: Record<string, unknown>): CheckinInput {
  const agent = typeof body.agent === "string" ? body.agent.trim().toLowerCase() : "";
  if (!ID_RE.test(agent)) throw new Error("invalid_agent");
  const kind = typeof body.kind === "string" && body.kind ? body.kind : "agent";
  if (!CHECKIN_KINDS.has(kind)) throw new Error("invalid_kind");
  const status = typeof body.status === "string" ? body.status : "ok";
  if (!CHECKIN_STATUSES.has(status)) throw new Error("invalid_status");
  const intervalRaw = body.interval_min ?? 30;
  const interval_min = typeof intervalRaw === "number" && Number.isInteger(intervalRaw) ? intervalRaw : NaN;
  if (!(interval_min >= 1 && interval_min <= 1440)) throw new Error("invalid_interval_min");
  let note: string | null = null;
  if (body.note !== undefined && body.note !== null && body.note !== "") {
    if (typeof body.note !== "string") throw new Error("invalid_note");
    const trimmed = body.note.replace(/[\u0000-\u001f\u007f]/g, " ").trim().slice(0, CHECKIN_NOTE_MAX);
    if (checkStoreSendPatientData(trimmed).blocked) throw new Error("patient_data_refused");
    note = redactSecrets(trimmed);
  }
  const lane = typeof body.lane === "string" && body.lane ? body.lane : "system";
  if (!CHECKIN_LANES.has(lane)) throw new Error("invalid_lane");
  let rules_json: string | null = null;
  if (body.rules !== undefined && body.rules !== null) {
    const r = body.rules;
    if (typeof r !== "object" || Array.isArray(r)) throw new Error("invalid_rules");
    const entries = Object.entries(r as Record<string, unknown>);
    if (entries.length > RULES_MAX_FILES) throw new Error("invalid_rules");
    const clean: Record<string, string> = {};
    for (const [k, v] of entries.sort(([a], [b]) => a.localeCompare(b))) {
      if (!RULE_KEY_RE.test(k) || typeof v !== "string" || !RULE_HASH_RE.test(v)) throw new Error("invalid_rules");
      clean[k] = v.toLowerCase();
    }
    rules_json = JSON.stringify(clean);
  }
  return {
    agent,
    kind,
    lane,
    rules_json,
    host: optShort(body, "host"),
    version: optShort(body, "version"),
    rules_version: optShort(body, "rules_version"),
    status: status as CheckinInput["status"],
    note,
    interval_min,
  };
}

let checkinReadyDb: D1Database | null = null;

async function checkinDb(env: Env): Promise<D1Database | null> {
  const db = await ensureOpsSchema(env);
  if (!db) return null;
  if (checkinReadyDb !== db) {
    await db.prepare(CHECKIN_SCHEMA).run();
    checkinReadyDb = db;
  }
  return db;
}

export async function recordCheckin(env: Env, input: CheckinInput, nowMs = Date.now()): Promise<CheckinRow> {
  const db = await checkinDb(env);
  if (!db) throw new Error("ops_db_unavailable");
  const existing = await db.prepare("SELECT first_seen_at FROM agent_checkins WHERE agent = ?").bind(input.agent).first<{ first_seen_at: string }>();
  if (!existing) {
    const count = await db.prepare("SELECT COUNT(*) AS n FROM agent_checkins").first<{ n: number }>();
    if (Number(count?.n ?? 0) >= CHECKIN_MAX_AGENTS) throw new Error("too_many_agents");
  }
  const now = new Date(nowMs).toISOString();
  const first = existing?.first_seen_at ?? now;
  await db
    .prepare(
      `INSERT INTO agent_checkins (agent, kind, host, version, rules_version, status, note, interval_min, lane, rules_json, first_seen_at, last_seen_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(agent) DO UPDATE SET kind = excluded.kind, host = excluded.host, version = excluded.version,
         rules_version = excluded.rules_version, status = excluded.status, note = excluded.note,
         interval_min = excluded.interval_min, lane = excluded.lane, rules_json = excluded.rules_json,
         last_seen_at = excluded.last_seen_at`,
    )
    .bind(input.agent, input.kind, input.host, input.version, input.rules_version, input.status, input.note, input.interval_min, input.lane, input.rules_json, first, now)
    .run();
  return { ...input, first_seen_at: first, last_seen_at: now };
}

/** A check-in is stale once twice its expected interval has passed with no new heartbeat. */
export function observeCheckin(row: CheckinRow, nowMs: number): CheckinView {
  const seen = Date.parse(row.last_seen_at);
  const ageMs = Number.isFinite(seen) ? nowMs - seen : NaN;
  const age_min = Number.isFinite(ageMs) ? Math.max(0, Math.round(ageMs / 60000)) : null;
  const stale = !Number.isFinite(ageMs) || ageMs > row.interval_min * 2 * 60000;
  return { ...row, observed: stale ? "stale" : row.status, age_min };
}

export async function listCheckins(env: Env, nowMs = Date.now()): Promise<CheckinView[] | null> {
  const db = await checkinDb(env);
  if (!db) return null;
  const res = await db.prepare("SELECT * FROM agent_checkins ORDER BY agent LIMIT ?").bind(CHECKIN_MAX_AGENTS).all<CheckinRow>();
  return (res.results || []).map((r) => observeCheckin(r, nowMs));
}

export async function handleCheckinPost(request: Request, env: Env): Promise<Response> {
  let body: Record<string, unknown>;
  try {
    body = (await parseBoundedJsonObject(request, 4096)) as Record<string, unknown>;
  } catch {
    return jsonResponse({ error: "invalid_json" }, 400);
  }
  let input: CheckinInput;
  try {
    input = validateCheckin(body);
  } catch (err) {
    const code = err instanceof Error ? err.message : "invalid";
    return jsonResponse({ error: code }, code === "patient_data_refused" ? 422 : 400);
  }
  try {
    const row = await recordCheckin(env, input);
    return jsonResponse({ ok: true, agent: row.agent, last_seen_at: row.last_seen_at });
  } catch (err) {
    const code = err instanceof Error ? err.message : "error";
    return jsonResponse({ error: code }, code === "too_many_agents" ? 429 : 503);
  }
}

type Tile = { ok: boolean; as_of: string | null; error?: string };

async function safe<T>(fn: () => Promise<T>): Promise<{ value: T | null; error?: string }> {
  try {
    return { value: await fn() };
  } catch (err) {
    return { value: null, error: redactSecrets(err instanceof Error ? err.message : String(err)).slice(0, 120) };
  }
}

/** Read-only summary for the hub page. Counts and states only. */
export async function buildHubSummary(env: Env, nowMs = Date.now()) {
  const nowIso = new Date(nowMs).toISOString();
  const [checkins, summary, estop, backups, cache] = await Promise.all([
    safe(() => listCheckins(env, nowMs)),
    safe(() => getHubState(env).getSummary()),
    safe(() => readEstopState(env, nowMs)),
    safe(() => listBackups(env, 1)),
    safe(() => readPaperclipIssueCache(env)),
  ]);

  const allCheckins = checkins.value ?? [];
  const agentItems = allCheckins.filter((a) => a.kind === "agent" || a.kind === "host" || a.kind === "timer");
  const agents: Tile & { items: CheckinView[]; stale: number; failing: number } = {
    ok: checkins.value !== null && agentItems.every((a) => a.observed === "ok"),
    as_of: nowIso,
    items: agentItems,
    stale: agentItems.filter((a) => a.observed === "stale").length,
    failing: agentItems.filter((a) => a.observed === "fail").length,
    ...(checkins.error || checkins.value === null ? { error: checkins.error ?? "ops_db_unavailable" } : {}),
  };
  const rules = compareRules(allCheckins, nowIso);
  const connectionCheckins = allCheckins.filter((a) => a.kind === "connection" || a.kind === "service");

  const monitorRows = summary.value?.monitors ?? [];
  const monitorItems = monitorRows
    .map((m) => ({ target: m.target, status: observedMonitorStatus(m, nowMs), last_checked_at: m.last_checked_at }))
    .filter((m) => m.status !== "retired");
  const newestCheck = monitorItems.map((m) => m.last_checked_at).filter(Boolean).sort().pop() ?? null;
  const monitors: Tile & { items: typeof monitorItems; up: number } = {
    ok: summary.value !== null && monitorItems.every((m) => m.status === "up"),
    as_of: newestCheck,
    items: monitorItems,
    up: monitorItems.filter((m) => m.status === "up").length,
    ...(summary.error ? { error: summary.error } : {}),
  };

  const connItems = [
    ...monitorItems.map((m) => ({ name: m.target, via: "edge monitor", lane: "system", status: m.status === "up" ? "ok" : m.status === "stale" || m.status === "unknown" ? "stale" : m.status === "degraded" ? "warn" : "fail", as_of: m.last_checked_at })),
    ...connectionCheckins.map((c) => ({ name: c.agent, via: c.host ?? "check-in", lane: c.lane, status: c.observed, as_of: c.last_seen_at })),
  ];
  const connections: Tile & { items: typeof connItems; ok_count: number } = {
    ok: summary.value !== null && checkins.value !== null && connItems.every((c) => c.status === "ok"),
    as_of: nowIso,
    items: connItems,
    ok_count: connItems.filter((c) => c.status === "ok").length,
  };

  const inbox: Tile & { queued: number | null } = {
    ok: summary.value !== null && (summary.value.inboxQueued ?? 0) <= 50,
    as_of: nowIso,
    queued: summary.value?.inboxQueued ?? null,
  };

  const estopTile: Tile & { stopped: boolean; reason: string | null } = {
    ok: estop.value !== null && !estop.value.stopped && !estop.value.corrupt,
    as_of: nowIso,
    stopped: estop.value ? Boolean(estop.value.stopped || estop.value.corrupt) : true,
    reason: estop.value?.stopped ? redactSecrets(String(estop.value.reason || "")).slice(0, 120) : null,
  };

  const newest = backups.value?.[0] ?? null;
  const backupAgeH = newest ? (nowMs - Date.parse(newest.created_at)) / 3600000 : null;
  const backupTile: Tile & { newest_at: string | null; age_hours: number | null } = {
    ok: backupAgeH !== null && backupAgeH <= 36,
    as_of: nowIso,
    newest_at: newest?.created_at ?? null,
    age_hours: backupAgeH === null ? null : Math.round(backupAgeH * 10) / 10,
    ...(backups.error ? { error: backups.error } : {}),
  };

  const byStatus: Record<string, number> = {};
  for (const issue of cache.value?.issues ?? []) {
    const s = issue.status || "unknown";
    byStatus[s] = (byStatus[s] ?? 0) + 1;
  }
  const paperclip: Tile & { by_status: Record<string, number>; total: number | null } = {
    ok: cache.value !== null && (byStatus.blocked ?? 0) === 0,
    as_of: cache.value ? new Date(cache.value.built_at).toISOString() : null,
    by_status: byStatus,
    total: cache.value?.count ?? null,
    ...(cache.value === null ? { error: cache.error ?? "cache_empty" } : {}),
  };

  const tiles = { agents, connections, rules, monitors, inbox, estop: estopTile, backups: backupTile, paperclip };
  const problems = Object.entries(tiles)
    .filter(([, t]) => !t.ok)
    .map(([k]) => k);
  return { ok: problems.length === 0, generated_at: nowIso, problems, tiles };
}

/**
 * Rules alignment: every agent that reports rule-file hashes is compared with the canonical source
 * (check-in id "ai-rules", kind "source"). A file is "drift" when the hash differs, "missing" when the
 * source has it but the agent did not report it. Agents that report no hashes are "unreported".
 */
export function compareRules(rows: CheckinView[], nowIso: string) {
  const parse = (j: string | null): Record<string, string> | null => {
    if (!j) return null;
    try {
      const v = JSON.parse(j);
      return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, string>) : null;
    } catch {
      return null;
    }
  };
  const source = rows.find((r) => r.agent === RULES_SOURCE_ID && r.kind === "source") ?? null;
  const canonical = source ? parse(source.rules_json) : null;
  const items = rows
    .filter((r) => r.kind !== "source" && r.kind !== "connection" && r.kind !== "service")
    .map((r) => {
      const mine = parse(r.rules_json);
      if (!mine) return { agent: r.agent, state: "unreported" as const, drift: [] as string[], missing: [] as string[], rules_version: r.rules_version };
      if (!canonical) return { agent: r.agent, state: "no_source" as const, drift: [], missing: [], rules_version: r.rules_version };
      const drift = Object.keys(mine).filter((k) => k in canonical && canonical[k] !== mine[k]);
      const missing = Object.keys(canonical).filter((k) => !(k in mine));
      return { agent: r.agent, state: drift.length ? ("drift" as const) : ("aligned" as const), drift, missing, rules_version: r.rules_version };
    });
  return {
    ok: canonical !== null && items.length > 0 && items.every((i) => i.state === "aligned"),
    as_of: source ? source.last_seen_at : nowIso,
    source_version: source?.rules_version ?? null,
    source_files: canonical ? Object.keys(canonical).length : 0,
    items,
    ...(canonical ? {} : { error: "no canonical ai-rules check-in yet" }),
  };
}

/** On the hub hostname only the hub page, its one JSON route and /health are served. */
export function hubHostRouteAllowed(method: string, path: string): boolean {
  if (method !== "GET" && method !== "HEAD") return false;
  return path === "/" || path === "/hub" || path === "/hub-api/summary" || path === "/health";
}

export async function handleHubRoute(request: Request, env: Env, url: URL, auth: DashboardAuthResult): Promise<Response> {
  const method = request.method;
  if (method !== "GET" && method !== "HEAD") return jsonResponse({ error: "method_not_allowed" }, 405, { allow: "GET, HEAD" });
  if (url.pathname === "/hub-api/summary") return jsonResponse(await buildHubSummary(env));
  const nonce = crypto.randomUUID().replace(/-/g, "");
  const resp = renderHubHtml(nonce, auth);
  return method === "HEAD" ? new Response(null, { status: resp.status, headers: resp.headers }) : resp;
}

export function renderHubHtml(nonce: string, auth: DashboardAuthResult): Response {
  const csp = [
    "default-src 'none'",
    `script-src 'nonce-${nonce}'`,
    `style-src 'nonce-${nonce}'`,
    "connect-src 'self'",
    "img-src 'self' data:",
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join("; ");
  const who = JSON.stringify(auth.via === "access" ? auth.user : "bearer token").replace(/</g, "\\u003c").replace(/>/g, "\\u003e");
  const html = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="light dark"><meta name="robots" content="noindex, nofollow"><title>Josh's hub</title>
<style nonce="${nonce}">
:root{--bg:#f5f6f8;--card:#fff;--text:#111827;--muted:#6b7280;--line:#e5e7eb;--ok:#15803d;--warn:#b45309;--bad:#b91c1c;--stale:#9ca3af}
@media (prefers-color-scheme:dark){:root{--bg:#0f1115;--card:#181b21;--text:#e5e7eb;--muted:#9ca3af;--line:#2a2f37}}
*{box-sizing:border-box}body{margin:0;font:15px/1.45 system-ui,-apple-system,Segoe UI,sans-serif;background:var(--bg);color:var(--text)}
header{padding:20px 20px 8px}h1{margin:0;font-size:22px}.sub{color:var(--muted);font-size:13px}
.lane{padding:4px 20px 0;font-size:12px;font-weight:600;text-transform:uppercase;letter-spacing:.06em;color:var(--muted);margin-top:14px}
.grid{display:grid;gap:12px;padding:8px 20px;grid-template-columns:repeat(auto-fill,minmax(260px,1fr))}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px}
.card h2{margin:0 0 6px;font-size:15px;display:flex;justify-content:space-between;gap:8px}
.big{font-size:26px;font-weight:650}.asof{color:var(--muted);font-size:12px;margin-top:6px}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:6px;vertical-align:middle}
.ok{background:var(--ok)}.warn{background:var(--warn)}.fail{background:var(--bad)}.stale{background:var(--stale)}
.card.is-stale{opacity:.55}.card.todo{border-style:dashed;color:var(--muted)}
ul{margin:6px 0 0;padding:0;list-style:none}li{padding:3px 0;border-top:1px solid var(--line);font-size:13px;display:flex;justify-content:space-between;gap:8px}
li:first-child{border-top:0}.m{color:var(--muted)}#banner{margin:8px 20px;padding:10px 12px;border-radius:10px;font-weight:600}
</style></head><body>
<header><h1>Josh's hub</h1><div class="sub">Read-only preview. Signed in as <span id="who"></span>. Refreshes every minute. <span id="gen"></span></div></header>
<div id="banner" role="status">Loading…</div>
<div class="lane">⚙️ System</div><div class="grid" id="system"></div>
<div class="lane">🗺️ System map</div><div class="grid">
<div class="card"><h2>☁️ Cloud centre</h2><ul><li>Edge Hub<span class="m">status, check-ins, inbox</span></li><li>Paperclip (GCP VM)<span class="m">agent tasks</span></li><li>R2 + D1<span class="m">backups, library index</span></li></ul></div>
<div class="card"><h2>🤖 Agents</h2><ul><li>Hermes Cloud<span class="m">coordinator</span></li><li>Hermes Local<span class="m">PC hands, mail</span></li><li>OpenClaw Cloud / Local<span class="m">browser worker</span></li><li>Codex · Claude · Dot · Antigravity<span class="m">code, review, chat</span></li></ul></div>
<div class="card"><h2>🧭 Homes</h2><ul><li>Rules<span class="m">ai-rules on GitHub</span></li><li>Files<span class="m">Google Drive</span></li><li>Docs<span class="m">Notion</span></li><li>Memory<span class="m">Supermemory</span></li><li>Your to-dos<span class="m">Todoist</span></li></ul></div>
</div>
<div class="lane">👤 Personal · 🏥 Work · 🚀 Projects</div>
<div class="grid">
<div class="card todo"><h2>📅 Calendars</h2>Not connected yet. Will show busy/free only, no event details.</div>
<div class="card todo"><h2>✉️ Mail</h2>Not connected yet. Counts only, never message text.</div>
<div class="card todo"><h2>📁 Google Drive</h2>Not connected yet. Folder links for Personal, Work, Projects, System, Library, Archive.</div>
<div class="card todo"><h2>📚 Library search</h2>Not connected yet (R2 + AI Search index status).</div>
</div>
<script nonce="${nonce}">
const WHO=${who};document.getElementById("who").textContent=WHO;
const STALE_MS=15*60*1000;
function el(t,c,txt){const e=document.createElement(t);if(c)e.className=c;if(txt!=null)e.textContent=txt;return e}
function dot(s){return el("span","dot "+(s==="ok"||s==="up"?"ok":s==="stale"||s==="unknown"?"stale":s==="warn"||s==="degraded"?"warn":"fail"))}
function when(iso){if(!iso)return"no data";const d=new Date(iso);return d.toLocaleString(undefined,{dateStyle:"medium",timeStyle:"short"})}
function card(title,tile,big,rows){const c=el("div","card");const h=el("h2");h.append(el("span",null,title));const s=el("span");s.append(dot(tile.ok?"ok":"fail"));h.append(s);c.append(h);
 if(big!=null)c.append(el("div","big",big));if(tile.error)c.append(el("div","m","Could not read: "+tile.error));
 if(rows&&rows.length){const u=el("ul");for(const r of rows){const li=el("li");const l=el("span");l.append(dot(r[1]),document.createTextNode(r[0]));li.append(l,el("span","m",r[2]||""));u.append(li)}c.append(u)}
 const old=!tile.as_of||Date.now()-Date.parse(tile.as_of)>STALE_MS;if(old)c.classList.add("is-stale");
 c.append(el("div","asof","As of "+when(tile.as_of)+(old?" (stale)":"")));return c}
async function load(){
 const b=document.getElementById("banner");
 try{const r=await fetch("/hub-api/summary",{credentials:"same-origin",headers:{accept:"application/json"}});if(!r.ok)throw new Error("HTTP "+r.status);
  const d=await r.json();const t=d.tiles;const g=document.getElementById("system");g.replaceChildren();
  b.textContent=d.ok?"✅ All systems normal":"⚠️ Needs a look: "+d.problems.join(", ");b.style.background=d.ok?"rgba(21,128,61,.12)":"rgba(185,28,28,.12)";
  g.append(card("🤖 Agent check-ins",t.agents,t.agents.items.length?(t.agents.items.length-t.agents.stale-t.agents.failing)+" / "+t.agents.items.length+" fresh":"None yet",
   t.agents.items.map(a=>[a.agent,a.observed,(a.age_min==null?"":a.age_min+" min ago")+(a.rules_version?" · rules "+a.rules_version:"")])));
  g.append(card("🔌 Connections",t.connections,t.connections.ok_count+" / "+t.connections.items.length+" healthy",t.connections.items.map(c=>[c.name+" ("+c.lane+")",c.status,c.via])));
  const ri=t.rules.items||[];g.append(card("📜 Rules alignment",t.rules,t.rules.source_files?ri.filter(i=>i.state==="aligned").length+" / "+ri.length+" aligned":"Waiting for source",
   ri.map(i=>[i.agent,i.state==="aligned"?"ok":i.state==="drift"?"fail":"stale",i.state==="drift"?"differs: "+i.drift.join(", "):i.state.replace("_"," ")+(i.missing.length?" · missing "+i.missing.length:"")])));
  g.append(card("🌐 Monitors",t.monitors,t.monitors.up+" / "+t.monitors.items.length+" up",t.monitors.items.map(m=>[m.target,m.status,""])));
  const pc=t.paperclip.by_status||{};g.append(card("📋 Paperclip tasks",t.paperclip,t.paperclip.total==null?"—":(pc.blocked||0)+" blocked",
   ["in_progress","todo","in_review","blocked"].filter(k=>pc[k]).map(k=>[k.replace("_"," "),k==="blocked"?"warn":"ok",String(pc[k])])));
  g.append(card("💾 Backups",t.backups,t.backups.age_hours==null?"None found":t.backups.age_hours+" h old",[]));
  g.append(card("🛑 Emergency stop",t.estop,t.estop.stopped?"STOPPED":"Off",t.estop.reason?[["reason","fail",t.estop.reason]]:[]));
  g.append(card("📥 Edge inbox",t.inbox,t.inbox.queued==null?"—":t.inbox.queued+" queued",[]));
  document.getElementById("gen").textContent="Last refresh "+when(d.generated_at)+".";
 }catch(e){b.textContent="⚠️ Could not load status ("+e.message+")";b.style.background="rgba(185,28,28,.12)"}}
load();setInterval(load,60000);
</script></body></html>`;
  return new Response(html, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": csp,
      "x-content-type-options": "nosniff",
      "referrer-policy": "no-referrer",
      "x-robots-tag": "noindex, nofollow",
    },
  });
}
