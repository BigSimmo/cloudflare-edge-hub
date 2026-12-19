#!/usr/bin/env node
// B11 gate (JOSA-1020): the hub's Needs-you list must match Paperclip's open tasks assigned to josh, exactly.
// Run daily; the gate passes after 3 consecutive days of [PROOF] ... MATCH.
// Env: HUB_URL (default https://hub.joshsimpson.me), EDGE_HUB_TOKEN, PAPERCLIP_URL, PAPERCLIP_API_KEY, PAPERCLIP_COMPANY_ID.
// Prints identifiers only (never titles). Exit 0 = match, 1 = mismatch, 2 = could not read a side.
const env = process.env;
const need = ["EDGE_HUB_TOKEN", "PAPERCLIP_URL", "PAPERCLIP_API_KEY", "PAPERCLIP_COMPANY_ID"].filter((k) => !env[k]);
if (need.length) { console.log(`[PROOF] needs-you-parity: SKIPPED (missing ${need.join(", ")})`); process.exit(2); }
const hub = (env.HUB_URL || "https://hub.joshsimpson.me").replace(/\/+$/, "");
const pc = env.PAPERCLIP_URL.replace(/\/+$/, "");
const CLOSED = new Set(["done", "cancelled"]);

async function json(url, token) {
  const r = await fetch(url, { headers: { authorization: `Bearer ${token}`, accept: "application/json" }, redirect: "manual" });
  if (!r.ok) throw new Error(`${new URL(url).host} HTTP ${r.status}`);
  return r.json();
}
const rows = (v) => (Array.isArray(v) ? v : v?.issues ?? v?.items ?? v?.data ?? []);

try {
  const want = new Set();
  let ended = false;
  for (let page = 0; page < 40; page++) {
    const list = rows(await json(`${pc}/api/companies/${encodeURIComponent(env.PAPERCLIP_COMPANY_ID)}/issues?limit=500&offset=${page * 500}`, env.PAPERCLIP_API_KEY));
    let fresh = 0;
    for (const i of list) {
      const ref = i.identifier || i.id;
      if (want.has(ref)) continue;
      fresh++;
      if (i.assigneeUserId && !CLOSED.has(i.status)) want.add(ref);
    }
    if (!list.length || !fresh) { ended = true; break; }
  }
  if (!ended) throw new Error("Paperclip list longer than 20000 issues; not checked");
  const s = await json(`${hub}/hub-api/summary`, env.EDGE_HUB_TOKEN);
  const w = s?.needs_you?.waiting;
  if (!w || w.known !== true) { console.log("[PROOF] needs-you-parity: UNKNOWN (hub cannot read Paperclip assignments)"); process.exit(2); }
  const got = new Set(w.ids);
  const missing = [...want].filter((x) => !got.has(x)).sort();
  const extra = [...got].filter((x) => !want.has(x)).sort();
  const day = new Date().toLocaleDateString("en-AU", { timeZone: "Australia/Perth" });
  if (!missing.length && !extra.length && w.count === want.size) {
    console.log(`[PROOF] needs-you-parity ${day}: MATCH ${want.size} tasks (${[...want].sort().join(" ")})`);
    process.exit(0);
  }
  // The hub cache refreshes every 10 min, so a task changed in that window can differ once: re-run before calling it a fail.
  console.log(`[PROOF] needs-you-parity ${day}: MISMATCH paperclip=${want.size} hub=${w.count} missing=[${missing.join(" ")}] extra=[${extra.join(" ")}]`);
  process.exit(1);
} catch (e) {
  console.log(`[PROOF] needs-you-parity: ERROR ${String(e?.message || e).slice(0, 120)}`);
  process.exit(2);
}
