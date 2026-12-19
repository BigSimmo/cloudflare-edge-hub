#!/usr/bin/env node
// B8 live proof (JOSA-1141): a silenced check-in must go red and open exactly one incident alert.
//
//   EDGE_HUB_TOKEN=... node scripts/proof-b8-gate-live.mjs [--base-url URL] [--dry-run] [--timeout-min N]
//
// Posts ONE check-in for `b8-gate-test` (kind connection, interval 5 min) to /api/checkin, then polls the
// token-authenticated GET /hub-api/summary (edge host, Bearer EDGE_HUB_TOKEN; NOT the owner-only hub host)
// until past 2x the interval. Passes when tiles.connections shows the check-in stale and incidents.open
// holds exactly one `checkin:b8-gate-test` incident in state "alerted".
// Never prints the token or any response body. Last line: `[PROOF] b8-gate-live: PASS|FAIL <details>`.
// Cleanup: no route deletes a check-in row, so it is left to age out (see HUB.md).
import { pathToFileURL } from "node:url";

export const AGENT = "b8-gate-test";
export const INTERVAL_MIN = 5;
const INCIDENT_KEY = `checkin:${AGENT}`;
const MIN = 60_000;

export function parseArgs(argv) {
  const out = { baseUrl: "https://edge.joshsimpson.me", dryRun: false, timeoutMin: 20 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dry-run") out.dryRun = true;
    else if (a === "--base-url") out.baseUrl = String(argv[++i] ?? "");
    else if (a === "--timeout-min") out.timeoutMin = Number(argv[++i]);
    else throw new Error(`unknown argument ${a}`);
  }
  out.baseUrl = out.baseUrl.replace(/\/+$/, "");
  if (!/^https?:\/\//.test(out.baseUrl)) throw new Error("--base-url must be http(s)");
  if (!(out.timeoutMin > 0)) throw new Error("--timeout-min must be a positive number");
  return out;
}

/** Returns { pass, line }. All I/O is injectable: fetch, now (ms), sleep (ms), log. */
export async function runProof(opts) {
  const {
    baseUrl, token = "", dryRun = false, timeoutMin = 20, pollSec = 30,
    fetch: fetchFn = globalThis.fetch, now = Date.now,
    sleep = (ms) => new Promise((r) => setTimeout(r, ms)), log = (s) => console.log(s),
  } = opts;
  const done = (pass, detail) => ({ pass, line: `[PROOF] b8-gate-live: ${pass ? "PASS" : "FAIL"} ${detail}` });

  if (dryRun) {
    log(`dry-run: would POST ${baseUrl}/api/checkin for ${AGENT} (connection, ${INTERVAL_MIN} min), then poll GET ${baseUrl}/hub-api/summary for up to ${timeoutMin} min`);
    return done(true, "dry-run, no requests made");
  }
  if (!token) return done(false, "EDGE_HUB_TOKEN is not set");

  const headers = { authorization: `Bearer ${token}` };
  const startedAt = now();
  const deadline = startedAt + timeoutMin * MIN;
  const earliest = startedAt + 2 * INTERVAL_MIN * MIN;

  try {
    const res = await fetchFn(`${baseUrl}/api/checkin`, {
      method: "POST",
      headers: { ...headers, "content-type": "application/json" },
      body: JSON.stringify({ agent: AGENT, kind: "connection", status: "ok", interval_min: INTERVAL_MIN, note: "B8 gate proof (JOSA-1141); goes silent on purpose" }),
    });
    if (!res.ok) return done(false, `check-in rejected (HTTP ${res.status})`);
  } catch {
    return done(false, "check-in request failed (network error)");
  }
  log(`posted check-in for ${AGENT}; waiting past 2x ${INTERVAL_MIN} min before checking`);

  if (earliest > deadline) return done(false, `timeout: --timeout-min ${timeoutMin} is shorter than 2x the ${INTERVAL_MIN} min interval`);
  await sleep(Math.max(0, earliest - now()));

  let last = "no successful read";
  for (;;) {
    let summary = null;
    try {
      const res = await fetchFn(`${baseUrl}/hub-api/summary`, { method: "GET", headers });
      if (res.ok) summary = await res.json();
      else last = `read failed (HTTP ${res.status})`;
    } catch {
      last = "read failed (network or parse error)";
    }
    if (summary) {
      const item = (summary?.tiles?.connections?.items ?? []).find((c) => c?.name === AGENT);
      const observed = item?.status ?? "missing";
      const matches = (summary?.incidents?.open ?? []).filter((i) => i?.key === INCIDENT_KEY);
      const stale = observed === "stale" || observed === "fail";
      if (matches.length > 1) return done(false, `expected exactly one incident for ${INCIDENT_KEY}, found ${matches.length}`);
      if (stale && matches.length === 1 && matches[0].state === "alerted") {
        const mins = Math.round((now() - startedAt) / MIN);
        return done(true, `${AGENT} went ${observed} and exactly one incident is alerted (${INCIDENT_KEY}) after ${mins} min; row left to age out`);
      }
      last = `connection=${observed}${stale ? "" : " (not stale)"} incidents=${matches.length === 0 ? "none" : matches[0].state}`;
    }
    if (now() + pollSec * 1000 > deadline) return done(false, `timeout after ${timeoutMin} min: ${last}`);
    await sleep(pollSec * 1000);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  let args;
  try {
    args = parseArgs(process.argv.slice(2));
  } catch (e) {
    console.log(`[PROOF] b8-gate-live: FAIL ${e.message}`);
    process.exit(1);
  }
  const r = await runProof({ ...args, token: process.env.EDGE_HUB_TOKEN ?? "" });
  console.log(r.line);
  process.exit(r.pass ? 0 : 1);
}
