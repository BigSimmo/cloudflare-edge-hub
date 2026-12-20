#!/usr/bin/env node
// B8 gate live proof (JOSA-1141). Run by the hub thread on deploy day, never in CI.
//
// Posts ONE heartbeat for test id `b8-gate-test` (kind connection, interval 5 min), so it
// goes stale after 2x the interval (10 min). It then polls the token-authenticated read route
// GET /hub-api/summary (same Bearer EDGE_HUB_TOKEN as /api/checkin, edge host; not the owner-only hub host) until:
//   1. tiles.connections.items shows the id as a fault (status stale/fail) once more than 2x the interval has passed, and
//   2. incidents.open holds exactly one incident for `checkin:b8-gate-test`, in state `alerted`
//      (one repair cycle done, one alert raised; the engine alerts once per incident).
// Retires that heartbeat once polling finishes, using the timestamp returned by the first POST.
// The token is read from env EDGE_HUB_TOKEN and never printed; response bodies are never printed.
import { pathToFileURL } from "node:url";

export const TEST_ID = "b8-gate-test";
export const INTERVAL_MIN = 5;
export const INCIDENT_KEY = `checkin:${TEST_ID}`;
const DEFAULT_BASE = "https://edge.joshsimpson.me";
const FAULT = new Set(["stale", "fail"]);

export function parseArgs(argv) {
  const out = { baseUrl: DEFAULT_BASE, dryRun: false, timeoutMin: 20 };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dry-run") out.dryRun = true;
    else if (a === "--base-url") out.baseUrl = String(argv[++i] ?? "").replace(/\/+$/, "");
    else if (a === "--timeout-min") out.timeoutMin = Number(argv[++i]);
    else throw new Error(`unknown argument ${a}`);
  }
  if (!/^https?:\/\/[^/\s]+$/.test(out.baseUrl)) throw new Error("--base-url must be an origin like https://host");
  if (!(out.timeoutMin > 0 && out.timeoutMin <= 120)) throw new Error("--timeout-min must be between 0 and 120");
  return out;
}

export function planCalls(baseUrl) {
  return [
    `POST ${baseUrl}/api/checkin  Authorization: Bearer <EDGE_HUB_TOKEN>  {"agent":"${TEST_ID}","kind":"connection","interval_min":${INTERVAL_MIN},"status":"ok"}  (once)`,
    `GET  ${baseUrl}/hub-api/summary  Authorization: Bearer <EDGE_HUB_TOKEN>  (poll every 30 s, up to the timeout)`,
    `Pass when the id shows stale/fail after ${2 * INTERVAL_MIN} min and exactly one open incident ${INCIDENT_KEY} is in state alerted.`,
    `POST ${baseUrl}/api/checkin  Authorization: Bearer <EDGE_HUB_TOKEN>  {"agent":"${TEST_ID}","status":"retired","last_seen_at":"<check-in receipt timestamp>"}  (after polling finishes)`,
  ];
}

const finish = (pass, detail, elapsedMin) => ({ pass, detail, elapsedMin, line: `[PROOF] b8-gate-live: ${pass ? "PASS" : "FAIL"} ${detail}` });

export async function runProof({
  baseUrl = DEFAULT_BASE, token = "", timeoutMin = 20, fetchImpl = fetch, now = Date.now,
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)), pollMs = 30_000, log = () => {},
}) {
  if (!token) return finish(false, "EDGE_HUB_TOKEN is not set (nothing was called)", 0);
  const headers = { authorization: `Bearer ${token}`, "content-type": "application/json" };
  const start = now();
  const elapsed = () => (now() - start) / 60000;
  let post;
  try {
    post = await fetchImpl(`${baseUrl}/api/checkin`, {
      method: "POST", headers,
      body: JSON.stringify({ agent: TEST_ID, kind: "connection", interval_min: INTERVAL_MIN, status: "ok" }),
    });
  } catch {
    return finish(false, "check-in request failed (network error)", 0);
  }
  if (!post.ok) return finish(false, `check-in rejected (HTTP ${post.status})`, 0);
  const receipt = await post.json().catch(() => null);
  const seenAt = receipt?.last_seen_at;
  if (typeof seenAt !== "string" || !Number.isFinite(Date.parse(seenAt))) {
    return finish(false, "check-in receipt is missing its timestamp; retirement could not be attempted", elapsed());
  }
  log(`check-in posted for ${TEST_ID}; waiting for it to pass ${2 * INTERVAL_MIN} min`);

  const result = await pollProof({ baseUrl, headers, fetchImpl, timeoutMin, elapsed, sleep, pollMs, log, seenAt });
  let retirementError;
  try {
    const retired = await fetchImpl(`${baseUrl}/api/checkin`, {
      method: "POST", headers, signal: AbortSignal.timeout(10_000),
      body: JSON.stringify({ agent: TEST_ID, status: "retired", last_seen_at: seenAt }),
    });
    if (!retired.ok) retirementError = `HTTP ${retired.status}`;
  } catch {
    retirementError = "network error";
  }
  return retirementError
    ? finish(false, `${result.detail}; proof check-in retirement failed (${retirementError})`, result.elapsedMin)
    : result;
}

async function pollProof({ baseUrl, headers, fetchImpl, timeoutMin, elapsed, sleep, pollMs, log, seenAt }) {
  let lastStatus = "unknown";
  let lastIncidents = 0;
  let sawFault = false;
  while (elapsed() < timeoutMin) {
    await sleep(pollMs);
    let res;
    try {
      res = await fetchImpl(`${baseUrl}/hub-api/summary`, { method: "GET", headers: { authorization: headers.authorization } });
    } catch {
      log("poll: network error, retrying");
      continue;
    }
    if (res.status === 401 || res.status === 403) return finish(false, `read route rejected the token (HTTP ${res.status})`, elapsed());
    if (!res.ok) { log(`poll: HTTP ${res.status}, retrying`); continue; }
    let body;
    try { body = await res.json(); } catch { log("poll: unreadable reply, retrying"); continue; }
    const item = (body?.tiles?.connections?.items ?? []).find((i) => i?.name === TEST_ID && i?.source === "checkin");
    if (item && item.as_of !== seenAt) {
      return finish(false, "proof check-in was replaced while polling", elapsed());
    }
    lastStatus = typeof item?.status === "string" ? item.status : "missing";
    const mins = elapsed();
    sawFault = mins > 2 * INTERVAL_MIN && FAULT.has(lastStatus);
    const mine = (body?.incidents?.open ?? []).filter((i) => i?.key === INCIDENT_KEY);
    lastIncidents = mine.length;
    log(`poll t=${mins.toFixed(1)} min: tile ${lastStatus}, incidents ${mine.length}${mine[0] ? ` (${String(mine[0].state)})` : ""}`);
    if (!sawFault) continue;
    if (mine.length > 1) return finish(false, `${mine.length} incidents for ${INCIDENT_KEY}, expected exactly 1`, mins);
    if (mine.length === 1 && mine[0].state === "alerted") {
      return finish(true, `${TEST_ID} stale after ${mins.toFixed(1)} min; 1 incident for ${INCIDENT_KEY} alerted after one repair cycle`, mins);
    }
  }
  return finish(false, `timeout after ${timeoutMin} min (last tile status ${lastStatus}, ${lastIncidents} incident(s) for ${INCIDENT_KEY}, fault seen: ${sawFault})`, elapsed());
}

async function main() {
  let args;
  try { args = parseArgs(process.argv.slice(2)); } catch (e) {
    console.log(`[PROOF] b8-gate-live: FAIL ${e.message}`);
    process.exit(2);
  }
  if (args.dryRun) {
    for (const l of planCalls(args.baseUrl)) console.log(`[dry-run] ${l}`);
    console.log("[PROOF] b8-gate-live: DRY-RUN no calls made");
    return;
  }
  const r = await runProof({ baseUrl: args.baseUrl, token: process.env.EDGE_HUB_TOKEN ?? "", timeoutMin: args.timeoutMin, log: (l) => console.log(l) });
  console.log(r.line);
  process.exit(r.pass ? 0 : 1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
