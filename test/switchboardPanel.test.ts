import assert from "node:assert/strict";
import test from "node:test";
import { HUB_LOGIC_JS } from "../src/hubPage.ts";
import { switchboardWatchdogPanel } from "../src/hubPanels.ts";

const START = Date.UTC(2026, 11, 22);
const QUIET = 5 * 60_000;
const iso = (ms: number) => new Date(ms).toISOString();

test("the watchdog panel warns after five minutes even before a scheduled check opens the outage", () => {
  const heartbeat = { lastHeartbeatAt: iso(START), outageOpenedAt: null };
  assert.equal(switchboardWatchdogPanel(heartbeat, START + QUIET - 1), null);
  const warning = {
    title: "Switchboard watchdog", detail: "No heartbeat for at least five minutes", last_heartbeat_at: iso(START),
  };
  assert.deepEqual(switchboardWatchdogPanel(heartbeat, START + QUIET), warning);
  assert.deepEqual(switchboardWatchdogPanel({ ...heartbeat, outageOpenedAt: iso(START + QUIET) }, START + QUIET + 1), warning);
});

test("the watchdog is silent before a heartbeat and immediately after a renewed heartbeat", () => {
  assert.equal(switchboardWatchdogPanel(null, START), null);
  assert.equal(switchboardWatchdogPanel({ lastHeartbeatAt: iso(START + QUIET), outageOpenedAt: null }, START + QUIET), null);
  assert.equal(switchboardWatchdogPanel({ lastHeartbeatAt: iso(START + QUIET) }, START), null);
});

test("the watchdog excludes malformed timestamps and arbitrary stored text", () => {
  for (const lastHeartbeatAt of [undefined, 0, "2026-12-22", "<b>unknown</b>"]) {
    assert.equal(switchboardWatchdogPanel({ lastHeartbeatAt }, START + QUIET), null);
  }
  assert.deepEqual(switchboardWatchdogPanel({
    lastHeartbeatAt: iso(START), title: "arbitrary title", detail: "arbitrary detail",
  }, START + QUIET), {
    title: "Switchboard watchdog", detail: "No heartbeat for at least five minutes", last_heartbeat_at: iso(START),
  });
});

test("the summary counts an active Switchboard outage exactly once", () => {
  const { summaryProblemCount, summarySentence } = new Function(
    `${HUB_LOGIC_JS}; return { summaryProblemCount, summarySentence };`,
  )();
  const outage = switchboardWatchdogPanel({ lastHeartbeatAt: iso(START) }, START + QUIET);
  assert.ok(outage);
  assert.equal(summarySentence({ loaded: true, total: 7, problems: summaryProblemCount(0, outage) }), "1 problem needs a look.");
  assert.equal(summaryProblemCount(2, outage), 3);
  assert.equal(summarySentence({ loaded: true, total: 7, problems: summaryProblemCount(0, null) }), "All good: 7 systems checked.");
});
