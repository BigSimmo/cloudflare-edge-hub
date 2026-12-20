import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { findPlaybook, playbookDetail, type Playbook } from "../src/playbooks.ts";
import { createDefaultDeps, runIncidentCycle, loadIncident, type IncidentState } from "../src/incidents.ts";
import type { Env } from "../src/types.ts";

function memoryKV(): KVNamespace {
  const store = new Map<string, string>();
  return {
    async get(k: string) { return store.get(k) ?? null; },
    async put(k: string, v: string) { store.set(k, String(v)); },
    async delete(k: string) { store.delete(k); },
    async list(o?: { prefix?: string }) { return { keys: [...store.keys()].filter((k) => k.startsWith(o?.prefix ?? "")).map((name) => ({ name })), list_complete: true, cursor: "" }; },
  } as unknown as KVNamespace;
}

function envWithEvents(events: Array<{ detail: string; title: string; eventId: string }>): Env {
  return {
    OAUTH_KV: memoryKV(),
    ALERTS_TO_PAPERCLIP: "true",
    HUB_STATE: {
      idFromName: () => "primary",
      get: () => ({ async recordAlertEvent(ev: { detail: string; title: string; eventId: string }) { events.push(ev); return {}; } }),
    },
  } as unknown as Env;
}

const inc = (key: string, repair_result: string | null): IncidentState => ({
  key, phase: "alerted", opened_at: Date.parse("2026-12-20T00:00:00Z"), repair_result, repaired_at: null, alerted_at: 1,
  alert_kind: "alert", alert_pending: true, closed_at: null, alert_times: [1], flap_alerted_at: null,
});

describe("findPlaybook", () => {
  it("maps keys to playbooks", () => {
    assert.equal(findPlaybook("checkin:ai-rules").id, "checkin-ai-rules");
    assert.ok(findPlaybook("checkin:ai-rules").autoAction);
    assert.equal(findPlaybook("monitor:paperclip-hub").id, "monitor-default");
    assert.ok(findPlaybook("monitor:paperclip-hub").autoAction);
    assert.equal(findPlaybook("monitor:github-webhook").id, "monitor-github-webhook");
    assert.equal(findPlaybook("checkin:github-webhook").id, "checkin-github-webhook");
    assert.equal(findPlaybook("checkin:github-webhook").autoAction, undefined);
    assert.equal(findPlaybook("checkin:hermes").id, "checkin-default");
    assert.equal(findPlaybook("checkin:hermes").autoAction, undefined);
    assert.equal(findPlaybook("weird").id, "generic");
  });
  it("every playbook has short steps for the agent and never asks Josh to press Retry", () => {
    for (const k of ["checkin:ai-rules", "monitor:x", "monitor:github-webhook", "checkin:github-webhook", "checkin:x", "x"]) {
      const pb = findPlaybook(k);
      assert.ok(pb.steps.length >= 2 && pb.steps.length <= 4, k);
      for (const s of pb.steps) {
        assert.ok(s.length <= 140, s);
        assert.doesNotMatch(s, /retry|press|josh/i);
      }
    }
  });
});

describe("repair uses the playbook autoAction", () => {
  it("runs the action once per incident (second failure alerts, never repairs again)", async () => {
    let calls = 0;
    const pb: Playbook = { id: "t", title: "t", steps: ["a", "b"], autoAction: async () => { calls++; return { result: "did a thing" }; } };
    const events: Array<{ detail: string; title: string; eventId: string }> = [];
    const env = envWithEvents(events);
    const deps = createDefaultDeps(env, [], () => pb);
    const key = "checkin:thing";
    const r1 = await runIncidentCycle(env, [{ key, ok: false }], deps, { nowMs: 1_000_000 });
    const r2 = await runIncidentCycle(env, [{ key, ok: false }], deps, { nowMs: 1_300_000 });
    const r3 = await runIncidentCycle(env, [{ key, ok: false }], deps, { nowMs: 1_600_000 });
    assert.equal(calls, 1);
    assert.deepEqual([r1.repairs, r2.repairs, r3.repairs], [1, 0, 0]);
    assert.equal(r2.alerts, 1);
    assert.equal((await loadIncident(env, key))?.repair_result, "did a thing");
  });
  it("a throwing autoAction is recorded as the repair result and does not throw", async () => {
    const pb: Playbook = { id: "t", title: "t", steps: ["a", "b"], autoAction: async () => { throw new Error("boom token=abc123"); } };
    const events: Array<{ detail: string; title: string; eventId: string }> = [];
    const env = envWithEvents(events);
    const deps = createDefaultDeps(env, [], () => pb);
    const res = await deps.repair("monitor:x");
    assert.match(res.result, /^repair error: boom/);
    const cycle = await runIncidentCycle(env, [{ key: "monitor:x", ok: false }], deps, { nowMs: 1_000_000 });
    assert.equal(cycle.errors, 0);
    assert.match((await loadIncident(env, "monitor:x"))?.repair_result ?? "", /repair error: boom/);
  });
  it("a playbook without an action is a recorded no-op naming the playbook", async () => {
    const env = envWithEvents([]);
    const res = await createDefaultDeps(env, []).repair("checkin:hermes");
    assert.equal(res.result, "no in-worker repair (playbook checkin-default)");
    assert.equal(res.ok, undefined);
  });
  it("a monitor with an unknown target keeps the not-configured result", async () => {
    const env = { ...envWithEvents([]), PAPERCLIP_PUBLIC_URL: "https://paperclip.example.test", OPENCLAW_PUBLIC_URL: "https://openclaw.example.test" } as Env;
    const res = await createDefaultDeps(env, []).repair("monitor:no-such-target");
    assert.equal(res.result, "no in-worker repair: target not configured");
  });
  it("ESTOP on: the action never runs", async () => {
    let calls = 0;
    const pb: Playbook = { id: "t", title: "t", steps: ["a", "b"], autoAction: async () => { calls++; return { result: "x" }; } };
    const env = envWithEvents([]);
    const out = await runIncidentCycle(env, [{ key: "checkin:thing", ok: false }], createDefaultDeps(env, [], () => pb), { nowMs: 1, estopped: true });
    assert.equal(out.skipped, "estop");
    assert.equal(calls, 0);
    assert.equal(await loadIncident(env, "checkin:thing"), null);
  });
});

describe("alert detail carries the playbook", () => {
  it("includes the playbook id, what was tried and the next steps, within the bound", async () => {
    const events: Array<{ detail: string; title: string; eventId: string }> = [];
    const env = envWithEvents(events);
    await createDefaultDeps(env, []).alert(inc("monitor:paperclip-hub", "re-probe failed (code=503)"), "alert");
    assert.equal(events.length, 1);
    const d = events[0].detail;
    assert.match(d, /Playbook monitor-default: tried re-probe failed \(code=503\)\. Next: 1\) /);
    assert.match(d, /2\) /);
    assert.ok(d.length <= 700);
  });
  it("playbookDetail says nothing was tried when there is no repair result", () => {
    assert.match(playbookDetail("checkin:hermes", null), /^Playbook checkin-default: tried nothing\. Next: 1\) /);
  });
});

describe("alert detail keeps the playbook", () => {
  it("truncates the impact line first, never the playbook id or steps", async () => {
    const { composeAlertDetail } = await import("../src/incidents.ts");
    const pb = playbookDetail("checkin:ai-rules", "pulled 3 rules");
    const out = composeAlertDetail("checkin:ai-rules failed at 2026-12-20T00:00:00.000Z. One automatic repair was tried (pulled 3 rules) and it was still failing afterwards.", "If this is down: " + "very long impact ".repeat(60), pb, 700);
    assert.ok(out.length <= 700);
    assert.ok(out.includes("Playbook checkin-ai-rules"), out);
    assert.ok(out.endsWith(pb), out);
  });
});
