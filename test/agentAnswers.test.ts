import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { answerOf, readAgentAnswers, saveAgentAnswers, withAnswer } from "../src/agentAnswers.ts";
import type { AgentHealth, HealthReport } from "../src/health.ts";
import type { Env } from "../src/types.ts";

const agent = (x: Partial<AgentHealth>): AgentHealth => ({
  name: "hermes-cloud", status: "idle", error: false, confirmedHealthy: true, heartbeatAgeHours: 1, silentAfterHours: 2,
  silent: false, workWaitingSince: null, asleep: false, parked: false, quietNoWork: false, ...x,
} as AgentHealth);
const report = (items: AgentHealth[], ok = true) => ({ agents: { ok, items } }) as unknown as HealthReport;
function setup() {
  const m = new Map<string, string>();
  let writes = 0;
  const env = { OAUTH_KV: { get: async (k: string) => m.get(k) ?? null, put: async (k: string, v: string) => { writes++; m.set(k, v); } } } as unknown as Env;
  return { env, m, writes: () => writes };
}
const row = (observed: string, kind = "agent", name = "Hermes Cloud") => ({ agent: name, kind, observed });

describe("agent lights use the agent's own work as proof", () => {
  it("sorts answering, failing and unproven", () => {
    assert.equal(answerOf(agent({})), "answering");
    assert.equal(answerOf(agent({ error: true, confirmedHealthy: false })), "failing");
    assert.equal(answerOf(agent({ silent: true, workWaitingSince: "2026-12-24T00:00:00Z", confirmedHealthy: false })), "failing");
    assert.equal(answerOf(agent({ silent: true, confirmedHealthy: false })), "unproven");
    assert.equal(answerOf(agent({ silent: true, status: "running", confirmedHealthy: false })), "failing");
    assert.equal(answerOf(agent({ quietNoWork: true, confirmedHealthy: false })), "unproven");
    assert.equal(answerOf(agent({ parked: true, error: true })), "unproven");
  });
  it("a check-in can't stay green while the agent fails to answer, and nothing is turned green", async () => {
    const { env } = setup();
    await saveAgentAnswers(env, report([agent({ error: true, confirmedHealthy: false })]), 1000);
    const a = await readAgentAnswers(env, 2000);
    assert.equal(withAnswer(row("ok"), a).observed, "fail");
    assert.equal(withAnswer(row("stale"), a).observed, "stale");
    assert.equal(withAnswer(row("ok", "timer"), a).observed, "ok");
    assert.equal(withAnswer(row("ok", "agent", "constructor"), a).observed, "ok");
    assert.equal(withAnswer(row("ok"), null).observed, "ok");
  });
  it("an old copy is ignored, a Paperclip fault saves nothing, and repeats cost no writes", async () => {
    const { env, m, writes } = setup();
    await saveAgentAnswers(env, report([], false), 1);
    assert.equal(writes(), 0);
    for (let i = 0; i < 5; i++) await saveAgentAnswers(env, report([agent({})]), i * 300_000);
    assert.equal(writes(), 1);
    assert.equal(await readAgentAnswers(env, 61 * 60_000), null);
    m.set("agent-answers:v1", "broken");
    assert.equal(await readAgentAnswers(env, 1), null);
  });
});
