// B11 F1 (JOSA-1104): every Needs-you item carries a fixed, generic action line.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildNeedsYou, needAction, rulesNeeds } from "../src/hubPanels.ts";
import { HUB_JS, HUB_LOGIC_JS } from "../src/hubPage.ts";

const L = new Function(`${HUB_LOGIC_JS}; return {mergeNeeds};`)() as any;

const base = { checkins: [], backupAgeHours: 1, estopStopped: false } as const;
const iss = (n: number, status = "todo", owner = true) => ({ id: `u${n}`, identifier: `JOSA-${n}`, title: `Patient Jane Doe ${n}`, status, owner_waiting: owner }) as any;
const prompts = (items: any[], known = true) => ({ known, count: items.length, items, as_of: null }) as any;

describe("Needs-you action lines", () => {
  it("waiting task: reply in Paperclip on the JOSA id, no task title", () => {
    const n = buildNeedsYou({ ...base, issues: [iss(7)] });
    const it = n.items.find((i) => i.kind === "waiting_you")!;
    assert.equal(it.action, "Reply in Paperclip on JOSA-7: approve, deny or answer the question");
    assert.ok(!JSON.stringify(n).includes("Jane"));
  });
  it("pending prompt: names the approval type only", () => {
    const n = buildNeedsYou({ ...base, issues: [], prompts: prompts([{ id: "a1", agent: "Bot", kind: "Hire agent", since: null, age_hours: 2 }]) });
    const it = n.items.find((i) => i.kind === "prompt")!;
    assert.equal(it.action, "Open Paperclip approvals and tap Approve or Reject (Hire agent)");
    assert.ok(!it.action!.includes("Bot"));
  });
  it("unknown warn items: nothing to do", () => {
    const n = buildNeedsYou({ ...base, issues: [], issuesKnown: false, prompts: prompts([], false) });
    for (const id of ["waiting-unknown", "prompts-unknown"]) assert.equal(n.items.find((i) => i.id === id)!.action, "Check Paperclip directly; the hub will retry");
  });
  it("unknown kind falls back; every built item has an action", () => {
    assert.equal(needAction({ id: "x", kind: "zzz" as any, sev: "warn", title: "", detail: "", since: null }), "Open the item to see what is needed");
    const n = buildNeedsYou({ checkins: [], issues: [iss(1)], backupAgeHours: null, estopStopped: true });
    assert.ok(n.items.length >= 3);
    for (const i of n.items) assert.ok(typeof i.action === "string" && i.action.length > 0, i.id);
  });
  it("parity unchanged: same items and count with actions present", () => {
    const issues = Array.from({ length: 30 }, (_, k) => iss(100 + k));
    const n = buildNeedsYou({ ...base, issues });
    assert.equal(n.waiting.count, 30);
    assert.equal(n.total, 30);
    assert.equal(n.items.length, 24);
    assert.equal(n.hidden, 6);
  });
  it("page JS parses, shows the action with textContent helpers only", () => {
    assert.doesNotThrow(() => new Function(HUB_JS));
    assert.ok(HUB_JS.includes("i.action"));
    assert.ok(!/innerHTML/.test(HUB_JS.slice(HUB_JS.indexOf("const needRow"), HUB_JS.indexOf("const needRow") + 900)));
  });
  it("rules items served separately (needs_rules) carry the action too", () => {
    const rep = { as_of: null, families: [{ files: [{ path: "a/AGENTS.md", agents: [{ agent: "codex", working: "fail", consistent: "ok" }] }] }] } as any;
    assert.equal(rulesNeeds(rep)[0].action, "Open the Rules view and see which agents drifted");
  });
  it("a live item replacing a server item keeps the server action", () => {
    const m = L.mergeNeeds([{ id: "estop", sev: "bad", action: "Check ESTOP in the hub; clear it only when it is safe" }],
      [{ id: "estop", sev: "bad", action: "Open the item to see what is needed" }, { id: "inbox", sev: "warn", action: "Open the item to see what is needed" }]);
    assert.equal(m.find((i: any) => i.id === "estop").action, "Check ESTOP in the hub; clear it only when it is safe");
    assert.equal(m.find((i: any) => i.id === "inbox").action, "Open the item to see what is needed");
  });
});
