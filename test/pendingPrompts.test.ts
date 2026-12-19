// B11 F3 (JOSA-1020): Pending prompts = Paperclip approvals waiting on josh, by agent, oldest first. Generic text only.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { buildNeedsYou, pendingPrompts } from "../src/hubPanels.ts";
import { HUB_JS } from "../src/hubPage.ts";

const now = Date.parse("2026-12-19T12:00:00Z");
const ap = (id: string, created: string, agent = "Codex", type = "request_board_approval") => ({ id, type, agent, created_at: created });

describe("pending prompts", () => {
  it("is unknown (not zero) when approvals could not be read", () => {
    assert.deepEqual(pendingPrompts(undefined, now), { known: false, count: 0, items: [], as_of: null });
    assert.equal(pendingPrompts({ known: false, items: [], fetched_at: now }, now).known, false);
  });
  it("lists oldest first with agent, generic kind and age in hours", () => {
    const p = pendingPrompts({ known: true, fetched_at: now, items: [ap("b", "2026-12-19T10:00:00Z"), ap("a", "2026-12-18T12:00:00Z", "Hermes Cloud", "hire_agent")] }, now);
    assert.equal(p.count, 2);
    assert.deepEqual(p.items.map((i) => i.id), ["a", "b"]);
    assert.equal(p.items[0].agent, "Hermes Cloud");
    assert.equal(p.items[0].kind, "Hire agent");
    assert.equal(p.items[0].age_hours, 24);
    assert.equal(p.as_of, new Date(now).toISOString());
  });
  it("each pending prompt is a Needs-you item; task parity ids are unchanged", () => {
    const prompts = pendingPrompts({ known: true, fetched_at: now, items: [ap("a1", "2026-12-19T10:00:00Z")] }, now);
    const n = buildNeedsYou({ checkins: [], issues: [], backupAgeHours: 1, estopStopped: false, prompts });
    assert.ok(n.items.some((i) => i.id === "prompt-a1" && i.kind === "prompt" && i.sev === "need" && /Codex/.test(i.title)));
    assert.deepEqual(n.waiting.ids, []);
  });
  it("unknown approvals show one warn item instead of silence", () => {
    const n = buildNeedsYou({ checkins: [], issues: [], backupAgeHours: 1, estopStopped: false, prompts: pendingPrompts({ known: false, items: [], fetched_at: now }, now) });
    assert.ok(n.items.some((i) => i.id === "prompts-unknown" && i.sev === "warn"));
  });
  it("the Today page renders a live prompts card", () => {
    assert.match(HUB_JS, /promptsCard/);
  });
});

describe("approvals in the Paperclip cache", () => {
  const env = { PAPERCLIP_PUBLIC_URL: "https://pc.example", PAPERCLIP_COMPANY_ID: "co", PAPERCLIP_API_KEY: "k" } as any;
  const run = async (approvals: (url: string) => Response) => {
    const { buildPaperclipIssueCache } = await import("../src/paperclipIssueCache.ts");
    const orig = globalThis.fetch;
    globalThis.fetch = (async (input: RequestInfo | URL) => {
      const url = String(input instanceof Request ? input.url : input);
      if (url.includes("/approvals")) return approvals(url);
      if (url.includes("/agents")) return new Response(JSON.stringify([{ id: "ag1", name: "codex" }, { id: "ag2", name: "x@y.z" }]), { status: 200 });
      const off = Number(new URL(url).searchParams.get("offset") ?? 0);
      return new Response(JSON.stringify(off ? [] : [{ id: "i1", title: "t" }]), { status: 200 });
    }) as typeof fetch;
    try { return await buildPaperclipIssueCache(env, now); } finally { globalThis.fetch = orig; }
  };
  it("stores pending approvals with agent names, never payload text or emails", async () => {
    const c = await run((url) => {
      assert.match(url, /\/api\/companies\/co\/approvals\?status=pending/);
      return new Response(JSON.stringify([
        { id: "p1", type: "request_board_approval", status: "pending", requestedByAgentId: "ag1", createdAt: "2026-12-19T10:00:00Z", payload: { title: "SECRET PLAN" } },
        { id: "p2", type: "hire_agent", status: "pending", requestedByAgentId: "ag2", createdAt: "2026-12-19T09:00:00Z" },
        { id: "p3", type: "x", status: "approved", createdAt: "2026-12-19T09:00:00Z" },
      ]), { status: 200 });
    });
    assert.equal(c.approvals!.known, true);
    assert.deepEqual(c.approvals!.items.map((i) => [i.id, i.agent]), [["p1", "codex"], ["p2", null]]);
    assert.ok(!JSON.stringify(c).includes("SECRET PLAN") && !JSON.stringify(c).includes("x@y.z"));
  });
  it("marks approvals unknown when the endpoint fails, and still builds the issue cache", async () => {
    const c = await run(() => new Response("no", { status: 500 }));
    assert.equal(c.count, 1);
    assert.equal(c.approvals!.known, false);
  });
});
