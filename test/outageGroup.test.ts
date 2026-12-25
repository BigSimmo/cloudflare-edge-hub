import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { pcLinkDown } from "../src/pcLink.ts";
import { OutageGroups } from "../src/outageGroup.ts";
import { runIncidentCycle, createDefaultDeps, type IncidentDeps } from "../src/incidents.ts";
import { findPlaybook } from "../src/playbooks.ts";
import type { Env, ProbeResult } from "../src/types.ts";

function kv() {
  const m = new Map<string, string>();
  return {
    get: async (k: string) => m.get(k) ?? null, put: async (k: string, v: string) => void m.set(k, v),
    delete: async (k: string) => void m.delete(k), list: async () => ({ keys: [], list_complete: true }),
  } as unknown as KVNamespace;
}
const probe = (target: string, code: number): ProbeResult => ({ target, url: "", ok: code === 200, code, latencyMs: 1, error: null });

/** Pretend outages: each cycle gives every check's answer, and Telegram is the only alert route, as it is live. */
function setup() {
  const sent: string[] = [];
  let telegramUp = true;
  const env = { OAUTH_KV: kv(), ALERTS_TO_PAPERCLIP: "health-only", TELEGRAM_BOT_TOKEN: "t", TELEGRAM_CHAT_ID: "1" } as unknown as Env;
  globalThis.fetch = (async (_u: unknown, init?: RequestInit) => {
    if (!telegramUp) return Response.json({ ok: false }, { status: 500 });
    sent.push(String(JSON.parse(String(init?.body)).text));
    return Response.json({ ok: true, result: { message_id: 1 } });
  }) as typeof fetch;
  let at = Date.now() - 3 * 3600_000;
  const cycle = async (codes: Record<string, number>) => {
    const probes = Object.entries(codes).map(([t, c]) => probe(t, c));
    const deps: IncidentDeps = createDefaultDeps(env, probes, (k) => ({ ...findPlaybook(k), autoAction: undefined }));
    return runIncidentCycle(env, probes.map((p) => ({ key: `monitor:${p.target}`, ok: p.ok })), deps, { nowMs: (at += 300_000) });
  };
  return { env, sent, cycle, telegram: (up: boolean) => { telegramUp = up; } };
}
const up = { "mail-mcp": 200, "mail-mcp-tools": 200, "clinical-rag": 200, "zotero-mcp": 200, "paperclip-hub": 200 };
const pcOff = { ...up, "mail-mcp": 530, "mail-mcp-tools": 530, "clinical-rag": 502, "zotero-mcp": 530 };

describe("one message per outage", () => {
  it("PC off and on: one down, one back", async () => {
    const { sent, cycle } = setup();
    for (let i = 0; i < 4; i++) await cycle(pcOff);
    assert.equal(sent.length, 1);
    assert.match(sent[0], /^RED: the PC looks off/);
    await cycle({ ...pcOff, "mail-mcp": 200 });
    assert.equal(sent.length, 1);
    await cycle(up);
    await cycle(up);
    assert.equal(sent.length, 2);
    assert.match(sent[1], /^OK: the PC link is back\.$/);
  });

  it("a different fault during a PC outage still gets its own message", async () => {
    const { sent, cycle } = setup();
    await cycle(pcOff); await cycle(pcOff);
    await cycle({ ...pcOff, "paperclip-hub": 500 }); await cycle({ ...pcOff, "paperclip-hub": 500 });
    assert.equal(sent.length, 2);
    assert.match(sent[1], /paperclip-hub/);
  });

  it("a second PC outage is a new message, and an old group never hides a lone failure", async () => {
    const { sent, cycle } = setup();
    await cycle(pcOff); await cycle(pcOff); await cycle(up);
    await cycle(pcOff); await cycle(pcOff); await cycle(up);
    assert.equal(sent.filter((s) => s.startsWith("RED: the PC")).length, 2);
    const lone = { ...up, "zotero-mcp": 530 };
    await cycle(lone); await cycle(lone); await cycle(up);
    assert.match(sent[4], /^RED: .*zotero-mcp/);
    assert.match(sent[5], /^OK: .*zotero-mcp/);
    assert.equal(sent.length, 6);
  });

  it("one service and its tools check share a message, without blaming the PC", async () => {
    const { sent, cycle } = setup();
    const down = { ...up, "mail-mcp": 530, "mail-mcp-tools": 530 };
    await cycle(down); await cycle(down); await cycle(up);
    assert.deepEqual(sent.map((s) => s.slice(0, 20)), ["RED: mail-mcp is dow", "OK: mail-mcp is back"]);
  });

  it("a member that recovers before its own alert never holds back the final message", async () => {
    const { sent, cycle } = setup();
    await cycle(pcOff);
    await cycle({ ...pcOff, "clinical-rag": 200 });
    await cycle(up);
    assert.equal(sent.at(-1)!.startsWith("OK:"), true);
  });

  it("storage refusing writes never repeats a back message or hides the next outage", async () => {
    const { env, sent, cycle } = setup();
    const store = env.OAUTH_KV as unknown as { put: (...a: unknown[]) => Promise<void> };
    const put = store.put;
    await cycle(pcOff); await cycle(pcOff);
    store.put = async () => { throw new Error("KV write refused"); };
    await cycle(up); await cycle(up);
    assert.equal(sent.filter((x) => x.startsWith("OK: the PC")).length, 0);
    store.put = put;
    await cycle(up); await cycle(up);
    assert.equal(sent.filter((x) => x.startsWith("OK: the PC")).length, 1);
    await cycle(pcOff); await cycle(pcOff);
    assert.equal(sent.filter((x) => x.startsWith("RED: the PC")).length, 2);
    assert.equal(sent.length, 3);
  });

  it("a failed Telegram send is tried again, for down and for back", async () => {
    const { sent, cycle, telegram } = setup();
    await cycle(pcOff);
    telegram(false); await cycle(pcOff); telegram(true);
    await cycle(pcOff);
    assert.equal(sent.length, 1);
    telegram(false); await cycle(up); telegram(true);
    await cycle(up); await cycle(up);
    assert.equal(sent.length, 2);
    assert.match(sent[1], /^OK: the PC/);
  });

  it("falls back to separate messages when its record can't be read", async () => {
    const env = { OAUTH_KV: { get: async () => "not json", put: async () => {} } } as unknown as Env;
    const by = new Map([["zotero-mcp", probe("zotero-mcp", 530)]]);
    const g = new OutageGroups(env, by);
    assert.equal(await g.down("monitor:zotero-mcp", async () => true, ""), false);
    assert.equal(await g.recovered("monitor:zotero-mcp"), false);
    assert.equal(await g.down("checkin:hermes", async () => true, ""), false);
  });

  it("a service outage that grows into a PC outage leaves nothing behind to hide the next one", async () => {
    const { sent, cycle } = setup();
    const all = { ...up, "clinical-rag-tools": 200 };
    const rag = { ...all, "clinical-rag": 530, "clinical-rag-tools": 530 };
    await cycle(rag); await cycle(rag);
    const both = { ...rag, "mail-mcp": 530 };
    await cycle(both); await cycle(both); await cycle(all);
    assert.equal(sent.length, 3);
    assert.match(sent[2], /^OK: the PC link is back\.$/);
    await cycle(rag); await cycle(rag);
    assert.match(sent[3], /^RED: clinical-rag is down/);
  });

  it("a service still broken when the PC returns is named, then a later lone fault is not hidden", async () => {
    const { sent, cycle } = setup();
    await cycle(pcOff); await cycle(pcOff);
    const rest = { ...up, "clinical-rag": 500 };
    await cycle(rest);
    assert.match(sent[1], /^OK: the PC link is back\. Still down: clinical-rag\.$/);
    await cycle({ ...rest, "mail-mcp": 401 }); await cycle({ ...rest, "mail-mcp": 401 });
    assert.match(sent[2], /^RED: .*mail-mcp/);
    await cycle(up);
    assert.equal(sent.filter((x) => /^OK: monitor:(mail-mcp|clinical-rag) recovered/.test(x)).length, 2);
    assert.equal(sent.length, 5);
  });

  it("many PC outages in a day always end with a back message, even past the alert cap", async () => {
    const { sent, cycle } = setup();
    for (let i = 0; i < 6; i++) { await cycle(pcOff); await cycle(pcOff); await cycle(up); }
    assert.equal(sent.filter((x) => x.startsWith("RED: the PC")).length, sent.filter((x) => x.startsWith("OK: the PC")).length);
    assert.equal(sent.filter((x) => x.startsWith("RED: the PC")).length, 3);
  });

  it("counts services, not checks, and ignores a service that answered with its own error", () => {
    const s = (target: string, code: number) => ({ target, ok: false, code });
    assert.deepEqual(pcLinkDown([s("mail-mcp", 530), s("mail-mcp-tools", 530)]), []);
    assert.deepEqual(pcLinkDown([s("mail-mcp", 530), s("clinical-rag", 500)]), []);
    assert.deepEqual(pcLinkDown([s("mail-mcp", 530), s("clinical-rag", 0)]), ["clinical-rag", "mail-mcp"]);
  });
});
