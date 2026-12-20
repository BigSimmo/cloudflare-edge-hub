// JOSA-1285 follow-up: the hub says when the outside watch (Healthchecks.io dead-man ping) is not set up.
// Display only: it reads whether HEALTHCHECKS_HUB_PING_URL is present and accepted, never its value,
// and it adds no tile, monitor, incident or alert.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { DatabaseSync } from "node:sqlite";
import { outsideWatchState } from "../src/outsideWatch.ts";
import { buildHubSummary } from "../src/hub.ts";
import { HUB_JS, HUB_LOGIC_JS } from "../src/hubPage.ts";
import type { Env } from "../src/types.ts";

const NOW = Date.parse("2026-12-20T00:00:00Z");
const CHECK_ID = "11111111-2222-3333-4444-555555555555";
const VALID_URL = `https://hc-ping.com/${CHECK_ID}`;

function memoryKV() {
  const store = new Map<string, string>();
  return {
    store,
    async get(k: string) { return store.get(k) ?? null; },
    async put(k: string, v: string) { store.set(k, String(v)); },
    async delete(k: string) { store.delete(k); },
    async list() { return { keys: [], list_complete: true, cursor: "" }; },
  };
}

function memoryD1(): D1Database {
  const db = new DatabaseSync(":memory:");
  const prep = (sql: string) => {
    let params: unknown[] = [];
    const s = {
      bind(...a: unknown[]) { params = a; return s; },
      async run() { const r = db.prepare(sql).run(...(params as [])); return { success: true, meta: { changes: Number(r.changes) } }; },
      async first() { return (db.prepare(sql).get(...(params as [])) as unknown) ?? null; },
      async all() { return { results: db.prepare(sql).all(...(params as [])) as unknown[], success: true }; },
    };
    return s;
  };
  return { prepare: prep, async exec(sql: string) { db.exec(sql); return { count: 1, duration: 0 }; }, async batch(stmts: any[]) { return Promise.all(stmts.map((x) => x.run())); } } as unknown as D1Database;
}

const envWith = (extra: Record<string, unknown> = {}) =>
  ({ OAUTH_KV: memoryKV(), OPS_DB: memoryD1(), EDGE_HUB_TOKEN: "test-edge-hub-token", ...extra }) as unknown as Env;

const L = new Function(`${HUB_LOGIC_JS}; return { outsideWatchNote };`)() as {
  outsideWatchNote: (ow: unknown) => string | null;
};

describe("outsideWatchState (display only)", () => {
  it("is not_set when the secret is missing or blank", () => {
    assert.equal(outsideWatchState({} as Env), "not_set");
    assert.equal(outsideWatchState(null), "not_set");
    assert.equal(outsideWatchState({ HEALTHCHECKS_HUB_PING_URL: "" } as Env), "not_set");
    assert.equal(outsideWatchState({ HEALTHCHECKS_HUB_PING_URL: "   " } as Env), "not_set");
  });

  it("is configured only for a link the ping would actually use", () => {
    assert.equal(outsideWatchState({ HEALTHCHECKS_HUB_PING_URL: VALID_URL } as Env), "configured");
    assert.equal(outsideWatchState({ HEALTHCHECKS_HUB_PING_URL: `  ${VALID_URL}/ ` } as Env), "configured");
  });

  it("is invalid for a set value the ping would ignore", () => {
    for (const u of [
      "not a url",
      `http://hc-ping.com/${CHECK_ID}`,
      `https://example.com/${CHECK_ID}`,
      "https://hc-ping.com/",
      `https://user:pw@hc-ping.com/${CHECK_ID}`,
    ]) {
      assert.equal(outsideWatchState({ HEALTHCHECKS_HUB_PING_URL: u } as Env), "invalid", u);
    }
  });
});

describe("hub summary outside_watch", () => {
  it("reports the state without the secret value and without changing overall health", async () => {
    const unset = await buildHubSummary(envWith(), NOW);
    const set = await buildHubSummary(envWith({ HEALTHCHECKS_HUB_PING_URL: VALID_URL }), NOW);
    assert.deepEqual(unset.outside_watch, { state: "not_set" });
    assert.deepEqual(set.outside_watch, { state: "configured" });
    const json = JSON.stringify(set);
    assert.ok(!json.includes(CHECK_ID), "summary must never carry the ping URL or its check id");
    assert.ok(!json.includes("hc-ping.com"), "summary must never carry the ping URL");
    // Not a tile: it cannot add a problem, alert or incident.
    assert.ok(!("outside_watch" in unset.tiles));
    assert.deepEqual(unset.problems, set.problems);
    assert.equal(unset.ok, set.ok);
  });
});

describe("hub page outside watch note", () => {
  it("shows a plain note when not set up or not accepted, and nothing when configured", () => {
    assert.match(L.outsideWatchNote({ state: "not_set" }) ?? "", /^Outside watch not set up/);
    assert.match(L.outsideWatchNote({ state: "invalid" }) ?? "", /^Outside watch not working/);
    assert.equal(L.outsideWatchNote({ state: "configured" }), null);
    assert.equal(L.outsideWatchNote(undefined), null); // older hub without the field: say nothing
    assert.equal(L.outsideWatchNote("not_set"), null);
  });

  it("renders the note on the Connections page and the page JS still parses", () => {
    assert.doesNotThrow(() => new Function(HUB_JS));
    assert.match(HUB_JS, /outsideWatchNote\(D\.outside_watch\)/);
    assert.match(HUB_JS, /data-outside-watch/);
  });
});
