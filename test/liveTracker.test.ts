import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { computeTracker, listLiveReceipts, storeLiveReceipt, saveTracker, storeChangeStep, TRACKED, updateBehindSince, validateChangeStep, validateLiveReceipt, type StoredReceipt } from "../src/liveTracker.ts";
import { computeDeployGap } from "../src/hubDeployGap.ts";
import { listChangeFeedWindow, recordChange, type ChangeRow } from "../src/hubChanges.ts";
import { authorizeCheckinKey, sha256Hex } from "../src/checkinKeys.ts";
import { handleCheckinPost } from "../src/hub.ts";
import type { Env } from "../src/types.ts";

function memoryDb(): D1Database {
  const db = new DatabaseSync(":memory:");
  const prepare = (sql: string) => {
    let params: unknown[] = [];
    const stmt = {
      bind(...args: unknown[]) { params = args; return stmt; },
      async run() { return { success: true, meta: { changes: Number(db.prepare(sql).run(...(params as [])).changes) } }; },
      async all() { return { success: true, results: db.prepare(sql).all(...(params as [])), meta: {} }; },
      async first() { return db.prepare(sql).get(...(params as [])) ?? null; },
    };
    return stmt;
  };
  return { prepare, async batch(s: Array<{ run(): Promise<unknown> }>) { return Promise.all(s.map((x) => x.run())); } } as unknown as D1Database;
}

const NOW = Date.parse("2026-12-24T12:00:00Z");
const ago = (h: number) => new Date(NOW - h * 3600_000).toISOString();
const A = "a".repeat(40);
const B = "b".repeat(40);
const TEXT = "1".repeat(40);
const OLD_TEXT = "2".repeat(40);
const mkEnv = () => ({ OPS_DB: memoryDb() }) as unknown as Env;
const body = (over: Record<string, unknown> = {}) => ({
  agent: "hermes-cloud", kind: "receipt", item: "rules.hermes-cloud", commit: A, text_hash: TEXT, scope: "full", status: "current", checked_at: ago(1), ...over,
});
const stored = (over: Partial<StoredReceipt> = {}): StoredReceipt => ({
  ...(validateLiveReceipt(body(), NOW) as NonNullable<ReturnType<typeof validateLiveReceipt>>), received_at: ago(1), behind_since: null, ...over,
});
const merge = (sha: string, at: string, repo = "BigSimmo/agent-estate", ref = "review-base"): ChangeRow => ({ id: `m${sha}`, kind: "merge", repo, ref, title: "t", at, sha });
const track = (receipts: StoredReceipt[], merges: ChangeRow[] = [], rulesHash: string | null = TEXT, truncated: string[] = []) =>
  computeTracker({ receipts, merges, rulesHash, truncated }, NOW);
const hermes = (r: Partial<StoredReceipt>, rulesHash: string | null = TEXT) => track([stored(r)], [], rulesHash).find((x) => x.id === "hermes-cloud.rules.hermes-cloud")!;
const vmCode = (r: Partial<StoredReceipt>, merges: ChangeRow[], truncated: string[] = []) =>
  track([stored({ place: "paperclip-vm", item: "code.agent-estate", ...r })], merges, TEXT, truncated).find((x) => x.id === "paperclip-vm.code.agent-estate")!;

describe("live receipts: what is accepted", () => {
  it("accepts a well-formed report", () => assert.equal(validateLiveReceipt(body(), NOW)?.place, "hermes-cloud"));
  it("refuses unknown fields, places, items, times and hashes", () => {
    for (const bad of [
      { extra: 1 }, { agent: "stranger" }, { item: "rules.codex" }, { commit: "abc" }, { scope: "most" }, { status: "ok" },
      { checked_at: undefined }, { checked_at: "yesterday" }, { checked_at: new Date(NOW + 3600_000).toISOString() }, { text_hash: "x" },
      { loaded_at: ago(1) }, { loaded_text_hash: TEXT }, { reason: 5 },
      { agent: "dot", item: "rules.dot" },
    ]) assert.equal(validateLiveReceipt(body(bad), NOW), null, JSON.stringify(bad));
  });
});

describe("tracker states", () => {
  it("lists every tracked place, with silence shown as no report", () => {
    const rows = track([]);
    assert.equal(rows.length, TRACKED.length);
    assert.ok(rows.every((r) => (r.state === "not_reporting" || r.state === "unconfirmed") && !r.alert));
  });
  it("rules are current only when the installed text is the approved text", () => {
    assert.equal(hermes({}).state, "current");
    assert.equal(hermes({ text_hash: OLD_TEXT }).state, "behind");
    assert.equal(hermes({ text_hash: null }).state, "behind");
    assert.equal(hermes({}, null).state, "unproven");
  });
  it("installed never implies loaded, and loading old text says no", () => {
    assert.equal(hermes({}).loaded, "not_proven");
    assert.equal(hermes({ loaded_at: ago(1), loaded_text_hash: TEXT }).loaded, "yes");
    assert.equal(hermes({ loaded_at: ago(1), loaded_text_hash: OLD_TEXT }).loaded, "no");
  });
  it("a partial or old check never shows as current", () => {
    assert.equal(hermes({ scope: "partial" }).state, "unproven");
    const old = hermes({ checked_at: ago(27) });
    assert.equal(old.state, "stale");
    assert.equal(old.alert, true);
  });
  it("a failure alerts at once, a hold never does", () => {
    assert.deepEqual([hermes({ status: "failed" }).state, hermes({ status: "failed" }).alert], ["failed", true]);
    assert.deepEqual([hermes({ status: "held" }).state, hermes({ status: "held" }).alert], ["paused", false]);
  });
  it("rules alert only after three hours behind", () => {
    assert.equal(hermes({ text_hash: OLD_TEXT, behind_since: ago(2) }).alert, false);
    assert.equal(hermes({ text_hash: OLD_TEXT, behind_since: ago(4) }).alert, true);
  });
  it("programs: current at the newest merge, otherwise waiting, and only a two-day wait alerts", () => {
    assert.equal(vmCode({}, [merge(A, ago(5))]).state, "current");
    const recent = vmCode({}, [merge(A, ago(5)), merge(B, ago(4))]);
    assert.deepEqual([recent.state, recent.alert], ["pending", false]);
    assert.equal(vmCode({}, [merge(A, ago(60)), merge(B, ago(50))]).alert, true);
  });
  it("programs: a merge before the check but after the checked version still counts as waiting", () => {
    assert.equal(vmCode({ checked_at: ago(1) }, [merge(A, ago(5)), merge(B, ago(3))]).state, "pending");
  });
  it("programs: a version not among recent merges is never current", () => {
    assert.equal(vmCode({}, []).state, "unproven");
    assert.equal(vmCode({}, [], ["bigsimmo/agent-estate"]).state, "unproven");
    assert.equal(vmCode({ status: "behind" }, [merge(A, ago(5))]).state, "behind");
  });
});

describe("storage", () => {
  it("keeps the newest check and keeps the first time it fell behind", async () => {
    const env = mkEnv();
    const put = (over: Record<string, unknown>) => storeLiveReceipt(env, validateLiveReceipt(body(over), NOW)!, NOW);
    const rows = async () => computeTracker({ receipts: (await listLiveReceipts(env))!, merges: [], rulesHash: TEXT, truncated: [] }, NOW);
    const since = async () => (await listLiveReceipts(env))![0].behind_since;
    await put({ text_hash: OLD_TEXT });
    await updateBehindSince(env, await rows(), NOW - 5 * 3600_000);
    await put({ text_hash: "3".repeat(40), checked_at: ago(0.5) });
    await updateBehindSince(env, await rows(), NOW);
    assert.equal(await since(), ago(5));
    await put({ checked_at: ago(6) });
    assert.equal((await listLiveReceipts(env))![0].text_hash, "3".repeat(40));
    await put({ checked_at: ago(0.1) });
    await updateBehindSince(env, await rows(), NOW);
    assert.equal(await since(), null);
  });
  it("a report through the check-in address is stored, and a bad one is refused", async () => {
    const env = mkEnv();
    const post = (b: unknown, placeKey = true) => handleCheckinPost(new Request("https://hub.test/api/checkin", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(b) }), env, placeKey);
    const now = new Date(Date.now() - 1000).toISOString();
    assert.equal((await post(body({ checked_at: now }))).status, 200);
    assert.equal((await post(body({ checked_at: now, agent: "stranger" }))).status, 400);
    assert.equal((await post(body({ checked_at: now }), false)).status, 403);
    assert.equal((await listLiveReceipts(env))!.length, 1);
  });
});

describe("evidence is neither lost nor faked", () => {
  const put = (env: Env, over: Record<string, unknown>) => storeLiveReceipt(env, validateLiveReceipt(body(over), NOW)!, NOW);
  const only = async (env: Env) => (await listLiveReceipts(env))![0];
  it("a later partial install can't clear a failure; a full check can", async () => {
    const env = mkEnv();
    await put(env, { status: "failed", checked_at: ago(5) });
    await put(env, { scope: "partial", checked_at: ago(4) });
    assert.equal((await only(env)).status, "failed");
    await put(env, { scope: "partial", status: "undone", checked_at: ago(3.5) });
    assert.equal((await only(env)).status, "failed");
    await put(env, { checked_at: ago(3) });
    assert.equal((await only(env)).status, "current");
  });
  it("a partial install onto a place that is behind keeps the gap and records when it was installed", async () => {
    const env = mkEnv();
    await put(env, { status: "behind", checked_at: ago(5) });
    await put(env, { scope: "partial", commit: B, installed_at: ago(4), checked_at: ago(4) });
    const r = await only(env);
    assert.deepEqual([r.status, r.installed_at, r.checked_at], ["behind", ago(4), ago(5)]);
  });
  it("a daily check keeps an earlier load report", async () => {
    const env = mkEnv();
    await put(env, { loaded_at: ago(5), loaded_text_hash: OLD_TEXT, approved_at: ago(9), checked_at: ago(5) });
    await put(env, { checked_at: ago(1) });
    const r = await only(env);
    assert.deepEqual([r.loaded_text_hash, r.approved_at], [OLD_TEXT, ago(9)]);
  });
  it("installed but last loaded old rules is waiting, not current and not an alert", () => {
    const r = hermes({ loaded_at: ago(5), loaded_text_hash: OLD_TEXT });
    assert.deepEqual([r.state, r.loaded, r.alert], ["pending", "no", false]);
    assert.equal(hermes({ loaded_at: ago(5), loaded_text_hash: OLD_TEXT }, null).loaded, "not_proven");
  });
  it("a version that was put back isn't shown as running", () => {
    assert.equal(hermes({ status: "undone" }).live_version, null);
    assert.equal(hermes({ status: "failed" }).live_version, null);
    assert.equal(hermes({ status: "behind" }).live_version, null);
  });
  it("a long wait keeps alerting after the merges leave the feed", () => {
    assert.equal(vmCode({ behind_since: ago(150) }, []).alert, true);
    assert.equal(vmCode({ behind_since: ago(150) }, [merge(B, ago(0.5))]).alert, true);
  });
  it("catching up restarts the clock", async () => {
    const env = mkEnv();
    const code = { agent: "paperclip-vm", item: "code.agent-estate", text_hash: undefined };
    const cycle = async (merges: ChangeRow[]) => updateBehindSince(env, computeTracker({ receipts: (await listLiveReceipts(env))!, merges, rulesHash: TEXT, truncated: [] }, NOW), NOW);
    await put(env, { ...code, checked_at: ago(4) });
    await cycle([merge(A, ago(90)), merge(B, ago(80))]);
    assert.equal((await only(env)).behind_since, ago(80));
    await put(env, { ...code, commit: B, checked_at: ago(1) });
    await cycle([merge(A, ago(90)), merge(B, ago(80)), merge("c".repeat(40), ago(2))]);
    assert.equal((await only(env)).behind_since, ago(2));
  });
  it("heartbeat keys and receipt keys can't do each other's job", async () => {
    const env = { HUB_CHECKIN_KEYS: JSON.stringify({ "hermes-cloud": await sha256Hex("heartbeat") }), HUB_RECEIPT_KEYS: JSON.stringify({ "hermes-cloud": await sha256Hex("receipt") }) } as unknown as Env;
    const ok = async (key: string, over: Record<string, unknown>) => (await authorizeCheckinKey(new Request("https://hub.test/api/checkin", { method: "POST", headers: { authorization: `Bearer ${key}`, "content-type": "application/json" }, body: JSON.stringify({ ...body(), ...over }) }), env, "/api/checkin")) !== null;
    assert.deepEqual([await ok("receipt", {}), await ok("heartbeat", {}), await ok("receipt", { kind: "agent" }), await ok("heartbeat", { kind: "agent" }), await ok("receipt", { agent: "josh-pc" })], [true, false, false, true, false]);
  });
});

describe("installs recorded by exact version", () => {
  const install = (sha: string, at: string): ChangeRow => ({ id: `d${sha}`, kind: "deploy", repo: "BigSimmo/agent-estate", ref: sha, title: "production", env: "production", at, started_at: at, sha });
  const gap = (rows: ChangeRow[]) => computeDeployGap(rows, {}).find((r) => r.target === "agent-estate")!;
  it("are read from the feed and counted", async () => {
    const env = mkEnv();
    await recordChange(env, merge(A, ago(9)), NOW);
    await recordChange(env, merge(B, ago(5)), NOW);
    await recordChange(env, install(A, ago(3)), NOW);
    const feed = await listChangeFeedWindow(env, NOW, [{ repo: "BigSimmo/agent-estate", branch: "review-base" }]);
    const r = gap(feed.items);
    // B was merged before the install began, but the install used the older version A, so B isn't live.
    assert.deepEqual([r.status, r.count, r.live_commit], ["behind", 1, A.slice(0, 7)]);
  });
  it("a version that isn't among recent merges is unknown, with the reason", () => {
    const r = gap([merge(B, ago(5)), { ...merge(A, ago(3)), id: "d", kind: "deploy", ref: A, env: "production", started_at: ago(3) }]);
    assert.equal(r.status, "unknown");
    assert.match(r.live_source, /isn't among recent merges/);
  });
  it("the newest version installed is still not called up to date", () => {
    const r = gap([merge(A, ago(9)), install(A, ago(3))]);
    assert.equal(r.status, "unknown");
    assert.match(r.live_source, /no newer merge/);
  });
});

describe("change list", () => {
  const step = (over: Record<string, unknown> = {}) => ({ agent: "paperclip-vm", kind: "change", change: "sweeper-fix", title: "the sweeper fix", system: "paperclip", stage: "ready", at: ago(3), ...over });
  const rows = async (env: Env) => (await env.OPS_DB!.prepare("SELECT * FROM live_changes").all<Record<string, unknown>>()).results;
  it("refuses unknown places, stages, fields and future times", () => {
    assert.ok(validateChangeStep(step(), NOW));
    for (const bad of [{ agent: "x" }, { stage: "done" }, { stage: "toString" }, { extra: 1 }, { title: "" }, { at: new Date(NOW + 3600_000).toISOString() }]) {
      assert.equal(validateChangeStep(step(bad), NOW), null, JSON.stringify(bad));
    }
  });
  it("one row follows a change, and a late older step can't move it backwards", async () => {
    const env = mkEnv();
    for (const over of [{}, { stage: "checked", at: ago(1) }, { stage: "approved", at: ago(2) }]) await storeChangeStep(env, validateChangeStep(step(over), NOW)!, NOW);
    const [r, ...rest] = await rows(env);
    assert.equal(rest.length, 0);
    assert.deepEqual([r.stage, r.ready_at, r.approved_at, r.checked_at], ["checked", ago(3), ago(2), ago(1)]);
  });
  it("the saved picture is replaced, not added to", async () => {
    const env = mkEnv();
    await saveTracker(env, track([]), NOW);
    await saveTracker(env, track([stored()]), NOW);
    const saved = (await env.OPS_DB!.prepare("SELECT state FROM live_tracker ORDER BY position").all<{ state: string }>()).results;
    assert.equal(saved.length, TRACKED.length);
    assert.equal(saved[0].state, "current");
  });
});
