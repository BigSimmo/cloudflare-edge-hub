import assert from "node:assert/strict";
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { it } from "node:test";
import { verify } from "../src/approvals.ts";
import { affirmative, norm, parseAsk } from "../src/notaryRules.ts";
import worker, { type NotaryEnv } from "../src/notaryWorker.ts";

// Synthetic ids and keys only.
const OWNER = 5550001;
const STRANGER = 5550002;
const BOT = "1111111";
const TOKEN = `${BOT}:AAsyntheticTokenForTestsOnly_1234567`;
const seed = createHash("sha256").update("synthetic notary key").digest();
const privateKey = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]), format: "der", type: "pkcs8" });
const rawPublic = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32).toString("base64");
const T0 = Date.parse("2030-01-01T00:00:00Z");

function d1(db: DatabaseSync) {
  return {
    prepare(sql: string) {
      const bound = (args: (string | number | null)[]) => ({
        async run() { return { meta: { changes: Number(db.prepare(sql).run(...args).changes) } }; },
        async first<T>(column?: string) { const row = db.prepare(sql).get(...args) as Record<string, unknown> | undefined; return ((column ? row?.[column] : row) ?? null) as T; },
        async all<T>() { return { results: db.prepare(sql).all(...args) as T[] }; },
      });
      return { ...bound([]), bind(...args: (string | number | null)[]) { return bound(args); } };
    },
    async batch(statements: { run(): Promise<unknown> }[]) { for (const s of statements) await s.run(); return []; },
  } as unknown as D1Database;
}

function setup(bots: Record<string, string> = { [BOT]: "hermes-cloud" }) {
  const db = new DatabaseSync(":memory:");
  const env: NotaryEnv = {
    OPS_DB: d1(db), NOTARY_SIGNING_KEY: seed.toString("base64"), NOTARY_KEY_ID: "notary-test",
    NOTARY_BOTS: JSON.stringify(bots), NOTARY_OWNER_TELEGRAM_IDS: String(OWNER), TELEGRAM_API: "https://tg.example",
  };
  let nextReply: unknown = { ok: true, result: [] };
  const calls: string[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    calls.push(String(input));
    return new Response(JSON.stringify(nextReply), { status: 200, headers: { "content-type": "application/json" } });
  }) as typeof fetch;
  const pending: Promise<unknown>[] = [];
  const ctx = { waitUntil(p: Promise<unknown>) { pending.push(p); }, passThroughOnException() {} } as unknown as ExecutionContext;
  let msgId = 100;
  let clock = T0;
  const call = async (method: string, reply: unknown, token = TOKEN) => {
    nextReply = reply;
    const res = await worker.fetch(new Request(`https://notary.example/bot${token}/${method}`, { method: "POST", body: "{}" }), env, ctx);
    const body = await res.text();
    await Promise.all(pending.splice(0));
    return body;
  };
  const sec = () => Math.floor(clock / 1000);
  const api = {
    db, env, calls, call,
    restore() { globalThis.fetch = realFetch; },
    tick(ms: number) { clock += ms; },
    async ask(text: string) {
      const message_id = ++msgId;
      await call("sendMessage", { ok: true, result: { message_id, date: sec(), chat: { id: OWNER, type: "private" }, from: { id: Number(BOT), is_bot: true }, text } });
      return message_id;
    },
    async botSays(text: string) { return api.ask(text); },
    async edit(message_id: number, text: string) {
      await call("editMessageText", { ok: true, result: { message_id, date: sec() - 5, edit_date: sec(), chat: { id: OWNER, type: "private" }, text } });
    },
    async owner(text: string, extra: Record<string, unknown> = {}, from = OWNER) {
      const message_id = ++msgId;
      await call("getUpdates", { ok: true, result: [{ update_id: message_id, message: { message_id, date: sec(), chat: { id: from, type: "private" }, from: { id: from, is_bot: false }, text, ...extra } }] });
      return message_id;
    },
    records() { return (db.prepare("SELECT record_json FROM approvals").all() as { record_json: string }[]).map((r) => JSON.parse(r.record_json)); },
    events() { return (db.prepare("SELECT code FROM notary_events").all() as { code: string }[]).map((r) => r.code); },
  };
  return api;
}

const ASK = "Restart the docling worker on the VM?\nApproval ref: target=docling-worker step=restart";

it("signs one record for the owner's yes to an open ask, and the hub verifies it", async (t) => {
  t.mock.method(Date, "now", () => T0 + 10_000);
  const n = setup();
  try {
    await n.ask(ASK);
    n.tick(5000);
    await n.owner("yes go ahead");
    const [rec, ...rest] = n.records();
    assert.equal(rest.length, 0);
    assert.equal(rec.v, 1);
    assert.deepEqual(rec.scope, { targets: ["docling-worker"], steps: ["restart"] });
    assert.equal(rec.words, "yes go ahead");
    assert.equal(rec.risk, "low");
    assert.equal(rec.taken_by, "hermes-cloud");
    assert.equal(rec.question, "Restart the docling worker on the VM?");
    assert.ok(await verify(rec, { "notary-test": rawPublic }), "hub verify accepts the notary record");
    assert.equal(await verify({ ...rec, words: "yes and also delete prod" }, { "notary-test": rawPublic }), null);
  } finally { n.restore(); }
});

it("passes Telegram responses through byte for byte; an unknown bot leaves no trace", async () => {
  const n = setup({});
  try {
    await n.ask(ASK);
    assert.ok(n.calls[0].startsWith(`https://tg.example/bot${TOKEN}/sendMessage`));
    const tables = n.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all();
    assert.deepEqual(tables, []);
  } finally { n.restore(); }
  const known = setup();
  try {
    const reply = { ok: true, result: { message_id: 9, date: 1, chat: { id: OWNER, type: "private" }, text: "hi \u00e9" } };
    assert.equal(await known.call("sendMessage", reply), JSON.stringify(reply));
    const bad = await worker.fetch(new Request("https://notary.example/other"), known.env, {} as ExecutionContext);
    assert.equal(bad.status, 404);
  } finally { known.restore(); }
});

it("refuses a stranger, a forward, a bot, an edit, a negation and a group", async (t) => {
  t.mock.method(Date, "now", () => T0 + 10_000);
  const cases: [string, Record<string, unknown>, number?][] = [
    ["yes", {}, STRANGER],
    ["yes", { forward_origin: { type: "user" } }],
    ["yes", { via_bot: { id: 9 } }],
    ["yes", { edit_date: 123 }],
    ["yes don\u2019t do it", {}],
    ["no", {}],
    ["yes", { chat: { id: -100, type: "group" } }],
  ];
  for (const [text, extra, from] of cases) {
    const n = setup();
    try {
      await n.ask(ASK);
      await n.owner(text, extra, from);
      assert.equal(n.records().length, 0, `${text} ${JSON.stringify(extra)}`);
    } finally { n.restore(); }
  }
});

it("never registers an owner-only ask (resume, unpause, ESTOP)", async () => {
  assert.equal(parseAsk("Resume hermes-local?\nApproval ref: target=hermes-local step=resume"), null);
  assert.equal(parseAsk("Lift the pause?\nApproval ref: target=agents step=unpause"), null);
  assert.equal(parseAsk("Clear it?\nApproval ref: target=estop step=release"), null);
  assert.equal(parseAsk("Two refs\nApproval ref: target=a step=b\nApproval ref: target=c step=d"), null);
  assert.deepEqual(parseAsk(ASK), { target: "docling-worker", step: "restart", hardLine: null, question: "Restart the docling worker on the VM?" });
});

it("a hard line needs typed words naming the action", async (t) => {
  t.mock.method(Date, "now", () => T0 + 10_000);
  const hard = "Rotate the paperclip api key?\nApproval ref: target=paperclip-api-key step=rotate";
  let n = setup();
  try {
    await n.ask(hard);
    await n.owner("yes");
    assert.equal(n.records().length, 0);
    assert.ok(n.events().includes("hard-line-needs-explicit-words"));
  } finally { n.restore(); }
  n = setup();
  try {
    await n.ask(hard);
    await n.owner("yes rotate the paperclip api key");
    const [rec] = n.records();
    assert.equal(rec.risk, "hard_line");
    assert.equal(Date.parse(rec.expires_at) - Date.parse(rec.issued_at), 30 * 60_000);
  } finally { n.restore(); }
});

it("a plain yes binds only to the bot's latest message with no owner message since; a reply binds directly", async (t) => {
  t.mock.method(Date, "now", () => T0 + 60_000);
  let n = setup();
  try {
    const askId = await n.ask(ASK);
    await n.botSays("Also, shall I tidy your inbox?");
    await n.owner("yes");
    assert.equal(n.records().length, 0);
    assert.ok(n.events().includes("ask-not-latest-message"));
    await n.owner("yes", { reply_to_message: { message_id: askId } });
    assert.equal(n.records().length, 1);
  } finally { n.restore(); }
  n = setup();
  try {
    await n.ask(ASK);
    await n.owner("what does that do?");
    await n.owner("yes");
    assert.equal(n.records().length, 0);
    assert.ok(n.events().includes("owner-spoke-since-ask"));
  } finally { n.restore(); }
  n = setup();
  try {
    await n.ask(ASK);
    await n.ask("Restart Paperclip?\nApproval ref: target=paperclip step=restart");
    await n.owner("yes");
    assert.equal(n.records().length, 0);
    assert.ok(n.events().includes("ambiguous-ask"));
  } finally { n.restore(); }
});

it("an edited ask dates from the edit; an edit without the ref line voids it", async (t) => {
  t.mock.method(Date, "now", () => T0 + 60_000);
  let n = setup();
  try {
    const id = await n.ask("Thinking...");
    n.tick(3000);
    await n.edit(id, ASK);
    await n.owner("yes");
    assert.equal(n.records().length, 1);
  } finally { n.restore(); }
  n = setup();
  try {
    const id = await n.ask(ASK);
    await n.edit(id, "Never mind, done already.");
    await n.owner("yes");
    assert.equal(n.records().length, 0);
  } finally { n.restore(); }
});

it("the same update fetched twice gives one record; an answered ask takes no second approval", async (t) => {
  t.mock.method(Date, "now", () => T0 + 10_000);
  const n = setup();
  try {
    const askId = await n.ask(ASK);
    await n.owner("yes", { reply_to_message: { message_id: askId } });
    await n.owner("yes again", { reply_to_message: { message_id: askId } });
    assert.equal(n.records().length, 1);
  } finally { n.restore(); }
});

it("refuses to sign without a valid key", async (t) => {
  t.mock.method(Date, "now", () => T0 + 10_000);
  const n = setup();
  try {
    n.env.NOTARY_SIGNING_KEY = "bm90LWEta2V5";
    await n.ask(ASK);
    await n.owner("yes");
    assert.equal(n.records().length, 0);
    assert.ok(n.events().includes("signing-key-unavailable"));
  } finally { n.restore(); }
});

it("normalises like ai-rules: curly apostrophes and punctuation cannot hide a negation", () => {
  assert.equal(norm("Don\u2019t\u200b do it!"), "don t do it");
  assert.equal(affirmative("yes, don\u2019t wait"), false);
  assert.equal(affirmative("Yes please"), true);
  assert.equal(affirmative("okay go ahead"), true);
});
