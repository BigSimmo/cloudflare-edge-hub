import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { it } from "node:test";
import { checkTelegramEvent, Declined, type Ask, type OwnerEvent } from "../src/notaryRules.ts";

const MATRIX = JSON.parse(readFileSync(new URL("./fixtures/approval-phrase-matrix.json", import.meta.url), "utf8"));
const NOW_MS = Date.parse("2026-12-19T10:30:00Z");

it("passes the shared approval phrase matrix identically to ai-rules", () => {
  const owner = String(MATRIX.synthetic_owner_id);
  const owners = new Set([owner]);
  const base = MATRIX.base_request;
  for (let i = 0; i < MATRIX.cases.length; i++) {
    const c = MATRIX.cases[i];
    const askedAtMs = c.expired ? NOW_MS - 2 * 3600_000 : NOW_MS - 2 * 60_000;
    const sentAtMs = NOW_MS + (c.sent_offset_s ?? -60) * 1000;
    const ask: Ask = {
      requestId: base.request_id,
      chatId: owner,
      askedAtMs,
      target: c.target ?? base.target,
      step: c.step ?? base.step,
      question: c.question ?? base.question,
      askedBy: "hermes-cloud",
      hardLine: c.hard_line ?? base.hard_line,
      ...(c.expired ? { expiresAtMs: NOW_MS - 5 * 60_000 } : {}),
      ...(c.pending_count !== undefined ? { pendingCount: c.pending_count } : {}),
      ...(c.action_digest !== undefined ? { actionDigest: c.action_digest } : {}),
      ...(c.expected_digest !== undefined ? { expectedDigest: c.expected_digest } : {}),
    };
    const ev: OwnerEvent = {
      chatId: c.chat_id ?? owner,
      chatType: "private",
      senderId: c.sender_id ?? owner,
      messageId: `m-${i}`,
      text: c.text,
      sentAtMs,
      forwarded: Boolean(c.forwarded),
      viaBot: Boolean(c.via_bot),
      edited: Boolean(c.edited),
      inbound: c.inbound ?? true,
      replyTo: c.reply_to ?? "",
    };
    if (c.expect === "accept") {
      assert.equal(checkTelegramEvent(ev, ask, owners, NOW_MS), c.risk, c.id);
    } else {
      assert.throws(() => checkTelegramEvent(ev, ask, owners, NOW_MS), (err: unknown) => err instanceof Declined, c.id);
    }
  }
});
