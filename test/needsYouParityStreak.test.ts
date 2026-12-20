import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
// @ts-ignore plain .mjs script, no type declarations
import { parityStreak, readLedger, perthDay, streakLine, parseArgs, recordAndReport, GATE_DAYS } from "../scripts/proof-needs-you-parity.mjs";

type Entry = { day: string; result: string };
const m = (day: string): Entry => ({ day, result: "MATCH" });
const x = (day: string, result = "MISMATCH"): Entry => ({ day, result });

describe("B11 gate: needs-you parity streak (JOSA-1285)", () => {
  it("counts consecutive MATCH days ending today", () => {
    assert.equal(parityStreak([m("2026-12-18"), m("2026-12-19"), m("2026-12-20")], "2026-12-20"), 3);
    assert.equal(parityStreak([m("2026-12-19"), m("2026-12-20")], "2026-12-20"), 2);
  });

  it("is 0 when today has no run or today's last run is not MATCH", () => {
    assert.equal(parityStreak([m("2026-12-18"), m("2026-12-19")], "2026-12-20"), 0);
    assert.equal(parityStreak([m("2026-12-19"), x("2026-12-20")], "2026-12-20"), 0);
    assert.equal(parityStreak([m("2026-12-19"), x("2026-12-20", "ERROR")], "2026-12-20"), 0);
    assert.equal(parityStreak([], "2026-12-20"), 0);
  });

  it("a missing day breaks the streak", () => {
    assert.equal(parityStreak([m("2026-12-16"), m("2026-12-17"), m("2026-12-19"), m("2026-12-20")], "2026-12-20"), 2);
  });

  it("a day whose last run is not MATCH breaks the streak, even with an earlier MATCH that day", () => {
    assert.equal(parityStreak([m("2026-12-18"), m("2026-12-19"), x("2026-12-19"), m("2026-12-20")], "2026-12-20"), 1);
    assert.equal(parityStreak([m("2026-12-18"), x("2026-12-19", "UNKNOWN"), m("2026-12-20")], "2026-12-20"), 1);
  });

  it("a re-run MATCH after a one-off MISMATCH on the same day counts (hub cache window)", () => {
    assert.equal(parityStreak([m("2026-12-18"), x("2026-12-19"), m("2026-12-19"), m("2026-12-20")], "2026-12-20"), 3);
  });

  it("crosses month and year boundaries", () => {
    assert.equal(parityStreak([m("2026-12-30"), m("2026-12-31"), m("2027-01-01")], "2027-01-01"), 3);
    assert.equal(parityStreak([m("2027-02-28"), m("2027-03-01")], "2027-03-01"), 2);
  });

  it("a malformed ledger record breaks the streak instead of resurrecting an earlier MATCH", () => {
    const text = [
      JSON.stringify({ day: "2026-12-18", result: "MATCH" }),
      JSON.stringify({ day: "2026-12-19", result: "MATCH" }),
      '{"day":"2026-12-19","result":"MISMA',
      JSON.stringify({ day: "2026-12-20", result: "MATCH" }),
    ].join("\n");
    assert.equal(parityStreak(readLedger(text), "2026-12-20"), 1);
    assert.ok(!streakLine(parityStreak(readLedger(text), "2026-12-20")).includes("GATE PASS"));
  });

  it("array-valued, non-string and impossible ledger days fail closed and never extend a streak (JOSA-1435)", () => {
    const text = [
      JSON.stringify(m("2026-12-18")),
      JSON.stringify({ day: ["2026-12-19"], result: "MATCH" }),
      JSON.stringify({ day: 20261219, result: "MATCH" }),
      JSON.stringify({ day: "2026-02-30", result: "MATCH" }),
      JSON.stringify({ day: "2026-12-19", result: ["MATCH"] }),
      JSON.stringify(m("2026-12-20")),
    ].join("\n");
    const entries = readLedger(text);
    assert.deepEqual(entries, [m("2026-12-18"), { malformed: true }, { malformed: true }, { malformed: true }, { malformed: true }, m("2026-12-20")]);
    assert.equal(parityStreak(entries, "2026-12-20"), 1);
    // Without the fix the array entry kept 12-18 alive and a real 12-19 would have reached 3.
    const withReal = readLedger([JSON.stringify(m("2026-12-17")), JSON.stringify(m("2026-12-18")), JSON.stringify({ day: ["2026-12-19"], result: "MATCH" }), JSON.stringify(m("2026-12-20"))].join("\n"));
    assert.ok(parityStreak(withReal, "2026-12-20") < GATE_DAYS);
  });

  it("readLedger flags malformed lines and unknown results as breaks (they can only shorten a streak)", () => {
    const text = [
      JSON.stringify({ day: "2026-12-18", result: "MATCH" }),
      "not json",
      JSON.stringify({ day: "18/12/2026", result: "MATCH" }),
      JSON.stringify({ day: "2026-12-19", result: "match" }),
      JSON.stringify({ day: "2026-12-20", result: "MATCH", count: 4 }),
      "",
    ].join("\n");
    assert.deepEqual(readLedger(text), [m("2026-12-18"), { malformed: true }, { malformed: true }, { malformed: true }, m("2026-12-20")]);
    assert.equal(parityStreak(readLedger(text), "2026-12-20"), 1);
  });

  it("perthDay uses the Australia/Perth calendar day", () => {
    assert.equal(perthDay(Date.parse("2026-12-19T16:30:00Z")), "2026-12-20"); // 00:30 AWST
    assert.equal(perthDay(Date.parse("2026-12-19T15:30:00Z")), "2026-12-19"); // 23:30 AWST
  });

  it("streak line says GATE PASS only at 3 or more days", () => {
    assert.equal(GATE_DAYS, 3);
    assert.match(streakLine(2), /2 consecutive MATCH days \(gate needs 3\)$/);
    assert.doesNotMatch(streakLine(2), /GATE PASS/);
    assert.match(streakLine(1), /1 consecutive MATCH day \(/);
    assert.match(streakLine(3), /3 consecutive MATCH days: GATE PASS$/);
  });

  it("parseArgs takes --ledger <file> and rejects anything else", () => {
    assert.deepEqual(parseArgs([]), { ledger: null });
    assert.deepEqual(parseArgs(["--ledger", "/tmp/p.jsonl"]), { ledger: "/tmp/p.jsonl" });
    assert.throws(() => parseArgs(["--ledger"]));
    assert.throws(() => parseArgs(["--ledger", "--other"]));
    assert.throws(() => parseArgs(["--bogus"]));
  });

  it("recordAndReport appends day/result/count only (no ids) and reports the streak", () => {
    const dir = mkdtempSync(join(tmpdir(), "parity-"));
    try {
      const file = join(dir, "ledger.jsonl");
      writeFileSync(file, `${JSON.stringify({ day: "2026-12-18", result: "MATCH" })}\n${JSON.stringify({ day: "2026-12-19", result: "MATCH" })}\n`);
      const lines: string[] = [];
      const streak = recordAndReport(file, "MATCH", 4, Date.parse("2026-12-20T01:00:00Z"), (l: string) => lines.push(l));
      assert.equal(streak, 3);
      assert.match(lines[0], /GATE PASS/);
      const last = JSON.parse(readFileSync(file, "utf8").trim().split("\n").pop() as string);
      assert.deepEqual(Object.keys(last).sort(), ["at", "count", "day", "result"]);
      assert.equal(last.day, "2026-12-20");
      assert.equal(last.result, "MATCH");
      assert.equal(last.count, 4);

      const s2 = recordAndReport(file, "MISMATCH", 4, Date.parse("2026-12-20T02:00:00Z"), () => {});
      assert.equal(s2, 0);
      const s3 = recordAndReport(file, "ERROR", undefined, Date.parse("2026-12-21T02:00:00Z"), () => {});
      assert.equal(s3, 0);
      const tail = JSON.parse(readFileSync(file, "utf8").trim().split("\n").pop() as string);
      assert.equal(tail.count, null);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("recordAndReport starts a new ledger file when none exists", () => {
    const dir = mkdtempSync(join(tmpdir(), "parity-"));
    try {
      const file = join(dir, "new.jsonl");
      assert.equal(recordAndReport(file, "MATCH", 2, Date.parse("2026-12-20T01:00:00Z"), () => {}), 1);
      assert.equal(readFileSync(file, "utf8").trim().split("\n").length, 1);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
