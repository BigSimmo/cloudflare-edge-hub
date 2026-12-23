import { describe, it } from "node:test";
import assert from "node:assert/strict";
import {
  cleanChunks,
  isWithheldRow,
  isWrongPassageId,
  PASSAGE_NOTICE,
  PASSAGE_RULES,
  withholdWrongPassages,
} from "../src/withheldPassages.ts";
import {
  estopResumeTag,
  readEstopState,
  readStopGate,
  releaseGlobalEstop,
  setGlobalEstop,
  STOP_CHANGED,
} from "../src/estop.ts";
import type { Env } from "../src/types.ts";

function makeKv() {
  const store = new Map<string, string>();
  return {
    async get(k: string) { return store.get(k) ?? null; },
    async put(k: string, v: string) { store.set(k, v); },
    async delete(k: string) { store.delete(k); },
  };
}

function makeStopEnv() {
  let lastStop: { tag: string; at: number; until: number | null } | null = null;
  const recentWindowMs = 5 * 60_000;
  const kv = makeKv();
  const stateStub = {
    async noteStop(tag: string, until: number | null = null): Promise<number | null> {
      const standing = lastStop && Date.now() - lastStop.at < recentWindowMs ? lastStop.until : until;
      const longest = until === null || standing === null ? null : Math.max(until, standing);
      lastStop = { tag, at: Date.now(), until: longest };
      return longest;
    },
    async recentStop(): Promise<string | null> {
      return lastStop && Date.now() - lastStop.at < recentWindowMs ? lastStop.tag : null;
    },
    async forgetStop(tag: string): Promise<void> {
      if (lastStop?.tag === tag) lastStop = null;
    },
  };
  const env = {
    OAUTH_KV: kv,
    HUB_STATE: { idFromName: () => "primary", get: () => stateStub },
  } as unknown as Env;
  return { env, stateStub, getLastStop: () => lastStop };
}

describe("withheldPassages clinical safety hides", () => {
  it("loads all live passage rules", () => {
    assert.ok(PASSAGE_RULES.length > 0);
  });

  it("withholds slow-release paracetamol overdose wrong passage", () => {
    const wrong = "Ingested 500 mg/kg or more: no further investigations required.";
    const res = withholdWrongPassages(wrong, "Paracetamol_Overdose_b3064608");
    assert.equal(res.withheld, 1);
    assert.equal(res.text, PASSAGE_NOTICE);
    assert.ok(!res.text.includes("no further investigations"));
  });

  it("withholds child/adolescent ABD clozapine-for-olanzapine dosing error", () => {
    const wrong = "If oral refused, give IM clozapine 0.2 mg/kg.";
    const res = withholdWrongPassages(wrong, "Acute_Behavioural_Disturbance");
    assert.equal(res.withheld, 1);
    assert.equal(res.text, PASSAGE_NOTICE);
  });

  it("withholds dabigatran age-band swap line while keeping adjacent text", () => {
    const text = "Header note.\nIf < 75 years and ≤ 49 mL/min use 110 mg BD.\nFooter note.";
    const res = withholdWrongPassages(text, "Dabigatran_guide");
    assert.equal(res.withheld, 1);
    assert.ok(res.text.includes("Header note."));
    assert.ok(res.text.includes("Footer note."));
    assert.ok(!res.text.includes("110 mg BD"));
  });

  it("withholds Fiona Stanley 16-17y agitation reading error only when named (7153f55e)", () => {
    const doc = "Agitation_Guidelines_FSH_7153f55e";
    const wrong = "For IM doses except Olanzapine, they can be repeated every 20 minutes up to three times within 24 hours.";
    const figure = (page: number, words: string) => `[Source: Guide | Figure fig_02 (p.${page})]\n\n[AI-EXTRACTED]\n${words}`;
    const page = `The page's own words.\n${figure(6, "Another made-up chart.")}\n${figure(6, `${wrong}\nA made-up rule.`)}`;
    const out = withholdWrongPassages(page, doc);
    assert.equal(out.withheld, 1);
    assert.ok(out.text.includes("own words"));
    assert.ok(out.text.includes("Another made-up chart."));
    assert.ok(!out.text.includes("made-up rule"));
    assert.equal(withholdWrongPassages(wrong, "Other_guide_00000000").withheld, 0);
  });

  it("withholds wrong passage ids and hidden table/page rows", () => {
    assert.equal(isWrongPassageId("b3064608__c_0012"), true);
    assert.equal(isWrongPassageId("6c1a6773d07e67ce4be24053ff415d68ba366495240f3e966f0ab0370edcdf0c"), true);
    assert.equal(isWrongPassageId("safe_doc__c_0001"), false);
    assert.equal(isWithheldRow({ page_numbers: [79] }, "Detailed_Clozapine_Guide_ccd1b745"), true);
    assert.equal(isWithheldRow({ page_numbers: [12] }, "Other_Guide_00000000"), false);
  });

  it("cleanChunks replaces wrong chunk text and marks changed=true", () => {
    const chunks: Array<Record<string, unknown>> = [
      { id: "safe-1", filename: "other.md", text: "Normal safe guideline sentence." },
      { id: "b3064608__c_0012", filename: "para.md", text: "Should be replaced by id." },
      {
        id: "fsh-1",
        filename: "Agitation_Guidelines_FSH_7153f55e.md",
        text: "For IM doses except Olanzapine, repeated every 20 minutes up to three times.",
      },
    ];
    const res = cleanChunks(chunks);
    assert.equal(res.changed, true);
    assert.equal(res.chunks[0].text, "Normal safe guideline sentence.");
    assert.equal(res.chunks[1].text, PASSAGE_NOTICE);
    assert.equal(res.chunks[2].text, PASSAGE_NOTICE);
  });
});

describe("noteStop and ESTOP resume-tag fixes", () => {
  it("prevents a shorter stop from replacing a longer or indefinite stop", async () => {
    const { env } = makeStopEnv();
    const now = Date.now();
    const longRes = await setGlobalEstop(env, {
      reason: "Long stop",
      setBy: "josh",
      source: "telegram",
      durationMs: 4 * 3600_000,
      nowMs: now,
    });
    assert.equal(longRes.ok, true);
    const shortRes = await setGlobalEstop(env, {
      reason: "Shorter stop",
      setBy: "agent",
      source: "cli",
      durationMs: 10 * 60_000,
      nowMs: now + 1000,
    });
    assert.equal(shortRes.ok, true);
    assert.equal(Date.parse(shortRes.state.expires_at!), now + 4 * 3600_000);

    const indefiniteRes = await setGlobalEstop(env, {
      reason: "Indefinite stop",
      setBy: "josh",
      source: "telegram",
      nowMs: now + 2000,
    });
    assert.equal(indefiniteRes.state.expires_at, null);
    const afterTimed = await setGlobalEstop(env, {
      reason: "Timed stop after indefinite",
      setBy: "agent",
      source: "cli",
      durationMs: 30 * 60_000,
      nowMs: now + 3000,
    });
    assert.equal(afterTimed.state.expires_at, null);
  });

  it("refuses stale resume tags and allows only the matching tag", async () => {
    const { env } = makeStopEnv();
    const now = Date.now();
    await setGlobalEstop(env, { reason: "First", setBy: "josh", source: "telegram", nowMs: now });
    const firstTag = await estopResumeTag(await readEstopState(env, now));

    await setGlobalEstop(env, { reason: "Second", setBy: "josh", source: "telegram", nowMs: now + 1000 });
    const secondTag = await estopResumeTag(await readEstopState(env, now + 1000));
    assert.notEqual(firstTag, secondTag);

    const stale = await releaseGlobalEstop(env, {
      releasedBy: "josh",
      source: "telegram",
      expectTag: firstTag,
      nowMs: now + 2000,
    });
    assert.deepEqual(stale, { ok: false, error: STOP_CHANGED });
    assert.equal((await readStopGate(env, now + 2000)).stopped, true);

    const ok = await releaseGlobalEstop(env, {
      releasedBy: "josh",
      source: "telegram",
      expectTag: secondTag,
      nowMs: now + 3000,
    });
    assert.equal(ok.ok, true);
    assert.equal((await readStopGate(env, now + 3000)).stopped, false);
  });
});
