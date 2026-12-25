import assert from "node:assert/strict";
import { test } from "node:test";
import { CLINICAL_RAG_COVERAGE, runSearchEverywhere } from "../src/searchEverywhere.ts";
import type { Env } from "../src/types.ts";

const run = (adapters: Record<string, () => Promise<{ title: string }[]>>, sources: string[]) =>
  runSearchEverywhere({} as Env, { query: "tenecteplase", sources }, {
    client: "test", adapters: adapters as never, isEstopOn: async () => false, audit: () => {},
  });

test("no match in the public collection never reads as nothing in the library", async () => {
  const out = await run({ clinical_rag: async () => [] }, ["clinical_rag"]);
  assert.deepEqual(out.sources.clinical_rag, { status: "ok", count: 0, reason: CLINICAL_RAG_COVERAGE });
  assert.equal(out.note, CLINICAL_RAG_COVERAGE);
  assert.match(CLINICAL_RAG_COVERAGE, /NOT the main clinical library/);
});

test("the same is said when there are matches", async () => {
  const out = await run({ clinical_rag: async () => [{ title: "Public guideline" }] }, ["clinical_rag"]);
  assert.equal(out.results.length, 1);
  assert.equal(out.sources.clinical_rag.reason, CLINICAL_RAG_COVERAGE);
});

test("a failed library search says so, and other sources carry no library note", async () => {
  const failed = await run({ clinical_rag: async () => { throw new Error("down"); } }, ["clinical_rag"]);
  assert.equal(failed.sources.clinical_rag.status, "error");
  assert.match(failed.note ?? "", /gave no answer/);
  const other = await run({ notion: async () => [] }, ["notion"]);
  assert.deepEqual(other.sources.notion, { status: "ok", count: 0 });
  assert.equal(other.note, undefined);
});
