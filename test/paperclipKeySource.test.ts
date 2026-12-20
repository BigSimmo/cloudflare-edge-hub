import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { resolvePaperclipKeySource } from "../src/paperclipKey";

const store = (v: string | (() => Promise<string>)) => ({ get: typeof v === "function" ? v : async () => v }) as any;

describe("resolvePaperclipKeySource", () => {
  it("prefers the Secrets Store when both are set", async () => {
    assert.equal(await resolvePaperclipKeySource({ PAPERCLIP_API_KEY: "w", SS_PAPERCLIP_API_KEY: store("s") } as any), "secrets_store");
  });
  it("uses the Secrets Store alone", async () => {
    assert.equal(await resolvePaperclipKeySource({ PAPERCLIP_API_KEY: "", SS_PAPERCLIP_API_KEY: store("s") } as any), "secrets_store");
  });
  it("uses the Worker secret when no store binding", async () => {
    assert.equal(await resolvePaperclipKeySource({ PAPERCLIP_API_KEY: "w" } as any), "worker_secret");
  });
  it("falls back to the Worker secret when the store entry is empty or whitespace", async () => {
    assert.equal(await resolvePaperclipKeySource({ PAPERCLIP_API_KEY: "w", SS_PAPERCLIP_API_KEY: store("  ") } as any), "worker_secret");
  });
  it("falls back to the Worker secret when the store read throws", async () => {
    const boom = store(async () => { throw new Error("nope"); });
    assert.equal(await resolvePaperclipKeySource({ PAPERCLIP_API_KEY: "w", SS_PAPERCLIP_API_KEY: boom } as any), "worker_secret");
  });
  it("returns none when both are empty", async () => {
    assert.equal(await resolvePaperclipKeySource({ PAPERCLIP_API_KEY: " ", SS_PAPERCLIP_API_KEY: store("") } as any), "none");
    assert.equal(await resolvePaperclipKeySource({} as any), "none");
  });
  it("never returns the key value", async () => {
    const r = await resolvePaperclipKeySource({ PAPERCLIP_API_KEY: "w-secret", SS_PAPERCLIP_API_KEY: store("s-secret") } as any);
    assert.ok(!r.includes("w-secret") && !r.includes("s-secret"));
  });
});
