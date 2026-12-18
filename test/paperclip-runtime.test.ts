import assert from "node:assert/strict";
import { test } from "node:test";
import { privatePaperclipHealth } from "../src/health.ts";

test("require a fresh private runtime pulse with the expected length", async () => {
  const now = Date.now();
  for (const [age, size, status] of [[0,3,"up"],[900000,3,"up"],[900001,3,"down"],[-61000,3,"down"],[0,0,"down"]] as const) {
    const result = await privatePaperclipHealth({head: async (key) => {
      assert.equal(key, "health/paperclip-runtime-v1");
      return {uploaded:new Date(now-age),size} as R2Object;
    }}, now);
    assert.equal(result, status);
  }
  assert.equal(await privatePaperclipHealth({head:async()=>null}, now), "down");
  assert.equal(await privatePaperclipHealth({head:async()=>{throw Error("unavailable")}}, now), "down");
});
