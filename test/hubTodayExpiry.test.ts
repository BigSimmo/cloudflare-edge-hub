import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { HUB_JS } from "../src/hubPage.ts";

// Regression: the Expiry radar card called .filter() on listOf()'s DOM node instead of on the row array,
// throwing "listOf(...).filter is not a function" and leaving the whole Today page stuck (PR 75, fixed 20 Dec 2026).
describe("hub Today: Expiry radar card", () => {
  it("filters the row array before listOf, never listOf's result", () => {
    const start = HUB_JS.indexOf("const expiryCard=");
    assert.ok(start >= 0, "expiryCard present");
    const line = HUB_JS.slice(start, HUB_JS.indexOf("function today(", start)).trim();
    assert.doesNotMatch(line, /listOf\(\[rr\][\s\S]*\)\)\.filter\(Boolean\)\)\}/);
    assert.match(line, /\.filter\(Boolean\)\)\)\};?$/);
  });
  it("page script parses", () => {
    assert.doesNotThrow(() => new Function(HUB_JS));
  });
});
