import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { HUB_CSS, HUB_JS } from "../src/hubPage.ts";

describe("hub phone polish", () => {
  it("Today collapses long green lists behind an accessible Show more button", () => {
    assert.match(HUB_JS, /function shortenLists\(/);
    assert.match(HUB_JS, /'aria-expanded'/);
    assert.match(HUB_JS, /'Show '\+extra\.length\+' more'/);
    assert.match(HUB_JS, /return shortenLists\(\[h\('nav'/);
    // problem rows are never hidden
    assert.match(HUB_JS, /\.sg\.bad,\.sg\.warn,\.sg\.need/);
    assert.match(HUB_CSS, /\.list>\[hidden\]\{display:none!important\}/);
  });
  it("Agent talk link has a 44px tap target", () => {
    assert.match(HUB_JS, /h\('a',\{c:'lnk',href:'#talk'/);
    assert.match(HUB_CSS, /\.lnk\{[^}]*min-height:44px/);
  });
  it("Structure nodes can shrink instead of overflowing", () => {
    assert.match(HUB_CSS, /\.node\{max-width:100%;min-width:0\}/);
  });
  it("needs-you count badge uses a dark brass for AA contrast in light mode", () => {
    assert.match(HUB_CSS, /\.need-n\{[^}]*background:var\(--brassT\)/);
  });
  it("page script still parses", () => {
    assert.doesNotThrow(() => new Function(HUB_JS));
  });
});
