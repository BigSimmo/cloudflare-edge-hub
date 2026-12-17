import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";

const gateway = "josh-mcp-gateway";
const upstream = "https://github.com/BigSimmo/josh-mcp-gateway";

function checkInventory(names: string[], guide: string) {
  assert.ok(!names.some(name => name.toLowerCase() === gateway),
    "Keep the gateway snapshot out of the recovery tree");
  assert.ok(guide.includes(`](${upstream})`), "Link the maintained gateway repository");
}

test("recovery inventory rejects a second gateway copy or missing upstream link", () => {
  const link = `[source](${upstream})`;
  checkInventory(["example-worker"], link);
  assert.throws(() => checkInventory(["Josh-MCP-Gateway"], link), /snapshot/);
  assert.throws(() => checkInventory([], "[source](https://example.invalid)"), /Link/);
});

test("the recovery tree directs gateway restores to the maintained repository", () => {
  const dir = new URL("../recovered-workers/", import.meta.url);
  checkInventory(readdirSync(dir), readFileSync(new URL("README.md", dir), "utf8"));
});
