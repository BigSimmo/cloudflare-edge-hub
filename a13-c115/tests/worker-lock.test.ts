import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

const read = (file: string) => JSON.parse(readFileSync(new URL("../" + file, import.meta.url), "utf8"));
const folders = ["workers/mcp-broker", "workers/mcp-comms", "workers/mcp-control"];

test("all prepared workers use one pinned toolchain and a reviewed lock", () => {
  assert.deepEqual([...read("package.json").workspaces].sort(), folders);
  const lock = read("package-lock.json");
  assert.equal(lock.lockfileVersion, 3);
  const tooling = read("../package.json").devDependencies;
  for (const folder of folders) {
    const manifest = read(folder + "/package.json");
    assert.deepEqual(manifest.devDependencies, tooling);
    for (const group of ["dependencies", "devDependencies"]) {
      assert.deepEqual(lock.packages[folder][group], manifest[group]);
      for (const [name, version] of Object.entries(manifest[group])) {
        assert.match(String(version), /^\d+\.\d+\.\d+$/, name);
        const entry = lock.packages[folder + "/node_modules/" + name] ?? lock.packages["node_modules/" + name];
        assert.equal(entry.version, version, name);
      }
    }
  }
});

test("registry packages have integrity metadata and links stay inside the worker set", () => {
  for (const [name, entry] of Object.entries<any>(read("package-lock.json").packages)) {
    if (!name || folders.includes(name)) continue;
    if (entry.link) {
      assert.ok(folders.includes(entry.resolved), name);
    } else {
      assert.equal(new URL(entry.resolved).origin, "https://registry.npmjs.org", name);
      assert.match(entry.integrity, /^sha512-[A-Za-z0-9+/]+=*$/, name);
    }
  }
});
