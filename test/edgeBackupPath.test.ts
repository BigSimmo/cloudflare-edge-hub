import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const script = readFileSync(join(root, "edge-backup.ps1"), "utf8");

describe("edge-backup.ps1 repo path resolution", () => {
  it("keeps backup-gate zip entry names under cloudflare-edge-hub/", () => {
    assert.match(script, /Entry = 'cloudflare-edge-hub\/cloudflare\.config\.ts'/);
    assert.match(script, /Entry = 'cloudflare-edge-hub\/package\.json'/);
  });

  it("does not hardcode the pre-rename Tools\\cloudflare-edge-hub source files", () => {
    assert.doesNotMatch(script, /Source = 'C:\\Users\\joshs\\Tools\\cloudflare-edge-hub\\cloudflare\.config\.ts'/);
    assert.doesNotMatch(script, /Source = 'C:\\Users\\joshs\\Tools\\cloudflare-edge-hub\\package\.json'/);
  });

  it("resolves the repo from PSScriptRoot, then edge-platform, then cloudflare-edge-hub", () => {
    assert.match(script, /function Resolve-EdgeHubRepoRoot/);
    assert.match(script, /\$PSScriptRoot/);
    assert.match(script, /Join-Path \$parent 'edge-platform'/);
    assert.match(script, /Join-Path \$parent 'cloudflare-edge-hub'/);
    assert.match(script, /Join-Path \$tools 'edge-platform'/);
    assert.match(script, /Join-Path \$tools 'cloudflare-edge-hub'/);
    assert.match(script, /Could not find the Edge Hub repository after the cloudflare-edge-hub -> edge-platform rename/);
  });

  it("leaves Credential Manager backup targets unchanged", () => {
    assert.match(script, /HermesSecrets\/CLOUDFLARE_EDGE_HUB_TOKEN/);
    assert.match(script, /HermesSecrets\/CLOUDFLARE_EDGE_BACKUP_KEY/);
    assert.equal([...script.matchAll(/Write-CredManSecret/g)].length, 2);
  });
});
