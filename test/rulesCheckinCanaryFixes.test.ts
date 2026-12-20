import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { validateRulesFingerprint, fetchExpectedRulesManifest } from "../src/rulesCheckin.ts";
import { handleCheckinGet } from "../src/hub.ts";
import type { Env } from "../src/types.ts";

const NOW = Date.parse("2026-12-20T08:00:00Z");
const base = {
  agent: "ai-rules", kind: "source", host: "synthetic-host", source: "session",
  manifest_sha256: "a".repeat(64), commit: "b".repeat(40), reported_utc: "2026-12-20T07:59:00Z", status: "installed", hold: false,
};

describe("session_started_utc report field (JOSA-1171 b)", () => {
  it("accepts a report carrying session_started_utc and passes it through", () => {
    const out = validateRulesFingerprint({ ...base, session_started_utc: "2026-12-20T07:00:00Z" }, NOW);
    assert.ok(out);
    assert.equal(out.report.session_started_utc, "2026-12-20T07:00:00Z");
  });
  it("still accepts reports without it", () => {
    const out = validateRulesFingerprint({ ...base }, NOW);
    assert.ok(out);
    assert.equal(out.report.session_started_utc, undefined);
  });
  it("rejects malformed, non-UTC, far-future or oversized values; other unknown fields stay refused", () => {
    for (const bad of ["yesterday", "2026-12-20T07:00:00+08:00", "2026-02-31T07:00:00Z", "2026-12-21T07:00:00Z", "2026-12-20T07:00:00Z" + "0".repeat(50), 123, null]) {
      assert.equal(validateRulesFingerprint({ ...base, session_started_utc: bad }, NOW), null, String(bad));
    }
    assert.equal(validateRulesFingerprint({ ...base, surprise: "x" }, NOW), null);
  });
});

describe("view=manifest (JOSA-1171 d)", () => {
  it("returns a clear 404 not-configured state (not 503) when the rules token is absent", async () => {
    const res = await handleCheckinGet(new URL("https://hub.test/api/checkin?id=ai-rules&view=manifest"), {} as unknown as Env);
    assert.equal(res.status, 404);
    assert.equal(((await res.json()) as { error: string }).error, "rules_manifest_not_configured");
  });
  it("sends the read token when fetching the private ai-rules statuses", async () => {
    let auth = "";
    const fetchImpl = (async (_u: string, init: RequestInit) => {
      auth = String((init.headers as Record<string, string>).Authorization);
      return Response.json([{ context: "cloud-rules/manifest", state: "success", creator: { login: "github-actions[bot]" }, description: "manifest " + "c".repeat(64) }]);
    }) as unknown as typeof fetch;
    assert.equal(await fetchExpectedRulesManifest("tok", fetchImpl), "c".repeat(64));
    assert.equal(auth, "Bearer tok");
  });
});
