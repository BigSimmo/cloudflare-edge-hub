import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { computeDeployGap } from "../src/hubDeployGap.ts";
import { resolveBuildInfo } from "../src/buildInfo.ts";
import { HUB_JS } from "../src/hubPage.ts";
import type { ChangeRow } from "../src/hubChanges.ts";

const merge = (repo: string, ref: string, at: string, title = "fix", n = at): ChangeRow => ({ id: `merge:${repo}#${n}`, kind: "merge", repo, ref, title, at });
const deploy = (repo: string, at: string): ChangeRow => ({ id: `deploy:${repo}:${at}`, kind: "deploy", repo, ref: "main", title: "production", at });
const EDGE = "BigSimmo/cloudflare-edge-hub";
const build = { commit: "ABCDEF1234567890", at: "2026-12-20T00:00:00.000Z" };
const edge = (rows: ChangeRow[], b = build, since?: string) => computeDeployGap(rows, b, since).find((r) => r.target === "cloudflare-edge-hub")!;

describe("computeDeployGap", () => {
  it("behind: merges into the default branch after the live build, newest first, capped list", () => {
    const rows = [1, 2, 3, 4, 5, 6].map((i) => merge(EDGE, "phaseA-estop", `2026-12-20T0${i}:00:00.000Z`, `PR ${i}`, String(i)));
    const r = edge(rows);
    assert.equal(r.status, "behind");
    assert.equal(r.count, 6);
    assert.equal(r.merges.length, 5);
    assert.equal(r.merges[0].title, "PR 6");
    assert.equal(r.live_commit, "abcdef1");
    assert.equal(r.live_at, "2026-12-20T00:00:00.000Z");
  });
  it("up to date when nothing merged after the live build", () => {
    const r = edge([merge(EDGE, "phaseA-estop", "2026-12-19T23:00:00.000Z")]);
    assert.equal(r.status, "up_to_date");
    assert.equal(r.count, 0);
  });
  it("ignores merges to other branches and other repos", () => {
    const r = edge([merge(EDGE, "feature/x", "2026-12-20T05:00:00.000Z"), merge("BigSimmo/ai-rules", "phaseA-estop", "2026-12-20T05:00:00.000Z")]);
    assert.equal(r.status, "up_to_date");
  });
  it("a merge within the clock-skew grace of the live time counts as live", () => {
    assert.equal(edge([merge(EDGE, "phaseA-estop", "2026-12-20T00:01:00.000Z")]).status, "up_to_date");
    assert.equal(edge([merge(EDGE, "phaseA-estop", "2026-12-20T00:05:00.000Z")]).status, "behind");
  });
  it("unknown when the build time is not reported, never up to date", () => {
    const r = edge([merge(EDGE, "phaseA-estop", "2026-12-20T05:00:00.000Z")], {});
    assert.equal(r.status, "unknown");
    assert.equal(r.live_commit, null);
    assert.equal(r.live_at, null);
    assert.equal(computeDeployGap([], {}).every((x) => x.status === "unknown"), true);
  });
  it("deploy-event targets: unknown without a deploy row, behind/up to date with one (repo match is case-insensitive)", () => {
    const m = merge("BigSimmo/agent-estate", "review-base", "2026-12-18T00:00:00.000Z", "vm fix");
    const find = (rows: ChangeRow[]) => computeDeployGap(rows, build).find((r) => r.target === "agent-estate")!;
    assert.equal(find([m]).status, "unknown");
    assert.equal(find([m, deploy("bigsimmo/AGENT-ESTATE", "2026-12-17T00:00:00.000Z")]).status, "behind");
    assert.equal(find([m, deploy("BigSimmo/agent-estate", "2026-12-19T00:00:00.000Z")]).status, "up_to_date");
  });
  it("unknown when the live point is older than the feed history and nothing newer is seen", () => {
    const r = edge([], build, "2026-12-21T00:00:00.000Z");
    assert.equal(r.status, "unknown");
  });
  it("covers every target in the constant", () => {
    assert.deepEqual(computeDeployGap([], build).map((r) => r.target), ["cloudflare-edge-hub", "agent-estate", "clinical-rag-mcp", "josh-mcp-gateway", "ai-rules"]);
  });
});

describe("resolveBuildInfo (deploy-time git fallback)", () => {
  const sha = "0123456789abcdef0123456789abcdef01234567";
  it("prefers the environment", () => {
    const r = resolveBuildInfo({ HUB_BUILD_COMMIT: sha, HUB_BUILD_COMMIT_AT: "2026-12-20T08:00:00+08:00" }, () => { throw new Error("no git"); });
    assert.deepEqual(r, { commit: sha, at: "2026-12-20T00:00:00.000Z" });
  });
  it("falls back to git", () => {
    const r = resolveBuildInfo({}, (a) => (a.startsWith("rev-parse") ? sha + "\n" : "2026-12-20T08:00:00+08:00\n"));
    assert.equal(r.commit, sha);
    assert.equal(r.at, "2026-12-20T00:00:00.000Z");
  });
  it("binds nothing when git is unavailable or returns junk, and never throws", () => {
    assert.deepEqual(resolveBuildInfo({}, () => { throw new Error("git: not found"); }), {});
    assert.deepEqual(resolveBuildInfo({}, () => "fatal: not a git repository"), {});
  });
});

describe("hub page card", () => {
  it("renders Merged vs live through the safe text paths only", () => {
    assert.match(HUB_JS, /Merged vs live/);
    const start = HUB_JS.indexOf("const deployGapCard");
    const end = HUB_JS.indexOf("const backupsOpenRow", start);
    assert.ok(start > 0 && end > start);
    assert.doesNotMatch(HUB_JS.slice(start, end), /innerHTML/);
  });
});
