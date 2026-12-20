import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  DEPENDENCY_PACKAGES,
  DEPENDENCY_PROVIDERS,
  DEPENDENCY_WATCH_KEY,
  dependencyWatchForHub,
  isMajorBump,
  mapIndicator,
  runDependencyWatchIfDue,
} from "../src/dependencyWatch.ts";
import { HUB_JS } from "../src/hubPage.ts";
import type { Env } from "../src/types.ts";

const T0 = Date.parse("2026-12-20T00:00:00Z");
const HOUR = 3_600_000;

function kv() {
  const m = new Map<string, string>();
  return { get: async (k: string) => m.get(k) ?? null, put: async (k: string, v: string) => void m.set(k, v), m };
}

interface World {
  indicators: Record<string, string | "fail" | "hang">;
  versions: Record<string, string | "fail">;
  telegram: string[];
  telegramFail?: boolean;
  calls: string[];
}

function install(w: World) {
  const orig = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = String(input);
    w.calls.push(url);
    if (url.includes("api.telegram.org")) {
      w.telegram.push(String(init?.body ?? ""));
      if (w.telegramFail) return new Response("down", { status: 503 });
      return Response.json({ ok: true, result: { message_id: 1 } });
    }
    const status = /^https:\/\/([^/]+)\/api\/v2\/status\.json$/.exec(url);
    if (status) {
      const p = DEPENDENCY_PROVIDERS.find((x) => x.host === status[1])!;
      const v = w.indicators[p.id] ?? "none";
      if (v === "hang") return new Promise((_, rej) => init?.signal?.addEventListener("abort", () => rej(new Error("aborted"))));
      if (v === "fail") return new Response("nope", { status: 503 });
      return Response.json({ status: { indicator: v, description: "x" } });
    }
    const npm = /^https:\/\/registry\.npmjs\.org\/(.+)\/latest$/.exec(url);
    if (npm) {
      const pkg = decodeURIComponent(npm[1]);
      const v = w.versions[pkg] ?? "1.0.0";
      return v === "fail" ? new Response("x", { status: 500 }) : Response.json({ version: v });
    }
    throw new Error("unexpected url " + url);
  }) as typeof fetch;
  return () => {
    globalThis.fetch = orig;
  };
}

function setup() {
  const w: World = { indicators: {}, versions: {}, telegram: [], calls: [] };
  const store = kv();
  const env = { OAUTH_KV: store, TELEGRAM_BOT_TOKEN: "t", TELEGRAM_CHAT_ID: "1" } as unknown as Env;
  return { w, store, env, restore: install(w) };
}

describe("dependency watch", () => {
  it("maps indicators and detects major bumps", () => {
    assert.equal(mapIndicator("none"), "none");
    assert.equal(mapIndicator("critical"), "critical");
    assert.equal(mapIndicator("weird"), "unknown");
    assert.equal(mapIndicator(undefined), "unknown");
    assert.equal(isMajorBump("1.9.9", "2.0.0"), true);
    assert.equal(isMajorBump("2.0.0", "2.1.0"), false);
    assert.equal(isMajorBump("3.0.0", "2.9.0"), false);
    assert.equal(isMajorBump("abc", "2.0.0"), false);
  });

  it("watches the listed providers and packages", () => {
    assert.deepEqual(DEPENDENCY_PROVIDERS.map((p) => p.host), [
      "status.anthropic.com", "status.openai.com", "www.cloudflarestatus.com", "www.githubstatus.com", "status.supabase.com", "status.1password.com",
    ]);
    assert.equal(DEPENDENCY_PACKAGES.length, 4);
  });

  it("alerts once per incident on major/critical, not on minor, and clears when back to none", async () => {
    const { w, env, restore } = setup();
    try {
      w.indicators = { github: "minor", openai: "major" };
      assert.equal(await runDependencyWatchIfDue(env, T0), "checked");
      assert.equal(w.telegram.length, 1);
      assert.match(w.telegram[0], /OpenAI/);
      let s = await dependencyWatchForHub(env);
      assert.equal(s.providers.find((p) => p.id === "github")!.indicator, "minor");
      assert.equal(s.providers.find((p) => p.id === "openai")!.alerted, true);

      w.indicators = { openai: "critical" }; // still the same incident
      await runDependencyWatchIfDue(env, T0 + HOUR);
      assert.equal(w.telegram.length, 1, "no second alert in the same incident");

      w.indicators = { openai: "minor" }; // clears
      await runDependencyWatchIfDue(env, T0 + 2 * HOUR);
      s = await dependencyWatchForHub(env);
      assert.equal(s.providers.find((p) => p.id === "openai")!.alerted, false);

      w.indicators = { openai: "major" }; // new incident
      await runDependencyWatchIfDue(env, T0 + 3 * HOUR);
      assert.equal(w.telegram.length, 2);
    } finally {
      restore();
    }
  });

  it("records version changes: first sight is a baseline, minor is silent, major raises one notice", async () => {
    const { w, env, restore } = setup();
    try {
      w.versions = { wrangler: "4.1.0" };
      await runDependencyWatchIfDue(env, T0);
      let s = await dependencyWatchForHub(env);
      assert.equal(s.changes.length, 0);
      assert.equal(s.versions.find((v) => v.package === "wrangler")!.current, "4.1.0");

      w.versions = { wrangler: "4.2.0" };
      await runDependencyWatchIfDue(env, T0 + HOUR);
      s = await dependencyWatchForHub(env);
      assert.equal(s.changes.length, 1);
      assert.equal(s.changes[0].major, false);
      assert.equal(w.telegram.length, 0, "minor change does not alert");
      const v = s.versions.find((x) => x.package === "wrangler")!;
      assert.equal(v.previous, "4.1.0");
      assert.ok(v.changed_at);

      w.versions = { wrangler: "5.0.0" };
      await runDependencyWatchIfDue(env, T0 + 2 * HOUR);
      s = await dependencyWatchForHub(env);
      assert.equal(s.changes[0].major, true);
      assert.equal(s.changes[0].package, "wrangler");
    } finally {
      restore();
    }
  });

  it("keeps only the last 20 changes", async () => {
    const { w, env, restore } = setup();
    try {
      await runDependencyWatchIfDue(env, T0);
      for (let i = 1; i <= 25; i++) {
        w.versions = { "@openai/codex": `1.${i}.0` };
        await runDependencyWatchIfDue(env, T0 + i * HOUR);
      }
      const s = await dependencyWatchForHub(env);
      assert.equal(s.changes.length, 20);
      assert.equal(s.changes[0].to, "1.25.0");
    } finally {
      restore();
    }
  });

  it("is fail-soft: one failing or hanging source does not stop the others, and keeps its last state", async () => {
    const { w, env, restore } = setup();
    try {
      w.indicators = { github: "minor" };
      await runDependencyWatchIfDue(env, T0);
      w.indicators = { github: "fail", anthropic: "hang", cloudflare: "major" };
      w.versions = { wrangler: "fail", "@openai/codex": "1.1.0" };
      const r = await runDependencyWatchIfDue(env, T0 + HOUR, { timeoutMs: 30 });
      assert.equal(r, "checked");
      const s = await dependencyWatchForHub(env);
      const gh = s.providers.find((p) => p.id === "github")!;
      assert.equal(gh.indicator, "minor");
      assert.match(gh.error ?? "", /503/);
      assert.ok(s.providers.find((p) => p.id === "anthropic")!.error);
      assert.equal(s.providers.find((p) => p.id === "cloudflare")!.indicator, "major");
      assert.equal(s.versions.find((v) => v.package === "wrangler")!.current, "1.0.0");
      assert.ok(s.versions.find((v) => v.package === "wrangler")!.error);
      assert.equal(s.versions.find((v) => v.package === "@openai/codex")!.current, "1.1.0");
    } finally {
      restore();
    }
  });

  it("never throws when KV is missing or broken", async () => {
    const { env, restore } = setup();
    try {
      assert.equal(await runDependencyWatchIfDue({} as Env, T0), "skipped");
      const bad = { OAUTH_KV: { get: async () => { throw new Error("kv down"); }, put: async () => { throw new Error("kv down"); } } } as unknown as Env;
      await runDependencyWatchIfDue(bad, T0);
      assert.ok(env);
    } finally {
      restore();
    }
  });

  it("runs at most once per hour", async () => {
    const { w, env, store, restore } = setup();
    try {
      assert.equal(await runDependencyWatchIfDue(env, T0), "checked");
      const n = w.calls.length;
      assert.equal(n, DEPENDENCY_PROVIDERS.length + DEPENDENCY_PACKAGES.length);
      assert.equal(await runDependencyWatchIfDue(env, T0 + 5 * 60_000), "fresh");
      assert.equal(await runDependencyWatchIfDue(env, T0 + HOUR - 1), "fresh");
      assert.equal(w.calls.length, n);
      assert.equal(await runDependencyWatchIfDue(env, T0 + HOUR), "checked");
      assert.equal(w.calls.length, 2 * n);
      assert.ok(store.m.has(DEPENDENCY_WATCH_KEY));
    } finally {
      restore();
    }
  });

  it("summary block has the expected shape even before the first run", async () => {
    const { env, restore } = setup();
    try {
      const s = await dependencyWatchForHub(env);
      assert.equal(s.checked_at, null);
      assert.equal(s.providers.length, 6);
      assert.equal(s.providers[0].indicator, "unknown");
      assert.deepEqual(Object.keys(s.versions[0]).sort(), ["changed_at", "checked_at", "current", "package", "previous"]);
      assert.deepEqual(s.changes, []);
    } finally {
      restore();
    }
  });

  it("hub page registers the Dependencies view with text only", () => {
    assert.doesNotThrow(() => new Function(HUB_JS));
    assert.ok(HUB_JS.includes("['deps','Dependencies','plug']"));
    assert.ok(HUB_JS.includes("deps,more}"));
    assert.ok(HUB_JS.includes("['caps','Capabilities','plug']"), "merged caps view kept");
    const block = HUB_JS.slice(HUB_JS.indexOf("/* ===== F96"), HUB_JS.indexOf("/* ===== hub v3"));
    assert.ok(block.length > 200);
    assert.doesNotMatch(block, /innerHTML/);
  });

  it("keeps a major-version notice pending until dispatch succeeds, then clears it", async () => {
    const { w, env, restore } = setup();
    try {
      w.versions = { wrangler: "4.1.0" };
      await runDependencyWatchIfDue(env, T0);
      w.versions = { wrangler: "5.0.0" };
      w.telegramFail = true;
      await runDependencyWatchIfDue(env, T0 + HOUR);
      let v = (await dependencyWatchForHub(env)).versions.find((x) => x.package === "wrangler")!;
      assert.deepEqual(v.pending_notice, { from: "4.1.0", to: "5.0.0" });
      assert.equal(v.current, "5.0.0");

      // Still failing, and the registry read itself fails: the notice is retried and kept.
      w.versions = { wrangler: "fail" };
      const before = w.telegram.length;
      await runDependencyWatchIfDue(env, T0 + 2 * HOUR);
      assert.ok(w.telegram.length > before, "retried");
      v = (await dependencyWatchForHub(env)).versions.find((x) => x.package === "wrangler")!;
      assert.ok(v.pending_notice);

      w.telegramFail = false;
      w.versions = { wrangler: "5.0.0" };
      const before2 = w.telegram.length;
      await runDependencyWatchIfDue(env, T0 + 3 * HOUR);
      assert.equal(w.telegram.length, before2 + 1);
      v = (await dependencyWatchForHub(env)).versions.find((x) => x.package === "wrangler")!;
      assert.equal(v.pending_notice, undefined);

      await runDependencyWatchIfDue(env, T0 + 4 * HOUR);
      assert.equal(w.telegram.length, before2 + 1, "no repeat once delivered");
    } finally {
      restore();
    }
  });

  it("hub page shows a package's read error and own checked time even with a cached version", () => {
    const block = HUB_JS.slice(HUB_JS.indexOf("/* ===== F96"), HUB_JS.indexOf("/* ===== hub v3"));
    assert.ok(block.includes("v.checked_at?' · checked '"));
    assert.ok(block.includes("showing the previous version"));
    assert.ok(block.includes("'Read failed'"));
  });
});
