/**
 * Deploy-time build info for the hub's "Merged vs live" panel. Pure and Node-safe (imported by cloudflare.config.ts,
 * which runs in Node at deploy time). Prefers HUB_BUILD_COMMIT / HUB_BUILD_COMMIT_AT from the environment, else asks git
 * through the injected runner. Anything unusable is dropped, so a deploy never fails because git is missing.
 */
export function resolveBuildInfo(
  env: Record<string, string | undefined>,
  git: (args: string) => string,
): { commit?: string; at?: string } {
  const safe = (fn: () => string): string => {
    try {
      return (fn() ?? "").trim();
    } catch {
      return "";
    }
  };
  const rawCommit = (env.HUB_BUILD_COMMIT ?? "").trim() || safe(() => git("rev-parse HEAD"));
  const rawAt = (env.HUB_BUILD_COMMIT_AT ?? "").trim() || safe(() => git("log -1 --format=%cI"));
  const commit = /^[0-9a-f]{7,40}$/i.test(rawCommit) ? rawCommit.toLowerCase() : undefined;
  const at = rawAt && Number.isFinite(Date.parse(rawAt)) ? new Date(Date.parse(rawAt)).toISOString() : undefined;
  return { ...(commit ? { commit } : {}), ...(at ? { at } : {}) };
}
