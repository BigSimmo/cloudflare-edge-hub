/**
 * Deploy-time build info for the hub's "Merged vs live" panel. Pure and Node-safe (imported by cloudflare.config.ts,
 * which runs in Node at deploy time).
 *
 * Trust rules (the card must never say "up to date" for a build that is not on the release branch):
 * - HUB_BUILD_COMMIT / HUB_BUILD_COMMIT_AT from the environment are taken as given (a CI job set them on purpose).
 * - Otherwise git is asked (the injected runner, which THROWS on any failure). The commit is bound clean only when the
 *   checkout is on `branch` (or HEAD equals, or is an ancestor of, origin/<branch>) AND `git status --porcelain` is empty. A feature-branch
 *   build gets a "-branch" marker, a dirty tree a "-dirty" marker; the hub shows both as unknown. If git cannot say,
 *   nothing is bound. Never throws.
 */
export const RELEASE_BRANCH = "phaseA-estop";

/** A bound commit: plain hex, or hex plus an untrusted-build marker. */
export const BUILD_COMMIT_RE = /^[0-9a-f]{7,40}(-dirty|-branch)?$/;

export function resolveBuildInfo(
  env: Record<string, string | undefined>,
  git: (args: string) => string,
  branch: string = RELEASE_BRANCH,
): { commit?: string; at?: string } {
  const run = (args: string): string | null => {
    try {
      return String(git(args) ?? "").trim();
    } catch {
      return null;
    }
  };
  const isoOrUndef = (raw: string | null | undefined) =>
    raw && Number.isFinite(Date.parse(raw)) ? new Date(Date.parse(raw)).toISOString() : undefined;

  const envCommit = (env.HUB_BUILD_COMMIT ?? "").trim().toLowerCase();
  if (envCommit) {
    const commit = BUILD_COMMIT_RE.test(envCommit) ? envCommit : undefined;
    const at = isoOrUndef((env.HUB_BUILD_COMMIT_AT ?? "").trim());
    return { ...(commit ? { commit } : {}), ...(at ? { at } : {}) };
  }

  const head = (run("rev-parse HEAD") ?? "").toLowerCase();
  if (!/^[0-9a-f]{7,40}$/.test(head)) return {};
  const at = isoOrUndef(run("log -1 --format=%cI"));
  const status = run("status --porcelain");
  if (status === null) return {}; // cannot prove the tree is clean
  const current = run("rev-parse --abbrev-ref HEAD");
  const originHead = (run(`rev-parse origin/${branch}`) ?? "").toLowerCase();
  let onBranch = current === branch || (originHead !== "" && originHead === head);
  if (!onBranch && originHead !== "") {
    // A detached HEAD (CI, worktree) is trusted when its commit is already on the published branch.
    // `merge-base --is-ancestor` prints nothing and exits non-zero when it is not, which the runner turns into a throw.
    onBranch = run(`merge-base --is-ancestor ${head} origin/${branch}`) !== null;
  }
  const marker = status !== "" ? "-dirty" : !onBranch ? "-branch" : "";
  return { commit: head + marker, ...(at ? { at } : {}) };
}
