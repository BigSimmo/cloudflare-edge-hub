import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { main, processPr, evaluate, guardPaths, loadConfig, parseApproval, paged, topPaths, sameDiffHeads, reviewRounds } from './guard-review.mjs';

const config = loadConfig();
const HEAD = 'a'.repeat(40);
const OLD = 'b'.repeat(40);
const pr = (body = 'AUTHOR-AGENT: agent-one\nsummary') => ({ head: { sha: HEAD }, user: { login: 'shared-login' }, body });
const comment = (body, over = {}) => ({ body, author_association: 'OWNER', user: { login: 'shared-login', type: 'User' }, ...over });
const GUARD = ['src/estop.ts'];
const run = (o) => evaluate({ pr: pr(), files: GUARD, comments: [], reviews: [], config, ...o });

test('no guard files -> success', () => {
  const r = run({ files: ['HUB.md', 'src/dashboard.ts'] });
  assert.deepEqual(r, { state: 'success', description: 'low risk; no high-risk path or RISK line' });
});
test('guard file, no approval -> failure', () => assert.equal(run({}).state, 'failure'));
test('approval for an older sha -> failure', () => {
  assert.equal(run({ comments: [comment(`REVIEW: APPROVE ${OLD}\nREVIEWER: agent-two`)] }).state, 'failure');
});
test('carry-over requires matching and readable Git modes', async () => {
  const base = 'c'.repeat(40);
  const comments = [comment(`REVIEW: APPROVE ${OLD}\nREVIEWER: agent-two`)];
  const filename = 'scripts/guard-check.sh';
  const file = { filename, status: 'modified', sha: 'd'.repeat(40), patch: '@@ -1 +1 @@\n-old\n+new' };
  const options = { repo: 'owner/repo', token: 'test', pr: { ...pr(), base: { sha: base } }, comments };
  const carryOver = (newMode) => sameDiffHeads({
    ...options,
    api: { call: async (_method, path) => {
      if (path.includes('/compare/')) return { merge_base_commit: { sha: base }, files: [file] };
      const commit = path.split('/').pop().split('?')[0];
      const mode = commit === HEAD ? newMode : '100644';
      const sha = commit === base ? 'e'.repeat(40) : file.sha;
      return { truncated: false, tree: [{ path: filename, mode, sha }] };
    } },
  });
  const verdict = (sameDiff) => run({ files: [filename], comments, sameDiff }).state;
  assert.equal(verdict(await carryOver('100644')), 'success');
  assert.equal(verdict(await carryOver('100755')), 'failure');
  assert.equal(verdict(await carryOver(undefined)), 'failure');
});
test('REVIEWER equal to AUTHOR-AGENT -> failure', () => {
  assert.equal(run({ comments: [comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: Agent-One`)] }).state, 'failure');
});
test('missing AUTHOR-AGENT -> failure', () => {
  const r = run({ pr: pr('no declaration'), comments: [comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`)] });
  assert.equal(r.state, 'failure');
});
test('missing REVIEWER from same login -> failure', () => {
  assert.equal(run({ comments: [comment(`REVIEW: APPROVE ${HEAD}`)] }).state, 'failure');
});
test('untrusted association is ignored', () => {
  const c = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`, { author_association: 'NONE' });
  assert.equal(run({ comments: [c] }).state, 'failure');
});
test('github-actions bot comment is ignored', () => {
  const c = comment(`REVIEW: APPROVE ${HEAD}`, { user: { login: 'github-actions[bot]', type: 'Bot' } });
  assert.equal(run({ comments: [c] }).state, 'failure');
});
test('valid independent approval for head -> success naming reviewer', () => {
  const r = run({ comments: [comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`)] });
  assert.equal(r.state, 'success');
  assert.match(r.description, /agent-two/);
});
test('short sha approval -> failure (full 40-char sha required)', () => {
  assert.equal(run({ comments: [comment(`REVIEW: APPROVE ${HEAD.slice(0, 8)}\nREVIEWER: agent-two`)] }).state, 'failure');
  assert.equal(run({ comments: [comment(`REVIEW: APPROVE ${HEAD.slice(0, 39)}\nREVIEWER: agent-two`)] }).state, 'failure');
});
test('later REVIEW: CHANGES cancels an earlier approval; a later approval wins again', () => {
  const ok = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`);
  const no = comment(`REVIEW: CHANGES ${HEAD}\nREVIEWER: agent-three`);
  assert.equal(run({ comments: [ok, no] }).state, 'failure');
  assert.equal(run({ comments: [comment('REVIEW: CHANGES\nREVIEWER: agent-three'), ok] }).state, 'success');
  assert.equal(run({ comments: [ok, comment('REVIEW: CHANGES', { author_association: 'NONE' })] }).state, 'success');
});
test('a changes request cancels a formal approval before it, from either source', () => {
  const rv = (state, at, login = 'other-human') => ({ state, commit_id: HEAD, submitted_at: at, author_association: 'COLLABORATOR', user: { login } });
  const changes = comment('REVIEW: CHANGES\nREVIEWER: agent-three', { created_at: '2026-12-20T12:00:00Z' });
  assert.equal(run({ reviews: [rv('APPROVED', '2026-12-20T11:00:00Z')], comments: [changes] }).state, 'failure');
  assert.equal(run({ reviews: [rv('APPROVED', '2026-12-20T13:00:00Z')], comments: [changes] }).state, 'success');
  const ok = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`, { created_at: '2026-12-20T11:00:00Z' });
  assert.equal(run({ comments: [ok], reviews: [rv('CHANGES_REQUESTED', '2026-12-20T12:00:00Z', 'third-human')] }).state, 'failure');
  const later = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`, { created_at: '2026-12-20T13:00:00Z' });
  assert.equal(run({ comments: [later], reviews: [rv('CHANGES_REQUESTED', '2026-12-20T12:00:00Z', 'third-human')] }).state, 'success');
});
test('an edit moves a verdict in the timeline', () => {
  const ok = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`, { created_at: '2026-12-20T11:00:00Z' });
  const editedToChanges = comment('REVIEW: CHANGES\nREVIEWER: agent-three', { created_at: '2026-12-20T10:00:00Z', updated_at: '2026-12-20T12:00:00Z' });
  assert.equal(run({ comments: [editedToChanges, ok] }).state, 'failure');
  const changes = comment('REVIEW: CHANGES\nREVIEWER: agent-three', { created_at: '2026-12-20T11:00:00Z' });
  const editedToApprove = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`, { created_at: '2026-12-20T10:00:00Z', updated_at: '2026-12-20T12:00:00Z' });
  assert.equal(run({ comments: [editedToApprove, changes] }).state, 'success');
});
test('failure message asks for the full sha', () => assert.match(run({}).description, /full 40-char head sha/));
test('indented or quoted approval line does not count', () => {
  assert.equal(run({ comments: [comment(`    REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`)] }).state, 'failure');
  assert.equal(run({ comments: [comment(`> REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`)] }).state, 'failure');
});
test('PR with no author login fails closed unless the declarations prove independence', () => {
  const anon = { ...pr(), user: null };
  const other = comment(`REVIEW: APPROVE ${HEAD}`, { user: { login: 'second-account', type: 'User' } });
  const rv = { state: 'APPROVED', commit_id: HEAD, author_association: 'COLLABORATOR', user: { login: 'other-human' } };
  assert.equal(run({ pr: anon, comments: [other] }).state, 'failure');
  assert.equal(run({ pr: anon, reviews: [rv] }).state, 'failure');
  assert.equal(run({ pr: anon, comments: [comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`)] }).state, 'success');
});
test('paged fails closed instead of truncating', async () => {
  const full = async () => Array(100).fill({});
  await assert.rejects(paged('/x', 't', full, 3), /refusing a truncated list/);
  let n = 0;
  const two = async () => (++n === 1 ? Array(100).fill({}) : [{}]);
  assert.equal((await paged('/x', 't', two, 3)).length, 101);
});
test('formal APPROVED review from a different login on head -> success', () => {
  const rv = { state: 'APPROVED', commit_id: HEAD, author_association: 'COLLABORATOR', user: { login: 'other-human' } };
  assert.equal(run({ reviews: [rv] }).state, 'success');
});
test('formal review on older sha, from the author, or later changes-requested -> failure', () => {
  const base = { state: 'APPROVED', commit_id: HEAD, author_association: 'COLLABORATOR', user: { login: 'other-human' } };
  assert.equal(run({ reviews: [{ ...base, commit_id: OLD }] }).state, 'failure');
  assert.equal(run({ reviews: [{ ...base, user: { login: 'Shared-Login' } }] }).state, 'failure');
  assert.equal(run({ reviews: [base, { ...base, state: 'CHANGES_REQUESTED' }] }).state, 'failure');
});
test('comment from a different login needs no declarations', () => {
  const c = comment(`REVIEW: APPROVE ${HEAD}`, { user: { login: 'second-account', type: 'User' } });
  assert.equal(run({ pr: pr('no declaration'), comments: [c] }).state, 'success');
});
test('empty or truncated file list fails closed', () => {
  assert.equal(run({ files: [] }).state, 'failure');
  assert.equal(run({ files: Array(3000).fill('a.md') }).state, 'failure');
});
test('parseApproval needs a whole line', () => {
  assert.equal(parseApproval(`please REVIEW: APPROVE ${HEAD}`), null);
  assert.equal(parseApproval(`REVIEW: APPROVE ${HEAD} lgtm`), null);
  assert.equal(parseApproval(`REVIEW: APPROVE ${HEAD} if tests pass`), null);
  assert.equal(parseApproval(`REVIEW: APPROVE ${HEAD}  `), HEAD);
});
test('guard list catches the real guard files', () => {
  const files = [
    'src/estop.ts', 'src/security.ts', 'src/clientPolicy.ts', '.github/workflows/ci.yml', 'a13-c115/workers/shared/guard.ts',
    'recovered-workers/josh-mcp-gateway/src-from-sourcemap/src/security.ts', 'cloudflare.config.ts', 'AGENTS.md',
    '.github/CODEOWNERS', 'scripts/guard-review/guard-review.mjs',
    'src/checkinKeys.ts', 'src/vendor/patient-filter.mjs', 'src/vendor/sensitive-patterns.json', 'a13-c115/c115-portal/policy.ts',
    'recovered-workers/josh-mcp-gateway/src-from-sourcemap/src/oauth.ts',
  ];
  assert.deepEqual(guardPaths(files, config), [...files].sort());
  assert.deepEqual(guardPaths(['docs/graphics.md', 'src/dashboard.ts', 'README.md', 'src/hub.ts'], config), []);
});

test('workflow reevaluates when an approval comment is deleted', () => {
  const wf = readFileSync(new URL('../../.github/workflows/guard-review.yml', import.meta.url), 'utf8');
  assert.match(wf, /issue_comment:\s*\n\s*types: \[[^\]]*\bdeleted\b/);
});

async function runMain(failOn) {
  const posts = [];
  const real = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => {
    const path = String(url).replace('https://api.github.com', '');
    const method = opts.method || 'GET';
    if (method === 'POST') { posts.push(JSON.parse(opts.body)); return new Response('{}', { status: 201 }); }
    if (failOn && path.includes(failOn)) return new Response('boom', { status: 500 });
    const body = path.includes('/pulls/7/files') ? [{ filename: 'README.md' }]
      : path.match(/\/pulls\/7(\?|$)/) ? { head: { sha: 'a'.repeat(40) }, user: { login: 'x' }, body: '' } : [];
    return new Response(JSON.stringify(body), { status: 200 });
  };
  let err = null;
  try { await main({ GITHUB_TOKEN: 't', GITHUB_REPOSITORY: 'o/r', PR_NUMBER: '7' }); } catch (e) { err = e; }
  finally { globalThis.fetch = real; }
  return { posts, err };
}

test('main posts pending before evaluating, then the result', async () => {
  const { posts, err } = await runMain(null);
  assert.equal(err, null);
  assert.deepEqual(posts.map((p) => p.state), ['pending', 'success']);
});

test('main replaces a stale success with failure when a read fails', async () => {
  const { posts, err } = await runMain('/issues/7/comments');
  assert.ok(err);
  assert.deepEqual(posts.map((p) => p.state), ['pending', 'failure']);
});

// ---- I/O paths with a fake GitHub API (synthetic) ----
const fakeApi = ({ prs = { 7: pr() }, files = GUARD, comments = [], reviews = [], failOn = null, current = {} } = {}) => {
  const posts = [];
  const api = {
    async call(method, path, _t, body) {
      if (method === 'POST') { posts.push({ path, ...body }); return {}; }
      const st = /\/commits\/([0-9a-f]+)\/status$/.exec(path);
      if (st) return { statuses: current[st[1]] ? [{ context: 'guard-review', ...current[st[1]] }] : [] };
      const m = /\/pulls\/(\d+)$/.exec(path);
      if (m) return prs[m[1]];
      throw new Error(`unexpected ${method} ${path}`);
    },
    async paged(path) {
      if (failOn && path.includes(failOn)) throw new Error(`GET ${path} -> 500`);
      if (path.endsWith('/files')) return files.map((filename) => ({ filename }));
      if (path.endsWith('/comments')) return comments;
      if (path.endsWith('/reviews')) return reviews;
      if (path.includes('/pulls?state=open')) return Object.keys(prs).map((n) => ({ number: Number(n) }));
      throw new Error(`unexpected paged ${path}`);
    },
  };
  return { api, posts };
};
const quiet = (fn) => async (...a) => { const l = console.log, e = console.error; console.log = console.error = () => {}; try { return await fn(...a); } finally { console.log = l; console.error = e; } };
const env = { GITHUB_TOKEN: 't', GITHUB_REPOSITORY: 'o/r' };

test('pending is posted first, then the final state', quiet(async () => {
  const { api, posts } = fakeApi();
  await processPr({ repo: 'o/r', number: 7, token: 't', config, api });
  assert.deepEqual(posts.map((p) => p.state), ['pending', 'failure']);
  assert.ok(posts.every((p) => p.path === `/repos/o/r/statuses/${HEAD}` && p.context === 'guard-review'));
}));
test('fetch error after head known posts failure then rethrows', quiet(async () => {
  const { api, posts } = fakeApi({ failOn: '/comments' });
  await assert.rejects(processPr({ repo: 'o/r', number: 7, token: 't', config, api }), /500/);
  assert.deepEqual(posts.map((p) => p.state), ['pending', 'failure']);
  assert.match(posts[1].description, /evaluation error/);
}));
test('deleted approval comment: re-evaluation without it fails (was success)', quiet(async () => {
  const approval = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`);
  const before = fakeApi({ comments: [approval] });
  await processPr({ repo: 'o/r', number: 7, token: 't', config, api: before.api });
  assert.equal(before.posts.at(-1).state, 'success');
  const after = fakeApi({ comments: [] });
  await processPr({ repo: 'o/r', number: 7, token: 't', config, api: after.api });
  assert.deepEqual(after.posts.map((p) => p.state), ['pending', 'failure']);
}));
test('workflow triggers: no pull_request_review, has deleted + schedule', async () => {
  const y = readFileSync(new URL('../../.github/workflows/guard-review.yml', import.meta.url), 'utf8');
  assert.doesNotMatch(y, /^\s*pull_request_review:/m);
  assert.match(y, /types: \[created, edited, deleted\]/);
  assert.match(y, /schedule:/);
});
test('scan mode evaluates every open PR and fails the run if one errors', quiet(async () => {
  const prs = { 7: pr(), 8: { ...pr(), head: { sha: OLD } } };
  const ok = fakeApi({ prs });
  assert.equal(await main(env, ['--scan'], ok.api), 0);
  assert.equal(ok.posts.filter((p) => p.state === 'pending').length, 0);
  assert.equal(ok.posts.length, 2);
  const bad = fakeApi({ prs, failOn: '/reviews' });
  assert.equal(await main(env, ['--scan'], bad.api), 1);
  assert.equal(bad.posts.filter((p) => p.state === 'failure').length, 2);
}));
test('main refuses without PR_NUMBER and without --scan', quiet(async () => {
  assert.equal(await main(env, [], fakeApi().api), 1);
}));
test('scan posts nothing when the current status already matches (status cap)', quiet(async () => {
  const first = fakeApi();
  await processPr({ repo: 'o/r', number: 7, token: 't', config, api: first.api });
  const final = first.posts.at(-1);
  const same = fakeApi({ current: { [HEAD]: { state: final.state, description: final.description } } });
  assert.equal(await main(env, ['--scan'], same.api), 0);
  assert.equal(same.posts.length, 0);
  const changed = fakeApi({ current: { [HEAD]: { state: 'success', description: 'old approval' } } });
  assert.equal(await main(env, ['--scan'], changed.api), 0);
  assert.deepEqual(changed.posts.map((p) => p.state), ['failure']);
}));

// Ported from agent-estate (owner override, two levels, carry-over), 21 Dec 2026.
const WORDS = 'JOSH-WORDS: "override review on edge-platform 159" (21 Dec 2026 23:04 AWST)';
test('owner override + self-review replaces the agent review; CHANGES still blocks', () => {
  const ok = comment(`SELF-REVIEW: PASS ${HEAD}\nREVIEWER: agent-one\nOWNER-OVERRIDE: ${HEAD}\n${WORDS}`);
  assert.equal(run({ comments: [ok] }).state, 'success');
  assert.equal(run({ files: ['AGENTS.md'], comments: [ok] }).state, 'success');
  const noWords = comment(`SELF-REVIEW: PASS ${HEAD}\nREVIEWER: agent-one\nOWNER-OVERRIDE: ${HEAD}`);
  assert.equal(run({ comments: [noWords] }).state, 'failure');
  const oldSha = comment(`SELF-REVIEW: PASS ${HEAD}\nREVIEWER: agent-one\nOWNER-OVERRIDE: ${OLD}\n${WORDS}`);
  assert.equal(run({ comments: [oldSha] }).state, 'failure');
  const stranger = comment(`SELF-REVIEW: PASS ${HEAD}\nREVIEWER: agent-one\nOWNER-OVERRIDE: ${HEAD}\n${WORDS}`, { user: { login: 'someone-else', type: 'User' } });
  assert.equal(run({ comments: [stranger] }).state, 'failure');
  const changes = comment(`REVIEW: CHANGES ${HEAD}\nREVIEWER: agent-two`, { created_at: '2026-12-21T16:00:00Z' });
  assert.equal(run({ comments: [{ ...ok, created_at: '2026-12-21T15:00:00Z' }, changes] }).state, 'failure');
});
test('top-level edge files never pass on a Codex review alone', () => {
  for (const f of ['src/estop.ts', 'src/security.ts', 'src/clientPolicy.ts', 'src/paperclipAuth.ts', 'src/approvals.ts', 'src/vendor/patient-filter.mjs', 'cloudflare.config.ts']) {
    assert.ok(topPaths([f], config).length, f);
  }
  assert.equal(topPaths(['AGENTS.md'], config).length, 0);
});

// Review cap (JOSA-1658). Synthetic ids only. A round is an independent reviewer verdict; the waiver needs
// a third round and a change that is not top level (a workflow file is guard, not top).
const at = (body, iso, over = {}) => comment(body, { created_at: iso, ...over });
const verdict = (kind, sha, iso, reviewer = 'agent-two') => at(`REVIEW: ${kind}${sha ? ` ${sha}` : ''}\nREVIEWER: ${reviewer}`, iso);
const FOLLOW = 'AUTHOR-AGENT: agent-one\nFOLLOW-UP: JOSA-1700\n';
const capPr = (body = FOLLOW) => pr(body);
const CAP_FILES = ['.github/workflows/ci.yml'];
const capRun = (o) => run({ files: CAP_FILES, ...o });
const first = () => verdict('CHANGES', '', '2026-12-21T10:00:00Z', 'agent-three');

test('review rounds ignore the author and count one Codex review per head', () => {
  const authorChanges = at('REVIEW: CHANGES\nREVIEWER: agent-one\nSAFETY: estop', '2026-12-21T12:00:00Z');
  const comments = [verdict('CHANGES', '', '2026-12-21T10:00:00Z'), verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z'), authorChanges];
  assert.equal(reviewRounds(comments, [], pr()), 2);
  const marker = (sha) => ({
    user: { login: 'chatgpt-codex-connector[bot]', type: 'Bot' }, author_association: 'NONE',
    body: `<!-- codex-review-state:v1 ${JSON.stringify({ code_review: { commit_sha: sha, status: 'completed' } })} -->`,
  });
  assert.equal(reviewRounds([marker(HEAD), marker(HEAD)], [], pr()), 1);
  assert.equal(reviewRounds([marker(HEAD), marker(OLD)], [], pr()), 2);
});

test('round 3 non-safety finding passes only with an exact-head approval and one author follow-up', () => {
  const comments = [
    first(),
    verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z'),
    verdict('CHANGES', '', '2026-12-21T12:00:00Z', 'agent-four'),
  ];
  const passed = capRun({ pr: capPr(), comments });
  assert.equal(passed.state, 'success');
  assert.match(passed.description, /JOSA-1700/);
  assert.match(passed.description, /agent-two/);
  const noFollow = capRun({ pr: capPr('AUTHOR-AGENT: agent-one\nFOLLOW-UP: later\n'), comments });
  assert.equal(noFollow.state, 'failure');
  assert.match(noFollow.description, /FOLLOW-UP/);
  const reviewerFiledIt = [
    first(),
    at(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two\nFOLLOW-UP: JOSA-1700`, '2026-12-21T11:00:00Z'),
    verdict('CHANGES', '', '2026-12-21T12:00:00Z'),
  ];
  assert.equal(capRun({ pr: capPr('AUTHOR-AGENT: agent-one\nsummary'), comments: reviewerFiledIt }).state, 'failure');
  const explicitSafety = [
    first(),
    verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z'),
    at(`REVIEW: CHANGES\nSAFETY: style\nREVIEWER: agent-two`, '2026-12-21T12:00:00Z'),
  ];
  assert.equal(capRun({ pr: capPr(), comments: explicitSafety }).state, 'failure');
  assert.match(capRun({ pr: capPr(), comments: explicitSafety }).description, /safety hole/);
});

test('round 3 waiver applies to formal GitHub reviews and formal safety marks block', () => {
  const formal = (state, body, sha, iso, login = 'other-user') => ({
    state, body, commit_id: sha, submitted_at: iso, author_association: 'MEMBER', user: { login, type: 'User' },
  });
  const waivedReviews = [
    formal('CHANGES_REQUESTED', 'first pass', HEAD, '2026-12-21T10:00:00Z', 'third-user'),
    formal('APPROVED', 'looks good', HEAD, '2026-12-21T11:00:00Z'),
    formal('CHANGES_REQUESTED', 'minor naming nit', HEAD, '2026-12-21T12:00:00Z', 'fourth-user'),
  ];
  const passed = capRun({ pr: capPr(), comments: [], reviews: waivedReviews });
  assert.equal(passed.state, 'success');
  assert.match(passed.description, /JOSA-1700/);
  const safetyReview = [
    formal('CHANGES_REQUESTED', 'first pass', HEAD, '2026-12-21T10:00:00Z', 'third-user'),
    formal('APPROVED', 'looks good', HEAD, '2026-12-21T11:00:00Z'),
    formal('CHANGES_REQUESTED', 'SAFETY: custom-risk', HEAD, '2026-12-21T12:00:00Z'),
  ];
  const blocked = capRun({ pr: capPr(), comments: [], reviews: safetyReview });
  assert.equal(blocked.state, 'failure');
  assert.match(blocked.description, /safety hole \(custom-risk\)/);
  const shared = (body, iso) => formal('CHANGES_REQUESTED', body, HEAD, iso, 'shared-login');
  const sharedComments = [
    first(),
    verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z'),
    verdict('CHANGES', '', '2026-12-21T11:30:00Z', 'agent-four'),
  ];
  const sharedHold = capRun({
    pr: capPr(), comments: sharedComments,
    reviews: [{ ...shared('SAFETY: estop\nREVIEWER: agent-two', '2026-12-21T12:00:00Z'), author_association: 'OWNER' }],
  });
  assert.equal(sharedHold.state, 'failure');
  assert.match(sharedHold.description, /safety hole/);
  const authorFormal = capRun({
    pr: capPr(), comments: sharedComments,
    reviews: [{ ...shared('SAFETY: estop\nREVIEWER: agent-one', '2026-12-21T12:00:00Z'), author_association: 'OWNER' }],
  });
  assert.equal(authorFormal.state, 'success');
  // Shared-login formal CHANGES_REQUESTED with a distinct REVIEWER counts in reviewRounds() as round 3 (author does not).
  const twoPrior = [
    first(),
    verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z'),
  ];
  const sharedRound3 = { ...shared('SAFETY: estop\nREVIEWER: agent-two', '2026-12-21T12:00:00Z'), author_association: 'OWNER' };
  const authorRound3 = { ...shared('SAFETY: estop\nREVIEWER: agent-one', '2026-12-21T12:00:00Z'), author_association: 'OWNER' };
  assert.equal(reviewRounds(twoPrior, [sharedRound3], capPr()), 3);
  assert.equal(reviewRounds(twoPrior, [authorRound3], capPr()), 2);
  const blockedRound3 = capRun({ pr: capPr(), comments: twoPrior, reviews: [sharedRound3] });
  assert.equal(blockedRound3.state, 'failure');
  assert.match(blockedRound3.description, /safety hole/);
});

test('round 2 still blocks a non-safety finding, and a later approval needs no follow-up', () => {
  const stillRound2 = [verdict('APPROVE', HEAD, '2026-12-21T10:00:00Z'), verdict('CHANGES', '', '2026-12-21T11:00:00Z')];
  assert.equal(run({ pr: capPr(), comments: stillRound2 }).state, 'failure');
  const fixed = [
    verdict('CHANGES', '', '2026-12-21T10:00:00Z'),
    verdict('CHANGES', '', '2026-12-21T11:00:00Z'),
    verdict('CHANGES', '', '2026-12-21T12:00:00Z'),
    verdict('APPROVE', HEAD, '2026-12-21T13:00:00Z'),
  ];
  const ok = run({ pr: pr(), comments: fixed });
  assert.equal(ok.state, 'success');
  assert.doesNotMatch(ok.description, /deferred/);
});

test('round 3 reviewer safety hole stays blocked; the author safety label does not count', () => {
  const hole = [
    verdict('CHANGES', '', '2026-12-21T10:00:00Z'),
    verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z'),
    at(`REVIEW: CHANGES\nSAFETY: estop ${HEAD}\nREVIEWER: agent-two`, '2026-12-21T12:00:00Z'),
  ];
  const blocked = run({ pr: capPr(), comments: hole });
  assert.equal(blocked.state, 'failure');
  assert.match(blocked.description, /safety hole/);
  const laterApproval = [...hole, verdict('APPROVE', HEAD, '2026-12-21T13:00:00Z')];
  assert.equal(run({ pr: capPr(), comments: laterApproval }).state, 'failure');
  const bypass = [
    verdict('CHANGES', '', '2026-12-21T10:00:00Z'),
    verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z'),
    at('REVIEW: CHANGES\nSAFETY: approval or identity bypass\nREVIEWER: agent-two', '2026-12-21T12:00:00Z'),
  ];
  assert.equal(run({ pr: capPr(), comments: bypass }).state, 'failure');
  const estopBypass = [
    verdict('CHANGES', '', '2026-12-21T10:00:00Z'),
    verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z'),
    at('REVIEW: CHANGES\nSAFETY: estop bypass\nREVIEWER: agent-two', '2026-12-21T12:00:00Z'),
  ];
  assert.equal(run({ pr: capPr(), comments: estopBypass }).state, 'failure');
  const riskTop = [
    verdict('CHANGES', '', '2026-12-21T10:00:00Z'),
    verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z'),
    at('REVIEW: CHANGES\nRISK: top\nREVIEWER: agent-two', '2026-12-21T12:00:00Z'),
  ];
  assert.equal(run({ pr: capPr(), comments: riskTop }).state, 'failure');
  const authorLabel = [
    first(),
    verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z'),
    verdict('CHANGES', '', '2026-12-21T12:00:00Z', 'agent-four'),
    at(`SAFETY: estop ${HEAD}\nREVIEWER: agent-one`, '2026-12-21T12:30:00Z'),
  ];
  const allowed = capRun({ pr: capPr(), comments: authorLabel });
  assert.equal(allowed.state, 'success');
  assert.match(allowed.description, /JOSA-1700/);
});

test('a new commit after round 2 still needs approval of that head', () => {
  const NEW = 'c'.repeat(40);
  const comments = [
    first(),
    verdict('CHANGES', '', '2026-12-21T11:00:00Z', 'agent-four'),
    verdict('APPROVE', HEAD, '2026-12-21T12:00:00Z'),
  ];
  const moved = capRun({ pr: { head: { sha: NEW }, user: { login: 'shared-login' }, body: FOLLOW }, comments });
  assert.equal(moved.state, 'failure');
  assert.match(moved.description, /exact head/);
  assert.equal(reviewRounds(comments, [], pr()), 3);
  const lowMoved = run({ pr: { head: { sha: NEW }, user: { login: 'shared-login' }, body: FOLLOW }, files: ['README.md'], comments });
  assert.equal(lowMoved.state, 'failure');
  assert.match(lowMoved.description, /exact head/);
  const lowOk = run({ pr: { head: { sha: NEW }, user: { login: 'shared-login' }, body: FOLLOW }, files: ['README.md'], comments: [...comments, verdict('APPROVE', NEW, '2026-12-21T13:00:00Z')] });
  assert.equal(lowOk.state, 'success');
});

test('the cap counts completed rounds, so a third verdict from the same reviewers is round 3', () => {
  const repeats = [
    verdict('CHANGES', '', '2026-12-21T10:00:00Z', 'agent-three'),
    verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z'),
    verdict('CHANGES', '', '2026-12-21T12:00:00Z', 'agent-three'),
  ];
  assert.equal(capRun({ pr: capPr(), comments: repeats }).state, 'success');
  assert.equal(capRun({ pr: capPr(), comments: repeats.slice(1) }).state, 'failure');
  const safety = [...repeats.slice(0, 2), at('REVIEW: CHANGES\nREVIEWER: agent-two\nSAFETY: secret', '2026-12-21T12:00:00Z')];
  assert.match(capRun({ pr: capPr(), comments: safety }).description, /safety hole/);
  // No exact-head approval, or only the author's own verdicts: the cap waives nothing.
  assert.equal(capRun({ pr: capPr(), comments: [repeats[0], verdict('APPROVE', OLD, '2026-12-21T11:00:00Z'), repeats[2]] }).state, 'failure');
  const byAuthor = ['10', '11', '12'].map((h) => verdict('CHANGES', '', `2026-12-21T${h}:00:00Z`, 'agent-one'));
  assert.equal(capRun({ pr: capPr(), comments: [...byAuthor, verdict('APPROVE', HEAD, '2026-12-21T09:00:00Z')] }).state, 'failure');
});

test('low risk: new code needs an exact-head approval as soon as two rounds are complete', () => {
  const codexState = (sha, status = 'completed') => ({
    user: { login: 'chatgpt-codex-connector[bot]', type: 'Bot' }, author_association: 'NONE',
    body: `<!-- codex-review-state:v1 ${JSON.stringify({ code_review: { commit_sha: sha, status } })} -->`,
  });
  const low = (comments, extra = {}) => run({ pr: capPr(), files: ['README.md'], comments, ...extra });
  const twoOnOld = [verdict('APPROVE', OLD, '2026-12-21T10:00:00Z'), verdict('APPROVE', OLD, '2026-12-21T11:00:00Z', 'agent-three')];
  assert.equal(reviewRounds(twoOnOld, [], capPr()), 2);
  assert.match(low(twoOnOld).description, /exact head/);
  assert.equal(low([...twoOnOld, verdict('APPROVE', HEAD, '2026-12-21T12:00:00Z')]).state, 'success');
  assert.equal(low([codexState(OLD), twoOnOld[0]]).state, 'failure');
  const formalOld = { state: 'APPROVED', body: '', commit_id: OLD, submitted_at: '2026-12-21T11:00:00Z', author_association: 'MEMBER', user: { login: 'other-user', type: 'User' } };
  assert.equal(low([twoOnOld[0]], { reviews: [formalOld] }).state, 'failure');
  // A verdict that names no sha counts as earlier code.
  const unnamed = [verdict('CHANGES', '', '2026-12-21T09:00:00Z'), twoOnOld[0]];
  assert.equal(low(unnamed).state, 'failure');
  // Round 2 given on the current head is not new code, and an unchanged diff keeps its rounds (carry-over).
  assert.equal(low([twoOnOld[0], codexState(HEAD)]).state, 'success');
  assert.equal(low([twoOnOld[0]]).state, 'success');
  assert.equal(low(twoOnOld, { sameDiff: [OLD] }).state, 'success');
  const threeOnOld = [...twoOnOld, verdict('APPROVE', OLD, '2026-12-21T12:00:00Z', 'agent-four')];
  assert.equal(low(threeOnOld).state, 'failure');
  assert.equal(low(threeOnOld, { sameDiff: [OLD] }).state, 'success');
  // Josh's override replaces the fresh approval, but not while a changes request stands.
  const override = [
    at(`OWNER-OVERRIDE: ${HEAD}\nJOSH-WORDS: "override review on this PR" (21 Dec 2026 21:21 AWST)`, '2026-12-21T13:00:00Z'),
    at(`SELF-REVIEW: PASS ${HEAD}\nREVIEWER: agent-one`, '2026-12-21T13:01:00Z'),
  ];
  assert.equal(low([...twoOnOld, ...override]).state, 'success');
  assert.equal(low([...twoOnOld, verdict('CHANGES', '', '2026-12-21T12:30:00Z'), ...override]).state, 'failure');
  // A Codex review that is still running is not a round, and even a finished one cannot start the waiver.
  const twoRounds = [verdict('APPROVE', HEAD, '2026-12-21T10:00:00Z'), verdict('CHANGES', '', '2026-12-21T11:00:00Z')];
  assert.equal(reviewRounds([codexState(OLD, 'running')], [], capPr()), 0);
  assert.equal(capRun({ pr: capPr(), comments: [...twoRounds, codexState(OLD, 'running')] }).state, 'failure');
  assert.equal(capRun({ pr: capPr(), comments: [...twoRounds, codexState(OLD)] }).state, 'failure');
});

test('round 3 waiver requires exact current headSha, never a same-diff predecessor approval', () => {
  const withPredecessorOnly = [
    verdict('CHANGES', '', '2026-12-21T10:00:00Z', 'agent-two'),
    verdict('APPROVE', OLD, '2026-12-21T11:00:00Z', 'agent-three'),
    verdict('CHANGES', '', '2026-12-21T12:00:00Z', 'agent-two'),
  ];
  assert.equal(reviewRounds(withPredecessorOnly, [], capPr()), 3);
  const blocked = capRun({ pr: capPr(), comments: withPredecessorOnly, sameDiff: [OLD] });
  assert.equal(blocked.state, 'failure');
  assert.match(blocked.description, /exact head/);
  const exactApproved = [
    verdict('CHANGES', '', '2026-12-21T10:00:00Z', 'agent-two'),
    verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z', 'agent-three'),
    verdict('CHANGES', '', '2026-12-21T12:00:00Z', 'agent-two'),
  ];
  const passed = capRun({ pr: capPr(), comments: exactApproved, sameDiff: [OLD] });
  assert.equal(passed.state, 'success');
  assert.match(passed.description, /JOSA-1700/);
});

test('top-level files and RISK: top are never waived, so an earlier approval does not survive an objection', () => {
  const comments = [first(), verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z'), verdict('CHANGES', '', '2026-12-21T12:00:00Z', 'agent-four')];
  assert.equal(capRun({ pr: capPr(), comments }).state, 'success');
  assert.equal(run({ pr: capPr(), comments }).state, 'failure');
  assert.equal(capRun({ pr: capPr(`${FOLLOW}RISK: top`), comments }).state, 'failure');
  const formalRisk = [{
    state: 'CHANGES_REQUESTED', body: 'RISK: top', commit_id: HEAD, submitted_at: '2026-12-21T12:30:00Z',
    author_association: 'MEMBER', user: { login: 'other-user', type: 'User' },
  }];
  assert.equal(capRun({ pr: capPr(), comments, reviews: formalRisk }).state, 'failure');
  const later = [...comments, verdict('APPROVE', HEAD, '2026-12-21T13:00:00Z')];
  assert.equal(run({ pr: capPr(), comments: later }).state, 'success');
});

test('automatic Codex reviews cannot waive an objection, and a clean one is enough for new low-risk code', () => {
  const codex = (sha, clean = true) => ({
    user: { login: 'chatgpt-codex-connector[bot]', type: 'Bot' }, author_association: 'NONE', created_at: '2026-12-21T12:30:00Z',
    body: `<!-- codex-review-state:v1 ${JSON.stringify({ code_review: { commit_sha: sha, status: 'completed', has_unresolved_findings: !clean } })} -->`,
  });
  const NEW = 'c'.repeat(40);
  const objection = [verdict('APPROVE', HEAD, '2026-12-21T10:00:00Z'), verdict('CHANGES', '', '2026-12-21T11:00:00Z', 'agent-three')];
  for (const files of [CAP_FILES, ['README.md']]) {
    assert.equal(run({ pr: capPr(), files, comments: [...objection, codex(OLD), codex(HEAD), codex(NEW)] }).state, 'failure');
    assert.equal(run({ pr: capPr(), files, comments: [...objection, codex(HEAD), verdict('CHANGES', '', '2026-12-21T13:00:00Z', 'agent-three')] }).state, 'success');
  }
  const low = (comments, body = FOLLOW) => run({ pr: capPr(body), files: ['README.md'], comments });
  assert.equal(low([codex(OLD), codex(NEW)]).state, 'failure');
  assert.equal(low([codex(OLD), codex(NEW), codex(HEAD, false)]).state, 'failure');
  assert.equal(low([codex(OLD), codex(NEW), codex(HEAD)]).state, 'success');
  // A top-level change still needs an independent approval, however many Codex reviews are clean.
  assert.equal(low([codex(OLD), codex(NEW), codex(HEAD)], `${FOLLOW}RISK: top`).state, 'failure');
});

test('a safety mark without a sha is cleared only by a later independent approval of the exact head', () => {
  const formal = (body) => ({
    state: 'CHANGES_REQUESTED', body, commit_id: OLD, submitted_at: '2026-12-21T11:00:00Z', author_association: 'MEMBER', user: { login: 'other-user', type: 'User' },
  });
  for (const mark of ['SAFETY: estop', 'RISK: top']) {
    for (const [comments, reviews] of [
      [[first(), at(`REVIEW: CHANGES\n${mark}\nREVIEWER: agent-two`, '2026-12-21T11:00:00Z')], []],
      [[first(), verdict('CHANGES', '', '2026-12-21T10:30:00Z')], [formal(mark)]],
    ]) {
      const go = (...more) => capRun({ pr: capPr(), comments: [...comments, ...more], reviews }).state;
      assert.equal(go(verdict('APPROVE', HEAD, '2026-12-21T12:00:00Z')), 'success', mark);
      assert.equal(go(verdict('APPROVE', HEAD, '2026-12-21T10:45:00Z')), 'failure', mark);
      assert.equal(go(verdict('APPROVE', OLD, '2026-12-21T12:00:00Z')), 'failure', mark);
      assert.equal(go(verdict('APPROVE', HEAD, '2026-12-21T12:00:00Z', 'agent-one')), 'failure', mark);
    }
  }
  const named = [first(), at(`REVIEW: CHANGES\nSAFETY: estop ${HEAD}\nREVIEWER: agent-two`, '2026-12-21T11:00:00Z'), verdict('APPROVE', HEAD, '2026-12-21T12:00:00Z')];
  assert.equal(capRun({ pr: capPr(), comments: named }).state, 'failure');
});

const formalAt = (state, login, iso, over = {}) => ({
  state, body: '', commit_id: HEAD, submitted_at: iso, author_association: 'MEMBER', user: { login, type: 'User' }, ...over,
});

test('the waiver never revives an approval its own reviewer took back', () => {
  const go = (comments, reviews = []) => capRun({ pr: capPr(), comments: [first(), ...comments], reviews }).state;
  const ok = verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z');
  const minor = verdict('CHANGES', '', '2026-12-21T12:00:00Z', 'agent-four');
  const back = verdict('CHANGES', '', '2026-12-21T12:00:00Z');
  assert.equal(go([ok, minor]), 'success');
  // Withdrawn by comment, by any head it names, at the same moment, by an edit, or without a signature.
  assert.equal(go([ok, back]), 'failure');
  assert.equal(go([ok, back, minor]), 'failure');
  assert.equal(go([ok, verdict('CHANGES', OLD, '2026-12-21T12:00:00Z'), minor]), 'failure');
  assert.equal(go([ok, verdict('CHANGES', '', '2026-12-21T11:00:00Z'), minor]), 'failure');
  assert.equal(go([ok, { ...verdict('CHANGES', '', '2026-12-21T09:00:00Z'), updated_at: '2026-12-21T12:30:00Z' }, minor]), 'failure');
  assert.equal(go([ok, minor, at('REVIEW: CHANGES', '2026-12-21T12:30:00Z')]), 'failure');
  assert.equal(go([ok, minor, comment('REVIEW: CHANGES\nREVIEWER: agent-two')]), 'failure');
  // Somebody else's approval still stands, and the same reviewer may approve again.
  assert.equal(go([ok, verdict('APPROVE', HEAD, '2026-12-21T11:30:00Z', 'agent-five'), back]), 'success');
  assert.equal(go([ok, back, verdict('APPROVE', HEAD, '2026-12-21T12:30:00Z'), verdict('CHANGES', '', '2026-12-21T13:00:00Z', 'agent-four')]), 'success');
  // The author's own signed objection and an untrusted stranger's withdraw nothing.
  assert.equal(go([ok, minor, verdict('CHANGES', '', '2026-12-21T12:30:00Z', 'agent-one')]), 'success');
  assert.equal(go([ok, minor, at('REVIEW: CHANGES', '2026-12-21T12:30:00Z', { author_association: 'NONE' })]), 'success');
});

test('the waiver respects a withdrawal across comments and formal reviews', () => {
  const go = (comments, reviews) => capRun({ pr: capPr(), comments: [first(), ...comments], reviews }).state;
  const minor = verdict('CHANGES', '', '2026-12-21T12:00:00Z', 'agent-four');
  const ok = formalAt('APPROVED', 'other-user', '2026-12-21T11:00:00Z');
  const byComment = at('REVIEW: CHANGES', '2026-12-21T12:10:00Z', { user: { login: 'Other-User', type: 'User' }, author_association: 'MEMBER' });
  assert.equal(go([minor], [ok]), 'success');
  assert.equal(go([minor], [ok, formalAt('CHANGES_REQUESTED', 'other-user', '2026-12-21T12:10:00Z')]), 'failure');
  assert.equal(go([minor], [ok, formalAt('DISMISSED', 'other-user', '2026-12-21T12:10:00Z')]), 'failure');
  assert.equal(go([minor], [ok, formalAt('APPROVED', 'other-user', '2026-12-21T12:10:00Z', { commit_id: OLD })]), 'failure');
  assert.equal(go([minor, byComment], [ok]), 'failure');
  assert.equal(go([minor], [ok, formalAt('CHANGES_REQUESTED', 'fourth-user', '2026-12-21T12:10:00Z')]), 'success');
  const commentOk = verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z');
  const shared = (body) => formalAt('CHANGES_REQUESTED', 'shared-login', '2026-12-21T12:10:00Z', { body, author_association: 'OWNER' });
  assert.equal(go([commentOk, minor], [shared('REVIEWER: agent-two')]), 'failure');
  assert.equal(go([commentOk, minor], [shared('unsigned')]), 'failure');
  assert.equal(go([commentOk, minor], [shared('REVIEWER: agent-five')]), 'success');
  // A reviewer who signs the same name from a login of their own is still the same reviewer.
  assert.equal(go([commentOk, minor], [formalAt('CHANGES_REQUESTED', 'other-user', '2026-12-21T12:10:00Z', { body: 'REVIEWER: agent-two' })]), 'failure');
});

test('an unsigned safety mark holds like a signed one; only the author signed mark is ignored', () => {
  const base = [first(), verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z'), verdict('CHANGES', '', '2026-12-21T12:00:00Z', 'agent-four')];
  const go = (comments, reviews = []) => capRun({ pr: capPr(), comments: [...base, ...comments], reviews });
  const later = verdict('APPROVE', HEAD, '2026-12-21T13:00:00Z');
  const shared = (body) => formalAt('CHANGES_REQUESTED', 'shared-login', '2026-12-21T12:30:00Z', { body, author_association: 'OWNER' });
  for (const body of ['REVIEW: CHANGES\nSAFETY: secret', 'SAFETY: secret', 'REVIEW: CHANGES\nSAFETY: secret\nREVIEWER: agent two']) {
    const mark = at(body, '2026-12-21T12:30:00Z');
    assert.match(go([mark]).description, /safety hole \(secret\)/, body);
    assert.equal(go([mark, later]).state, 'success', body);
  }
  assert.match(go([], [shared('SAFETY: secret')]).description, /safety hole/);
  assert.match(go([], [shared('RISK: top')]).description, /safety hole/);
  assert.equal(go([later], [shared('SAFETY: secret')]).state, 'success');
  // One that names this head stays until the code changes, whoever approves later.
  assert.equal(go([at(`REVIEW: CHANGES\nSAFETY: secret ${HEAD}`, '2026-12-21T12:30:00Z'), later]).state, 'failure');
  // A later approval that was itself taken back does not clear the mark.
  assert.match(go([at('SAFETY: secret', '2026-12-21T12:30:00Z'), later, verdict('CHANGES', '', '2026-12-21T13:30:00Z')]).description, /safety hole/);
  assert.equal(go([at('SAFETY: secret\nREVIEWER: agent-one', '2026-12-21T12:30:00Z')]).state, 'success');
  assert.equal(go([at('SAFETY: secret', '2026-12-21T12:30:00Z', { author_association: 'NONE' })]).state, 'success');
});

test('a safety mark holds before round 3 without a changes request, until a later independent approval', () => {
  const ok = verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z');
  const later = verdict('APPROVE', HEAD, '2026-12-21T13:00:00Z', 'agent-three');
  const go = (comments, reviews = [], files = CAP_FILES) => run({ pr: capPr(), files, comments, reviews });
  for (const body of ['SAFETY: secret', 'SAFETY: secret\nREVIEWER: agent-two', `SAFETY: secret ${HEAD}\nREVIEWER: agent-two`]) {
    const mark = at(body, '2026-12-21T12:00:00Z');
    assert.match(go([ok, mark]).description, /safety hole \(secret\)/, body);
    assert.match(go([mark], [], ['README.md']).description, /safety hole/, body);
    assert.equal(go([ok, mark, later]).state, 'success', body);
    assert.equal(go([ok, mark, verdict('APPROVE', HEAD, '2026-12-21T13:00:00Z', 'agent-one')]).state, 'failure', body);
  }
  // An approval cannot clear a mark in its own text.
  assert.equal(go([at(`REVIEW: APPROVE ${HEAD}\nSAFETY: secret\nREVIEWER: agent-two`, '2026-12-21T12:00:00Z')]).state, 'failure');
  // The author's signed mark, a stranger's, one naming other code, and an indented one hold nothing.
  for (const [body, over] of [['SAFETY: secret\nREVIEWER: agent-one', {}], ['SAFETY: secret', { author_association: 'NONE' }], [`SAFETY: secret ${OLD}`, {}], ['  SAFETY: secret', {}]]) {
    assert.equal(go([ok, at(body, '2026-12-21T12:00:00Z', over)]).state, 'success', body);
  }
});

test('a safety mark in a formal review holds whatever its verdict, unless it was dismissed', () => {
  const ok = verdict('APPROVE', HEAD, '2026-12-21T11:00:00Z');
  const later = verdict('APPROVE', HEAD, '2026-12-21T13:00:00Z', 'agent-three');
  const formal = (state, body = 'SAFETY: secret') => formalAt(state, 'other-user', '2026-12-21T12:00:00Z', { body });
  const go = (comments, review) => capRun({ pr: capPr(), comments, reviews: [review] });
  for (const state of ['COMMENTED', 'APPROVED', 'CHANGES_REQUESTED']) {
    assert.match(go([ok], formal(state)).description, /safety hole/, state);
    assert.equal(go([ok, later], formal(state)).state, 'success', state);
  }
  assert.equal(go([ok], formal('DISMISSED')).state, 'success');
  assert.equal(go([ok], formal('COMMENTED', 'looks fine')).state, 'success');
});
