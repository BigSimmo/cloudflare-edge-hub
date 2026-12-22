import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { main, processPr, evaluate, guardPaths, hasOwnerWords, loadConfig, parseApproval, paged, topPaths, sameDiffHeads } from './guard-review.mjs';

const config = loadConfig();
const HEAD = 'a'.repeat(40);
const OLD = 'b'.repeat(40);
const pr = (body = 'AUTHOR-AGENT: agent-one\nsummary') => ({ head: { sha: HEAD }, user: { login: 'shared-login' }, body });
const comment = (body, over = {}) => ({ body, author_association: 'OWNER', user: { login: 'shared-login', type: 'User' }, ...over });
const GUARD = ['src/security.ts'];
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
  assert.equal(run({ files: ['src/security.ts'], comments: [ok] }).state, 'success');
  assert.equal(run({ files: ['AGENTS.md'], comments: [ok] }).state, 'success');
  const noWords = comment(`SELF-REVIEW: PASS ${HEAD}\nREVIEWER: agent-one\nOWNER-OVERRIDE: ${HEAD}`);
  assert.equal(run({ files: ['src/security.ts'], comments: [noWords] }).state, 'failure');
  const oldSha = comment(`SELF-REVIEW: PASS ${HEAD}\nREVIEWER: agent-one\nOWNER-OVERRIDE: ${OLD}\n${WORDS}`);
  assert.equal(run({ files: ['src/security.ts'], comments: [oldSha] }).state, 'failure');
  const stranger = comment(`SELF-REVIEW: PASS ${HEAD}\nREVIEWER: agent-one\nOWNER-OVERRIDE: ${HEAD}\n${WORDS}`, { user: { login: 'someone-else', type: 'User' } });
  assert.equal(run({ files: ['src/security.ts'], comments: [stranger] }).state, 'failure');
  const changes = comment(`REVIEW: CHANGES ${HEAD}\nREVIEWER: agent-two`, { created_at: '2026-12-21T16:00:00Z' });
  assert.equal(run({ files: ['src/security.ts'], comments: [{ ...ok, created_at: '2026-12-21T15:00:00Z' }, changes] }).state, 'failure');
});
test('top-level edge files never pass on a Codex review alone', () => {
  for (const f of ['src/estop.ts', 'src/security.ts', 'src/clientPolicy.ts', 'src/paperclipAuth.ts', 'src/approvals.ts', 'src/vendor/patient-filter.mjs', 'cloudflare.config.ts']) {
    assert.ok(topPaths([f], config).length, f);
  }
  assert.equal(topPaths(['AGENTS.md'], config).length, 0);
});

// ---- Item 14: exact bigsimmo-agents[bot], login-difference gate, and JOSH-WORDS for hard safety files ----
const AGENTS_BOT = 'bigsimmo-agents[bot]';
const botComment = (body, login = AGENTS_BOT, over = {}) => ({
  body,
  author_association: 'CONTRIBUTOR',
  user: { login, type: 'Bot' },
  ...over,
});

test('item 14: trusts exact bigsimmo-agents[bot] only, enforces REVIEWER != AUTHOR-AGENT, rejects all other bots', () => {
  const OTHER = ['src/security.ts'];
  const byBigSimmo = { head: { sha: HEAD }, user: { login: 'BigSimmo', type: 'User' }, body: 'AUTHOR-AGENT: codex\nsummary' };
  const approve = `REVIEW: APPROVE ${HEAD}\nREVIEWER: grokbot`;
  assert.equal(evaluate({ pr: byBigSimmo, files: OTHER, comments: [botComment(approve)], reviews: [], config }).state, 'success');
  assert.equal(evaluate({ pr: byBigSimmo, files: OTHER, comments: [botComment(`REVIEW: APPROVE ${HEAD}`)], reviews: [], config }).state, 'failure');
  assert.equal(evaluate({ pr: byBigSimmo, files: OTHER, comments: [botComment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: Codex`)], reviews: [], config }).state, 'failure');
  assert.equal(evaluate({ pr: { ...byBigSimmo, body: 'no author' }, files: OTHER, comments: [botComment(approve)], reviews: [], config }).state, 'failure');
  for (const other of ['github-actions[bot]', 'cubic-dev-ai[bot]', 'bigsimmo-agents-evil[bot]']) {
    const c = botComment(approve, other, { author_association: 'COLLABORATOR' });
    assert.equal(evaluate({ pr: byBigSimmo, files: OTHER, comments: [c], reviews: [], config }).state, 'failure', other);
  }
  const spoof = { body: approve, author_association: 'CONTRIBUTOR', user: { login: AGENTS_BOT, type: 'User' } };
  assert.equal(evaluate({ pr: byBigSimmo, files: OTHER, comments: [spoof], reviews: [], config }).state, 'failure');
  const rev = (over = {}) => botComment(approve, AGENTS_BOT, { state: 'COMMENTED', commit_id: HEAD, submitted_at: '2026-12-22T01:00:00Z', ...over });
  assert.equal(evaluate({ pr: byBigSimmo, files: OTHER, comments: [], reviews: [rev()], config }).state, 'success');
  assert.equal(evaluate({ pr: byBigSimmo, files: OTHER, comments: [], reviews: [rev({ state: 'DISMISSED' })], config }).state, 'failure');
  assert.equal(evaluate({ pr: byBigSimmo, files: OTHER, comments: [], reviews: [rev({ commit_id: OLD })], config }).state, 'failure');
});

test('item 14: requireDifferentLogin gate blocks same-login approvals when enabled', () => {
  const OTHER = ['src/security.ts'];
  const gated = { ...config, requireDifferentLogin: true };
  const approve = `REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`;
  assert.equal(evaluate({ pr: pr(), files: OTHER, comments: [comment(approve)], reviews: [], config: gated }).state, 'failure');
  const byAgents = { head: { sha: HEAD }, user: { login: AGENTS_BOT, type: 'Bot' }, body: 'AUTHOR-AGENT: codex' };
  assert.equal(evaluate({ pr: byAgents, files: OTHER, comments: [botComment(approve)], reviews: [], config: gated }).state, 'failure');
  assert.equal(evaluate({ pr: pr(), files: OTHER, comments: [botComment(approve)], reviews: [], config: gated }).state, 'success');
  assert.equal(Boolean(config.requireDifferentLogin), false);
});

test('item 14: ESTOP, patient filter, secret scanner, and approval rules require JOSH-WORDS alongside agent approval', () => {
  const approve = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`);
  const self = comment(`SELF-REVIEW: PASS ${HEAD}\nREVIEWER: agent-one`);
  const wordsBound = comment(`OWNER-APPROVAL: ${HEAD}\n${WORDS}`);
  const wordsInline = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two\n${WORDS}`);
  const wordsWrongSha = comment(`OWNER-APPROVAL: ${OLD}\n${WORDS}`);
  const wordsUnbound = comment(WORDS);
  const ovOnly = comment(`OWNER-OVERRIDE: ${HEAD}\n${WORDS}`);
  for (const f of ['src/estop.ts', 'src/vendor/patient-filter.mjs', 'src/vendor/sensitive-patterns.json',
    'src/approvals.ts', 'src/notaryRules.ts', 'scripts/guard-review/guard-review.mjs']) {
    assert.equal(run({ files: [f], comments: [approve] }).state, 'failure', `${f}: approve alone`);
    assert.equal(run({ files: [f], comments: [approve, wordsWrongSha] }).state, 'failure', `${f}: wrong sha`);
    assert.equal(run({ files: [f], comments: [approve, wordsUnbound] }).state, 'failure', `${f}: unbound`);
    assert.equal(run({ files: [f], comments: [ovOnly, self] }).state, 'failure', `${f}: override without agent approval`);
    assert.equal(run({ files: [f], comments: [approve, wordsBound] }).state, 'success', `${f}: approve + bound words`);
    assert.equal(run({ files: [f], comments: [wordsInline] }).state, 'success', `${f}: inline approve + words`);
  }
  assert.equal(run({ files: ['src/security.ts'], comments: [approve] }).state, 'success');
});

test('item 14 pass 2: stale/cancelled JOSH-WORDS rejected, bot review-inline JOSH-WORDS refused, bot RISK lines honoured, distinct REVIEWER enforced on all logins', () => {
  const f = ['src/estop.ts'];
  const earlyWords = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two\n${WORDS}`, { created_at: '2026-12-22T01:00:00Z' });
  const changes = comment(`REVIEW: CHANGES ${HEAD}\nREVIEWER: agent-three`, { created_at: '2026-12-22T02:00:00Z' });
  const laterApprove = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`, { created_at: '2026-12-22T03:00:00Z' });
  assert.equal(run({ files: f, comments: [earlyWords, changes, laterApprove] }).state, 'failure');
  const changesWithWords = comment(`REVIEW: CHANGES ${HEAD}\nREVIEWER: agent-three\n${WORDS}`, { created_at: '2026-12-22T04:00:00Z' });
  assert.equal(run({ files: f, comments: [changesWithWords, { ...laterApprove, created_at: '2026-12-22T05:00:00Z' }] }).state, 'failure');
  const ov = comment(`OWNER-OVERRIDE: ${HEAD}\n${WORDS}`, { created_at: '2026-12-22T05:00:00Z' });
  assert.equal(run({ files: f, comments: [laterApprove, ov] }).state, 'failure');
  const byBigSimmo = { head: { sha: HEAD }, user: { login: 'BigSimmo', type: 'User' }, body: 'AUTHOR-AGENT: codex' };
  const botRev = botComment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: grokbot\n${WORDS}`, AGENTS_BOT,
    { state: 'COMMENTED', commit_id: HEAD, submitted_at: '2026-12-22T06:00:00Z' });
  assert.equal(evaluate({ pr: byBigSimmo, files: f, comments: [], reviews: [botRev], config }).state, 'failure');
  const ownerWords = comment(`OWNER-APPROVAL: ${HEAD}\n${WORDS}`, { user: { login: 'BigSimmo', type: 'User' } });
  assert.equal(evaluate({ pr: byBigSimmo, files: f, comments: [ownerWords], reviews: [botRev], config }).state, 'success');
  assert.equal(run({ files: ['src/dashboard.ts'], comments: [botComment('RISK: high')] }).state, 'failure');
  assert.equal(run({ files: ['src/dashboard.ts'], comments: [botComment('RISK: top')] }).state, 'failure');
  const byAgents = { head: { sha: HEAD }, user: { login: AGENTS_BOT, type: 'Bot' }, body: 'AUTHOR-AGENT: codex' };
  const sameName = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: codex\n${WORDS}`, { user: { login: 'BigSimmo', type: 'User' } });
  const missingName = comment(`REVIEW: APPROVE ${HEAD}\n${WORDS}`, { user: { login: 'BigSimmo', type: 'User' } });
  const diffName = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: grokbot\n${WORDS}`, { user: { login: 'BigSimmo', type: 'User' } });
  assert.equal(evaluate({ pr: byAgents, files: f, comments: [sameName], reviews: [], config }).state, 'failure');
  assert.equal(evaluate({ pr: byAgents, files: f, comments: [missingName], reviews: [], config }).state, 'failure');
  assert.equal(evaluate({ pr: byAgents, files: f, comments: [diffName], reviews: [], config }).state, 'success');
  const formalMissing = { state: 'APPROVED', commit_id: HEAD, author_association: 'OWNER', user: { login: 'BigSimmo', type: 'User' }, body: WORDS, submitted_at: '2026-12-22T06:00:00Z' };
  const formalDiff = { ...formalMissing, body: `REVIEWER: grokbot\n${WORDS}` };
  assert.equal(evaluate({ pr: byAgents, files: f, comments: [], reviews: [formalMissing], config }).state, 'failure');
  assert.equal(evaluate({ pr: byAgents, files: f, comments: [], reviews: [formalDiff], config }).state, 'success');
  // Non-allowlisted bots with OWNER/COLLABORATOR association never pass trustedCommenter (cannot set RISK or CHANGES).
  const evilRisk = botComment('RISK: high', 'untrusted-helper[bot]', { author_association: 'OWNER' });
  const evilChanges = botComment(`REVIEW: CHANGES ${HEAD}`, 'untrusted-helper[bot]', { author_association: 'OWNER' });
  const evilUserSuffix = { body: 'RISK: top', author_association: 'OWNER', user: { login: 'spoofed[bot]', type: 'User' } };
  assert.equal(run({ files: ['src/dashboard.ts'], comments: [evilRisk] }).state, 'success');
  assert.equal(run({ files: ['src/security.ts'], comments: [comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`), evilChanges] }).state, 'success');
  assert.equal(run({ files: ['src/dashboard.ts'], comments: [evilUserSuffix] }).state, 'success');
});

test('item 14: hard safety files need a distinct declared agent on every login, comment or formal review; review-body JOSH-WORDS count', () => {
  const files = ['src/estop.ts'];
  const byBot = { head: { sha: HEAD }, user: { login: AGENTS_BOT, type: 'Bot' }, body: 'AUTHOR-AGENT: codex' };
  const human = { login: 'BigSimmo', type: 'User' };
  const words = comment(`OWNER-APPROVAL: ${HEAD}\n${WORDS}`, { user: human });
  const verdict = (comments, reviews = []) => evaluate({ pr: byBot, files, comments, reviews, config }).state;
  const viaComment = (name) => comment(`REVIEW: APPROVE ${HEAD}${name}`, { user: human });
  const viaReview = (state, name, extra = '') => ({
    state, commit_id: HEAD, author_association: 'OWNER', user: human, submitted_at: '2026-12-22T06:00:00Z',
    body: `REVIEW: APPROVE ${HEAD}${name}${extra}`,
  });
  for (const name of ['', '\nREVIEWER: codex', '\nREVIEWER: CODEX']) {
    assert.equal(verdict([viaComment(name), words]), 'failure', `comment ${name}`);
    for (const state of ['APPROVED', 'COMMENTED']) assert.equal(verdict([words], [viaReview(state, name)]), 'failure', `${state} ${name}`);
  }
  assert.equal(verdict([viaComment('\nREVIEWER: grokbot'), words]), 'success');
  for (const state of ['APPROVED', 'COMMENTED']) {
    assert.equal(verdict([], [viaReview(state, '\nREVIEWER: grokbot')]), 'failure', `${state} without words`);
    assert.equal(verdict([], [viaReview(state, '\nREVIEWER: grokbot', `\n${WORDS}`)]), 'success', `${state} with words`);
  }
});

test('item 14: hasOwnerWords refuses bots and non-OWNER collaborators/members; requires human OWNER with exact 40-char head SHA', () => {
  const f = ['src/estop.ts'];
  const approve = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`);
  const ownerApprovalBody = `OWNER-APPROVAL: ${HEAD}\n${WORDS}`;
  const approveWithWords = `REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two\n${WORDS}`;

  // (a) Bot-posted OWNER-APPROVAL / JOSH-WORDS (including bigsimmo-agents[bot], even with spoofed OWNER association) is refused.
  const botComments = [
    botComment(ownerApprovalBody, AGENTS_BOT, { author_association: 'CONTRIBUTOR' }),
    botComment(ownerApprovalBody, AGENTS_BOT, { author_association: 'OWNER' }),
    botComment(approveWithWords, AGENTS_BOT, { author_association: 'CONTRIBUTOR' }),
    botComment(ownerApprovalBody, 'github-actions[bot]', { author_association: 'OWNER' }),
    botComment(ownerApprovalBody, 'cubic-dev-ai[bot]', { author_association: 'OWNER' }),
    { body: ownerApprovalBody, author_association: 'OWNER', user: { login: 'spoofed[bot]', type: 'User' } },
    { body: ownerApprovalBody, author_association: 'OWNER', user: { login: 'BigSimmo', type: 'Bot' } },
    { body: ownerApprovalBody, author_association: 'OWNER', user: { login: 'BigSimmo' } },
  ];
  for (const bc of botComments) {
    assert.equal(hasOwnerWords([bc], [], HEAD), false, `comment refused: ${bc.user.login}/${bc.user.type}/${bc.author_association}`);
    assert.equal(run({ files: f, comments: [approve, bc] }).state, 'failure', `eval comment refused: ${bc.user.login}`);
  }
  const botReview = botComment(ownerApprovalBody, AGENTS_BOT, { state: 'COMMENTED', commit_id: HEAD, submitted_at: '2026-12-22T06:00:00Z', author_association: 'OWNER' });
  assert.equal(hasOwnerWords([], [botReview], HEAD), false);
  assert.equal(run({ files: f, comments: [approve], reviews: [botReview] }).state, 'failure');

  // (b) Non-OWNER collaborator or member OWNER-APPROVAL is refused.
  for (const assoc of ['COLLABORATOR', 'MEMBER', 'CONTRIBUTOR', 'NONE']) {
    const nonOwner = comment(ownerApprovalBody, { author_association: assoc, user: { login: 'helper-human', type: 'User' } });
    assert.equal(hasOwnerWords([nonOwner], [], HEAD), false, `non-owner comment ${assoc}`);
    assert.equal(run({ files: f, comments: [approve, nonOwner] }).state, 'failure', `eval non-owner ${assoc}`);
    const nonOwnerRev = { ...nonOwner, state: 'APPROVED', commit_id: HEAD, submitted_at: '2026-12-22T06:00:00Z' };
    assert.equal(hasOwnerWords([], [nonOwnerRev], HEAD), false, `non-owner review ${assoc}`);
  }

  // (c) Human OWNER with exact 40-char head SHA passes; short, old, or carry-over SHA array fails.
  const humanOwner = comment(ownerApprovalBody, { author_association: 'OWNER', user: { login: 'BigSimmo', type: 'User' } });
  assert.equal(hasOwnerWords([humanOwner], [], HEAD), true);
  assert.equal(run({ files: f, comments: [approve, humanOwner] }).state, 'success');
  assert.equal(hasOwnerWords([humanOwner], [], OLD), false);
  assert.equal(hasOwnerWords([humanOwner], [], HEAD.slice(0, 12)), false);
  assert.equal(hasOwnerWords([humanOwner], [], [HEAD]), false);
  const oldOwner = comment(`OWNER-APPROVAL: ${OLD}\n${WORDS}`, { author_association: 'OWNER', user: { login: 'BigSimmo', type: 'User' } });
  assert.equal(run({ files: f, comments: [approve, oldOwner], sameDiff: [OLD] }).state, 'failure');
});

test('the notary worker holds the approval signing key, so it needs an approval and Josh words', () => {
  const files = ['src/notaryWorker.ts'];
  assert.equal(run({ files }).state, 'failure');
  const approve = comment(`REVIEW: APPROVE ${HEAD}\nREVIEWER: agent-two`);
  assert.equal(run({ files, comments: [approve] }).state, 'failure', 'approval alone');
  const words = comment(`OWNER-APPROVAL: ${HEAD}\n${WORDS}`);
  assert.equal(run({ files, comments: [approve, words] }).state, 'success');
});
