import test from 'node:test';
import assert from 'node:assert/strict';
import { evaluate, guardPaths, loadConfig, parseApproval } from './guard-review.mjs';

const config = loadConfig();
const HEAD = 'a'.repeat(40);
const OLD = 'b'.repeat(40);
const pr = (body = 'AUTHOR-AGENT: agent-one\nsummary') => ({ head: { sha: HEAD }, user: { login: 'shared-login' }, body });
const comment = (body, over = {}) => ({ body, author_association: 'OWNER', user: { login: 'shared-login', type: 'User' }, ...over });
const GUARD = ['src/estop.ts'];
const run = (o) => evaluate({ pr: pr(), files: GUARD, comments: [], reviews: [], config, ...o });

test('no guard files -> success', () => {
  const r = run({ files: ['HUB.md', 'src/dashboard.ts'] });
  assert.deepEqual(r, { state: 'success', description: 'no guard files changed' });
});
test('guard file, no approval -> failure', () => assert.equal(run({}).state, 'failure'));
test('approval for an older sha -> failure', () => {
  assert.equal(run({ comments: [comment(`REVIEW: APPROVE ${OLD}\nREVIEWER: agent-two`)] }).state, 'failure');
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
test('short sha prefix approval (>=7) -> success', () => {
  assert.equal(run({ comments: [comment(`REVIEW: APPROVE ${HEAD.slice(0, 8)}\nREVIEWER: agent-two`)] }).state, 'success');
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
  assert.equal(parseApproval(`REVIEW: APPROVE ${HEAD} lgtm`), HEAD);
});
test('guard list catches the real guard files', () => {
  const files = [
    'src/estop.ts', 'src/security.ts', 'src/clientPolicy.ts', '.github/workflows/ci.yml', 'a13-c115/workers/shared/guard.ts',
    'recovered-workers/josh-mcp-gateway/src-from-sourcemap/src/security.ts', 'cloudflare.config.ts', 'AGENTS.md',
    '.github/CODEOWNERS', 'scripts/guard-review/guard-review.mjs',
  ];
  assert.deepEqual(guardPaths(files, config), [...files].sort());
  assert.deepEqual(guardPaths(['docs/graphics.md', 'src/dashboard.ts', 'README.md', 'src/hub.ts'], config), []);
});
