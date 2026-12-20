#!/usr/bin/env node
// guard-review: commit status `guard-review` on a PR head sha.
//   success: no guard files changed, or an independent `REVIEW: APPROVE <exact head sha>` exists.
//   failure: guard files changed and no valid independent approval for the current head.
// Mirrors BigSimmo/ai-rules scripts/agent_approved_merge.py (parse_approval, approved_for_head).
// Every agent shares one GitHub login, so independence is honour-based: the PR body declares
// `AUTHOR-AGENT: <name>`, the approval comment declares `REVIEWER: <name>` on its own line, and they must differ.
// A comment or review from a DIFFERENT GitHub login is accepted without the declarations.
// Hardened 20 Dec 2026 (Antigravity review of PR 269): the approval line must be exactly
// `REVIEW: APPROVE <full 40-char sha>` (no trailing text, no indentation); a later trusted
// `REVIEW: CHANGES` comment cancels earlier approvals; a PR with no author login and a truncated
// API listing both fail closed.
// Runs from the default branch only (see .github/workflows/guard-review.yml); PR code is never executed.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

export const CONTEXT = 'guard-review';
export const TRUSTED_ASSOCIATIONS = new Set(['OWNER', 'MEMBER', 'COLLABORATOR']);
const APPROVE_RE = /^REVIEW(?:ER)?: APPROVE ([0-9a-fA-F]{40})[ \t]*$/;
// `REVIEW: CHANGES` with no sha, or with any sha (a reviewer flagging the head or an older head) cancels approvals posted before it.
const CHANGES_RE = /^REVIEW(?:ER)?: (?:CHANGES|REQUEST[ _-]CHANGES|REJECT)\b/i;
export const PAGE_LIMIT = 30;
const AUTHOR_AGENT_RE = /^AUTHOR-AGENT:[ \t]*([A-Za-z0-9._-]+)[ \t]*$/m;
const REVIEWER_RE = /^REVIEWER:[ \t]*([A-Za-z0-9._-]+)[ \t]*$/m;

export function loadConfig(path = join(dirname(fileURLToPath(import.meta.url)), 'guard-review.config.json')) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

export function guardPaths(files, config) {
  const words = (config.words || []).map((w) => w.toLowerCase());
  const prefixes = (config.prefixes || []).map((p) => p.toLowerCase());
  const paths = new Set((config.paths || []).map((p) => p.toLowerCase()));
  const basenames = new Set((config.basenames || []).map((p) => p.toLowerCase()));
  const hit = new Set();
  for (const f of files) {
    const low = f.toLowerCase();
    const base = low.split('/').pop();
    if (
      paths.has(low) ||
      basenames.has(base) ||
      prefixes.some((p) => low.startsWith(p)) ||
      words.some((w) => low.includes(w)) ||
      (config.phiBasenameWord && /(^|[^a-z])phi([^a-z]|$)/.test(base))
    ) hit.add(f);
  }
  return [...hit].sort();
}

// Lines are matched from column 0 (trailing spaces allowed): an indented or quoted line is not a verdict.
const lines = (body) => String(body || '').replace(/\r/g, '').split('\n').map((l) => l.replace(/[ \t]+$/, ''));

export function parseApproval(body) {
  for (const line of lines(body)) {
    const m = APPROVE_RE.exec(line);
    if (m) return m[1].toLowerCase();
  }
  return null;
}

export const requestsChanges = (body) => lines(body).some((l) => CHANGES_RE.test(l));

export function shaMatches(approved, head) {
  return Boolean(approved) && approved.length === 40 && Boolean(head) && head.toLowerCase() === approved.toLowerCase();
}

export function declared(text, re) {
  const m = re.exec(String(text || '').replace(/\r/g, ''));
  return m ? m[1].toLowerCase() : null;
}

export const authorAgentOf = (body) => declared(body, AUTHOR_AGENT_RE);

// Returns the reviewer label (string) for a valid independent approval comment that no later trusted
// `REVIEW: CHANGES` comment cancels, else null. Comments are ordered by when they were last written.
// With no author login the PR cannot prove independence by login, so every approval needs the declarations.
// A comment's verdict takes effect when it was last written: an edit moves it in the timeline.
const effectiveAt = (c) => c.updated_at || c.created_at || '';
const byEffectiveTime = (comments) => [...comments].sort((a, b) => (effectiveAt(a) < effectiveAt(b) ? -1 : effectiveAt(a) > effectiveAt(b) ? 1 : 0));

// `cutoff` (from changesCutoff) also drops approvals posted at or before the latest changes request.
export function commentApproval(comments, head, author, authorAgent, cutoff = '') {
  let approvedBy = null;
  for (const c of byEffectiveTime(comments)) {
    if (!TRUSTED_ASSOCIATIONS.has(c.author_association)) continue;
    const user = c.user || {};
    if (user.type === 'Bot' && user.login === 'github-actions[bot]') continue;
    if (requestsChanges(c.body)) { approvedBy = null; continue; }
    if (cutoff && !(effectiveAt(c) > cutoff)) continue;
    if (!shaMatches(parseApproval(c.body), head)) continue;
    const login = (user.login || '').toLowerCase();
    if (!author || !login || login === author.toLowerCase()) {
      const reviewer = declared(c.body, REVIEWER_RE);
      if (!authorAgent || !reviewer || reviewer === authorAgent) continue;
      approvedBy = reviewer;
      continue;
    }
    approvedBy = user.login;
  }
  return approvedBy;
}

// Latest trusted changes request from either source (a `REVIEW: CHANGES` comment or a formal CHANGES_REQUESTED
// review), as an ISO timestamp; '' when none. Approvals from either source count only if posted after it.
export function changesCutoff(comments, reviews) {
  let cutoff = '';
  for (const c of comments) {
    if (!TRUSTED_ASSOCIATIONS.has(c.author_association) || !requestsChanges(c.body)) continue;
    if (effectiveAt(c) > cutoff) cutoff = effectiveAt(c);
  }
  for (const r of reviews) {
    if (!TRUSTED_ASSOCIATIONS.has(r.author_association) || r.state !== 'CHANGES_REQUESTED') continue;
    if ((r.submitted_at || '') > cutoff) cutoff = r.submitted_at;
  }
  return cutoff;
}

// Formal GitHub review: the latest decisive review per login must be APPROVED on exactly the head sha.
export function reviewApproval(reviews, head, author, cutoff = '') {
  if (!author) return null;
  const latest = new Map();
  for (const r of reviews) {
    if (!['APPROVED', 'CHANGES_REQUESTED', 'DISMISSED'].includes(r.state)) continue;
    latest.set((r.user?.login || '').toLowerCase(), r);
  }
  for (const [login, r] of latest) {
    if (r.state !== 'APPROVED' || !login || login === (author || '').toLowerCase()) continue;
    if (!TRUSTED_ASSOCIATIONS.has(r.author_association)) continue;
    if ((r.commit_id || '').toLowerCase() !== head.toLowerCase()) continue;
    if (cutoff && !((r.submitted_at || '') > cutoff)) continue;
    return r.user.login;
  }
  return null;
}

const clip = (s) => (s.length > 140 ? s.slice(0, 137) + '...' : s);

// Pure: returns { state, description }.
export function evaluate({ pr, files, comments, reviews, config }) {
  const head = pr.head?.sha || '';
  if (!head) return { state: 'failure', description: 'no head sha' };
  if (!files.length || files.length >= 3000) return { state: 'failure', description: 'file list empty or truncated; cannot classify' };
  const guards = guardPaths(files, config);
  if (!guards.length) return { state: 'success', description: 'no guard files changed' };
  const author = pr.user?.login || '';
  const authorAgent = authorAgentOf(pr.body);
  const cutoff = changesCutoff(comments, reviews);
  const reviewer = commentApproval(comments, head, author, authorAgent, cutoff) || reviewApproval(reviews, head, author, cutoff);
  if (reviewer) return { state: 'success', description: clip(`independent approval for ${head.slice(0, 12)} by ${reviewer}`) };
  const why = authorAgent
    ? `needs REVIEW: APPROVE <full 40-char head sha> + REVIEWER: <name != ${authorAgent}>`
    : 'PR body needs AUTHOR-AGENT: <name>, then an independent REVIEW: APPROVE <head sha>';
  return { state: 'failure', description: clip(`${guards.length} guard file(s) changed (${guards[0]}); ${why}`) };
}

// ---- GitHub I/O ----
async function call(method, path, token, body) {
  const res = await fetch('https://api.github.com' + path, {
    method,
    headers: {
      Authorization: `Bearer ${token}`,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'guard-review',
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw new Error(`${method} ${path} -> ${res.status}`);
  const text = await res.text();
  return text ? JSON.parse(text) : {};
}

// Fails closed rather than return a silently truncated list (e.g. a later REVIEW: CHANGES on page 31).
export async function paged(path, token, get = call, limit = PAGE_LIMIT) {
  const out = [];
  for (let page = 1; page <= limit; page++) {
    const items = await get('GET', `${path}${path.includes('?') ? '&' : '?'}per_page=100&page=${page}`, token);
    out.push(...items);
    if (items.length < 100) return out;
  }
  throw new Error(`${path}: more than ${limit * 100} items; refusing a truncated list`);
}

// Evaluates one PR and posts the status. Event runs post `pending` first (as soon as the head sha is known) so a
// stale success cannot survive a failed re-evaluation; on any later API error it tries to post `failure` and rethrows.
// Scheduled scans (onlyIfChanged) skip `pending` and post only when the result differs from the current status:
// GitHub caps statuses at 1,000 per sha and context, which two posts every 15 minutes would exhaust in ~5 days.
export async function processPr({ repo, number, token, config, api, onlyIfChanged = false }) {
  const post = (sha, state, description) =>
    api.call('POST', `/repos/${repo}/statuses/${sha}`, token, { state, context: CONTEXT, description });
  const pr = await api.call('GET', `/repos/${repo}/pulls/${number}`, token);
  const head = pr.head?.sha;
  if (!head) throw new Error(`PR #${number} has no head sha`);
  try {
    let current = null;
    if (onlyIfChanged) {
      const combined = await api.call('GET', `/repos/${repo}/commits/${head}/status`, token);
      current = (combined.statuses || []).find((st) => st.context === CONTEXT) || null;
    } else {
      await post(head, 'pending', 'evaluating');
    }
    const files = [];
    for (const f of await api.paged(`/repos/${repo}/pulls/${number}/files`, token)) {
      files.push(f.filename);
      if (f.previous_filename) files.push(f.previous_filename);
    }
    const comments = await api.paged(`/repos/${repo}/issues/${number}/comments`, token);
    const reviews = await api.paged(`/repos/${repo}/pulls/${number}/reviews`, token);
    const result = evaluate({ pr, files, comments, reviews, config });
    console.log(`PR #${number} head ${head}: ${result.state} (${result.description})`);
    if (current && current.state === result.state && current.description === result.description) return result;
    await post(head, result.state, result.description);
    return result;
  } catch (e) {
    try { await post(head, 'failure', 'guard-review evaluation error; re-run or re-comment'); } catch { /* already failing */ }
    throw e;
  }
}

export async function main(env = process.env, argv = process.argv.slice(2), api = { call, paged }) {
  const token = env.GITHUB_TOKEN, repo = env.GITHUB_REPOSITORY, number = Number(env.PR_NUMBER);
  const scan = argv.includes('--scan');
  if (!token || !repo || !(number || scan)) { console.error('missing GITHUB_TOKEN, GITHUB_REPOSITORY or PR_NUMBER/--scan; refusing'); return 1; }
  const config = loadConfig();
  if (!scan) {
    await processPr({ repo, number, token, config, api });
    return 0;
  }
  // Scheduled scan: re-evaluate every open PR; one failing PR does not stop the others, but the run fails.
  const open = await api.paged(`/repos/${repo}/pulls?state=open`, token);
  let failed = 0;
  for (const p of open) {
    try { await processPr({ repo, number: p.number, token, config, api, onlyIfChanged: true }); }
    catch (e) { failed++; console.error(`PR #${p.number}: fail closed: ${e.message}`); }
  }
  return failed ? 1 : 0;
}

if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().then((c) => process.exit(c), (e) => { console.error(`fail closed: ${e.message}`); process.exit(1); });
}
