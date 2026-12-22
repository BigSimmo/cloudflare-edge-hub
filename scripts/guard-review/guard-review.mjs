#!/usr/bin/env node
// guard-review: commit status `guard-review` on a PR head sha.
//   success: no guard files changed and no RISK: high/top line (scope "guard", the default; no self-review needed),
//   or an independent `REVIEW: APPROVE <exact head sha>` exists.
//   With config scope "all", every PR needs that approval except authors listed in exemptAuthors (bots), unless guard files changed.
//   failure: guard files changed and no valid independent approval for the current head.
// Mirrors BigSimmo/ai-rules scripts/agent_approved_merge.py (parse_approval, approved_for_head).
// Every agent shares one GitHub login, so independence is honour-based: the PR body declares
// `AUTHOR-AGENT: <name>`, the approval comment declares `REVIEWER: <name>` on its own line, and they must differ.
// A comment or review from a DIFFERENT GitHub login is accepted without the declarations.
// Review cap (JOSA-1658): from the third independent review round, a non-safety finding no longer fails this
// status if a reviewer has approved the exact head, has not since objected, and the author has recorded one linked follow-up. Top-level files and a PR marked `RISK: top` are never waived.
// A column-0 SAFETY line fails it in any round, with or without REVIEW: CHANGES, signed or not. Only the author's own signed
// safety line does not. A new head still needs its own approval. ESTOP, the patient filter and an owner override are unchanged.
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
const SELF_REVIEW_RE = /^SELF-REVIEW: PASS ([0-9a-fA-F]{40})$/;
// Owner override (Josh, 21 Dec 2026 20:39 AWST, card "Keep the review" as the default): when Josh says in chat that
// he overrides the agent review on a named PR, the author agent posts a column-0 `OWNER-OVERRIDE: <full head sha>`
// and `JOSH-WORDS: "<his words>" (<time> AWST)` in the same comment. It replaces only the agent review; the author's
// self-review is still required and a standing REVIEW: CHANGES still blocks. Never write one without Josh's words.
const OWNER_OVERRIDE_RE = /^OWNER-OVERRIDE: ([0-9a-fA-F]{40})$/;
const JOSH_WORDS_RE = /^JOSH-WORDS: "[^"]{3,}" \(.+AWST\)$/;
// `REVIEW: CHANGES` with no sha, or with any sha (a reviewer flagging the head or an older head) cancels approvals posted before it.
const CHANGES_RE = /^REVIEW(?:ER)?: (?:CHANGES|REQUEST[ _-]CHANGES|REJECT)\b/i;
export const PAGE_LIMIT = 30;
const AUTHOR_AGENT_RE = /^AUTHOR-AGENT:[ \t]*([A-Za-z0-9._-]+)[ \t]*$/m;
const REVIEWER_RE = /^REVIEWER:[ \t]*([A-Za-z0-9._-]+)[ \t]*$/m;

export function loadConfig(path = join(dirname(fileURLToPath(import.meta.url)), 'guard-review.config.json')) {
  return validateConfig(JSON.parse(readFileSync(path, 'utf8')));
}

// A structurally wrong config must fail closed, never read as "no guard files" (an empty object would otherwise
// match nothing and pass every PR). The guard list needs at least one path and one word; every list is strings.
export function validateConfig(config) {
  const strings = (v) => Array.isArray(v) && v.every((x) => typeof x === 'string' && x.trim() !== '');
  if (!config || typeof config !== 'object' || Array.isArray(config)) throw new Error('guard-review config is not an object');
  for (const key of ['paths', 'words']) {
    if (!strings(config[key]) || config[key].length === 0) throw new Error(`guard-review config "${key}" must be a non-empty list of strings`);
  }
  for (const key of ['prefixes', 'basenames', 'exemptAuthors']) {
    if (config[key] !== undefined && !strings(config[key])) throw new Error(`guard-review config "${key}" must be a list of strings`);
  }
  if (config.phiBasenameWord !== undefined && typeof config.phiBasenameWord !== 'boolean') throw new Error('guard-review config "phiBasenameWord" must be true or false');
  if (config.scope !== undefined && config.scope !== 'guard' && config.scope !== 'all') throw new Error(`guard-review config scope "${config.scope}" is not "guard" or "all"`);
  return config;
}

// Whole-segment matching (Josh, 21 Dec 2026, friction item 22): a path is split into tokens on `/`, `.`, `_` and `-`,
// and an entry matches only when its own hyphen-separated tokens appear as a contiguous run of whole tokens
// ("guard-proxy" matches paperclip-guard-proxy.mjs; "key" no longer matches monkey.mjs or keyboard.md).
export const pathTokens = (low) => low.replace(/_/g, '-').split(/[/.-]+/).filter(Boolean);
export function hasPhrase(tokens, phrase) {
  const want = pathTokens(phrase.toLowerCase());
  if (!want.length) return false;
  for (let i = 0; i + want.length <= tokens.length; i++) if (want.every((w, j) => tokens[i + j] === w)) return true;
  return false;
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
      words.some((w) => hasPhrase(pathTokens(low), w)) ||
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

// `head` may be one sha or a list: the current head plus earlier heads whose PR diff is byte-for-byte the same
// (see sameDiffHeads), so a merge from the base that leaves the PR's own change untouched keeps its verdicts.
export function shaMatches(approved, head) {
  if (Array.isArray(head)) return head.some((h) => shaMatches(approved, h));
  return Boolean(approved) && approved.length === 40 && Boolean(head) && head.toLowerCase() === approved.toLowerCase();
}

// Carry-over (Josh, 21 Dec 2026 21:00 AWST: "fix the issue that means push needs a fresh approval... this is causing
// repeated cycles"). A verdict for an earlier head S still counts at the current head H when the PR's diff against
// the current base is identical at both, including the old and new Git modes and object IDs of each changed path.
// Missing tree entries, missing patches for content edits, and 300+ files require an exact-head review.
export const diffSignature = (files, before, after) => {
  if (!Array.isArray(files) || files.length >= 300) return null;
  const validEntry = (entry) => /^(100644|100755|120000|160000)$/.test(entry?.[0])
    && /^[0-9a-f]{40}$/i.test(entry?.[1] || '');
  const rows = [];
  for (const f of files) {
    if (typeof f.patch !== 'string' && f.status !== 'removed' && f.status !== 'renamed') return null;
    const oldEntry = before.get(f.previous_filename || f.filename);
    const newEntry = after.get(f.filename);
    if (f.status === 'added' ? oldEntry : !validEntry(oldEntry)) return null;
    if (f.status === 'removed' ? newEntry : !validEntry(newEntry)) return null;
    rows.push(JSON.stringify([f.filename, f.previous_filename, f.status, oldEntry, newEntry, f.patch]));
  }
  return rows.sort().join('\u0001');
};

// Every 40-char sha named by a verdict line (approval, self-review or owner override) in a trusted comment,
// plus the commit of each trusted formal APPROVED review.
export function citedShas(comments, reviews = []) {
  const out = new Set();
  for (const r of reviews) {
    if (r.state === 'APPROVED' && TRUSTED_ASSOCIATIONS.has(r.author_association) && /^[0-9a-f]{40}$/i.test(r.commit_id || '')) out.add(r.commit_id.toLowerCase());
  }
  for (const c of comments) {
    if (!TRUSTED_ASSOCIATIONS.has(c.author_association)) continue;
    for (const l of lines(c.body)) {
      const m = APPROVE_RE.exec(l) || SELF_REVIEW_RE.exec(l) || OWNER_OVERRIDE_RE.exec(l);
      if (m) out.add(m[1].toLowerCase());
    }
  }
  return [...out];
}

export function declared(text, re) {
  const m = re.exec(String(text || '').replace(/\r/g, ''));
  return m ? m[1].toLowerCase() : null;
}

export const authorAgentOf = (body) => declared(body, AUTHOR_AGENT_RE);

// Low-risk path (risk-based review, 21 Dec 2026): the declared author agent's own column-0
// `SELF-REVIEW: PASS <full head sha>` plus `REVIEWER: <that agent>`, from the PR author's trusted login.
// Every agent shares one login, so the PR body must declare AUTHOR-AGENT and the names must match.
export function selfReviewed(comments, head, author, authorAgent) {
  if (!head || !author || !authorAgent) return false;
  return comments.some((c) => {
    if (!TRUSTED_ASSOCIATIONS.has(c.author_association)) return false;
    if ((c.user?.login || '').toLowerCase() !== author.toLowerCase()) return false;
    if (declared(c.body, REVIEWER_RE) !== authorAgent) return false;
    return lines(c.body).some((l) => {
      const m = SELF_REVIEW_RE.exec(l);
      return Boolean(m) && shaMatches(m[1].toLowerCase(), head);
    });
  });
}

export function ownerOverride(comments, head, author) {
  if (!head || !author) return false;
  return comments.some((c) => {
    if (!TRUSTED_ASSOCIATIONS.has(c.author_association)) return false;
    if ((c.user?.login || '').toLowerCase() !== author.toLowerCase()) return false;
    const ls = lines(c.body);
    if (!ls.some((l) => JOSH_WORDS_RE.test(l))) return false;
    return ls.some((l) => {
      const m = OWNER_OVERRIDE_RE.exec(l);
      return Boolean(m) && shaMatches(m[1].toLowerCase(), head);
    });
  });
}

// Two levels (Josh, 21 Dec 2026 18:02 AWST card "Two levels"): top-level files (config topWords/topSegments, or a
// PR marked `RISK: top`) need an agent approval (or Josh's owner override, see ownerOverride); other guard files may pass on a clean automatic Codex
// review of the exact head plus the author's self-review.
export function topPaths(files, config) {
  const words = (config.topWords || []).map((w) => w.toLowerCase());
  const segs = new Set((config.topSegments || []).map((w) => w.toLowerCase()));
  return files.filter((f) => {
    const low = f.toLowerCase();
    const tokens = pathTokens(low); // owner_approval.py and owner-approval.mjs are the same thing
    // Guard code is where ESTOP, the patient filter and hard lines are enforced, often under generic names;
    // any guard/protect code file is top level, docs about guards are not.
    const codeGuard = !/\.(md|txt|rst)$/.test(low) && (config.topCodeWords || []).some((w) => hasPhrase(tokens, w));
    return codeGuard || words.some((w) => hasPhrase(tokens, w)) || tokens.some((p) => segs.has(p))
      || (config.phiBasenameWord && /(^|[^a-z])phi([^a-z]|$)/.test(low.split('/').pop()));
  }).sort();
}
const RISK_TOP_RE = /^RISK:[ \t]*top$/i;
export function declaredTopRisk(body, comments = []) {
  if (lines(body).some((l) => RISK_TOP_RE.test(l))) return true;
  return comments.some((c) => TRUSTED_ASSOCIATIONS.has(c.author_association) && lines(c.body).some((l) => RISK_TOP_RE.test(l)));
}
// Only the real GitHub App account counts: `[bot]` logins cannot be taken by people or other apps.
export const CODEX_BOT = 'chatgpt-codex-connector[bot]';
// Any state marker counts, well-formed or not, so a malformed newest state fails closed instead of being skipped.
const CODEX_STATE_PREFIX_G = /<!--\s*codex-review-state:v1/g;
export function codexClean(comments, head) {
  if (!head) return false;
  let latest = null;
  for (const c of comments) {
    if (c.user?.login !== CODEX_BOT || c.user?.type !== 'Bot') continue;
    // The bot appends its state marker last; take the last match so text the bot quotes can't stand in for it.
    // The newest marker prefix is chosen before its end is checked, so a truncated newest state fails closed.
    const body = String(c.body || '');
    const starts = [...body.matchAll(CODEX_STATE_PREFIX_G)];
    if (!starts.length) continue;
    const last = starts[starts.length - 1];
    const from = last.index + last[0].length;
    const end = body.indexOf('-->', from);
    const when = effectiveAt(c);
    if (!latest || when >= latest.when) latest = { when, raw: end < 0 ? null : body.slice(from, end) };
  }
  if (!latest || latest.raw === null) return false;
  // The newest genuine state is chosen first; if it cannot be read, fail closed (an older clean state never counts).
  try { latest.st = JSON.parse(String(latest.raw).trim()); } catch { return false; }
  if (!latest.st || typeof latest.st !== 'object' || Array.isArray(latest.st)) return false;
  const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
  const str = (v) => (typeof v === 'string' ? v.toLowerCase() : '');
  const code = obj(latest.st.code_review);
  const sec = obj(latest.st.security_review);
  if (str(code.commit_sha) !== head.toLowerCase() || code.status !== 'completed') return false;
  if (code.has_unresolved_findings !== false) return false;
  // A security review on this head must have finished clean; one still running or failed holds the PR.
  if (str(sec.commit_sha) === head.toLowerCase() && (sec.status !== 'completed' || sec.has_unresolved_findings !== false)) return false;
  return true;
}

// Risk-based review (21 Dec 2026): a column-0 `RISK: high` line in the PR body or any trusted comment
// (author or reviewer) makes the PR need an independent approval even when no guard path matched.
// Path lists miss behaviour risk (deleting branches, live reassignment); nothing lowers a PR's risk.
const RISK_HIGH_RE = /^RISK:[ \t]*high$/i;
export function declaredHighRisk(body, comments = []) {
  if (lines(body).some((l) => RISK_HIGH_RE.test(l))) return true;
  return comments.some((c) => TRUSTED_ASSOCIATIONS.has(c.author_association) && lines(c.body).some((l) => RISK_HIGH_RE.test(l)));
}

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
    if (requestsChanges(c.body)) {
      approvedBy = null;
      continue;
    }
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
    if (!shaMatches((r.commit_id || '').toLowerCase(), head)) continue;
    if (cutoff && !((r.submitted_at || '') > cutoff)) continue;
    return r.user.login;
  }
  return null;
}

// Who may be speaking in a comment or formal review: a login of their own, any declared REVIEWER, or both.
// Null when the shared login names no reviewer, so the speaker could be anyone.
function speakerNames(item, author) {
  const login = (item.user?.login || '').toLowerCase();
  const reviewer = declared(item.body, REVIEWER_RE);
  const names = [];
  if (author && login && login !== author.toLowerCase()) names.push(login);
  if (reviewer) names.push(reviewer);
  return names.length ? names : null;
}

// Only a line signed with the author agent's own name on the author's login is the author speaking.
function authorSpeaking(item, author, authorAgent) {
  const login = (item.user?.login || '').toLowerCase();
  return Boolean(authorAgent) && (!author || !login || login === author.toLowerCase()) && declared(item.body, REVIEWER_RE) === authorAgent;
}

// An independent approval of the exact head, posted after `after`, that its own reviewer has not taken back.
// This is the approval the review cap relies on: another reviewer's later non-safety objection leaves it standing,
// but a later objection from the same reviewer, in a comment or a formal review, or from an unnamed speaker, does not.
export function standingApproval(comments, reviews, head, author, authorAgent, after = '') {
  const withdrawals = [];
  for (const c of comments) {
    if (TRUSTED_ASSOCIATIONS.has(c.author_association) && requestsChanges(c.body)) withdrawals.push({ names: speakerNames(c, author), at: effectiveAt(c) });
  }
  for (const r of reviews) {
    // As in reviewApproval, the latest decisive formal review speaks for its login, so one for another commit replaces an approval.
    const decisive = ['CHANGES_REQUESTED', 'DISMISSED'].includes(r.state)
      || (r.state === 'APPROVED' && !shaMatches((r.commit_id || '').toLowerCase(), head));
    if (decisive && TRUSTED_ASSOCIATIONS.has(r.author_association)) withdrawals.push({ names: speakerNames(r, author), at: r.submitted_at || '' });
  }
  const stands = (item, at) => {
    const names = speakerNames(item, author) || [];
    return at > after && !withdrawals.some((w) => (!w.at || w.at >= at) && (!w.names || w.names.some((n) => names.includes(n))));
  };
  for (const c of byEffectiveTime(comments).reverse()) {
    const by = stands(c, effectiveAt(c)) && commentApproval([c], head, author, authorAgent);
    if (by) return by;
  }
  for (const r of reviews) {
    const by = stands(r, r.submitted_at || '') && reviewApproval([r], head, author);
    if (by) return by;
  }
  return null;
}

// Review cap (Josh, 21 Dec 2026; JOSA-1658). A round is one independent reviewer verdict (a column-0
// REVIEW line, or a formal APPROVED / CHANGES_REQUESTED review), or one automatic Codex review on a head.
// The author's own verdict does not count, so an author cannot move the cap forward.
// The cap counts completed rounds, not reviewers: a third verdict from one of the same reviewers is round 3.
export const REVIEW_CAP_ROUNDS = 2;
const VERDICT_LINE_RE = /^REVIEW(?:ER)?: (?:APPROVE|CHANGES|REQUEST[ _-]CHANGES|REJECT)\b/i;
// Reviewer-marked safety holes: any explicit non-empty column-0 SAFETY line (optional trailing head sha),
// or RISK: top on a changes verdict.
const SAFETY_LINE_RE = /^SAFETY:[ \t]+(\S.*?)(?:[ \t]+([0-9a-fA-F]{40}))?[ \t]*$/i;
const FOLLOW_UP_RE = /^FOLLOW-UP:[ \t]+(\S+)[ \t]*$/i;

// Independent reviewer for one comment, else null. The shared login counts only when REVIEWER is a
// different agent from AUTHOR-AGENT. The author's own line, including a safety label, does not count.
export function reviewerIdentity(comment, author, authorAgent) {
  if (!TRUSTED_ASSOCIATIONS.has(comment.author_association)) return null;
  const user = comment.user || {};
  if (user.type === 'Bot' && (user.login === 'github-actions[bot]' || user.login === CODEX_BOT)) return null;
  const login = (user.login || '').toLowerCase();
  if (!author || !login || login === author.toLowerCase()) {
    const reviewer = declared(comment.body, REVIEWER_RE);
    if (!authorAgent || !reviewer || reviewer === authorAgent) return null;
    return reviewer;
  }
  return user.login;
}

// `skipHeads` leaves out rounds given on those heads, so the rest are rounds completed before the current code.
// A verdict that names no sha cannot be tied to the current head, so it always counts.
// `countCodex` false leaves out automatic Codex reviews, which the author can request.
export function reviewRounds(comments, reviews, pr, skipHeads = [], countCodex = true) {
  const skipped = (sha) => shaMatches(sha, skipHeads);
  const author = pr?.user?.login || '';
  const authorAgent = authorAgentOf(pr?.body);
  let rounds = 0;
  for (const c of comments) {
    if (!reviewerIdentity(c, author, authorAgent)) continue;
    const verdicts = lines(c.body).filter((l) => VERDICT_LINE_RE.test(l));
    if (verdicts.some((l) => !skipped(/\b[0-9a-f]{40}\b/i.exec(l)?.[0]))) rounds += 1;
  }
  const codex = new Set();
  for (const c of comments) {
    if (c.user?.login !== CODEX_BOT || c.user?.type !== 'Bot') continue;
    const body = String(c.body || '');
    const starts = [...body.matchAll(CODEX_STATE_PREFIX_G)];
    if (!starts.length) continue;
    const last = starts[starts.length - 1];
    const from = last.index + last[0].length;
    const end = body.indexOf('-->', from);
    if (end < 0) continue;
    try {
      const st = JSON.parse(body.slice(from, end).trim());
      const sha = st && st.code_review && st.code_review.commit_sha;
      if (st?.code_review?.status !== 'completed') continue; // a running review is not a round yet
      if (typeof sha === 'string' && /^[0-9a-f]{40}$/i.test(sha) && !skipped(sha)) codex.add(sha.toLowerCase());
    } catch { /* a broken marker is not a round */ }
  }
  for (const r of reviews) {
    const login = (r.user?.login || '').toLowerCase();
    if (login === CODEX_BOT.toLowerCase() && /^[0-9a-f]{40}$/i.test(r.commit_id || '')) {
      if (!skipped(r.commit_id)) codex.add(r.commit_id.toLowerCase());
      continue;
    }
    if (!['APPROVED', 'CHANGES_REQUESTED'].includes(r.state)) continue;
    if (!TRUSTED_ASSOCIATIONS.has(r.author_association)) continue;
    if (!author || !login) continue;
    if (login === author.toLowerCase()) {
      const reviewer = declared(r.body, REVIEWER_RE);
      if (!authorAgent || !reviewer || reviewer === authorAgent) continue;
    }
    if (skipped(r.commit_id)) continue;
    rounds += 1;
  }
  return rounds + (countCodex ? codex.size : 0);
}

function safetyHoldReason(body, head, allowRiskTop = false) {
  for (const l of lines(body)) {
    const m = SAFETY_LINE_RE.exec(l);
    if (m && (!m[2] || shaMatches(m[2].toLowerCase(), head))) return m[1].toLowerCase();
    if (allowRiskTop && RISK_TOP_RE.test(l)) return 'risk: top';
  }
  return null;
}

const namesHead = (body, head) => lines(body).some((l) => {
  const sha = SAFETY_LINE_RE.exec(l)?.[2];
  return Boolean(sha) && shaMatches(sha.toLowerCase(), head);
});

// A standing safety mark blocks the named sha, or every head when no sha is written.
// Reads conversation comments and submitted formal reviews that were not dismissed, whatever their verdict. A mark that names
// no sha is cleared by an independent approval of the head posted after it. From round 3 (`namedStays`), a mark that names
// this head is not; before that, a later approval clears it, as it clears a changes request.
// Agents share one login, so an unsigned mark may be a reviewer's: every trusted mark counts except the author's own signed one.
export function reviewerSafetyHold(comments, head, author, authorAgent, reviews = [], namedStays = true) {
  const marks = [
    ...comments.map((c) => ({ item: c, at: effectiveAt(c), riskTop: requestsChanges(c.body) })),
    ...(reviews || []).filter((r) => ['CHANGES_REQUESTED', 'COMMENTED', 'APPROVED'].includes(r.state))
      .map((r) => ({ item: r, at: r.submitted_at, riskTop: r.state === 'CHANGES_REQUESTED' })),
  ];
  for (const { item, at, riskTop } of marks) {
    if (!TRUSTED_ASSOCIATIONS.has(item.author_association) || authorSpeaking(item, author, authorAgent)) continue;
    const hit = safetyHoldReason(item.body, head, riskTop);
    if (hit && ((namedStays && namesHead(item.body, head)) || !at || !standingApproval(comments, reviews || [], head, author, authorAgent, at))) return hit;
  }
  return null;
}

function followUpTokenOk(token) {
  if (/^JOSA-\d+$/i.test(token)) return true;
  if (/^#\d+$/.test(token)) return true;
  try {
    const url = new URL(token);
    if (url.protocol !== 'https:') return false;
    if (url.hostname === 'github.com' && /\/(?:issues|pull)\/\d+$/.test(url.pathname)) return true;
    if (url.hostname === 'paperclip-mcp.joshsimpson.me' && /JOSA-\d+/i.test(url.pathname)) return true;
  } catch { /* not a url */ }
  return false;
}

// The author records one existing follow-up (Paperclip id, GitHub issue/PR number, or https link).
// A line on the shared login counts only when that comment is the author speaking, not the reviewer.
export function authorFollowUp(comments, pr) {
  const author = (pr?.user?.login || '').toLowerCase();
  const authorAgent = authorAgentOf(pr?.body);
  const bodies = [pr?.body];
  for (const c of comments) {
    if (!TRUSTED_ASSOCIATIONS.has(c.author_association)) continue;
    const login = (c.user?.login || '').toLowerCase();
    if (!author || login !== author) continue;
    const reviewer = declared(c.body, REVIEWER_RE);
    if (reviewer && reviewer !== authorAgent) continue;
    bodies.push(c.body);
  }
  for (const body of bodies) {
    for (const l of lines(body)) {
      const m = FOLLOW_UP_RE.exec(l);
      if (m && followUpTokenOk(m[1])) return m[1];
    }
  }
  return null;
}

const clip = (s) => (s.length > 140 ? s.slice(0, 137) + '...' : s);

// Pure: returns { state, description }.
export function evaluate({ pr, files, comments, reviews, config, sameDiff = [] }) {
  const headSha = pr.head?.sha || '';
  if (!headSha) return { state: 'failure', description: 'no head sha' };
  const head = [headSha, ...sameDiff.filter((s) => /^[0-9a-f]{40}$/i.test(s))];
  if (!files.length || files.length >= 3000) return { state: 'failure', description: 'file list empty or truncated; cannot classify' };
  const guards = guardPaths(files, config);
  // scope "all": every PR needs an independent approval on its exact head (josh's standing merge rule,
  // 19 Dec 2026: merge once checks pass and an independent reviewer approves). Default scope is guard files only.
  // Unknown scope fails closed: anything but an explicit "guard" (or no scope at all) means every PR.
  if (config.scope !== undefined && config.scope !== 'guard' && config.scope !== 'all') {
    return { state: 'failure', description: clip(`guard-review config scope "${config.scope}" is not "guard" or "all"`) };
  }
  const all = config.scope === 'all';
  const authorLogin = pr.user?.login || '';
  // Exempt only a real GitHub bot account (type Bot) whose login is listed; a user named like a bot is not exempt.
  const exempt = pr.user?.type === 'Bot'
    && (config.exemptAuthors || []).map((a) => a.toLowerCase()).includes(authorLogin.toLowerCase());
  // The top level is worked out first: a top path or `RISK: top` is always high risk, even outside the guard list.
  const top = topPaths(files, config);
  const topLevel = top.length > 0 || declaredTopRisk(pr.body, comments);
  const flagged = !guards.length && (topLevel || declaredHighRisk(pr.body, comments));
  const lowRisk = !guards.length && !flagged;
  const author = pr.user?.login || '';
  const authorAgent = authorAgentOf(pr.body);
  const cutoff = changesCutoff(comments, reviews);
  const reviewer = commentApproval(comments, head, author, authorAgent, cutoff) || reviewApproval(reviews, head, author, cutoff);
  const rounds = reviewRounds(comments, reviews, pr);
  const safetyHold = reviewerSafetyHold(comments, head, author, authorAgent, reviews, rounds > REVIEW_CAP_ROUNDS);
  // Owner override still replaces the agent review only when no changes request is standing. A safety hole
  // does not take that away, and it does not let an override through a standing REVIEW: CHANGES.
  const overrideClears = ownerOverride(comments, head, author) && selfReviewed(comments, head, author, authorAgent) && !cutoff;
  if (safetyHold && !overrideClears) {
    return { state: 'failure', description: clip(`reviewer safety hole (${safetyHold}) keeps this PR blocked (${rounds} review rounds so far)`) };
  }
  // A top-level change is never waived: any objection needs a later approval. Only independent verdicts open the
  // waiver: the author can request a Codex review, so one must not turn a standing objection into a follow-up.
  const waivable = !topLevel && !reviews.some((r) => TRUSTED_ASSOCIATIONS.has(r.author_association) && declaredTopRisk(r.body))
    && reviewRounds(comments, reviews, pr, [], false) > REVIEW_CAP_ROUNDS;
  // From round 3, a non-safety changes request does not block once another reviewer's approval of the exact current head (never a same-diff earlier one) stands and the author
  // has recorded one follow-up. No approval of this head still fails: the cap does not review new code.
  if (!safetyHold && !reviewer && cutoff && waivable) {
    const waived = standingApproval(comments, reviews, headSha, author, authorAgent);
    if (!waived) {
      return { state: 'failure', description: clip(`review cap does not skip review; needs REVIEW: APPROVE of the exact head (round ${rounds})`) };
    }
    const followUp = authorFollowUp(comments, pr);
    if (!followUp) {
      return { state: 'failure', description: clip(`review cap: non-safety findings need one linked FOLLOW-UP (round ${rounds})`) };
    }
    return { state: 'success', description: clip(`independent approval for ${headSha.slice(0, 12)} by ${waived}; non-safety findings deferred to ${followUp}`) };
  }
  // Once two rounds are complete on earlier code, new code requires an approval, or a clean Codex review of the
  // exact head, even on low-risk paths. It applies as soon as the new head arrives. Rounds and approvals on an
  // identical diff (`head`) carry over, as elsewhere.
  // A valid owner override still replaces that approval.
  if (lowRisk && !reviewer && !overrideClears && !codexClean(comments, headSha) && reviewRounds(comments, reviews, pr, head) >= REVIEW_CAP_ROUNDS) {
    return { state: 'failure', description: clip(`review cap: new code after round ${REVIEW_CAP_ROUNDS} needs REVIEW: APPROVE of exact head ${headSha.slice(0, 12)}, or a clean Codex review`) };
  }
  // A trusted REVIEW: CHANGES holds even a low-risk PR (an exempt bot's included) until a later independent approval.
  if (lowRisk && cutoff && !reviewer) {
    return { state: 'failure', description: 'REVIEW: CHANGES holds this PR; needs a later independent REVIEW: APPROVE <head sha>' };
  }
  if (lowRisk && exempt) {
    return { state: 'success', description: `author ${authorLogin} exempt; no guard files changed` };
  }
  if (lowRisk && !all) {
    // Friction item 23 (Josh, 21 Dec 2026): a low-risk PR (no high-risk path, no RISK: high/top line) needs no
    // SELF-REVIEW comment; green checks and resolved threads are enough. A REVIEW: CHANGES hold is handled above.
    return { state: 'success', description: reviewer ? clip(`low risk; independent approval for ${headSha.slice(0, 12)} by ${reviewer}`) : 'low risk; no high-risk path or RISK line' };
  }
  if (reviewer) return { state: 'success', description: clip(`independent approval for ${headSha.slice(0, 12)} by ${reviewer}`) };
  const override = ownerOverride(comments, head, author) && selfReviewed(comments, head, author, authorAgent);
  if (override && !cutoff) return { state: 'success', description: clip(`OWNER-OVERRIDE (Josh's words) + SELF-REVIEW by ${authorAgent} for ${headSha.slice(0, 12)}`) };
  // A Codex state never carries over (its security review is per head): only the exact head's clean state counts.
  if (!topLevel && !all && !cutoff && codexClean(comments, headSha) && selfReviewed(comments, head, author, authorAgent)) {
    return { state: 'success', description: clip(`clean automatic Codex review of ${headSha.slice(0, 12)} + SELF-REVIEW by ${authorAgent}`) };
  }
  const why = authorAgent
    ? `needs REVIEW: APPROVE <full 40-char head sha> + REVIEWER: <name != ${authorAgent}>`
    : 'PR body needs AUTHOR-AGENT: <name>, then an independent REVIEW: APPROVE <head sha>';
  const what = guards.length ? `${guards.length} guard file(s) changed (${guards[0]})` : flagged ? (topLevel ? 'top level' : 'RISK: high declared') : 'every PR needs review';
  if (cutoff) return { state: 'failure', description: clip(`${what}; REVIEW: CHANGES holds it; ${why}`) };
  if (!topLevel && !all) return { state: 'failure', description: clip(`${what}; needs any other agent's REVIEW: APPROVE, or a clean Codex review (@codex review) + SELF-REVIEW`) };
  return { state: 'failure', description: clip(`${top.length ? `top level (${top[0]})` : what}; ${why}`) };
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
// `config` may be a loader function: it runs inside the per-head error handling, so an unreadable or malformed
// config replaces any earlier success with `failure` instead of leaving a stale green status.
// Earlier heads named by trusted verdicts whose diff against the current base equals the current head's.
// Any API error or unreadable compare leaves that sha out (exact-head only). At most 10 cited shas are checked.
export async function sameDiffHeads({ repo, token, api, pr, comments, reviews = [] }) {
  const head = (pr.head?.sha || '').toLowerCase();
  const base = pr.base?.sha;
  if (!head || !base) return [];
  const cited = citedShas(comments, reviews).filter((s) => s !== head).slice(-10);
  if (!cited.length) return [];
  const trees = new Map();
  const readTree = (sha) => {
    if (!/^[0-9a-f]{40}$/i.test(sha || '')) throw new Error('missing tree commit');
    if (!trees.has(sha)) {
      trees.set(sha, api.call('GET', `/repos/${repo}/git/trees/${sha}?recursive=1`, token).then(({ tree, truncated }) => {
        if (truncated !== false || !Array.isArray(tree)) throw new Error('incomplete Git tree');
        return new Map(tree.map(({ path, mode, sha }) => [path, [mode, sha]]));
      }));
    }
    return trees.get(sha);
  };
  const sig = async (sha) => {
    try {
      const cmp = await api.call('GET', `/repos/${repo}/compare/${base}...${sha}`, token);
      if (!Array.isArray(cmp.files) || !cmp.files.length || cmp.files.length >= 300) return null;
      const [before, after] = await Promise.all([readTree(cmp.merge_base_commit?.sha), readTree(sha)]);
      return diffSignature(cmp.files, before, after);
    } catch { return null; }
  };
  const want = await sig(head);
  if (!want) return [];
  const out = [];
  for (const s of cited) if ((await sig(s)) === want) out.push(s);
  return out;
}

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
    const cfg = typeof config === 'function' ? config() : config;
    const sameDiff = await sameDiffHeads({ repo, token, api, pr, comments, reviews });
    const result = evaluate({ pr, files, comments, reviews, config: cfg, sameDiff });
    console.log(`PR #${number} head ${head}: ${result.state} (${result.description})`);
    if (current && current.state === result.state && current.description === result.description) return result;
    await post(head, result.state, result.description);
    return result;
  } catch (e) {
    try { await post(head, 'failure', 'guard-review evaluation error; re-run or re-comment'); } catch { /* already failing */ }
    throw e;
  }
}

export async function main(env = process.env, argv = process.argv.slice(2), api = { call, paged }, load = loadConfig) {
  const token = env.GITHUB_TOKEN, repo = env.GITHUB_REPOSITORY, number = Number(env.PR_NUMBER);
  const scan = argv.includes('--scan');
  if (!token || !repo || !(number || scan)) { console.error('missing GITHUB_TOKEN, GITHUB_REPOSITORY or PR_NUMBER/--scan; refusing'); return 1; }
  const config = () => load();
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
