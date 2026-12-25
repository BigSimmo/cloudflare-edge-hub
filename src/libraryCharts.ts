/**
 * Withholds flowcharts that were turned into text by an image-reading model. Their branches have not been checked against
 * their pages, and one had Yes and No swapped at a suicide-risk step, so the logic is replaced by a pointer to the
 * original. Ordinary document text is left word for word.
 *
 * Copied from josh-mcp-gateway src/chartGuard.ts (72f84a3f), only the part that reads text. Keep the two the same.
 */
export const CHART_NOTICE =
  "[AI-read flowchart withheld: its steps have not been checked against the original page. Open the original document.]";

const BANNER = /\[AI-EXTRACTED\b[^\]\n]{0,200}\]/;
const FENCE_OPEN = /^[>\s]*```\s*(?:markdown|md|mermaid)\s*$/i;
const FENCE_CLOSE = /^[>\s]*```\s*$/;
const HEADING = /^[>\s]*#{1,6}\s/;
// A new search result, citation header or page marker ends whatever came before it.
const RESULT_START = /^[>\s]*(?:\[\d+\]\s.*\bdoc_id\b|\[Source:|<!--\s*pdf_page:)/;

/*
 * Two levels of evidence. Inside text marked as an AI reading, anything shaped like a decision counts. Elsewhere only
 * shapes that the readings produce and printed guidelines do not, because ordinary text must never be removed.
 */
const LEAD = String.raw`^[>\s]*(?:#{1,6}\s+)?(?:(?:[-*+•]|\d{1,2}[.)])\s+)?`;
const MARKED_LOGIC = [
  new RegExp(String.raw`${LEAD}(?:if\s+)?[*_[("']*(?:yes|no)\b(?!\s+[a-z])`, "i"), // "1. **No**: …", "If NO, …", "### Yes", a cut "- **No"
  /\|\s*[*_]*(?:yes|no)[*_]*\s*(?:\||$)/i, // a Yes/No table cell or arrow label
  /\b(?:yes|no)\b[*_\])]*\s*(?::|→|--?>|=>)/i, // branches run together on one line, "Answer No: …"
  /(?:→|--?>|=>)\s*[*_[(]*(?:yes|no)\b/i,
  /^[>\s]*(?:[-*+•]\s+)?[*_]*THEN\b/,
  /(?:[-*+•]\s+\*\*|#{2,6})\s*(?:yes|no)\b/i, // "… - **No" run together and cut short
  /\bIF\b.{1,400}?\bTHEN\b/,
  /\bif\s+(?:yes|no)\b/i,
  /\b(?:flowchart|graph)\s+(?:TD|TB|LR|RL|BT)\b/,
  /--+>|-\.->|==+>/,
];
const DIAGRAM = [
  /^[>\s]*(?:flowchart|graph)\s+(?:TD|TB|LR|RL|BT)\s*;?\s*$/,
  /^[>\s]*[A-Za-z]\w{0,30}(?:[[({][^\n]{0,300}?[\])}])?[ \t]{0,4}(?:--|==|-\.)[^\n>]{0,120}>(?:\|[^|\n]{0,120}\|[ \t]{0,4}\w|[ \t]{0,4}\w{1,31}[[({])/, // risk -->|No| home, A --> B[Home]
  /^[>\s]*[A-Z]\d{0,2}(?:[[({][^\n]{0,300}?[\])}])?[ \t]{0,4}(?:--+|==+|-\.-)>[ \t]{0,4}[A-Z]\d{0,2}\s*;?\s*$/, // A[Assess] --> B
  /["']\s*IF\b[^\n]{1,400}?\bTHEN\b/, // ["IF … THEN …"]
];
// "- **No**: Refer…": this list form is what the readings write.
const BOLD_BRANCH = /^[>\s]*(?:[-*+•]|\d{1,2}[.)])\s+\*\*\s*(?:yes|no)\s*(?:\([^)\n]{0,60}\)\s*)?:?\s*\*\*\s*(?::|→|--?>|=>|-\s|$)/i;
// Weaker forms count outside a marked reading only when a Yes and a No branch sit close together.
const branchForm = (word: string) =>
  new RegExp(String.raw`(?:^|[\s?.;])[*_[(]*${word}[*_\])]*\s*(?:→|--?>|=>)|(?:^|\s)(?:[-*+•]\s+)?\*\*\s*${word}\s*(?::\s*\*\*|\*\*\s*(?::|→|--?>|=>))`, "i");
const YES_BRANCH = branchForm("yes");
const NO_BRANCH = branchForm("no");
const PAIR_SPAN = 6;
const DIAGRAM_NODE = /^[>\s]*[A-Za-z]\w{0,30}[[({]/;

const isMarkedLogic = (line: string) => MARKED_LOGIC.some((re) => re.test(line));
const isDiagram = (line: string) => DIAGRAM.some((re) => re.test(line));
const isBlank = (line: string) => /^[>\s]*$/.test(line);
const indent = (line: string) => (/^[>\s]*/.exec(line)?.[0].length ?? 0);

function mark(hide: boolean[], from: number, to: number): void {
  for (let i = from; i < to; i += 1) hide[i] = true;
}

/** Extends past the last chart line over its remaining nodes, or the steps nested under a branch. */
function chartEnd(lines: string[], last: number, limit: number): number {
  const diagram = isDiagram(lines[last]);
  const base = indent(lines[last]);
  let end = last + 1;
  for (let i = end; i < limit && !isBlank(lines[i]); i += 1) {
    if (diagram ? !(isDiagram(lines[i]) || DIAGRAM_NODE.test(lines[i])) : indent(lines[i]) <= base) break;
    end = i + 1;
  }
  return end;
}

export function withholdChartText(text: string): { text: string; withheld: number } {
  if (!/AI-EXTRACTED|```|\bIF\b|>|→|flowchart|\*\*\s*(?:yes|no)\b/i.test(text)) return { text, withheld: 0 };
  const lines = text.split("\n");
  const hide: boolean[] = new Array(lines.length).fill(false);

  // 1. Fenced readings. A chunk can start inside a fence, or be cut before it closes.
  for (let i = 0; i < lines.length; i += 1) {
    if (FENCE_OPEN.test(lines[i])) {
      let end = i + 1;
      while (end < lines.length && !FENCE_CLOSE.test(lines[end]) && !RESULT_START.test(lines[end])) end += 1;
      if (end < lines.length && FENCE_CLOSE.test(lines[end])) end += 1;
      if (lines.slice(i + 1, end).some(isMarkedLogic)) mark(hide, i, end);
      i = end - 1;
    } else if (FENCE_CLOSE.test(lines[i])) {
      let start = i;
      while (start > 0 && !RESULT_START.test(lines[start - 1]) && !/```/.test(lines[start - 1])) start -= 1;
      if (lines.slice(start, i).some((l) => BOLD_BRANCH.test(l) || isDiagram(l))) mark(hide, start, i + 1);
    }
  }

  // 2. Bannered readings without a fence run to the next page or result. Hide each headed part of one that holds chart
  // logic, up to its last chart line, and keep the other parts.
  for (let i = 0; i < lines.length; i += 1) {
    const banner = hide[i] ? null : BANNER.exec(lines[i]);
    if (!banner) continue;
    let limit = i + 1;
    while (limit < lines.length && !hide[limit] && !RESULT_START.test(lines[limit])) limit += 1;
    let start = i;
    // Search snippets run a whole reading together on the banner's line.
    let last = isMarkedLogic(lines[i].slice(banner.index + banner[0].length)) ? i : -1;
    for (let j = i + 1; j <= limit; j += 1) {
      if (j === limit || HEADING.test(lines[j])) {
        // Under a "### No" heading the whole part is the branch.
        if (last >= 0) mark(hide, start, last === start && last > i ? j : last === i ? i + 1 : chartEnd(lines, last, j));
        start = j;
        last = -1;
      }
      if (j < limit && isMarkedLogic(lines[j].replace(BANNER, ""))) last = j;
    }
    i = limit - 1;
  }

  // 3. Pieces cut away from their banner or fence.
  for (let i = 0; i < lines.length; i += 1) {
    if (hide[i]) continue;
    const yes = YES_BRANCH.test(lines[i]);
    const no = NO_BRANCH.test(lines[i]);
    let last = -1;
    if (isDiagram(lines[i]) || BOLD_BRANCH.test(lines[i]) || (yes && no)) last = i;
    else if (yes || no) {
      const other = yes ? NO_BRANCH : YES_BRANCH;
      for (let j = i + 1; j < Math.min(lines.length, i + PAIR_SPAN) && !RESULT_START.test(lines[j]); j += 1) {
        if (other.test(lines[j])) last = j;
      }
    }
    if (last < 0) continue;
    let start = i;
    if (!isDiagram(lines[i])) {
      let q = i - 1;
      while (q >= 0 && isBlank(lines[q])) q -= 1;
      // The question that the branch answers.
      if (q >= 0 && !hide[q] && !RESULT_START.test(lines[q]) && /\?\W*$/.test(lines[q])) start = q;
    }
    mark(hide, start, chartEnd(lines, last, lines.length));
  }

  if (!hide.includes(true)) return { text, withheld: 0 };
  const out: string[] = [];
  let withheld = 0;
  for (let i = 0; i < lines.length; i += 1) {
    if (!hide[i]) out.push(lines[i]);
    else if (i === 0 || !hide[i - 1]) {
      // Text printed before a banner on the same line is kept.
      const lead = lines[i].slice(0, BANNER.exec(lines[i])?.index ?? 0);
      out.push(lead + CHART_NOTICE);
      withheld += 1;
    }
  }
  return { text: out.join("\n"), withheld };
}
