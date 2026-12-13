// Broad patient-name detection for the read tier, copied from BigSimmo/ai-rules patient-filter.mjs
// (PAPERCLIP_* name patterns, stoplist and readWideNameSpans). Keep the two in step: owner rule 10 Dec 2026,
// "a UMRN/MRN next to a likely patient name is masked", labelled or not; a bare UMRN with no name nearby shows.

type Span = [number, number];

function findSpans(regex: RegExp, text: string): Span[] {
  const g = new RegExp(regex.source, regex.flags.includes("g") ? regex.flags : `${regex.flags}g`);
  const out: Span[] = [];
  for (const m of text.matchAll(g)) if (m.index !== undefined && m[0].length > 0) out.push([m.index, m.index + m[0].length]);
  return out;
}

export const WIDE_NAME_PROXIMITY_CHARS = 200;

// Case-insensitive literal as character classes, so the capitalised word after it stays case-sensitive.
const ci = (word: string): string => [...word].map((c) => (/[A-Za-z]/.test(c) ? `[${c.toUpperCase()}${c.toLowerCase()}]` : c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).join('');
const ciPhrase = (phrase: string): string => phrase.split(/\s+/).map(ci).join('\\s+');

// A capitalised word that is not itself an identifier or DOB label ("Re: UMRN 1234567" is not a name).
const PP_NOT_ID = `(?!(?:${['UMRN', 'MRN', 'URN', 'DOB'].map(ci).join('|')})\\b)`;
const PP_CAP_WORD = `${PP_NOT_ID}[A-Z][a-zA-Z'’-]+`;
const PP_TITLES = ['Mr', 'Mrs', 'Ms', 'Miss', 'Mx', 'Master', 'Patient', 'Pt', 'Client', 'Consumer', 'Re'];
const PP_LABELS = [
  'Surname', 'Given name', 'Given', 'First name', 'Last name', 'Family name', 'Full name', 'Patient name', 'Name',
];
const PP_WORD = "(?<![A-Za-z'’-])[A-Z][a-z'’-]{1,24}(?:[A-Z][a-z'’-]{1,24})?(?![A-Za-z])";

const PAPERCLIP_NAME_PATTERNS = [
  // b. title or role word, then a capitalised word
  new RegExp(`\\b(?:${PP_TITLES.map(ci).join('|')})\\b(?:\\s*[.:]\\s*|\\s+)${PP_CAP_WORD}`, 'g'),
  // c. SURNAME, Given
  new RegExp(`\\b${PP_NOT_ID}[A-Z]{2,}\\s*,\\s*[A-Z][a-z'’-]+`, 'g'),
  // d. name labels followed by a capitalised or ALL-CAPS word
  new RegExp(`\\b(?:${PP_LABELS.map(ciPhrase).join('|')})\\b(?:\\s*[:#-]+\\s*|\\s+)${PP_CAP_WORD}`, 'g'),
  // d (DOB-adjacent). a capitalised word directly before DOB
  new RegExp(`\\b${PP_CAP_WORD}(?:\\s*[,(]\\s*|\\s+)(?:${ci('DOB')}|D\\.O\\.B\\.?)(?![A-Za-z])`, 'g'),
];
const PAPERCLIP_CAP_RUN_RE = new RegExp(
  `${PP_WORD}(?:(?:[ \\t\\u00a0]+|[ \\t\\u00a0]*,[ \\t\\u00a0]+)${PP_WORD})+`,
  'g',
);
const PAPERCLIP_WORD_RE = new RegExp(PP_WORD, 'g');
// f. two or more consecutive ALL-CAPS words (hospital labels such as "JANE CITIZEN MRN 123456"); identifier words
// (UMRN, MRN, URN, DOB) never belong to the run.
const PP_CAPS_WORD = `(?<![A-Za-z'’-])${PP_NOT_ID}[A-Z][A-Z'’-]{1,23}(?![A-Za-z])`;
const PAPERCLIP_CAPS_RUN_RE = new RegExp(
  `${PP_CAPS_WORD}(?:(?:[ \\t\\u00a0]+|[ \\t\\u00a0]*,[ \\t\\u00a0]+)${PP_CAPS_WORD})+`,
  'g',
);
const PAPERCLIP_CAPS_WORD_RE = new RegExp(PP_CAPS_WORD, 'g');

const PAPERCLIP_NAME_STOPLIST: Set<string> = new Set(
  (
    // hospital / health-system words
    'Royal Perth Hospital Fiona Stanley Charles Gairdner Sir Graylands Bentley Armadale Rockingham Joondalup ' +
    'Fremantle Midland Health Service Services Mental Emergency Department Ward Clinic Unit Team Community ' +
    'East North South West Metropolitan Western Australia Australian WA Kalamunda Peel Osborne Park Swan ' +
    'Kimberley Pilbara Goldfields Wheatbelt Bunbury Albany Geraldton Kalgoorlie Broome Hospitals Centre ' +
    'Center Program Programme Inpatient Outpatient Acute Adult Older Child Adolescent Youth Forensic ' +
    'Rehabilitation Consultation Liaison Triage Crisis Intake Access Care Medical Nursing Allied Pharmacy ' +
    // months and weekdays
    'January February March April May June July August September October November December ' +
    'Jan Feb Mar Apr Jun Jul Aug Sep Sept Oct Nov Dec ' +
    'Monday Tuesday Wednesday Thursday Friday Saturday Sunday Mon Tue Tues Wed Thu Thur Thurs Fri Sat Sun ' +
    // document words
    'Discharge Summary Referral Letter Review Plan Assessment Report Admission Medication Chart Form Note ' +
    'Notes Subject Dear Regards Kind Thanks Thank Hello Hi Email Mail Attachment Appointment Follow Up ' +
    'Handover Audit Import Script Roster Meeting Minutes Agenda Update Request Query Status Result Results ' +
    'Policy Procedure Guideline Guidelines Protocol Template Draft Final Version Page Section Table Figure ' +
    'Voluntary Involuntary Locum Shift Weekday Weekend Bed Flow Newsletter Forum Session Academic ' +
    // sentence starters and roles
    'The This That These Those There Here Please Patient Patients Doctor Dr Nurse Consultant Registrar ' +
    'Psychiatrist Clinician Staff Manager Admin Reception See Check Ask Add Fix Run Send Call Also Next ' +
    'Last First New Old All Our Your My We You And But Or For With From Not No Yes If When Then Is Are ' +
    // tech and task-ledger words
    'Paperclip Supabase Railway Cloudflare GitHub Notion Hermes Claude Codex Task Tasks Issue Issues ' +
    'Project Projects Gemini Grok OpenClaw Supermemory Crosswalk Antigravity Cursor Anthropic OpenAI ' +
    'Google Microsoft Outlook Windows Linux Python Node JavaScript TypeScript JSON API MCP Hook Guard ' +
    'Filter Agent Agents Ledger Todo Backlog Progress Done Blocked Open Closed High Medium Low Critical ' +
    'Urgent Priority Bug Feature Test Tests Build Deploy Release Branch Commit Merge Pull Config Setup ' +
    // clinical and tech abbreviations (matched lower-cased, so they also cover ALL-CAPS runs)
    'ED ICU CCU HDU MH MHS EMHS NMHS SMHS WACHS CAHS RPH FSH SCGH KEMH PCH GP NFR NOK MDT ECG MRI CT BP HR IV IM PO PRN BD TDS QID MANE NOCTE STAT TODO FYI ASAP TBC TBA NA OK PDF CSV SQL URL ID IDS UI CI PR PRS'
  )
    .split(/\s+/)
    .map((w: string) => w.toLowerCase()),
);

// Near-miss views for the Paperclip write tier (PR 278): filenames ("Citizen_Jane_A1234567.pdf"), letter-hyphen-letter
// joins and zero-width characters hide a name from the word patterns. Each view keeps a map back to the original


// Lower-case names after a mail or record label ("Fwd: Re: jane citizen", "From: jane citizen <...>").
const PP_LOWER_WORD = "[a-z][a-z'’-]{1,24}";
const PAPERCLIP_LOWER_LABEL_RE = new RegExp(
  `\\b(?:${['Re', 'Fwd', 'Fw', 'From', 'To', 'Dear', 'Attn', 'Patient', 'Pt', 'Client', 'Name', 'Patient name', 'Surname'].map(ciPhrase).join('|')})\\s*[:#-]+[ \\t]*(${PP_LOWER_WORD}(?:[ \\t]+${PP_LOWER_WORD}){1,2})(?![A-Za-z])`,
  'g',
);
function paperclipLowerLabelSpans(text: string): Span[] {
  const spans: Span[] = [];
  PAPERCLIP_LOWER_LABEL_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PAPERCLIP_LOWER_LABEL_RE.exec(text)) !== null) {
    const words = m[1].split(/[ \t]+/);
    // Only two leading words that are neither stoplisted nor identifier labels count as a name.
    const lead = words.slice(0, 2);
    if (lead.every((w: string) => !isPaperclipStopword(w) && !/^(?:u?mrn|urn|dob)$/i.test(w))) {
      const start = m.index + m[0].length - m[1].length;
      spans.push([start, start + m[1].length]);
    }
  }
  return spans;
}

function isPaperclipStopword(word: string): boolean {
  const w = word.toLowerCase().replace(/['’]s?$/, '');
  // Plurals of stoplisted words ("Drafts", "Reviews") are stoplisted too.
  return PAPERCLIP_NAME_STOPLIST.has(w) || (w.length > 3 && w.endsWith('s') && PAPERCLIP_NAME_STOPLIST.has(w.slice(0, -1)));
}

function paperclipNameSpans(text: string): Span[] {
  const spans: Span[] = [];
  for (const rx of PAPERCLIP_NAME_PATTERNS) spans.push(...findSpans(rx, text));
  for (const [start, end] of findSpans(PAPERCLIP_CAP_RUN_RE, text)) {
    // e. two or more capitalised words, not all stoplisted
    const words = text.slice(start, end).match(PAPERCLIP_WORD_RE) || [];
    if (words.some((w: string) => !isPaperclipStopword(w))) {
      spans.push([start, end]);
    }
  }
  for (const [start, end] of findSpans(PAPERCLIP_CAPS_RUN_RE, text)) {
    // f. two or more ALL-CAPS words, not all stoplisted
    const words = text.slice(start, end).match(PAPERCLIP_CAPS_WORD_RE) || [];
    if (words.some((w: string) => !isPaperclipStopword(w))) {
      spans.push([start, end]);
    }
  }
  return spans;
}

const READ_LABEL_WORDS = new Set(
  [...PP_TITLES, ...PP_LABELS.flatMap((l: string) => l.split(' ')), 'Fwd', 'Fw', 'From', 'To', 'Attn'].map((w: string) => w.toLowerCase()),
);

// Broad name spans for the read tier: the Paperclip patterns, minus spans whose only words (after title and label
// words) are stoplisted, so "RE: Voluntary referral, UMRN A1234567" (no name) still shows its UMRN.
export function readWideNameSpans(text: string): Span[] {
  const out: Span[] = [];
  for (const [start, end] of [...paperclipNameSpans(text), ...paperclipLowerLabelSpans(text)]) {
    const words = (text.slice(start, end).match(/[A-Za-z][A-Za-z'’-]*/g) || []).filter((w: string) => !READ_LABEL_WORDS.has(w.toLowerCase()));
    if (words.some((w: string) => !isPaperclipStopword(w) && !/^(?:u?mrn|urn|dob)$/i.test(w))) out.push([start, end]);
  }
  return out;
}
