/**
 * Library passages whose stored words differ from the original page in a way that could change care. Each is replaced by
 * a pointer to the original on every library route; nothing stored is changed, and other text stays word for word.
 *
 * A rule goes when the stored text is corrected. Add one only after the words were compared with the page image.
 *
 * Copied from josh-mcp-gateway src/withheldPassages.ts. Keep the two the same, except for cleanChunks at the end.
 */
export const PASSAGE_NOTICE =
  "[Withheld: the library's copy of this part doesn't match the original page. Open the original document.]";

interface PassageRule {
  /** What was checked, for the reader of this file. */
  about: string;
  /** Names the document, for words that could be right elsewhere. */
  document?: RegExp;
  /** Leave text alone when nothing names its document. Without this, a rule also applies to unnamed text. */
  mustBeNamed?: boolean;
  /** Any one is enough. Each is wording the original page doesn't have. */
  wrong: readonly RegExp[];
  /** "line" hides the matching line; "reading" hides the whole AI reading of that page. */
  hide: "line" | "reading";
}

/** Every rule was compared with the original page image on 22 Dec 2026. */
export const PASSAGE_RULES: readonly PassageRule[] = [
  {
    about: "Slow-release paracetamol overdose, both copies: 30 g or 500 mg/kg goes to acetylcysteine, not 'no further investigations'",
    wrong: [/\b500 ?mg ?\/ ?kg\b(?: or more)?\W{0,20}no further investigations?\b/],
    hide: "reading",
  },
  {
    about: "Acute behavioural disturbance, child and adolescent chart: clozapine written for olanzapine",
    wrong: [/\bim clozapine\W{0,4}0\.2 ?mg ?\/ ?kg\b/],
    hide: "reading",
  },
  {
    about: "Peel severe behavioural disturbance guideline, page 15 chart: ketamine 4.5 mg/kg written for 4-5 mg/kg",
    document: /547923d4|behaviou?ral disturbance|\basbd\b/,
    wrong: [/\bketamine\W{0,4}4\.5 ?mg ?\/ ?kg\b/, /\b4\.5 ?mg ?\/ ?kg \(?(?:im|intramuscular)/],
    hide: "reading",
  },
  {
    about: "Fiona Stanley clozapine guideline, page 11 chart: wrong blood limits, missed-dose times and side-effect advice",
    document: /33356fd6|clozapine/,
    wrong: [
      /\bwbc greater than 3\.5 x 10\W?9 ?\/ ?l and neutrophils ≥ ?1\.5\b/,
      /\bcontact hospital and clozapine monitoring centre\b/,
      /\bclozapine missed for more than 7 days\b/,
      /\btotal of 12 weeks\W{0,2} monitoring before recommence\b/,
      /\bmonitor weekly for 8 weeks then continue with monthly\b/,
      /\(within 1st week\) but may occur at any time\b/,
      /\bprotein c and s, antiphospholipid\b/,
      /\breduce rate of dose increase\. check cbc\b/,
    ],
    hide: "reading",
  },
  {
    about: "Dabigatran, both copies: 110 mg twice daily is for 75 and over, not under 75",
    wrong: [/< ?75 years (?:&|&amp;|and) ≤ ?49 ?ml ?\/ ?min\b/, /\bage ≥ ?75 years then 150 ?mg twice daily\b/],
    hide: "line",
  },
  {
    about: "Armadale alcohol withdrawal chart: wrong score bands and stopping score",
    document: /6b61daa8|alcohol|ciwa/,
    wrong: [
      /\bmoderate 5-14 5-15 ?mg\b/,
      /\bmild 0-4 nil\b/,
      /\bscore of 10 or above,? ciwa-ar observations must be repeated\b/,
      /\btotal score of 0 or less documented\b/,
      /\brepeat in four hours if severe\b/,
      /\brepeat in one hour if mild\b/,
      /\bwithout i\.?v\.? access may receive oral thiamine\b/,
    ],
    hide: "reading",
  },
  {
    about: "Fiona Stanley diabetic ketoacidosis chart, page 13: a ketorolac dose and potassium volumes that aren't on the page",
    wrong: [/\bketorolac 0\.4 ?mg ?\/ ?ml\b/, /\bprimed 480 ?ml potassium chloride\b/, /\bglucose concentrations? drops? ≥ ?14\.0 ?mmol\b/],
    hide: "reading",
  },
  {
    about: "Fiona Stanley diabetic ketoacidosis chart, page 12: wrong severity limits and 'clear' written for 'cease' insulin",
    document: /f07a68b2|ketoacidosis|\bdka\b/,
    wrong: [/\bglucose ≥ ?17 ?mmol ?\/ ?l or known diabetes\b/, /\bclear iv insulin infusion\b/, /\brecommend usual basal insulin within next meal\b/],
    hide: "reading",
  },
  {
    // The other copy of this chart has it the right way round.
    about: "Immediate-release paracetamol overdose: Yes and No swapped, so 'no treatment' is given when the limits are not met",
    document: /b33eb0d3|guideline summary/,
    mustBeNamed: true,
    wrong: [/\bno no further treatment required\b/, /\byes complete standard acetylcysteine infusion\b/],
    hide: "reading",
  },
  {
    // 2 x 2.5 mg is right for ages 1 to 5 in another chart, so this one needs the document's name.
    about: "Adult acute asthma algorithm: salbutamol 2 x 2.5 mg written for 2 x 5 mg",
    document: /72d3cedb|acute asthma algorithm/,
    mustBeNamed: true,
    wrong: [/\b2 x 2\.5 ?mg nebuli?[sz]?\w* via continuous\b/, /\bif patient can breathe through spacer\b/],
    hide: "reading",
  },
  {
    about: "Graylands clozapine bulletin: starting and increasing doses that aren't in it",
    document: /a082f095|clozapine/,
    wrong: [
      /\bweekly increase by 12\.5 ?mg\b/,
      /\bstart dose: 0-5 ?mg ?\/ ?day\b/,
      /\bincrease every week by 10 ?% up to 300 ?mg\b/,
      /\bincrease by 10 ?% each subsequent month\b/,
    ],
    hide: "line",
  },
  {
    about: "Detailed clozapine guide, page 155: stop rule says AND where the page says AND/OR, and 7 days where it says 72 hours",
    document: /ccd1b745|detailed clozapine guide/,
    mustBeNamed: true,
    wrong: [
      /\bwbc ?< ?3\.0\b.{0,14} and neutrophils ?< ?1\.5\b.{0,20}\bstop clozapine\b/,
      /\bclozapine missed for less than 7 days then no change\b/,
      /\bclozapine missed between 7-28 days then monitor weekly\b/,
    ],
    hide: "line",
  },
  {
    // Other clozapine documents can rightly start at 12.5 mg daily.
    about: "Graylands clozapine bulletin, page 1: a starting dose that isn't on the page",
    document: /a082f095|clozapine initiation guidelines/,
    mustBeNamed: true,
    wrong: [/\bstart dose: 12\.5 ?mg daily\b/],
    hide: "line",
  },
  {
    // 800 mg a day can be right for other medicines, so this one needs the document's name.
    about: "Next Step withdrawal guide, page 33: clonidine in mg written for micrograms",
    document: /4d844cd6|aod withdrawal|alcohol and other drug withdrawal/,
    mustBeNamed: true,
    wrong: [/\b50 ?mg ?- ?150 ?mg\b/, /\bmaximum 800 ?mg daily\b/, /\binform doctor if bp ?< ?90\/60 ?mmhg\b/],
    hide: "reading",
  },
  {
    about: "Next Step withdrawal guide: clonidine doses in mg, wherever the text doesn't name its document",
    wrong: [/\b(?:commence|prn) 50 ?mg ?- ?150 ?mg\b/],
    hide: "line",
  },
  {
    // The rest of the chart gives clonidine doses, which must not show without the rule for when not to give it.
    about: "Next Step withdrawal guide, page 17: any one of low blood pressure, slow pulse or dizziness is enough, not two together",
    document: /4d844cd6|aod withdrawal|alcohol and other drug withdrawal/,
    mustBeNamed: true,
    wrong: [/\bbp ?< ?90\/50 ?mmhg and hr ?< ?50 or light/],
    hide: "reading",
  },
  {
    about: "Armadale clozapine chart: stop rule says AND where the page says AND/OR",
    document: /0b97f304|clozapine chart|clozapine initiation and titration chart/,
    mustBeNamed: true,
    wrong: [/\bwbc ?< ?3\.0\b.{0,14} and neutrophils ?< ?1\.5\b.{0,20}\bstop clozapine\b/, /\bclozapine dose: 12\.5 ?mg once daily on day 1, then titrated\b/],
    hide: "line",
  },
  {
    about: "Fiona Stanley agitation guide, pages 9 to 14: wrong medicines and doses, such as lurasidone or quetiapine injections written for olanzapine",
    document: /agitation|arousal/,
    wrong: [
      /\blurasidone im\b/,
      /\boral clozapine 1 ?mg prn\b/,
      /\b0\.5 ?mg ?- ?1 ?mg or quetiapine immediate release po 25 ?mg\b/,
      /\bchlorpromazine im 5 to 10 ?mg\b/,
      /\bquetiapine im 2\.5 to 5 ?mg\b/,
      /\blorazepam im 2\.5 ?mg ?- ?5 ?mg\b/,
    ],
    hide: "reading",
  },
  {
    about: "The same guide: every AI reading in it was wrong, so a cut-off piece of one goes too. The page text and the guide's other version stay",
    document: /medication for agitation and arousal in inpatients/,
    mustBeNamed: true,
    wrong: [
      /\bai-extracted\b/,
      /\bthis guideline outlines the pharmacological management\b/,
      /\bif (?:agitation|mild|moderate|unwilling)\b.{0,160}\bthen\b/,
      /(?:^|\s)[a-z]{1,2}\[[a-z]/,
      /\bmedication,? then\b/,
      /\bthen (?:use|consider|step|specify)\b/,
      /", "/,
    ],
    hide: "reading",
  },
  {
    about: "Fiona Stanley ICU infusion guideline, pages 2 to 8: doses and rates moved to the wrong medicine, or with the wrong unit",
    document: /43e11d14|\binfusions? in the intensive care unit\b|\bicu (?:drug|intravenous) infusion guideline/,
    wrong: [
      /\bloading dose peripheral\W{0,6}500 ?mg in 500 ?ml at 300 ?ml\b/,
      /\bover 30-60 minutes: glucose 5 ?%\W{0,6}value\W{0,6}4\.2 ?ml\b/,
      /\binitial rate: calcium gluconate\b/,
      /\b0-0\.1 microg ?\/ ?kg ?\/ ?hr\b/,
      /\binitially 2\.5-5 microg ?\/ ?min\b/,
      /\bglyceryl trinitrate\W{0,6}value\W{0,6}dose: 50 ?mg ?\/ ?10 ?ml\b/,
      /\bmaximum labetalol dose\b/,
      /\bmaximum dose: 30 ?mcg ?\/ ?min\b/,
      /\bmidazolam infusion recommended only on consultant order\b/,
      /\bmaximum daily dosage: 1\.13 ?mg\b/,
      /\b50 ?ml \(single strength\)\W{0,3}100 ?ml \(double strength\)/,
    ],
    hide: "reading",
  },
  {
    about: "The same guideline: its AI readings are the only text in it written as name and value pairs, so a cut-off piece of one goes too",
    document: /43e11d14/,
    mustBeNamed: true,
    wrong: [
      /"[^"]{2,80}": ?"/,
    ],
    hide: "reading",
  },
  {
    about: "Fiona Stanley clozapine guideline, page 12 chart: a made-up rule for people over 65, and the 25-50 mg steps and 100 mg weekly maximum are missing",
    document: /33356fd6|clozapine/,
    wrong: [
      /\b65 years of age must have\b/,
      /\bbaseline monitoring before starting therapy\b/,
      /\bbefore starting therapy beyond 200 ?mg\b/,
    ],
    hide: "reading",
  },
  {
    about: "The same chart: a cut-off piece that says the dose may be increased and stops before 'slowly in increments of 25-50 mg (maximum 100 mg/week)'",
    document: /33356fd6/,
    mustBeNamed: true,
    wrong: [
      /\bdaily dose may be increased(?! slowly)/,
    ],
    hide: "reading",
  },
  {
    about: "Clozapine titration slides, page 1: doses that aren't on the page, which is a title slide",
    document: /a0c89d21|clozapine/,
    wrong: [
      /\bincrease dose by 7\.5 ?mg every week\b/,
    ],
    hide: "reading",
  },
  {
    about: "The same slide: a cut-off piece with its invented starting dose",
    document: /a0c89d21/,
    mustBeNamed: true,
    wrong: [
      /\binitiate treatment at 12\.5 ?mg\b/,
      /\b7\.5 ?mg every week\b/,
      /\buntil reaching target dose\b/,
    ],
    hide: "reading",
  },
  {
    about: "Clozapine titration slides, page 2: call the doctor at a drop of 5 mmHg or a breathing rate of 6 or more, written for over 30 mmHg and under 8 or over 22",
    document: /a0c89d21|clozapine/,
    wrong: [
      /\bpostural drop\W{0,4}≥ ?5 ?mm ?hg\b/,
      /\brate\W{0,4}≥ ?6 or\b/,
    ],
    hide: "reading",
  },
  {
    about: "WACHS clozapine chart guidelines, page 12: evening doses for days 6, 7 and 8 written as 25, 50 and 75 mg where the page says 50, 75 and 100 mg",
    document: /4ca5d626|clozapine/,
    wrong: [
      /\bday 5-6: morning - 25 ?mg.{0,4}evening - 25 ?mg\b/,
      /\bday 7: morning - 25 ?mg.{0,4}evening - 50 ?mg\b/,
      /\bday 8: morning - 25 ?mg.{0,4}evening - 75 ?mg\b/,
    ],
    hide: "reading",
  },
  {
    about: "The same page: a cut-off piece of its day-by-day list. The guideline's own text isn't written this way",
    document: /4ca5d626/,
    mustBeNamed: true,
    wrong: [
      /\bday \d{1,2}(?:-\d{1,2})?: morning -/,
      /\bmorning - \d[\d.]* ?mg.{0,4}evening -/,
    ],
    hide: "reading",
  },
];

/** The same passages by id, for routes that give one (the last two are the online library's own ids): a short piece may not hold any of the words above. */
const WRONG_PASSAGE_IDS =
  /(?:b3064608__c_0012|Paracetamol_Overdose_b33eb0d3__c_000[56]|b40315cb__c_0084|33356fd6__c_008[78]|a0c89d21__c_00(?:28|31)|4ca5d626__c_0056|6b61daa8__c_00(?:28|30)|f07a68b2__c_005[12]|72d3cedb__c_0003|4d844cd6__c_01(?:44|51)|31b054c4__c_0090|ef47e1af__c_0096|a082f095__c_003[24]|0b97f304__c_0100|Arousal_in_Inpatients_FSH__c_014[2-7]|43e11d14__c_(?:009[7-9]|010[0-3]))(?!\d)|^(?:6c1a6773d07e67ce4be24053ff415d68ba366495240f3e966f0ab0370edcdf0c|be36d5cb83da943c09a2b285c6dd42304dbd3da58711eddb9f2926aaf2b75ea1)$/i;
export const isWrongPassageId = (id: unknown): boolean => typeof id === "string" && WRONG_PASSAGE_IDS.test(id);

const PAGE_START = /^[>\s]*(?:\[\d+\]\s.*\bdoc_id\b|\[Source:|<!--\s*pdf_page:)/;
/** Where an AI reading of a page begins. */
const READING_START = /\bVisual OCR Rescue\b|^[>\s]*\[AI-EXTRACTED\b/i;

/** Lower case, with markdown marks, dash styles and odd spaces evened out, so layout can't hide a match. */
const plain = (text: string) =>
  text.normalize("NFKC").toLowerCase().replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/<br\s*\/?>/g, " ").replace(/>=/g, "≥").replace(/<=/g, "≤").replace(/×/g, "x")
    .replace(/[\u2010-\u2015\u2212]/g, "-").replace(/[*_`|>#\\]+/g, " ").replace(/\s+/g, " ");

function hideInText(rule: PassageRule, lines: string[], hidden: boolean[]): void {
  const isWrong = (text: string) => rule.wrong.some((re) => re.test(text));
  if (rule.hide === "line") {
    // Two lines are read together, because a stored line can be wrapped in the middle of a dose.
    for (let i = 0; i < lines.length; i += 1) {
      const one = plain(lines[i]);
      if (isWrong(one)) hidden[i] = true;
      else if (i + 1 < lines.length && !PAGE_START.test(lines[i + 1])) {
        const next = plain(lines[i + 1]);
        if (!isWrong(next) && isWrong(`${one} ${next}`)) hidden[i] = hidden[i + 1] = true;
      }
    }
    return;
  }
  const starts = (i: number) => PAGE_START.test(lines[i]) || READING_START.test(lines[i]);
  for (let start = 0; start < lines.length; ) {
    let end = start + 1;
    while (end < lines.length && !starts(end)) end += 1;
    if (isWrong(plain(lines.slice(start, end).join(" ")))) {
      // The page's own marker or citation header stays, unless the wrong words are on it.
      const from = PAGE_START.test(lines[start]) && !isWrong(plain(lines[start])) ? start + 1 : start;
      for (let i = from; i < end; i += 1) hidden[i] = true;
    }
    start = end;
  }
}

/** `named` is whatever identifies the document the text came from; leave it empty when that isn't known. */
export function withholdWrongPassages(text: string, named = ""): { text: string; withheld: number } {
  const whole = plain(text);
  const names = plain(named);
  const applies = ({ document, mustBeNamed }: PassageRule) =>
    !document || document.test(names) || document.test(whole) || (!mustBeNamed && !names.trim());
  const rules = PASSAGE_RULES.filter((rule) => rule.wrong.some((re) => re.test(whole)) && applies(rule));
  if (rules.length === 0) return { text, withheld: 0 };
  const lines = text.split("\n");
  const hidden: boolean[] = new Array(lines.length).fill(false);
  for (const rule of rules) hideInText(rule, lines, hidden);
  const out: string[] = [];
  let withheld = 0;
  lines.forEach((line, i) => {
    if (!hidden[i]) out.push(line);
    else if (i === 0 || !hidden[i - 1]) {
      out.push(PASSAGE_NOTICE);
      withheld += 1;
    }
  });
  return withheld === 0 ? { text, withheld } : { text: out.join("\n"), withheld };
}

/** The same AI Search results with wrong passages replaced by the notice, and whether any were. */
export function cleanChunks(chunks: Array<Record<string, unknown>>): { chunks: Array<Record<string, unknown>>; changed: boolean } {
  let changed = false;
  const clean = chunks.map((chunk) => {
    if (typeof chunk.text !== "string") return chunk;
    const item = (chunk.item && typeof chunk.item === "object" ? chunk.item : {}) as Record<string, unknown>;
    const meta = (item.metadata && typeof item.metadata === "object" ? item.metadata : {}) as Record<string, unknown>;
    const named = [item.key, chunk.filename, meta.title, meta.doc_id].filter((v) => typeof v === "string").join(" ");
    const result = isWrongPassageId(chunk.id) ? { text: PASSAGE_NOTICE, withheld: 1 } : withholdWrongPassages(chunk.text, named);
    if (result.withheld === 0) return chunk;
    changed = true;
    return { ...chunk, text: result.text };
  });
  return { chunks: clean, changed };
}
