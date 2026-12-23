// Vendored from BigSimmo/ai-rules main @ f33002d382a1fd3abdd6cb6c3673e0452ee2a896
// Companion policy file: ./sensitive-patterns.json (same source sha)
// Do not edit locally; sync from BigSimmo/ai-rules.
// Shared zero-dependency two-tier patient data filter (Phase A4, S1a-calibrated).
// Canonical spec: ./sensitive-patterns.json (v2.0.0). Fails closed to embedded v2 spec
// if the JSON file is missing or corrupt.
// Workers supply the same bundled JSON policy explicitly. Node callers keep the adjacent-file loader.
const nodeRuntime = globalThis.process;
const nodeUrl = nodeRuntime?.getBuiltinModule?.('node:url');
const nodeFs = nodeRuntime?.getBuiltinModule?.('node:fs');
export const DEFAULT_SPEC_PATH = nodeUrl?.fileURLToPath(new URL('./sensitive-patterns.json', import.meta.url));

const EMBEDDED_FALLBACK_WA_ROUTING = Object.freeze({
  wa_health_email_regex: '@(?:[\\w-]+\\.)*health\\.wa\\.gov\\.au\\b',
  wa_health_domain_regex: '(?:^|[^\\w.-])(?:[\\w-]+\\.)*health\\.wa\\.gov\\.au\\b',
  wa_health_exchange_dn_regex: '/o=(?:HealthWA|[A-Za-z0-9_-]+)\\b',
  blocked_send_domains: ['agentmail.to'],
  wa_health_prohibited_recipients_regex:
    '(?:^|[\\s<,;\\"\'])([a-z0-9._%+-]*(?:servicedesk|helpdesk|it\\.support|ict|hss|privacy|foi|infogov|governance|postmaster|mailadmin|exchange|cybersecurity|security|records\\.management)[a-z0-9._%+-]*@(?:[\\w-]+\\.)*(?:health\\.wa|wa)\\.gov\\.au)\\b',
});

const EMBEDDED_FALLBACK_SPEC = Object.freeze({
  schema_version: '2.0.0',
  s1a_umrn_slot: {
    s1a_calibrated: true,
    umrn_regex: '\\b(?:UMRN\\s*(?:(?:no\\.?|number|#)\\s*)?(?:[:#-]\\s*)?)?(?:[G-Z]\\d{7}\\b|[A-F]\\d{7}\\b(?!-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\b)|(?<![0-9A-Za-z]-)(?!S-1-\\d{1,2}-)[A-Z](?:[ \\t\\u00a0\\u2000-\\u200a\\u202f\\u2010-\\u2013-]{1,3}(?!\\d[ \\t\\u00a0\\u2000-\\u200a\\u202f\\u2010-\\u2013-]\\d{3}[ \\t\\u00a0\\u2000-\\u200a\\u202f\\u2010-\\u2013-]\\d{3}\\b)\\d(?:[ \\t\\u00a0\\u2000-\\u200a\\u202f\\u2010-\\u2013-]?\\d){6}|\\d{3}[ \\t\\u00a0\\u2000-\\u200a\\u202f\\u2010-\\u2013-]\\d{4})\\b(?![ \\t\\u00a0\\u2000-\\u200a\\u202f\\u2010-\\u2013-]?\\d|-[0-9A-Fa-f]{4}))',
    umrn_flags: 'i',
    labelled_umrn_regex: '\\b(?:UMRN|MRN|URN|hospital[\\s_]{0,3}(?:number|num|no|id)\\b(?!\\D{0,8}(?:0\\d\\)?[ -]?)?\\d{4}[ -]\\d{4}\\b))(?:\\\\?["\'])?\\s*(?:(?:no\\.?|number|#)\\s*)?(?:\\.\\s*)?(?:is\\s+)?(?:[:#-]\\s*(?:\\\\?["\'])?)?(?:[A-Z][ \\t\\u00a0\\u2000-\\u200a\\u202f\\u2010-\\u2013-]{0,3})?(?!\\d{4}[ \\t\\u00a0\\u2000-\\u200a\\u202f\\u2010-\\u2013-]{1,3}\\d{2}[ \\t\\u00a0\\u2000-\\u200a\\u202f\\u2010-\\u2013-]{1,3}\\d{2}\\b)\\d(?:[ \\t\\u00a0\\u2000-\\u200a\\u202f\\u2010-\\u2013-]{0,3}\\d){5,7}\\b',
    labelled_umrn_flags: 'i',
    patient_name_regex:
      '(?:\\b(?:[Pp]atient|PATIENT|[Pp]t|PT)\\s+[A-Z][a-z\'’-]{1,24}(?:\\s+[A-Z][a-z\'’-]{1,24}){1,2}\\b|\\b(?:[Pp]atient|PATIENT|[Pp]t|PT|[Nn]ame|NAME|[Cc]lient|CLIENT|[Ss]urname|SURNAME|[Gg]iven\\s+[Nn]ame|GIVEN\\s+NAME|[Rr]e|RE)\\s*[:#-]\\s*[A-Z][a-z\'’-]{1,24}(?:\\s+[A-Z][a-z\'’-]{1,24}){1,2}\\b|\\b(?!(?:CRP|ECG|EEG|EMG|FBC|CBC|LFT|TSH|ANC|WBC|WCC|RBC|ESR|CK|BNP|INR|BMI|GFR|AST|ALT|GGT|LDH|PSA|CT|MRI|PET|MHA|ECT|TMS|NMS|DVT|PE|MI|AF|OSA|COPD|CKD|AKI|UTI|ICU|ED|GP|IV|IM|PO|SC|PRN|BD|TDS|QID|OD|BP|HR|RR|ULN|GCS|UEC|WA|AU|UK|US|USA|NSW|VIC|QLD|SA|NT|ACT|TAS|SOP|PBS|TGA|RANZCP|NMHS|EMHS|SMHS|WACHS|CAHS|RPH|FSH|SCGH|KEMH|PCH|AKG)\\s*,\\s*(?:Echo|Echocardiogram|Troponin|Baseline|Weekly|Monthly|Daily|Repeat|Monitor|Monitoring|Check|Review|Start|Stop|Table|Figure|Appendix|Section|Form|Clozapine|Lithium|Olanzapine|Risperidone|Quetiapine|Haloperidol|Sodium|Potassium|Glucose|Creatinine|Magnesium|Prolactin|Neutrophils|Platelets|Lipids|Thyroid|Renal|Liver|Blood|Pulse|Temp|Temperature|Weight|Height|Oral|Chest|Urine|Serum|Fasting|Metabolic|Physical|Vital)\\b)[A-Z]{2,20},\\s*[A-Z][a-z\'’-]{1,20}\\b)',
    patient_name_flags: '',
    proximity_chars: 240,
    require_both_in_read_tier: true,
  },
  read_tier: {
    mode: 'umrn_and_name_only',
    blanket_wa_health_block: false,
    uses_s1a_slot: true,
  },
  store_send_tier: {
    inherits_read_tier: true,
    blanket_wa_health_block: false,
    patterns: [
      {
        id: 'labelled_umrn_mrn',
        regex: '\\b(?:UMRN|MRN|URN)\\s*(?:(?:no\\.?|number|#)\\s*)?(?:[:#-]\\s*)?(?:[A-Z][\\s-]?)?(?:\\d[\\s-]?){4,9}\\d\\b',
        flags: 'i',
      },
      {
        id: 'medicare_number',
        regex:
          '\\b(?:medicare(?:\\s*(?:no\\.?|num|number|#|id|card))?\\s*(?:[:#-]\\s*)?)?[2-6]\\d{3}[\\s-]?\\d{5}[\\s-]?\\d(?:[\\s/-]?\\d)?\\b',
        flags: 'i',
        require_keyword_context: '\\bmedicare\\b',
      },
      {
        id: 'ihi_number',
        regex: '\\b(?:IHI\\s*(?:(?:no\\.?|number|#)\\s*)?(?:[:#-]\\s*)?)?800360(?:[\\s-]?\\d{4}){2}[\\s-]?\\d{2}\\b',
        flags: 'i',
      },
      {
        id: 'ndis_id',
        regex: '\\bNDIS\\s*(?:participant\\s*)?(?:(?:no\\.?|number|id|#)\\s*)?(?:[:#-]\\s*)?\\d{9}\\b',
        flags: 'i',
      },
      {
        id: 'dva_id',
        regex: '\\bDVA\\s*(?:(?:file|card)\\s*)?(?:(?:no\\.?|number|id|#)\\s*)?(?:[:#-]\\s*)?[A-Z]{1,2}\\d{5,8}[A-Z]?\\b',
        flags: 'i',
      },
      {
        id: 'mha_patient_id',
        regex:
          '\\b(?:MHA\\s*(?:order\\s+ref|order\\s+no\\.?|order\\s+number|id|no\\.?|number|order|ref)\\s*(?:[:#-]\\s*)?[A-Z0-9-]{4,14}|Form\\s+(?:1[A-D]|2|3[A-D]|4[A-B]|5[A-B]|6[A-D]|7[A-D]|8[A-B]|9|10[A-B]|11[A-B])\\b[^\\n]{0,80}\\b(?:UMRN|DOB|patient\\s*name|surname)\\b)',
        flags: 'i',
      },
    ],
    cooccurrence_rules: [
      {
        id: 'name_plus_dob',
        a_regex:
          '(?:\\b(?:[Pp]atient\\s+[Nn]ame|PATIENT\\s+NAME|[Pp]t\\s+[Nn]ame|PT\\s+NAME|[Cc]lient\\s+[Nn]ame|CLIENT\\s+NAME|[Ss]urname|SURNAME|[Gg]iven\\s+[Nn]ame|GIVEN\\s+NAME)\\s*[:#-]\\s*[A-Z][a-z\'’-]{1,24}(?:\\s+[A-Z][a-z\'’-]{1,24}){0,2}\\b|\\b(?:[Pp]atient|PATIENT|[Pp]t|PT|[Nn]ame|NAME|[Cc]lient|CLIENT|[Rr]e|RE)\\s*[:#-]\\s*[A-Z][a-z\'’-]{1,24}(?:\\s+[A-Z][a-z\'’-]{1,24}){1,2}\\b|\\b(?!(?:CRP|ECG|EEG|EMG|FBC|CBC|LFT|TSH|ANC|WBC|WCC|RBC|ESR|CK|BNP|INR|BMI|GFR|AST|ALT|GGT|LDH|PSA|CT|MRI|PET|MHA|ECT|TMS|NMS|DVT|PE|MI|AF|OSA|COPD|CKD|AKI|UTI|ICU|ED|GP|IV|IM|PO|SC|PRN|BD|TDS|QID|OD|BP|HR|RR|ULN|GCS|UEC|WA|AU|UK|US|USA|NSW|VIC|QLD|SA|NT|ACT|TAS|SOP|PBS|TGA|RANZCP|NMHS|EMHS|SMHS|WACHS|CAHS|RPH|FSH|SCGH|KEMH|PCH|AKG)\\s*,\\s*(?:Echo|Echocardiogram|Troponin|Baseline|Weekly|Monthly|Daily|Repeat|Monitor|Monitoring|Check|Review|Start|Stop|Table|Figure|Appendix|Section|Form|Clozapine|Lithium|Olanzapine|Risperidone|Quetiapine|Haloperidol|Sodium|Potassium|Glucose|Creatinine|Magnesium|Prolactin|Neutrophils|Platelets|Lipids|Thyroid|Renal|Liver|Blood|Pulse|Temp|Temperature|Weight|Height|Oral|Chest|Urine|Serum|Fasting|Metabolic|Physical|Vital)\\b)[A-Z]{2,20},\\s*[A-Z][a-z\'’-]{1,20}\\b)',
        a_flags: '',
        b_regex:
          '\\b(?:DOB|D\\.O\\.B\\.?|date\\s+of\\s+birth)\\s*(?:[:#-]\\s*)?(?:\\d{1,2}[/.-]\\d{1,2}[/.-]\\d{2,4}|\\d{4}-\\d{2}-\\d{2}|\\d{1,2}\\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\\s+\\d{2,4})\\b',
        b_flags: 'i',
        proximity_chars: 240,
      },
      {
        id: 'name_plus_clinical_detail',
        a_regex:
          '(?:\\b(?:[Pp]atient\\s+[Nn]ame|PATIENT\\s+NAME|[Pp]t\\s+[Nn]ame|PT\\s+NAME|[Cc]lient\\s+[Nn]ame|CLIENT\\s+NAME|[Ss]urname|SURNAME|[Gg]iven\\s+[Nn]ame|GIVEN\\s+NAME)\\s*[:#-]\\s*[A-Z][a-z\'’-]{1,24}(?:\\s+[A-Z][a-z\'’-]{1,24}){0,2}\\b|\\b(?:[Pp]atient|PATIENT|[Pp]t|PT|[Nn]ame|NAME|[Cc]lient|CLIENT|[Rr]e|RE)\\s*[:#-]\\s*[A-Z][a-z\'’-]{1,24}(?:\\s+[A-Z][a-z\'’-]{1,24}){1,2}\\b|\\b(?!(?:CRP|ECG|EEG|EMG|FBC|CBC|LFT|TSH|ANC|WBC|WCC|RBC|ESR|CK|BNP|INR|BMI|GFR|AST|ALT|GGT|LDH|PSA|CT|MRI|PET|MHA|ECT|TMS|NMS|DVT|PE|MI|AF|OSA|COPD|CKD|AKI|UTI|ICU|ED|GP|IV|IM|PO|SC|PRN|BD|TDS|QID|OD|BP|HR|RR|ULN|GCS|UEC|WA|AU|UK|US|USA|NSW|VIC|QLD|SA|NT|ACT|TAS|SOP|PBS|TGA|RANZCP|NMHS|EMHS|SMHS|WACHS|CAHS|RPH|FSH|SCGH|KEMH|PCH|AKG)\\s*,\\s*(?:Echo|Echocardiogram|Troponin|Baseline|Weekly|Monthly|Daily|Repeat|Monitor|Monitoring|Check|Review|Start|Stop|Table|Figure|Appendix|Section|Form|Clozapine|Lithium|Olanzapine|Risperidone|Quetiapine|Haloperidol|Sodium|Potassium|Glucose|Creatinine|Magnesium|Prolactin|Neutrophils|Platelets|Lipids|Thyroid|Renal|Liver|Blood|Pulse|Temp|Temperature|Weight|Height|Oral|Chest|Urine|Serum|Fasting|Metabolic|Physical|Vital)\\b)[A-Z]{2,20},\\s*[A-Z][a-z\'’-]{1,20}\\b)',
        a_flags: '',
        b_regex:
          '\\b(?:diagnos(?:is|ed)|schizophrenia|bipolar|psychosis|suicid(?:al|e)|involuntary|inpatient|admitted|discharged|prescribed|clozapine|lithium|olanzapine|risperidone|depot|MSE|mental\\s+state\\s+exam|risk\\s+assessment|triage\\s+note|discharge\\s+summary|referral\\s+letter|ward\\b|chart\\b)\\b',
        b_flags: 'i',
        proximity_chars: 240,
      },
      {
        id: 'dob_plus_clinical_detail',
        a_regex:
          '\\b(?:DOB|D\\.O\\.B\\.?|date\\s+of\\s+birth)\\s*(?:[:#-]\\s*)?(?:\\d{1,2}[/.-]\\d{1,2}[/.-]\\d{2,4}|\\d{4}-\\d{2}-\\d{2}|\\d{1,2}\\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\\s+\\d{2,4})\\b',
        a_flags: 'i',
        b_regex:
          '\\b(?:diagnos(?:is|ed)|schizophrenia|bipolar|psychosis|suicid(?:al|e)|involuntary|inpatient|admitted|discharged|prescribed|clozapine|lithium|olanzapine|risperidone|depot|MSE|mental\\s+state\\s+exam|risk\\s+assessment|triage\\s+note|discharge\\s+summary|referral\\s+letter|ward\\b|chart\\b)\\b',
        b_flags: 'i',
        proximity_chars: 240,
      },
      {
        id: 'lowercase_name_plus_umrn',
        a_regex:
          '\\b(?:[Pp]atient(?:\\s*[Nn]ame)?|PATIENT(?:\\s*NAME)?|[Pp]t|PT|name|[Ss]urname|SURNAME|[Gg]iven\\s+[Nn]ame|GIVEN\\s+NAME)\\s*[:#]+\\s*[a-z\u00c0-\u024f][a-z\u00c0-\u024f\'’-]{1,24}\\s+[A-Za-z\u00c0-\u024f][a-z\u00c0-\u024f\'’-]{1,24}(?:\\s+[A-Za-z\u00c0-\u024f][a-z\u00c0-\u024f\'’-]{1,24})?\\b',
        a_flags: '',
        b_regex:
          '\\b(?:UMRN|MRN|URN)?\\s*(?:(?:no\\.?|number|#)\\s*)?(?:[:#-]\\s*)?(?:[G-Z]\\d{7}\\b|[A-F]\\d{7}\\b(?!-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\b))|\\b(?:UMRN|MRN|URN)\\s*(?:(?:no\\.?|number|#)\\s*)?(?:[:#-]\\s*)?[A-Z]?\\d{6,8}\\b',
        b_flags: 'i',
        proximity_chars: 240,
      },
    ],
  },
});

const EXPLICIT_CLINICAL_KEY_RE =
  /^(?:patient(?:[_. ]?(?:name|dob|id|umrn|mrn))?|surname|given[_. ]?name|(?:client|pt)[_. ]?(?:name|dob|id|umrn|mrn)|umrn|mrn|urn|dob|date_?of_?birth|medicare(?:_?number)?|ihi|ndis|dva|mha(?:_?(?:ref|order|id|no|number))?)$/i;
// Number fields the core filter reads by label ({ tfn: "..." }); medicare and medicare_number are labelled above.
const TFN_KEY_RE = /^(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))$/i;
const MEDICARE_CARD_KEY_RE = /^medicare(?:[ _-]?card(?:[ _-]?(?:number|num|no|id))?|[ _-]?(?:number|num|no|id))$/i;
const PATIENT_SCOPED_NAME_RE = /^(?:full[_. ]?)?name$/i;
const SYNTHETIC_FIXTURE_PATH = String.raw`(?:\.test\.[^/.\s]+$|(?:^|/)(?:tests|fixtures)/[^/].*)`;

function formatClinicalLeaf(keyPath, key, value) {
  // A secret held under a secret-named key ({ password: "..." }) is read as an assignment so the core filter sees it.
  // The raw value follows on its own line so the other checks (tokens, cards, IDs) still see it unescaped.
  if (typeof key === 'string' && SECRET_KEY_RE.test(key)) return `${key}=${JSON.stringify(String(value))}\n${value}`;
  const patientScope = keyPath.slice(0, -1).some(part => /^(?:patients?|client|pt)$/i.test(part));
  if (patientScope && PATIENT_SCOPED_NAME_RE.test(key)) return `patient name: ${value}`;
  if (TFN_KEY_RE.test(key)) return `TFN: ${value.trim()}`;
  if (MEDICARE_CARD_KEY_RE.test(key)) return `medicare: ${value.trim()}`;
  if (!EXPLICIT_CLINICAL_KEY_RE.test(key)) return value;
  const label = key.replace(/([a-z])([A-Z])/g, '$1 $2').replace(/[_.]/g, ' ');
  return `${label}: ${value}`;
}

// Only callers scanning a local synthetic file supply sourcePath. An outbound
// payload's own path fields never establish an exemption.
function isSyntheticFixturePath(sourcePath, spec) {
  if (typeof sourcePath !== 'string' || !sourcePath.trim()) return false;
  const normalized = sourcePath.replaceAll('\\', '/');
  if (/[\x00-\x1f]/.test(normalized) || normalized.split('/').some(part => /^\.\.[. ]*$/.test(part))) return false;
  const pattern = Object.hasOwn(spec, 'synthetic_fixture_path_regex') ? spec.synthetic_fixture_path_regex : SYNTHETIC_FIXTURE_PATH;
  if (typeof pattern !== 'string' || !pattern) return false;
  try { return new RegExp(pattern, 'i').test(normalized); } catch { return false; }
}

const CHUNK_SIZE = 65536;
const CHUNK_OVERLAP = 512;

let defaultSpecCache = null;
const compiledCache = new WeakMap();

function cloneFallbackSpec() {
  return { ...structuredClone(EMBEDDED_FALLBACK_SPEC), degraded: true };
}

function isValidPatientSpec(obj) {
  return Boolean(
    obj &&
      typeof obj === 'object' &&
      obj.s1a_umrn_slot &&
      typeof obj.s1a_umrn_slot === 'object' &&
      obj.read_tier &&
      typeof obj.read_tier === 'object' &&
      obj.store_send_tier &&
      typeof obj.store_send_tier === 'object',
  );
}

export function loadPatientSpec(specPath = DEFAULT_SPEC_PATH) {
  if (!nodeFs) throw new Error('The patient filter requires a bundled policy in Workers');
  const isDefault = specPath === DEFAULT_SPEC_PATH;
  if (isDefault && defaultSpecCache) return defaultSpecCache;
  try {
    const raw = nodeFs.readFileSync(specPath, 'utf8').replace(/^\uFEFF/, '');
    const parsed = JSON.parse(raw);
    const pf = parsed && typeof parsed === 'object' ? parsed.patient_filter : null;
    if (!isValidPatientSpec(pf)) {
      const fb = cloneFallbackSpec();
      if (isDefault) defaultSpecCache = fb;
      return fb;
    }
    const spec = { ...pf, degraded: false };
    if (isDefault) defaultSpecCache = spec;
    return spec;
  } catch {
    const fb = cloneFallbackSpec();
    if (isDefault) defaultSpecCache = fb;
    return fb;
  }
}

export function loadWaHealthRoutingSpec(specPath = DEFAULT_SPEC_PATH) {
  if (!nodeFs) throw new Error('The mail routing filter requires a bundled policy in Workers');
  try {
    const raw = nodeFs.readFileSync(specPath, 'utf8').replace(/^\uFEFF/, '');
    const parsed = JSON.parse(raw);
    const routing = parsed && typeof parsed === 'object' ? parsed.wa_health_routing_and_send : null;
    if (routing && typeof routing === 'object' && typeof routing.wa_health_prohibited_recipients_regex === 'string') {
      return { ...routing, degraded: false };
    }
  } catch {
    // fall through to embedded fail-closed fallback
  }
  return { ...structuredClone(EMBEDDED_FALLBACK_WA_ROUTING), degraded: true };
}

function toGlobalRegex(pattern, flags = '') {
  const cleanFlags = [...new Set((String(flags || '') + 'g').split(''))].join('');
  return new RegExp(pattern, cleanFlags);
}

function compileSpec(spec) {
  if (compiledCache.has(spec)) return compiledCache.get(spec);
  const slot = spec.s1a_umrn_slot || EMBEDDED_FALLBACK_SPEC.s1a_umrn_slot;
  const store = spec.store_send_tier || EMBEDDED_FALLBACK_SPEC.store_send_tier;
  const compiled = {
    s1aCalibrated: Boolean(slot.s1a_calibrated),
    proximityChars: Number.isFinite(slot.proximity_chars) ? slot.proximity_chars : 240,
    requireBothInReadTier: slot.require_both_in_read_tier !== false,
    umrnRe: toGlobalRegex(slot.umrn_regex, slot.umrn_flags ?? 'i'),
    labelledUmrnRe: slot.labelled_umrn_regex
      ? toGlobalRegex(slot.labelled_umrn_regex, slot.labelled_umrn_flags ?? 'i')
      : null,
    patientNameRe: toGlobalRegex(slot.patient_name_regex, slot.patient_name_flags ?? ''),
    inheritsReadTier: store.inherits_read_tier !== false,
    patterns: (Array.isArray(store.patterns) ? store.patterns : []).map((p) => ({
      id: String(p.id || 'pattern'),
      re: toGlobalRegex(p.regex, p.flags ?? 'i'),
      keywordRe: p.require_keyword_context ? new RegExp(p.require_keyword_context, 'i') : null,
    })),
    cooccurrenceRules: (Array.isArray(store.cooccurrence_rules) ? store.cooccurrence_rules : []).map((r) => ({
      id: String(r.id || 'cooccurrence'),
      aRe: toGlobalRegex(r.a_regex, r.a_flags ?? ''),
      bRe: toGlobalRegex(r.b_regex, r.b_flags ?? 'i'),
      proximityChars: Number.isFinite(r.proximity_chars) ? r.proximity_chars : 240,
    })),
  };
  compiledCache.set(spec, compiled);
  return compiled;
}

// Append without spreading into arguments: a spread of a very long list overflows the call stack (B3 ReDoS fix).
function pushAll(target, items) {
  for (const item of items) target.push(item);
  return target;
}

function findSpans(regex, text) {
  if (!regex || !text) return [];
  regex.lastIndex = 0;
  const spans = [];
  let m;
  while ((m = regex.exec(text)) !== null) {
    if (m[0].length === 0) {
      regex.lastIndex += 1;
      continue;
    }
    spans.push([m.index, m.index + m[0].length]);
  }
  return spans;
}

// The spans of `spans` that lie within maxDist of at least one span of `others`. Sorting `others` and keeping a running
// maximum of their ends answers each span in log time, so many names next to many numbers stay fast (B3 ReDoS fix:
// the old pair-by-pair loop was quadratic in the number of spans).
function spansWithPartner(spans, others, maxDist) {
  const sorted = others.slice().sort((x, y) => x[0] - y[0]);
  const maxEnd = [];
  let mx = -Infinity;
  for (const o of sorted) {
    if (o[1] > mx) mx = o[1];
    maxEnd.push(mx);
  }
  const out = [];
  for (const a of spans) {
    // The gap between a and b is at most maxDist exactly when b starts by a[1] + maxDist and ends at or after a[0] - maxDist.
    const limit = a[1] + maxDist;
    let lo = 0;
    let hi = sorted.length;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (sorted[mid][0] <= limit) lo = mid + 1;
      else hi = mid;
    }
    if (lo > 0 && maxEnd[lo - 1] >= a[0] - maxDist) out.push(a);
  }
  return out;
}

// Every span of A or B that has a partner in the other list within maxDist. Each span is listed once; callers only
// test for any span and merge the spans for redaction, so listing a span once per partner added nothing.
function findProximitySpans(spansA, spansB, maxDist) {
  if (!spansA.length || !spansB.length || !(maxDist >= 0)) return [];
  return [...spansWithPartner(spansA, spansB, maxDist), ...spansWithPartner(spansB, spansA, maxDist)];
}

// --- Core content filter (Josh, 19 Dec 2026 13:51 AWST, "Keep mask and mail rule") ---------------------------
// One content filter, the same on every route that screens content (shell, MCP tools, Paperclip, Colab, notifications,
// Drive, Supermemory, extracted text, Hermes, cloud workers). It flags only:
//   (a) secrets: passwords, private keys, bearer and provider tokens, JWTs, passwords inside URLs;
//   (b) bank account and card numbers;
//   (c) government ID numbers: tax file number (TFN), Medicare number, passport number;
//   (d) a UMRN/MRN number next to a likely patient name (the paperclip_write name rule below; a bare number passes).
// Clinical wording, WA Health mentions and name+DOB heuristics are no longer screened. The 'store_send' tier is this same
// filter unless HARDSTOPS_STRICT=1, which brings back the older store_send patterns (the one-step undo).
// Mirrors _core_* in ./patient_filter.py; tests/regression/core-filter-parity.mjs checks both.
export const CORE_REASONS = Object.freeze({
  secret: 'secret',
  card: 'card_number',
  bank: 'bank_account',
  tfn: 'tax_file_number',
  medicare: 'medicare_number',
  passport: 'passport_number',
});
const CORE_NON_PATIENT_REASONS = new Set(Object.values(CORE_REASONS));

export function coreFilterStrict(env = (typeof process !== 'undefined' ? process.env : {})) {
  return String(env?.HARDSTOPS_STRICT ?? '').trim() === '1';
}

const CORE_PLACEHOLDER_RE = /^(?:\[REDACTED(?::[^\]]+)?\]|\[[^\]]*removed\]|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|(?:your|example|placeholder|replace|insert|changeme|redacted|dummy|sample|fake|test)(?:[-_ ].*)?|password|passphrase|passwd|passcode|pin|token|api[-_]?key|secret|xxx+|\*+|\.+|•+)$/i;
// A value that names where the secret comes from (process.env.X, secrets.X, os.environ["X"], getSecret(...)) is not a secret.
const CORE_REFERENCE_VALUE_RE = /^(?:(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|env|secrets|vars|config|settings|self|this|ctx|context|req|request|args|options|opts|params)\b[.[(]|[A-Za-z_$][\w$.]*\()|^(?:loaded|stored|read|fetched|managed|configured|resolved|sourced|injected|retrieved|pulled|kept|held|saved|defined|set|provided)_(?:from|in|by|via|at|into|on)_/i;
// A private key block. pemSpans below gives the same matches as
// /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----)?/g, but finds the
// next END line once instead of searching to the end of the text again after every BEGIN line (B3 ReDoS fix).
const CORE_PEM_BEGIN_RE = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----/g;
const CORE_PEM_END_RE = /-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/g;
const CORE_PROVIDER_TOKEN_RE = /(?<![A-Za-z0-9_])(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|sm_[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[0-9A-Za-z_-]{35}|ops_[A-Za-z0-9_+/=-]{40,}|sb_secret_[A-Za-z0-9_-]{16,}|(?:pk|sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{30,}|ntn_[A-Za-z0-9_-]{20,}|pcp_[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g;
const CORE_JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g;
const CORE_BEARER_RE = /\bBearer\s+([A-Za-z0-9._~+/=-]{16,})(?![A-Za-z0-9._~+/=-])/gi;
const CORE_AUTH_BEARER_RE = /\bAuthorization["']?[ \t]*[:=][ \t]*["']?Bearer[ \t]+["']?([A-Za-z0-9._~+/=-]{8,})(?![A-Za-z0-9._~+/=-])["']?/gi;
// A password inside a URL ("scheme://user:password@host"). The scheme is found by looking back from "://" (B3 ReDoS fix:
// the old single pattern re-read a long run of scheme characters from every start, which took seconds on 100 KB).
// urlPasswordMatches below gives the same matches as /\b[a-z][a-z0-9+.-]*:\/\/[^\s/@:<>"'`]*:([^\s/@<>"'`]+)@/gi.
const CORE_URL_PASSWORD_TAIL_RE = /:\/\/[^\s/@:<>"'`]*:([^\s/@<>"'`]+)@/g;
// "name = value" where the name ends in a secret word (api_key, password, token...). The name is read as one run of
// name characters and checked once (B3 ReDoS fix: the old single pattern re-read long "a-b-c-..." runs from every
// start). assignMatches below gives the same matches as the old pattern:
// /\b((?:[A-Za-z][A-Za-z0-9]*[_-])*(?:<secret word>))["']?\s*[:=]\s*(<value>)/gi
const CORE_ASSIGN_WORD_RE = /^(?:api[_-]?key|access[_-]?key[_-]?id|secret[_-]?access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|token|password|pass[_-]?phrase|passwd|pwd|secret|client[_-]?secret|private[_-]?key)$/i;
// How every one of those words ends: one quick look that rules out ordinary words.
const CORE_ASSIGN_WORD_END_RE = /(?:key|id|token|word|phrase|wd|secret)$/i;
const CORE_ASSIGN_WORD_MAX = 17; // the longest secret word ("secret_access_key")
const CORE_ASSIGN_NAME_RUN_RE = /[A-Za-z0-9_-]+/g;
const CORE_ASSIGN_TAIL_RE = /(?:\\?["'])?\s*[:=]\s*(\\"[^"\\\n]*\\"|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\[[^\]\r\n]{1,64}\](?=[.,;:?)\]]*(?:[\s"'`<>]|$))|[^\s\u00a0\u2000-\u200a\u202f\u3000,;"'`<>]+)/y;
const CORE_PROSE_PASSWORD_RE = /\b(?:password|pass[ _-]?phrase|passwd|pwd)[ \t]+is\b(?:[ \t]*([:=])[ \t]*|[ \t]+)("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\[[^\]\r\n]{1,64}\](?=[.,;:?)\]]*(?:[\s"'`<>]|$))|(?!password\b|pass[ _-]?phrase\b|passwd\b|pwd\b)[^\s\u00a0\u2000-\u200a\u202f\u3000,;"'`<>]+)/gi;
const CORE_PASSCODE_PIN_RE = /(?<![A-Za-z0-9])(passcode|pin(?:[ \t]+(?:code|number|no\.?))?)(?:[ \t]+is\b(?:[ \t]*([:=])[ \t]*|[ \t]+)|(?:\\?["'])?[ \t]*([:=])[ \t]*|[ \t]*#[ \t]*(?:([:=])[ \t]*)?)(\\"[^"\\\n]*\\"|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\[[^\]\r\n]{1,64}\](?=[.,;:?)\]]*(?:[\s"'`<>]|$))|(?!passcode\b|pin\b)(?:\d+(?=[ \t]*\}(?:[\s,;}\]"'`<>]|$))|[^\s\u00a0\u2000-\u200a\u202f\u3000,;"'`<>]+))/gi;
const CORE_PASSCODE_PIN_PREFIX_RE = /\b(?:[A-Za-z][A-Za-z0-9]{0,31}[_-]){1,4}$/;
const CORE_CLI_SECRET_RE = /--(?:password|pass[-_]?phrase|passwd|token|api[-_]?key|access[-_]?token|auth[-_]?token|secret|client[-_]?secret|private[-_]?key)(?:\s*=\s*|\s+)("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|\[[^\]\r\n]{1,64}\](?=[.,;:?)\]]*(?:[\s"'`<>]|$))|[^\s\u00a0\u2000-\u200a\u202f\u3000,;"'`<>]+)/gi;
// Common English predicate words that follow "password is ..." in ordinary prose without disclosing a secret.
const CORE_PROSE_NOT_SECRET_RE = /^(?:required|optional|mandatory|incorrect|correct|invalid|valid|expired|expiring|missing|empty|blank|hidden|masked|redacted|encrypted|decrypted|hashed|salted|stored|saved|cached|loaded|changed|unchanged|updated|rotated|reset|deleted|removed|cleared|created|checked|verified|validated|accepted|rejected|blocked|allowed|disabled|enabled|locked|unlocked|active|inactive|forgotten|compromised|deprecated|supported|unsupported|configured|unconfigured|generated|protected|unprotected|provided|supplied|specified|expected|received|returned|selected|attached|included|excluded|replaced|restored|remembered|recognized|recognised|documented|restricted|recommended|established|maintained|accessible|acceptable|available|unavailable|different|identical|forbidden|permitted|submitted|confirmed|completed|cancelled|canceled|processed|displayed|preserved|overridden|inherited|associated|registered|provisioned|authorized|authorised|authenticated|automatically|currently|previously|temporary|permanent|sensitive|confidential|plaintext|cleartext|something|everything|anything|nothing|neither|another|already|default|present|visible|readable|writable|undefined|unknown|hardcoded|working|failing|running|waiting|loading|pending|passing|testing|checking|matching|blocking|masking|sending|storing|reading|writing|leaking|sharing|keeping|holding|setting|getting|broken|failed|leaked|copied|pasted|public|private|static|manual|normal|simple|unique|custom|global|remote|secure|unsafe|strong|medium|always|before|behind|within|inside|without|through|between|against|because|instead|needed|wanted|shared|synced|logged|passed|1password|case-sensitive|read-only|one-time|non-empty|auto-generated|user-defined|pre-shared|hard-coded|two-factor|multi-factor|client-side|server-side|short-lived|long-lived|single-use|self-service|well-formed|\d+-(?:bit|char|character|digit|word|byte|day|hour|min|minute|month|year)s?)$/i;
// Hyphenated descriptions ("user-supplied", "bcrypt-hashed", "operator-only"): a known describing word on each side.
// Read only in an unquoted "password is ..." sentence, never after ":" or "=". Any other hyphenated value is a secret.
const CORE_PROSE_COMPOUND_RE = /^(?:user|client|server|system|admin|operator|owner|developer|vendor|customer|tenant|staff|team|host|app|application|service|platform|machine|browser|device|account|environment|session|project|site|vault|keychain|auto|automatically|randomly|pre|well|self|securely|externally|internally|centrally|manually|previously|properly|poorly|non|bcrypt|scrypt|argon2(?:id|i|d)?|pbkdf2|sha-?\d{1,3}|md5)-(?:hashed|salted|encrypted|protected|generated|supplied|provided|defined|specified|configured|managed|controlled|stored|rotated|issued|assigned|chosen|created|derived|dependent|specific|only)$/;
// Cursor and page tokens are not secrets.
const CORE_NOT_SECRET_NAME_RE = /(?:^|[_-])(?:page|next|prev|previous|cursor|continuation|sync|resume|csrf|xsrf|max|min|num|count)[_-]?token$/i;
const CORE_CARD_RE = /(?<![\w.-])(?:(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6011)(?:[ -]?\d{4}){3}|3[47]\d{2}[ -]?\d{6}[ -]?\d{5})(?![\w-]|\.\d)/g;
const CORE_BSB_RE = /\bBSB\s*(?:(?:no\.?|number|#)\s*)?(?:[:#-]\s*)?\d{3}[- ]?\d{3}\b/gi;
const CORE_ACCOUNT_RE = /\b(?:bank\s+)?(?:account|acct|a\/c)\s*(?:no\.?|num(?:ber)?|#)\s*(?:[:#-]\s*)?\d(?:[ -]?\d){5,11}\b/gi;
const CORE_IBAN_RE = /\bIBAN\s*(?:[:#-]\s*)?[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b/gi;
const CORE_TFN_RE = /\b(?:TFN|tax\s+file\s+(?:no\.?|num(?:ber)?|#))\s*(?:is\s+)?(?:[:#-]\s*)?\d{3}[ -]?\d{3}[ -]?\d{2,3}\b/gi;
const CORE_MEDICARE_RE = /\bmedicare(?:\s*(?:card|no\.?|num(?:ber)?|#|id))*\s*(?:is\s+)?(?:[:#-]\s*)?[2-6]\d{3}[ -]?\d{5}[ -]?\d(?:[ /-]?\d)?\b/gi;
// The same two numbers as a JSON key and value (`"tfn":"..."`, `"medicareNumber": 2...`), plain or escaped. Whole keys
// only, so ids, counts and item codes under other names (`medicare_item`, `tfn_valid`) pass. The key's two quotes must
// be the same kind, and both plain or both escaped: in `"note \"tfn":` the first belongs to another key's text. A list is taken whole
// when any item is such a number, so masking it leaves nothing behind.
const CORE_TFN_JSON_RE = /(?:(?<=")(?<!\\")(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))"|(?<=')(?<!\\')(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))'|(?<=\\")(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))\\"|(?<=\\')(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))\\')\s*:\s*(?:\\?["'][\s\u00a0]*)?\d{3}[ -]?\d{3}[ -]?\d{2,3}(?![\dA-Za-z.-])/gi;
const CORE_MEDICARE_JSON_RE = /(?:(?<=")(?<!\\")medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?"|(?<=')(?<!\\')medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?'|(?<=\\")medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?\\"|(?<=\\')medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?\\')\s*:\s*(?:\\?["'][\s\u00a0]*)?[2-6]\d{3}[ -]?\d{5}[ -]?\d(?:[ /-]?\d)?(?![\dA-Za-z.-])/gi;
const CORE_TFN_JSON_LIST_RE = /(?:(?<=")(?<!\\")(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))"|(?<=')(?<!\\')(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))'|(?<=\\")(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))\\"|(?<=\\')(?:tfn|tax[ _-]?file[ _-]?(?:number|num|no))\\')\s*:\s*\[/gi;
const CORE_MEDICARE_JSON_LIST_RE = /(?:(?<=")(?<!\\")medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?"|(?<=')(?<!\\')medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?'|(?<=\\")medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?\\"|(?<=\\')medicare(?:[ _-]?card)?(?:[ _-]?(?:number|num|no|id))?\\')\s*:\s*\[/gi;
const CORE_TFN_ITEM_RE = /[\[,]\s*(?:\\?["'][\s\u00a0]*)?\d{3}[ -]?\d{3}[ -]?\d{2,3}(?![\dA-Za-z.-])/i;
const CORE_MEDICARE_ITEM_RE = /[\[,]\s*(?:\\?["'][\s\u00a0]*)?[2-6]\d{3}[ -]?\d{5}[ -]?\d(?:[ /-]?\d)?(?![\dA-Za-z.-])/i;
const CORE_PASSPORT_RE = /\bpassport(?:\s*(?:no\.?|num(?:ber)?|#|id))*\s*(?:is\s+)?(?:[:#-]\s*)?[A-Z]{1,2}\d{6,8}\b/gi;

function unquote(raw) {
  return (raw.startsWith('"') && raw.endsWith('"')) || (raw.startsWith("'") && raw.endsWith("'")) ? raw.slice(1, -1) : raw;
}

// A secret-store reference ("op://Vault/Item/field", "HermesSecrets/EDGE_HUB_KEY": a path ending in an UPPER_SNAKE
// name) says where a secret lives; it is not the secret.
const CORE_STORE_REF_RE = /^(?:op:\/\/.+|[A-Za-z][\w.-]*(?:\/[A-Za-z][\w.-]*)*\/[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)$/;
function isSecretValue(val, minLen) {
  return val.length >= minLen && !CORE_PLACEHOLDER_RE.test(val) && !CORE_REFERENCE_VALUE_RE.test(val) && !CORE_STORE_REF_RE.test(val);
}

// A value inside escaped JSON text (\"Value\") is read as the plain quoted value ("Value").
function unescapeJsonQuoted(raw) {
  return raw.startsWith('\\"') ? `"${raw.slice(2, -2)}"` : raw;
}

function stripTrailingProsePunct(val, quoted) {
  if (quoted || CORE_PLACEHOLDER_RE.exec(val)) return val;
  let clean = val.replace(/[.,;:?]+$/, '');
  if (clean.startsWith('(') && clean.endsWith(')')) clean = clean.slice(1, -1);
  else if (!clean.includes('(')) clean = clean.replace(/\)+$/, '');
  return clean;
}

function isProsePasswordValue(hasDelim, rawVal) {
  const quoted = (rawVal.startsWith('"') && rawVal.endsWith('"')) || (rawVal.startsWith("'") && rawVal.endsWith("'"));
  const clean = stripTrailingProsePunct(unquote(rawVal), quoted);
  if (!isSecretValue(clean, 6) || CORE_PROSE_NOT_SECRET_RE.exec(clean)) return false;
  if (hasDelim || quoted) return true;
  if (CORE_PROSE_COMPOUND_RE.test(clean)) return false;
  return /[^A-Za-z]/.test(clean) || /[a-z][A-Z]/.test(clean);
}

function isPasscodePinValue(label, hasDelim, rawVal) {
  const quoted = (rawVal.startsWith('"') && rawVal.endsWith('"')) || (rawVal.startsWith("'") && rawVal.endsWith("'"));
  const clean = stripTrailingProsePunct(unquote(rawVal), quoted);
  if (!isSecretValue(clean, 4)) return false;
  if (/^(?:\d{4,}|\d{3,4}-\d{3,4})$/.test(clean)) return true;
  if (label.toLowerCase() === 'passcode') return isProsePasswordValue(hasDelim, rawVal);
  return false;
}

function luhnOk(digits) {
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
    dbl = !dbl;
  }
  return digits.length >= 13 && sum % 10 === 0;
}

function matchAllSpans(re, text, keep = () => true) {
  const out = [];
  re.lastIndex = 0;
  for (const m of text.matchAll(re)) if (keep(m)) out.push([m.index, m.index + m[0].length]);
  return out;
}

// Where a JSON list ends: at its own closing bracket, past any nested list or object, reading only outside a quoted string. A string closes at the same kind of
// quote at the same level of escaping. One with no end (a stray apostrophe in prose), or a very long one, is not
// treated as a string, so the list then ends at the first bracket or brace of any kind.
const CORE_LIST_TOKEN_RE = /(\\*)(["'])|[\[\]{}]/g;
const CORE_LIST_STRING_MAX = 10000;
function jsonListEnd(text, from) {
  const re = new RegExp(CORE_LIST_TOKEN_RE);
  let quote = '';
  let level = 0;
  let opened = 0;
  let firstBracket = -1;
  let depth = 0;
  re.lastIndex = from;
  for (let m = re.exec(text); m !== null; m = re.exec(text)) {
    if (quote && m.index - opened > CORE_LIST_STRING_MAX) break;
    if (!m[2]) {
      if (quote) {
        if (firstBracket < 0) firstBracket = m.index;
      } else if (m[0] === '[' || m[0] === '{') {
        depth += 1;
      } else if (depth) {
        depth -= 1;
      } else {
        return m.index;
      }
    } else if (!quote) {
      quote = m[2];
      level = m[1].length;
      opened = m.index;
      firstBracket = -1;
    } else if (m[2] === quote && m[1].length % (2 * (level + 1)) === level) {
      quote = '';
    }
  }
  return quote && firstBracket >= 0 ? firstBracket : text.length;
}

function jsonListSpans(keyRe, itemRe, text) {
  const out = [];
  const re = new RegExp(keyRe);
  for (let m = re.exec(text); m !== null; m = re.exec(text)) {
    const end = jsonListEnd(text, re.lastIndex);
    if (itemRe.test(text.slice(re.lastIndex - 1, end))) out.push([m.index, end]);
    re.lastIndex = end;
  }
  return out;
}

// Every pattern below needs one of these words, so text without them is not searched.
const CORE_TFN_WORD_RE = /tfn|tax/i;
const CORE_MEDICARE_WORD_RE = /medicare/i;

const isAsciiLetter = (c) => (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
const isAsciiDigit = (c) => c >= 48 && c <= 57;
// A regex word character (\w without the u flag), for the \b checks the old patterns made.
const isWordCode = (c) => isAsciiLetter(c) || isAsciiDigit(c) || c === 95;
const isWordBoundaryBefore = (text, i) => i === 0 || !isWordCode(text.charCodeAt(i - 1));

// Same matches as the old URL-password pattern: for each "://user:password@" tail, the scheme starts at the first
// letter of the scheme-character run before "://" that has a word boundary before it.
function urlPasswordMatches(text) {
  const out = [];
  let floor = 0;
  const re = CORE_URL_PASSWORD_TAIL_RE;
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    const k = m.index;
    let r = k;
    while (r > floor) {
      const c = text.charCodeAt(r - 1);
      if (isAsciiLetter(c) || isAsciiDigit(c) || c === 43 || c === 46 || c === 45) r -= 1; // letters, digits, + . -
      else break;
    }
    let p = -1;
    for (let i = r; i < k; i += 1) {
      if (isAsciiLetter(text.charCodeAt(i)) && isWordBoundaryBefore(text, i)) { p = i; break; }
    }
    if (p < 0) { re.lastIndex = k + 1; continue; }
    const end = k + m[0].length;
    out.push({ index: p, 0: text.slice(p, end), 1: m[1] });
    floor = end;
  }
  return out;
}

// Same matches as the old "name = value" pattern. The name must end at the end of its run of name characters (only a
// quote, space, ":" or "=" may follow it), so each run is checked once: the secret word must end the run, and the name
// starts at the first letter with a word boundary before it from which "letter, letters-or-digits, _ or -" segments
// lead up to the secret word.
function assignMatches(text) {
  const out = [];
  const runRe = CORE_ASSIGN_NAME_RUN_RE;
  runRe.lastIndex = 0;
  let run;
  while ((run = runRe.exec(text)) !== null) {
    const r = run.index;
    const e = r + run[0].length;
    if (!CORE_ASSIGN_WORD_END_RE.test(text.slice(Math.max(r, e - CORE_ASSIGN_WORD_MAX), e))) continue;
    // Where the secret word could start (it must end the run).
    const wordStarts = [];
    for (let q = Math.max(r, e - CORE_ASSIGN_WORD_MAX); q < e; q += 1) {
      if (CORE_ASSIGN_WORD_RE.test(text.slice(q, e))) wordStarts.push(q);
    }
    if (!wordStarts.length) continue;
    const tailRe = CORE_ASSIGN_TAIL_RE;
    tailRe.lastIndex = e;
    const tail = tailRe.exec(text);
    if (!tail) continue;
    // For each word start q, segments can run back to just after the last "_" or "-" (before q - 1) that is not
    // followed by a letter.
    const reach = wordStarts.map((q) => {
      const sepBefore = q > r && (text[q - 1] === '_' || text[q - 1] === '-');
      let lastBad = r - 1;
      if (sepBefore) {
        for (let i = q - 2; i >= r; i -= 1) {
          const c = text[i];
          if ((c === '_' || c === '-') && !isAsciiLetter(text.charCodeAt(i + 1))) { lastBad = i; break; }
        }
      }
      return { q, sepBefore, lastBad };
    });
    let p = -1;
    for (let i = r; i < e && p < 0; i += 1) {
      if (!isAsciiLetter(text.charCodeAt(i)) || !isWordBoundaryBefore(text, i)) continue;
      if (reach.some(({ q, sepBefore, lastBad }) => i === q || (i < q && sepBefore && i > lastBad))) p = i;
    }
    if (p < 0) continue;
    const end = e + tail[0].length;
    out.push({ index: p, 0: text.slice(p, end), 1: text.slice(p, e), 2: tail[1] });
    runRe.lastIndex = end;
  }
  return out;
}

function pemSpans(text) {
  const out = [];
  let searchedFrom = -1;
  let nextEnd = null; // the first END line at or after searchedFrom, or null when there is none
  const begin = CORE_PEM_BEGIN_RE;
  begin.lastIndex = 0;
  let m;
  while ((m = begin.exec(text)) !== null) {
    const bodyStart = m.index + m[0].length;
    if (searchedFrom < 0 || bodyStart < searchedFrom || (nextEnd && nextEnd.index < bodyStart)) {
      CORE_PEM_END_RE.lastIndex = bodyStart;
      const e = CORE_PEM_END_RE.exec(text);
      nextEnd = e ? { index: e.index, length: e[0].length } : null;
      searchedFrom = bodyStart;
    }
    const end = nextEnd ? nextEnd.index + nextEnd.length : bodyStart;
    out.push([m.index, end]);
    begin.lastIndex = end;
  }
  return out;
}

function matchSpans(matches, keep) {
  const out = [];
  for (const m of matches) if (keep(m)) out.push([m.index, m.index + m[0].length]);
  return out;
}

function passcodePinSpans(text) {
  const out = [];
  CORE_PASSCODE_PIN_RE.lastIndex = 0;
  for (const m of text.matchAll(CORE_PASSCODE_PIN_RE)) {
    // A value inside escaped JSON text (\"4821\") is read as the plain quoted value ("4821").
    const rawVal = m[5].startsWith('\\"') ? `"${m[5].slice(2, -2)}"` : m[5];
    if (!isPasscodePinValue(m[1], Boolean(m[2] || m[3] || m[4]), rawVal)) continue;
    let start = m.index;
    if (start > 0 && (text[start - 1] === '_' || text[start - 1] === '-')) {
      const windowStart = Math.max(0, start - 132);
      const pm = CORE_PASSCODE_PIN_PREFIX_RE.exec(text.slice(windowStart, start));
      if (pm) start = windowStart + pm.index;
    }
    out.push([start, m.index + m[0].length]);
  }
  return out;
}

/** Spans of core (non-patient) content: { reason: [[start, end], ...] }. Patient names and numbers are handled by the tiers. */
export function findCoreSpans(text) {
  const out = {};
  if (typeof text !== 'string' || !text) return out;
  const add = (reason, spans) => { if (spans.length) pushAll((out[reason] ??= []), spans); };
  add(CORE_REASONS.secret, [
    ...pemSpans(text),
    ...matchAllSpans(CORE_PROVIDER_TOKEN_RE, text),
    ...matchAllSpans(CORE_JWT_RE, text),
    ...matchAllSpans(CORE_BEARER_RE, text, m => isSecretValue(m[1], 16)),
    ...matchAllSpans(CORE_AUTH_BEARER_RE, text, m => isSecretValue(m[1], 8)),
    ...matchSpans(urlPasswordMatches(text), m => isSecretValue(m[1], 3)),
    ...matchSpans(assignMatches(text), m => !CORE_NOT_SECRET_NAME_RE.test(m[1]) && isSecretValue(unquote(unescapeJsonQuoted(m[2])), 8)),
    ...matchAllSpans(CORE_PROSE_PASSWORD_RE, text, m => isProsePasswordValue(Boolean(m[1]), m[2])),
    ...passcodePinSpans(text),
    ...matchAllSpans(CORE_CLI_SECRET_RE, text, m => { const v = unquote(m[1]); return !v.startsWith('-') && isSecretValue(v, 6); }),
  ]);
  add(CORE_REASONS.card, matchAllSpans(CORE_CARD_RE, text, m => luhnOk(m[0].replace(/\D/g, ''))));
  add(CORE_REASONS.bank, [...matchAllSpans(CORE_BSB_RE, text), ...matchAllSpans(CORE_ACCOUNT_RE, text), ...matchAllSpans(CORE_IBAN_RE, text)]);
  if (CORE_TFN_WORD_RE.test(text)) {
    add(CORE_REASONS.tfn, [...matchAllSpans(CORE_TFN_RE, text), ...matchAllSpans(CORE_TFN_JSON_RE, text),
      ...jsonListSpans(CORE_TFN_JSON_LIST_RE, CORE_TFN_ITEM_RE, text)]);
  }
  if (CORE_MEDICARE_WORD_RE.test(text)) {
    add(CORE_REASONS.medicare, [...matchAllSpans(CORE_MEDICARE_RE, text), ...matchAllSpans(CORE_MEDICARE_JSON_RE, text),
      ...jsonListSpans(CORE_MEDICARE_JSON_LIST_RE, CORE_MEDICARE_ITEM_RE, text)]);
  }
  add(CORE_REASONS.passport, matchAllSpans(CORE_PASSPORT_RE, text));
  return out;
}

// Object keys whose string value is itself a secret ({ password: "..." }, { api_key: "..." }).
const SECRET_KEY_RE = /^(?:[A-Za-z0-9]+[_-])*(?:password|pass[_-]?phrase|passcode|pin|passwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|bearer|authorization)$/i;

/** Plain words for a list of filter reasons, for refusal messages. */
export function describeFilterReasons(reasons = []) {
  const words = {
    secret: 'a secret (password, key or token)',
    card_number: 'a card number',
    bank_account: 'a bank account number',
    tax_file_number: 'a tax file number',
    medicare_number: 'a Medicare number',
    passport_number: 'a passport number',
  };
  const parts = [];
  let patient = false;
  for (const r of reasons) {
    if (words[r]) parts.push(words[r]);
    else patient = true;
  }
  if (patient) parts.unshift('a UMRN/MRN number next to a likely patient name');
  return [...new Set(parts)].join(', ') || 'protected details';
}

/** True when any reason is a core non-patient reason (a secret, card, bank or ID number). */
export function hasCoreNonPatientReason(reasons = []) {
  return reasons.some(r => CORE_NON_PATIENT_REASONS.has(r));
}

// --- paperclip_write tier -------------------------------------------------------------------------------
// Owner's decision (10 Dec 2026): a UMRN/MRN number on its own may be written to the Paperclip task ledger,
// but a UMRN/MRN number near a likely person name may not. Name detection here is deliberately broad (it only
// guards writes). Mirrors _PAPERCLIP_* in ./patient_filter.py.
export const PAPERCLIP_WRITE_TIER = 'paperclip_write';
const PAPERCLIP_REASON = 'paperclip_umrn_and_name';
const PAPERCLIP_PROXIMITY_CHARS = 200;

// Case-insensitive literal as character classes, so the capitalised word after it stays case-sensitive.
const ci = (word) => [...word].map((c) => (/[A-Za-z]/.test(c) ? `[${c.toUpperCase()}${c.toLowerCase()}]` : c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).join('');
const ciPhrase = (phrase) => phrase.split(/\s+/).map(ci).join('\\s+');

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
  // d (DOB-adjacent). a capitalised word directly before DOB: see capWordBeforeDobSpans below.
];
// d (DOB-adjacent), read without re-scanning (B3 ReDoS fix). Same matches as the old pattern
// /\b${PP_CAP_WORD}(?:\s*[,(]\s*|\s+)(?:DOB|D\.O\.B\.?)(?![A-Za-z])/g, which re-read a long run such as
// "Ab'Ab'Ab'..." from every capital. The word must run to the end of its run of word characters (only a space, comma or
// bracket may follow it), so the DOB after the run is checked once and the word starts at the first capital in the run
// that has a word boundary before it and is not an identifier label.
const PP_WORD_CHAR_RUN_RE = /[a-zA-Z'’-]+/g;
const PP_NOT_ID_AT_RE = new RegExp(PP_NOT_ID, 'y');
const PP_DOB_TAIL_RE = new RegExp(`(?:\\s*[,(]\\s*|\\s+)(?:${ci('DOB')}|D\\.O\\.B\\.?)(?![A-Za-z])`, 'y');
function capWordBeforeDobSpans(text) {
  const spans = [];
  const runRe = PP_WORD_CHAR_RUN_RE;
  runRe.lastIndex = 0;
  let run;
  while ((run = runRe.exec(text)) !== null) {
    const r = run.index;
    const e = r + run[0].length;
    if (e - r < 2) continue;
    PP_DOB_TAIL_RE.lastIndex = e;
    const tail = PP_DOB_TAIL_RE.exec(text);
    if (!tail) continue;
    let p = -1;
    for (let i = r; i <= e - 2; i += 1) {
      const c = text.charCodeAt(i);
      if (c < 65 || c > 90 || !isWordBoundaryBefore(text, i)) continue;
      PP_NOT_ID_AT_RE.lastIndex = i;
      if (!PP_NOT_ID_AT_RE.test(text)) continue;
      p = i;
      break;
    }
    if (p < 0) continue;
    const end = e + tail[0].length;
    spans.push([p, end]);
    runRe.lastIndex = end;
  }
  return spans;
}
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

const PAPERCLIP_NAME_STOPLIST = new Set(
  (
    // hospital / health-system words
    'Royal Perth Hospital Number ID Fiona Stanley Charles Gairdner Sir Graylands Bentley Armadale Rockingham Joondalup ' +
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
    .map((w) => w.toLowerCase()),
);

// Near-miss views for the Paperclip write tier (PR 278): filenames ("Citizen_Jane_A1234567.pdf"), letter-hyphen-letter
// joins and zero-width characters hide a name from the word patterns. Each view keeps a map back to the original
// offsets, so spans (and any redaction built on them) always point at the original text.
const PAPERCLIP_ZERO_WIDTH_RE = /[​-‏‪-‮⁠﻿]/;
// A complete canonical UUID (8-4-4-4-12 hex), e.g. a Paperclip task id. Its hyphens are kept as they are in the
// letter-hyphen view, so the UUID keeps its shape and the UMRN pattern's UUID exemption still sees it. Only the
// hyphens of the exact token are kept; anything else (a truncated or longer id) is rewritten as before.
const PAPERCLIP_UUID_TOKEN_RE = /\b[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\b/g;
function uuidHyphenIndexes(text) {
  const keep = new Set();
  PAPERCLIP_UUID_TOKEN_RE.lastIndex = 0;
  let m;
  while ((m = PAPERCLIP_UUID_TOKEN_RE.exec(text)) !== null) {
    for (const offset of [8, 13, 18, 23]) keep.add(m.index + offset);
  }
  return keep;
}
function paperclipViews(text) {
  const views = [{ text, map: null }];
  const chars = [];
  const map = [];
  const uuidHyphens = uuidHyphenIndexes(text);
  let changed = false;
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (text.charCodeAt(i) >= 0x200b && PAPERCLIP_ZERO_WIDTH_RE.test(ch)) {
      changed = true;
      continue;
    }
    if (
      ch === '_' ||
      (ch === '-' && !uuidHyphens.has(i) && isAsciiLetter(text.charCodeAt(i - 1)) && isAsciiLetter(text.charCodeAt(i + 1)))
    ) {
      chars.push(' ');
      changed = true;
    } else {
      chars.push(ch);
    }
    map.push(i);
  }
  if (changed) views.push({ text: chars.join(''), map });
  // Zero-width characters can also stand in for a space ("Jane\u200BCitizen"); this view keeps the original length.
  if (/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/.test(text)) {
    views.push({ text: text.replace(/[\u200B-\u200F\u202A-\u202E\u2060\uFEFF]/g, ' '), map: null });
  }
  return views;
}
function mapViewSpans(spans, map, originalLength) {
  if (!map) return spans;
  return spans.map(([s, e]) => [map[s] ?? originalLength, e > 0 ? (map[e - 1] ?? originalLength - 1) + 1 : 0]);
}

// Lower-case names after a mail or record label ("Fwd: Re: jane citizen", "From: jane citizen <...>").
const PP_LOWER_WORD = "[a-z][a-z\u00df-\u00ff'’-]{1,24}";
// Later words may carry Latin accents or a capital ("patient: jane García"), so the label rule matches what the
// older store_send patterns caught (josh, 19 Dec 2026 core filter). The first word stays lower-case.
const PP_LATER_WORD = "[a-zA-Z\u00c0-\u00ff][a-z\u00df-\u00ff'’-]{1,24}";
// The hyphen in the software term is not a record label separator. Keep scanning the remaining text.
const PAPERCLIP_LOWER_LABEL_RE = new RegExp(
  `\\b(?!client-side rendering(?:[ \\t]|$))(?:${['Re', 'Fwd', 'Fw', 'From', 'To', 'Dear', 'Attn', 'Patient', 'Pt', 'Client', 'Name', 'Patient name', 'Surname'].map(ciPhrase).join('|')})\\s*[:#-]+[ \\t]*(${PP_LOWER_WORD}(?:[ \\t]+${PP_LATER_WORD}){1,2})(?![A-Za-z\\u00c0-\\u00ff])`,
  'g',
);
function paperclipLowerLabelSpans(text) {
  const spans = [];
  PAPERCLIP_LOWER_LABEL_RE.lastIndex = 0;
  let m;
  while ((m = PAPERCLIP_LOWER_LABEL_RE.exec(text)) !== null) {
    const words = m[1].split(/[ \t]+/);
    // Only two leading words that are neither stoplisted nor identifier labels count as a name.
    const lead = words.slice(0, 2);
    if (lead.every((w) => !isPaperclipStopword(w) && !/^(?:u?mrn|urn|dob)$/i.test(w))) {
      const start = m.index + m[0].length - m[1].length;
      spans.push([start, start + m[1].length]);
    }
  }
  return spans;
}

function isPaperclipStopword(word) {
  const w = word.toLowerCase().replace(/['’]s?$/, '');
  // Plurals of stoplisted words ("Drafts", "Reviews") are stoplisted too.
  return PAPERCLIP_NAME_STOPLIST.has(w) || (w.length > 3 && w.endsWith('s') && PAPERCLIP_NAME_STOPLIST.has(w.slice(0, -1)));
}

// A medicine beside a patient number is not a name, so it is cut from the masked part ("Jane Citizen A1234567 Lithium Carbonate"). Blocking is unchanged.
// Endings are ones that people's names do not have; add a word only if it cannot be a surname.
const MEDICINE_WORDS = new Set(
  (
    'Lithium Sodium Potassium Magnesium Calcium Ferrous Vitamin Folic Paracetamol Melatonin Metformin Thiamine Clonidine Benztropine Benzatropine Naltrexone ' +
    'Carbonate Valproate Decanoate Palmitate Pamoate Embonate Acetate Hydrochloride Sulfate Sulphate Phosphate Citrate Tartrate Maleate Mesilate Succinate Fumarate Bromide Chloride ' +
    'Seroquel Efexor Epilim Invega Risperdal Zyprexa Clopixol Fluanxol Quilonum Haldol Lithicarb Tegretol Lamictal Valium Ativan Serenace Largactil Modecate Abilify'
  )
    .toLowerCase()
    .split(' '),
);
const MEDICINE_ENDING_RE = /^[a-z]{2,}(?:(?:z|ti|n)apine|zepine|(?:per|as)idone|peridol|prazole|azepam|azolam|xetine|triptyline|ipramine|alopram|faxine|thixol|phenazine|promazine|gabalin|trigine|phenidate|amfetamine|amphetamine|zodone|barbital|barbitone|morphine|norphine|codone|(?:i|xa)cillin|mycin|vastatin|nystatin|sartan|gliptin|gliflozin|glutide|pezil|stigmine|naloxone|profen|codeine|setron|semide|thiazide)$/;
function isMedicineWord(word) {
  const w = word.toLowerCase();
  return MEDICINE_WORDS.has(w) || MEDICINE_ENDING_RE.test(w);
}
// These words can also be surnames ("Jane Im"), so they count only in place: a product word straight after a medicine
// ("Epilim Chrono"), a unit after a short figure ("450 MG"), a route or frequency after a figure and unit ("5 mg IM", but not "5 mg Im Jane").
const PRODUCT_WORD_RE = /^(?:chrono|consta|maintena|sustenna|trinza|hafyera|relprevv|acuphase|depot|xr)$/i;
const DOSE_UNIT_WORD_RE = /^(?:mg|mcg|ml|iu)$/i;
const DOSE_ROUTE_WORD_RE = /^(?:im|iv|po|sc|sl|pr|prn|bd|tds|qid|nocte|mane|stat)$/i;
const SHORT_FIGURE_BEFORE_RE = /(?:^|[^A-Za-z0-9-])\d{1,4}(?:[ ,]\d{3})?(?:\.\d+)?[ \t]*$/;
const DOSE_BEFORE_RE = /(?:^|[^A-Za-z0-9-])\d{1,4}(?:[ ,]\d{3})?(?:\.\d+)?[ \t]*(?:mg|mcg|micrograms?|ug|ng|g|ml|mmol|units?|iu)[ \t]+(?:(?:im|iv|po|sc|sl|pr|prn|bd|tds|qid|nocte|mane|stat)[ \t]+)*$/i;
function medicineFlags(text, offset, words) {
  const flags = [];
  words.forEach((m, i) => {
    const before = () => text.slice(Math.max(0, offset + m.index - 40), offset + m.index);
    flags.push(
      isMedicineWord(m[0]) ||
        (PRODUCT_WORD_RE.test(m[0]) && i > 0 && flags[i - 1]) ||
        (DOSE_UNIT_WORD_RE.test(m[0]) && SHORT_FIGURE_BEFORE_RE.test(before())) ||
        (DOSE_ROUTE_WORD_RE.test(m[0]) && !/^[A-Z][a-z]/.test(m[0]) && DOSE_BEFORE_RE.test(before())),
    );
  });
  return flags;
}
function withoutMedicines(text, spans) {
  const out = [];
  for (const [start, end] of spans) {
    const words = [...text.slice(start, end).matchAll(/[A-Za-z\u00c0-\u024f][A-Za-z\u00c0-\u024f'’]*/g)];
    const medicine = medicineFlags(text, start, words);
    if (!medicine.includes(true)) {
      out.push([start, end]);
      continue;
    }
    // Every other word of the span stays masked, whatever it is ("Jane May Lithium" masks "Jane May").
    for (let i = 0; i < words.length; i += 1) {
      if (medicine[i]) continue;
      const first = i;
      while (i + 1 < words.length && !medicine[i + 1]) i += 1;
      const run = words.slice(first, i + 1);
      if (first === 0 && run.every((m) => READ_LABEL_WORDS.has(m[0].toLowerCase()) && !/^to$/i.test(m[0]))) continue; // only "Re:"; To is also a surname
      out.push([
        first === 0 ? start : start + words[first].index,
        i === words.length - 1 ? end : start + words[i].index + words[i][0].length,
      ]);
    }
  }
  return out;
}

// A number straight after an identifier that is really a dose ("MRN 1234567 5 mg") is cut from the masked part, as
// long as at least five digits of the identifier stay masked. It changes only what is masked, never whether text is blocked.
const DOSE_AFTER_RE = /^(?:[ ,]000)?(?:[.,]\d+)?[ \t\u00a0]*(?:mg|mcg|micrograms?|[\u00b5\u03bc]g|ug|nanograms?|ng|k?g|grams?|ml|mmol|mega[ ]?units?|million|units?|iu|x[ ]?\d+(?:\.\d+)?[ ]?m?c?g)(?![A-Za-z])/i;
const DOSE_TAIL_RE = /[ \t\u00a0]+(?:[-\u2013][ \t\u00a0]+)?\d{1,4}(?:[ ,]000)?$/;
// "123456 7 500 units" could be 7 500 units or the end of the number and 500 units. Mask it all, so that
// part of a figure never stands as if it were the dose.
const UNITS_REST_RE = /^[ ,\u00a0]\d{3}[ \t\u00a0]*(?:units?|iu)(?![A-Za-z])/i;
const UNCLEAR_TAIL_RE = /(?:^|\D)\d{1,3}[ \t\u00a0]+(?!000)\d{3}$/;
function withoutDoses(text, spans) {
  return spans.map(([start, end]) => {
    const after = text.slice(end, end + 40);
    const value = text.slice(start, end);
    const tail = DOSE_AFTER_RE.test(after) && !UNCLEAR_TAIL_RE.test(value) ? DOSE_TAIL_RE.exec(value) : null;
    if (tail && value.slice(0, tail.index).replace(/\D/g, '').length >= 5) return [start, start + tail.index];
    const rest = /(?:^|\D)\d{1,3}$/.test(value) ? UNITS_REST_RE.exec(after) : null;
    return [start, rest ? end + rest[0].length : end];
  });
}

function paperclipNameSpans(text) {
  const spans = [];
  for (const rx of PAPERCLIP_NAME_PATTERNS) pushAll(spans, findSpans(rx, text));
  pushAll(spans, capWordBeforeDobSpans(text));
  for (const [start, end] of findSpans(PAPERCLIP_CAP_RUN_RE, text)) {
    // e. two or more capitalised words, not all stoplisted
    const words = text.slice(start, end).match(PAPERCLIP_WORD_RE) || [];
    if (words.some((w) => !isPaperclipStopword(w))) {
      spans.push([start, end]);
    }
  }
  for (const [start, end] of findSpans(PAPERCLIP_CAPS_RUN_RE, text)) {
    // f. two or more ALL-CAPS words, not all stoplisted
    const words = text.slice(start, end).match(PAPERCLIP_CAPS_WORD_RE) || [];
    if (words.some((w) => !isPaperclipStopword(w))) {
      spans.push([start, end]);
    }
  }
  return spans;
}

// A labelled UMRN/MRN/URN directly after two name-like words ("jane citizen umrn a1234567", "J. Citizen UMRN A1234567",
// "jane citizen | mrn: 1234567" from an object's sibling fields) is a name next to a hospital number whatever the case,
// so it stays blocked on the Paperclip and store_send routes (review fix, JOSA-953 c). Stoplisted words never count, and
// the pair must open the text or follow a separator.
const NB_WORD = "[A-Za-z\u00c0-\u024f][A-Za-z\u00c0-\u024f'’-]{1,24}";
const NB_SP = '[ \\t\\u00a0\\u2000-\\u200a\\u202f\\u3000]';
const NAME_BEFORE_LABEL_RE = new RegExp(`[\\n|,;:(\\[]${NB_SP}*(?:([A-Za-z])\\.${NB_SP}*(${NB_WORD})|(${NB_WORD})${NB_SP}+(${NB_WORD}))${NB_SP}*[,;|:(/."'>-]*${NB_SP}*$`);
function labelledUmrnAfterNameSpans(text, labelledSpans) {
  const out = [];
  for (const [st, en] of labelledSpans) {
    // The pair must open the text or follow a separator, so "word word UMRN 1234567" mid-sentence is not a name.
    const from = Math.max(0, st - 60);
    const m = NAME_BEFORE_LABEL_RE.exec((from === 0 ? '\n' : '\u0001') + text.slice(from, st));
    if (!m) continue;
    const words = m[1] ? [m[2]] : [m[3], m[4]];
    // Two words count as a name when both start in the same case ("jane citizen", "Jane Citizen"); a mixed pair such
    // as "Ticket mentions" is ordinary prose.
    if (!m[1] && /[A-Z]/.test(m[3][0]) !== /[A-Z]/.test(m[4][0])) continue;
    if (words.every((w) => !isPaperclipStopword(w) && !/^(?:u?mrn|urn|dob)$/i.test(w))) out.push([st, en]);
  }
  return out;
}

const READ_LABEL_WORDS = new Set(
  [...PP_TITLES, ...PP_LABELS.flatMap((l) => l.split(' ')), 'Fwd', 'Fw', 'From', 'To', 'Attn'].map((w) => w.toLowerCase()),
);

// Broad name spans for the read tier: the Paperclip patterns, minus spans whose only words (after title and label
// words) are stoplisted, so "RE: Voluntary referral, UMRN A1234567" (no name) still shows its UMRN.
function readWideNameSpans(text) {
  const out = [];
  for (const [start, end] of [...paperclipNameSpans(text), ...paperclipLowerLabelSpans(text)]) {
    const words = (text.slice(start, end).match(/[A-Za-z][A-Za-z'’-]*/g) || []).filter((w) => !READ_LABEL_WORDS.has(w.toLowerCase()));
    if (words.some((w) => !isPaperclipStopword(w) && !/^(?:u?mrn|urn|dob)$/i.test(w))) out.push([start, end]);
  }
  return out;
}

function normalizeTier(tier) {
  if (tier === 'read') return 'read';
  // 'paperclip' is an older alias for the same tier (PR 278); both mean the Paperclip write filter.
  if (tier === PAPERCLIP_WRITE_TIER || tier === 'paperclip') return PAPERCLIP_WRITE_TIER;
  return 'store_send';
}

function evaluateText(text, tier, spec) {
  const normalizedTier = normalizeTier(tier);
  const resolvedSpec = isValidPatientSpec(spec) ? spec : loadPatientSpec();
  const c = compileSpec(resolvedSpec);
  const reasons = [];
  const spans = [];

  if (typeof text !== 'string' || !text) {
    return {
      blocked: false,
      tier: normalizedTier,
      reasons,
      spans,
      s1aCalibrated: c.s1aCalibrated,
      degraded: Boolean(resolvedSpec.degraded),
    };
  }

  // Josh, 19 Dec 2026 13:51 AWST: 'store_send' is the core filter unless HARDSTOPS_STRICT=1 (then the older store_send patterns).
  const legacyStoreSend = normalizedTier === 'store_send' && coreFilterStrict();
  const coreTier = normalizedTier !== 'read';
  let views = null; // built once, when a check below first needs it
  if (normalizedTier === PAPERCLIP_WRITE_TIER || (normalizedTier === 'store_send' && !legacyStoreSend)) {
    // A bare identifier is allowed; an identifier with digits near a likely person name is not. This also covers
    // everything the read tier blocks, so it never allows what the read tier would refuse.
    const prox = [];
    for (const view of (views ??= paperclipViews(text))) {
      const vt = view.text;
      const umrnSpans = [
        ...findSpans(c.umrnRe, vt),
        ...(c.labelledUmrnRe ? findSpans(c.labelledUmrnRe, vt) : []),
      ];
      if (!umrnSpans.length) continue;
      // Next to a broad (unlabelled) name guess, a bare id that starts with a lower-case hex letter (a-f) is skipped:
      // a short commit or object id such as "d6628497" near two capitalised words is not a UMRN. Next to a labelled
      // patient name any id still counts (josh, 19 Dec 2026 core filter).
      const broadUmrns = [
        ...findSpans(c.umrnRe, vt).filter(([st]) => !/[a-f]/.test(vt[st])),
        ...(c.labelledUmrnRe ? findSpans(c.labelledUmrnRe, vt) : []),
      ];
      const readNames = findSpans(c.patientNameRe, vt);
      pushAll(prox, mapViewSpans([
        ...findProximitySpans(umrnSpans, readNames, c.proximityChars),
        ...findProximitySpans(broadUmrns, paperclipNameSpans(vt), PAPERCLIP_PROXIMITY_CHARS),
        ...findProximitySpans(umrnSpans, paperclipLowerLabelSpans(vt), PAPERCLIP_PROXIMITY_CHARS),
        ...labelledUmrnAfterNameSpans(vt, c.labelledUmrnRe ? findSpans(c.labelledUmrnRe, vt) : []),
      ], view.map, text.length));
    }
    if (prox.length) {
      reasons.push(PAPERCLIP_REASON);
      pushAll(spans, withoutMedicines(text, prox));
    }
  }

  // store_send keeps inheriting the read-tier name+UMRN check in both modes, so the shared filter never allows what main blocked.
  const runRead = normalizedTier === 'read' || (normalizedTier === 'store_send' && c.inheritsReadTier);
  if (runRead) {
    const umrnSpans = [
      ...findSpans(c.umrnRe, text),
      ...(c.labelledUmrnRe ? findSpans(c.labelledUmrnRe, text) : []),
    ];
    if (umrnSpans.length) {
      if (!c.requireBothInReadTier) {
        reasons.push('read_umrn_and_name');
        pushAll(spans, umrnSpans);
      } else {
        const nameSpans = findSpans(c.patientNameRe, text);
        // Owner's rule (10 Dec 2026): a UMRN/MRN next to a likely patient name is masked, labelled or not. The
        // labelled-name pattern misses a plain "Jane Citizen A1234567" mail subject, so the Paperclip tier's broad
        // name detection is used too (same 200-char window), over its normalised views. A bare letter+7-digit id
        // counts only with an upper-case start (lower-case hex such as a short git commit id is not a UMRN); a
        // labelled UMRN/MRN/URN counts in any case. A bare UMRN with no likely name nearby still shows.
        const prox = [...findProximitySpans(umrnSpans, nameSpans, c.proximityChars)];
        for (const view of (views ??= paperclipViews(text))) {
          const vt = view.text;
          const viewUmrns = [
            ...findSpans(c.umrnRe, vt).filter(([st]) => /[A-Z]/.test(vt[st])),
            ...(c.labelledUmrnRe ? findSpans(c.labelledUmrnRe, vt) : []),
          ];
          if (!viewUmrns.length) continue;
          pushAll(prox, mapViewSpans(findProximitySpans(viewUmrns, readWideNameSpans(vt), PAPERCLIP_PROXIMITY_CHARS), view.map, text.length));
        }
        if (prox.length) {
          reasons.push('read_umrn_and_name');
          pushAll(spans, withoutMedicines(text, prox));
        }
      }
    }
  }

  if (coreTier) {
    for (const [reason, found] of Object.entries(findCoreSpans(text))) {
      reasons.push(reason);
      pushAll(spans, found);
    }
  }

  if (legacyStoreSend) {
    for (const pat of c.patterns) {
      if (pat.keywordRe && !pat.keywordRe.test(text)) continue;
      const found = findSpans(pat.re, text);
      if (found.length) {
        reasons.push(pat.id);
        pushAll(spans, found);
      }
    }
    for (const rule of c.cooccurrenceRules) {
      const aSpans = findSpans(rule.aRe, text);
      if (!aSpans.length) continue;
      const bSpans = findSpans(rule.bRe, text);
      const prox = findProximitySpans(aSpans, bSpans, rule.proximityChars);
      if (prox.length) {
        reasons.push(rule.id);
        pushAll(spans, prox);
      }
    }
  }

  const uniqueReasons = [...new Set(reasons)];
  return {
    blocked: uniqueReasons.length > 0,
    tier: normalizedTier,
    reasons: uniqueReasons,
    spans: withoutDoses(text, spans),
    s1aCalibrated: c.s1aCalibrated,
    degraded: Boolean(resolvedSpec.degraded),
  };
}

export function checkPatientData(text, { tier = 'store_send', spec, sourcePath } = {}) {
  const resolvedSpec = isValidPatientSpec(spec) ? spec : loadPatientSpec();
  const normalizedTier = normalizeTier(tier);
  const fixture = normalizedTier !== 'paperclip_write' && isSyntheticFixturePath(sourcePath, resolvedSpec);
  const res = evaluateText(fixture ? '' : text, normalizedTier, resolvedSpec);
  return {
    blocked: res.blocked,
    tier: res.tier,
    reasons: res.reasons,
    s1aCalibrated: res.s1aCalibrated,
    degraded: res.degraded,
  };
}

function mergeSpans(spans) {
  if (!spans.length) return [];
  const sorted = [...spans].sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged = [sorted[0].slice()];
  for (let i = 1; i < sorted.length; i += 1) {
    const prev = merged[merged.length - 1];
    const cur = sorted[i];
    if (cur[0] <= prev[1]) {
      if (cur[1] > prev[1]) prev[1] = cur[1];
    } else {
      merged.push(cur.slice());
    }
  }
  return merged;
}

export function redactPatientData(
  text,
  { tier = 'store_send', spec, replacement = '[PATIENT_REDACTED]' } = {},
) {
  if (typeof text !== 'string' || !text) {
    return { text: typeof text === 'string' ? text : '', redacted: false, reasons: [] };
  }
  const res = evaluateText(text, tier, spec);
  if (!res.blocked || !res.spans.length) {
    return { text, redacted: false, reasons: [] };
  }
  const merged = mergeSpans(res.spans);
  let out = '';
  let cursor = 0;
  for (const [start, end] of merged) {
    out += text.slice(cursor, start) + replacement;
    cursor = end;
  }
  out += text.slice(cursor);
  return { text: out, redacted: true, reasons: res.reasons };
}

// Whole-number fields (`{ mrn: 1234567 }`) are read as text so a numeric UMRN/MRN cannot skip the check.
function asLeafText(value) {
  if (typeof value === 'string') return value;
  if ((typeof value === 'number' && Number.isInteger(value)) || typeof value === 'bigint') return String(value);
  return null;
}

function collectStrings(value, leaves, siblingGroups, seen, depth = 0, keyPath = []) {
  if (depth > 64 || value === null || value === undefined) return;
  if (asLeafText(value) !== null) value = asLeafText(value);
  if (typeof value === 'string') {
    if (value) {
      const parentKey = keyPath.length ? keyPath[keyPath.length - 1] : '';
      leaves.push(formatClinicalLeaf(keyPath, parentKey, value));
    }
    return;
  }
  if (typeof value !== 'object') return;
  if (seen.has(value)) return;
  seen.add(value);

  if (Array.isArray(value)) {
    const parentKey = keyPath.length ? keyPath[keyPath.length - 1] : '';
    const directStrings = [];
    for (const rawItem of value) {
      const item = asLeafText(rawItem) ?? rawItem;
      if (typeof item === 'string' && item) {
        const formatted = formatClinicalLeaf(keyPath, parentKey, item);
        leaves.push(formatted);
        directStrings.push(formatted);
      } else {
        collectStrings(item, leaves, siblingGroups, seen, depth + 1, keyPath);
      }
    }
    if (directStrings.length > 1) siblingGroups.push(directStrings);
    return;
  }

  const directStrings = [];
  for (const [k, rawV] of Object.entries(value)) {
    const nextPath = [...keyPath, k];
    const v = asLeafText(rawV) ?? rawV;
    if (typeof v === 'string' && v) {
      const formatted = formatClinicalLeaf(nextPath, k, v);
      leaves.push(formatted);
      directStrings.push(formatted);
    } else {
      collectStrings(v, leaves, siblingGroups, seen, depth + 1, nextPath);
    }
  }
  if (directStrings.length > 1) siblingGroups.push(directStrings);
}

function* chunkProjection(parts) {
  let buf = '';
  for (const part of parts) {
    const seg = buf ? ` | ${part}` : part;
    if (buf.length + seg.length > CHUNK_SIZE && buf.length > 0) {
      yield buf;
      const tail = buf.slice(Math.max(0, buf.length - CHUNK_OVERLAP));
      buf = tail + ` | ${part}`;
    } else {
      buf += seg;
    }
    while (buf.length > CHUNK_SIZE) {
      yield buf.slice(0, CHUNK_SIZE);
      buf = buf.slice(CHUNK_SIZE - CHUNK_OVERLAP);
    }
  }
  if (buf) yield buf;
}

export function checkObjectPatientData(value, { tier = 'store_send', spec, sourcePath } = {}) {
  const normalizedTier = normalizeTier(tier);
  const resolvedSpec = isValidPatientSpec(spec) ? spec : loadPatientSpec();
  const c = compileSpec(resolvedSpec);
  const reasons = new Set();

  if (typeof value === 'string' || (normalizedTier !== 'paperclip_write' && isSyntheticFixturePath(sourcePath, resolvedSpec))) {
    return checkPatientData(typeof value === 'string' ? value : '', { tier: normalizedTier, spec: resolvedSpec, sourcePath });
  }

  const leaves = [];
  const siblingGroups = [];
  collectStrings(value, leaves, siblingGroups, new Set(), 0);

  for (const leaf of leaves) {
    const res = evaluateText(leaf, normalizedTier, resolvedSpec);
    for (const r of res.reasons) reasons.add(r);
  }
  for (const group of siblingGroups) {
    for (const chunk of chunkProjection(group)) {
      const res = evaluateText(chunk, normalizedTier, resolvedSpec);
      for (const r of res.reasons) reasons.add(r);
    }
  }
  if (leaves.length > 1) {
    for (const chunk of chunkProjection(leaves)) {
      const res = evaluateText(chunk, normalizedTier, resolvedSpec);
      for (const r of res.reasons) reasons.add(r);
    }
  }

  const list = [...reasons];
  return {
    blocked: list.length > 0,
    tier: normalizedTier,
    reasons: list,
    s1aCalibrated: c.s1aCalibrated,
    degraded: Boolean(resolvedSpec.degraded),
  };
}

// --- One shared write rule, with masking (Josh, 11 Dec 2026) --------------------------------------------------
// "Block out the patient details only, with minimal restriction." Every guarded write (Paperclip, memory, Notion,
// Crosswalk, GitHub, mail drafts and sends outside WA Health, any other tool) uses this one rule: a UMRN/MRN number
// near a likely person name. A bare number or a name on its own passes unchanged. Where the host can rewrite the
// tool call (Claude Code `updatedInput`), only the matched name and number are replaced and the rest of the write
// goes through; hosts that can only allow or deny refuse instead. Mirrors redact_object_patient_data in patient_filter.py.
export const PATIENT_WRITE_TIER = PAPERCLIP_WRITE_TIER;
// The core filter by name: the same verdict every route gets (Josh, 19 Dec 2026 13:51 AWST).
export const CORE_FILTER_TIER = PAPERCLIP_WRITE_TIER;
export function checkCoreContent(text) {
  return checkPatientData(text, { tier: CORE_FILTER_TIER });
}
export function checkObjectCoreContent(value, { spec } = {}) {
  return checkObjectPatientData(value, { tier: CORE_FILTER_TIER, spec });
}
export const PATIENT_MASK = '[patient details removed]';
const IDENTIFIER_KEY_RE = /^(?:u?mrn|urn|umrn_?(?:no|number)|mrn_?(?:no|number))$/i;
// Fields that hold a person's name outright (`patient_name`, `name`, `full_name`, `patient`).
const NAME_KEY_RE = /^(?:(?:patient|person|client|full|given|first|last|family|sur)[-_ ]?name|name|patient|surname)$/i;

function mapStrings(value, fn, key = '', depth = 0) {
  if (depth > 64) return value;
  if (typeof value === 'string') return fn(value, key);
  if (asLeafText(value) !== null && IDENTIFIER_KEY_RE.test(key)) return fn(asLeafText(value), key);
  if (Array.isArray(value)) return value.map((item) => mapStrings(item, fn, key, depth + 1));
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = mapStrings(v, fn, k, depth + 1);
    return out;
  }
  return value;
}

function maskIdentifiers(text, c, replacement) {
  const spans = [...findSpans(c.umrnRe, text), ...(c.labelledUmrnRe ? findSpans(c.labelledUmrnRe, text) : [])];
  if (!spans.length) return text;
  let out = '';
  let cursor = 0;
  for (const [start, end] of mergeSpans(withoutDoses(text, spans))) {
    out += text.slice(cursor, start) + replacement;
    cursor = end;
  }
  return out + text.slice(cursor);
}

/**
 * Mask patient details in a tool input. Returns { value, changed, blocked, reasons }:
 * - changed=false, blocked=false: nothing matched; use the input as it is.
 * - changed=true, blocked=false: `value` is the input with the name and number masked; send that instead.
 * - blocked=true: masking could not clear it; refuse the call.
 */
export function redactObjectPatientData(value, { tier = PATIENT_WRITE_TIER, spec, replacement = PATIENT_MASK, maskCore = false } = {}) {
  const first = checkObjectPatientData(value, { tier, spec });
  if (!first.blocked) return { value, changed: false, blocked: false, reasons: [] };
  // Only a UMRN/MRN next to a name is masked; a secret, card, bank or ID number is refused (19 Dec 2026 core filter).
  // maskCore (internal routes, Josh 19 Dec 2026 20:10 AWST: mask and pass) masks those too; the default still refuses.
  if (!maskCore && hasCoreNonPatientReason(first.reasons)) return { value, changed: false, blocked: true, reasons: first.reasons };
  const resolvedSpec = isValidPatientSpec(spec) ? spec : loadPatientSpec();
  const c = compileSpec(resolvedSpec);
  // Pass 1: mask the matched name and number inside each text field.
  let out = mapStrings(value, (s) => redactPatientData(s, { tier, spec: resolvedSpec, replacement }).text);
  let res = checkObjectPatientData(out, { tier, spec: resolvedSpec });
  if (res.blocked) {
    // Pass 2: the name and number sit in different fields (title and body, or `name` and `umrn` keys): mask the
    // numbers, and any field that holds the name outright. A name left in free text with no number beside it is
    // allowed by the shared rule (a name alone passes).
    out = mapStrings(out, (s, key) => (IDENTIFIER_KEY_RE.test(key) && /\d(?:[ \t\u00a0\u2000-\u200a\u202f\u2010-\u2013-]?\d){4,}/.test(s)) || (NAME_KEY_RE.test(key) && s.trim())
      ? replacement
      : maskIdentifiers(s, c, replacement));
    res = checkObjectPatientData(out, { tier, spec: resolvedSpec });
  }
  return { value: res.blocked ? value : out, changed: !res.blocked, blocked: res.blocked, reasons: first.reasons };
}
