// Vendored from BigSimmo/ai-rules claude/b3-assign-regex-linear @ 6687012a5af8577ed03a9e2ec84cd641f6e2a29c (ai-rules PR 663: main @ 067c253f + linear CORE_ASSIGN, URL-password and DOB-name rewrites)
// Companion policy file: ./sensitive-patterns.json (unchanged; still ai-rules main @ ab124b78ab74acb910548f13ac4d84b250e361f4)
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
    umrn_regex: '\\b(?:UMRN\\s*(?:no\\.?|number|#)?\\s*[:#-]?\\s*)?(?:[G-Z]\\d{7}\\b|[A-F]\\d{7}\\b(?!-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\b))',
    umrn_flags: 'i',
    labelled_umrn_regex: '\\b(?:UMRN|MRN|URN)\\s*(?:no\\.?|number|#)?\\s*[:#-]?\\s*[A-Z]?\\d{6,8}\\b',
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
        regex: '\\b(?:UMRN|MRN|URN)\\s*(?:no\\.?|number|#)?\\s*[:#-]?\\s*(?:[A-Z][\\s-]?)?(?:\\d[\\s-]?){4,9}\\d\\b',
        flags: 'i',
      },
      {
        id: 'medicare_number',
        regex:
          '\\b(?:medicare(?:\\s*(?:no\\.?|num|number|#|id|card))?\\s*[:#-]?\\s*)?[2-6]\\d{3}[\\s-]?\\d{5}[\\s-]?\\d(?:[\\s/-]?\\d)?\\b',
        flags: 'i',
        require_keyword_context: '\\bmedicare\\b',
      },
      {
        id: 'ihi_number',
        regex: '\\b(?:IHI\\s*(?:no\\.?|number|#)?\\s*[:#-]?\\s*)?800360(?:[\\s-]?\\d{4}){2}[\\s-]?\\d{2}\\b',
        flags: 'i',
      },
      {
        id: 'ndis_id',
        regex: '\\bNDIS\\s*(?:participant\\s*)?(?:no\\.?|number|id|#)?\\s*[:#-]?\\s*\\d{9}\\b',
        flags: 'i',
      },
      {
        id: 'dva_id',
        regex: '\\bDVA\\s*(?:(?:file|card)\\s*)?(?:no\\.?|number|id|#)?\\s*[:#-]?\\s*[A-Z]{1,2}\\d{5,8}[A-Z]?\\b',
        flags: 'i',
      },
      {
        id: 'mha_patient_id',
        regex:
          '\\b(?:MHA\\s*(?:order\\s+ref|order\\s+no\\.?|order\\s+number|id|no\\.?|number|order|ref)\\s*[:#-]?\\s*[A-Z0-9-]{4,14}|Form\\s+(?:1[A-D]|2|3[A-D]|4[A-B]|5[A-B]|6[A-D]|7[A-D]|8[A-B]|9|10[A-B]|11[A-B])\\b[^\\n]{0,80}\\b(?:UMRN|DOB|patient\\s*name|surname)\\b)',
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
          '\\b(?:DOB|D\\.O\\.B\\.?|date\\s+of\\s+birth)\\s*[:#-]?\\s*(?:\\d{1,2}[/.-]\\d{1,2}[/.-]\\d{2,4}|\\d{4}-\\d{2}-\\d{2}|\\d{1,2}\\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\\s+\\d{2,4})\\b',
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
          '\\b(?:DOB|D\\.O\\.B\\.?|date\\s+of\\s+birth)\\s*[:#-]?\\s*(?:\\d{1,2}[/.-]\\d{1,2}[/.-]\\d{2,4}|\\d{4}-\\d{2}-\\d{2}|\\d{1,2}\\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\\s+\\d{2,4})\\b',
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
          '\\b(?:UMRN|MRN|URN)?\\s*(?:no\\.?|number|#)?\\s*[:#-]?\\s*(?:[G-Z]\\d{7}\\b|[A-F]\\d{7}\\b(?!-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\\b))|\\b(?:UMRN|MRN|URN)\\s*(?:no\\.?|number|#)?\\s*[:#-]?\\s*[A-Z]?\\d{6,8}\\b',
        b_flags: 'i',
        proximity_chars: 240,
      },
    ],
  },
});

const EXPLICIT_CLINICAL_KEY_RE =
  /^(?:patient(?:[_. ]?(?:name|dob|id|umrn|mrn))?|surname|given[_. ]?name|(?:client|pt)[_. ]?(?:name|dob|id|umrn|mrn)|umrn|mrn|urn|dob|date_?of_?birth|medicare(?:_?number)?|ihi|ndis|dva|mha(?:_?(?:ref|order|id|no|number))?)$/i;
const PATIENT_SCOPED_NAME_RE = /^(?:full[_. ]?)?name$/i;
const SYNTHETIC_FIXTURE_PATH = String.raw`(?:\.test\.[^/.\s]+$|(?:^|/)(?:tests|fixtures)/[^/].*)`;

function formatClinicalLeaf(keyPath, key, value) {
  // A secret held under a secret-named key ({ password: "..." }) is read as an assignment so the core filter sees it.
  if (typeof key === 'string' && SECRET_KEY_RE.test(key)) return `${key}=${JSON.stringify(String(value))}`;
  const patientScope = keyPath.slice(0, -1).some(part => /^(?:patients?|client|pt)$/i.test(part));
  if (patientScope && PATIENT_SCOPED_NAME_RE.test(key)) return `patient name: ${value}`;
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

function spanDistance(a, b) {
  return Math.max(0, Math.max(a[0] - b[1], b[0] - a[1]));
}

function findProximitySpans(spansA, spansB, maxDist) {
  const matched = [];
  if (!spansA.length || !spansB.length) return matched;
  for (const a of spansA) {
    for (const b of spansB) {
      if (spanDistance(a, b) <= maxDist) {
        matched.push(a, b);
      }
    }
  }
  return matched;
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

const CORE_PLACEHOLDER_RE = /^(?:\[REDACTED(?::[^\]]+)?\]|\[[^\]]*removed\]|<[^>]+>|\$\{[^}]+\}|\{\{[^}]+\}\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|(?:your|example|placeholder|replace|insert|changeme|redacted|dummy|sample|fake|test)(?:[-_ ].*)?|password|passwd|token|api[-_]?key|secret|xxx+|\*+|\.+|•+)$/i;
// A value that names where the secret comes from (process.env.X, secrets.X, os.environ["X"], getSecret(...)) is not a secret.
const CORE_REFERENCE_VALUE_RE = /^(?:(?:process\.env|import\.meta\.env|os\.environ|os\.getenv|env|secrets|vars|config|settings|self|this|ctx|context|req|request|args|options|opts|params)\b[.[(]|[A-Za-z_$][\w$.]*\()|^(?:loaded|stored|read|fetched|managed|configured|resolved|sourced|injected|retrieved|pulled|kept|held|saved|defined|set|provided)_(?:from|in|by|via|at|into|on)_/i;
const CORE_PEM_RE = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----(?:[\s\S]*?-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----)?/g;
const CORE_PROVIDER_TOKEN_RE = /(?<![A-Za-z0-9_])(?:sk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}|sm_[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|xapp-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[A-Z0-9]{16}|AIza[0-9A-Za-z_-]{35}|ops_[A-Za-z0-9_+/=-]{40,}|sb_secret_[A-Za-z0-9_-]{16,}|(?:pk|sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_-]{20,}|hf_[A-Za-z0-9]{20,}|npm_[A-Za-z0-9]{30,}|pypi-[A-Za-z0-9_-]{30,}|ntn_[A-Za-z0-9_-]{20,}|pcp_[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g;
const CORE_JWT_RE = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g;
const CORE_BEARER_RE = /\bBearer\s+([A-Za-z0-9._~+/=-]{16,})(?![A-Za-z0-9._~+/=-])/gi;
// Secret assignments such as `db_password = ...` or `API-KEY: ...`. This is an exact, linear-time rewrite of the
// regex /\b((?:[A-Za-z][A-Za-z0-9]*[_-])*(?:KEYWORD))["']?\s*[:=]\s*(VALUE)/gi, whose repeated name prefix
// backtracked quadratically on long identifier runs. The tail after the keyword is the same regex as before. A
// keyword is always followed by a quote, whitespace, ':' or '=', so it must end where the run of name characters
// [A-Za-z0-9_-] ends. Each such run is checked once: the tail at the run's end, the keyword suffixes before it, and
// then the leftmost start (with a word boundary) from which whole name segments lead to a keyword.
// test-patient-filter-assign-linear.mjs checks it against the original regex (spans and groups).
const CORE_ASSIGN_KEYWORDS = String.raw`api[_-]?key|access[_-]?key[_-]?id|secret[_-]?access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|token|password|passwd|pwd|secret|client[_-]?secret|private[_-]?key`;
const CORE_ASSIGN_HIT_RE = new RegExp(`(?:${CORE_ASSIGN_KEYWORDS})(?=["'\\s:=])`, 'gi');
const CORE_ASSIGN_KEYWORD_RE = new RegExp(`^(?:${CORE_ASSIGN_KEYWORDS})$`, 'i');
const CORE_ASSIGN_KEYWORD_MAX = 17; // 'secret_access_key', the longest keyword
const CORE_ASSIGN_TAIL_RE = /["']?\s*[:=]\s*("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|[^\s,;"'`<>]+)/iy;

function isAsciiLetter(c) { return (c >= 65 && c <= 90) || (c >= 97 && c <= 122); }
function isAsciiAlnum(c) { return isAsciiLetter(c) || (c >= 48 && c <= 57); }
function isAsciiWord(c) { return isAsciiAlnum(c) || c === 95; }
function isNameChar(c) { return isAsciiAlnum(c) || c === 95 || c === 45; }

/** Same matches, in the same order, as text.matchAll(original CORE_ASSIGN_RE): [whole, name, value] with .index. */
export function coreAssignMatches(text) {
  const out = [];
  let from = 0;
  CORE_ASSIGN_HIT_RE.lastIndex = 0;
  let hit;
  while ((hit = CORE_ASSIGN_HIT_RE.exec(text)) !== null) {
    // The hit ends where its run of name characters ends; nothing in a run is examined twice.
    const end = CORE_ASSIGN_HIT_RE.lastIndex;
    let runStart = hit.index;
    while (runStart > from && isNameChar(text.charCodeAt(runStart - 1))) runStart--;
    from = end;
    CORE_ASSIGN_TAIL_RE.lastIndex = end;
    const tail = CORE_ASSIGN_TAIL_RE.exec(text);
    if (!tail) continue;
    // reach[i - runStart]: whole [A-Za-z][A-Za-z0-9]*[_-] segments lead from i to a keyword that ends the run.
    const reach = new Uint8Array(end - runStart + 1);
    for (let p = Math.max(runStart, end - CORE_ASSIGN_KEYWORD_MAX); p < end; p++) {
      if (CORE_ASSIGN_KEYWORD_RE.test(text.slice(p, end))) reach[p - runStart] = 1;
    }
    let sep = end;
    for (let i = end - 1; i >= runStart; i--) {
      const c = text.charCodeAt(i);
      if (!isAsciiAlnum(c)) { sep = i; continue; }
      if (!reach[i - runStart] && isAsciiLetter(c) && sep < end && reach[sep + 1 - runStart]) reach[i - runStart] = 1;
    }
    let start = -1;
    for (let i = runStart; i < end; i++) {
      if (reach[i - runStart] && (i === 0 || !isAsciiWord(text.charCodeAt(i - 1)))) { start = i; break; }
    }
    if (start < 0) continue;
    const stop = CORE_ASSIGN_TAIL_RE.lastIndex;
    const m = [text.slice(start, stop), text.slice(start, end), tail[1]];
    m.index = start;
    out.push(m);
    from = stop;
    CORE_ASSIGN_HIT_RE.lastIndex = stop;
  }
  return out;
}

// Passwords in URLs (`scheme://user:password@host`). This is an exact, linear-time rewrite of the regex
// /\b[a-z][a-z0-9+.-]*:\/\/[^\s/@:<>"'`]*:([^\s/@<>"'`]+)@/gi, whose scheme part rescanned a long run of scheme
// characters from every start ('secret-' x 30000 took seconds). Scheme characters [A-Za-z0-9+.-] never include ':',
// so every start in a run of them reaches the same '://' at the run's end; the part after it is the same regex as
// before, anchored there. Each '://' is checked once: the leftmost start in its run (an ASCII letter after a word
// boundary), then the tail. test-patient-filter-url-dob-linear.mjs checks it against the original regex (spans and group).
const CORE_URL_PASSWORD_TAIL_RE = /:\/\/[^\s/@:<>"'`]*:([^\s/@<>"'`]+)@/iy;
function isSchemeChar(c) { return isAsciiAlnum(c) || c === 43 || c === 45 || c === 46; }

/** Same matches, in the same order, as text.matchAll(original CORE_URL_PASSWORD_RE): [whole, password] with .index. */
export function coreUrlPasswordMatches(text) {
  const out = [];
  let from = 0;
  let q = text.indexOf('://');
  while (q >= 0) {
    let runStart = q;
    while (runStart > from && isSchemeChar(text.charCodeAt(runStart - 1))) runStart--;
    let start = -1;
    for (let i = runStart; i < q; i++) {
      if (isAsciiLetter(text.charCodeAt(i)) && (i === 0 || !isAsciiWord(text.charCodeAt(i - 1)))) { start = i; break; }
    }
    if (start >= 0) {
      CORE_URL_PASSWORD_TAIL_RE.lastIndex = q;
      const tail = CORE_URL_PASSWORD_TAIL_RE.exec(text);
      if (tail) {
        const stop = CORE_URL_PASSWORD_TAIL_RE.lastIndex;
        const m = [text.slice(start, stop), tail[1]];
        m.index = start;
        out.push(m);
        from = stop;
        q = text.indexOf('://', stop);
        continue;
      }
    }
    q = text.indexOf('://', q + 1);
  }
  return out;
}

const CORE_CLI_SECRET_RE = /--(?:password|passwd|token|api[-_]?key|access[-_]?token|auth[-_]?token|secret|client[-_]?secret|private[-_]?key)(?:\s*=\s*|\s+)("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|[^\s,;"'`<>]+)/gi;
// Cursor and page tokens are not secrets.
const CORE_NOT_SECRET_NAME_RE = /(?:^|[_-])(?:page|next|prev|previous|cursor|continuation|sync|resume|csrf|xsrf|max|min|num|count)[_-]?token$/i;
const CORE_CARD_RE = /(?<![\w.-])(?:(?:4\d{3}|5[1-5]\d{2}|2[2-7]\d{2}|6011)(?:[ -]?\d{4}){3}|3[47]\d{2}[ -]?\d{6}[ -]?\d{5})(?![\w-]|\.\d)/g;
const CORE_BSB_RE = /\bBSB\s*(?:no\.?|number|#)?\s*[:#-]?\s*\d{3}[- ]?\d{3}\b/gi;
const CORE_ACCOUNT_RE = /\b(?:bank\s+)?(?:account|acct|a\/c)\s*(?:no\.?|num(?:ber)?|#)\s*[:#-]?\s*\d(?:[ -]?\d){5,11}\b/gi;
const CORE_IBAN_RE = /\bIBAN\s*[:#-]?\s*[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b/gi;
const CORE_TFN_RE = /\b(?:TFN|tax\s+file\s+(?:no\.?|num(?:ber)?|#))\s*(?:is\s+)?[:#-]?\s*\d{3}[ -]?\d{3}[ -]?\d{2,3}\b/gi;
const CORE_MEDICARE_RE = /\bmedicare(?:\s*(?:card|no\.?|num(?:ber)?|#|id))*\s*(?:is\s+)?[:#-]?\s*[2-6]\d{3}[ -]?\d{5}[ -]?\d(?:[ /-]?\d)?\b/gi;
const CORE_PASSPORT_RE = /\bpassport(?:\s*(?:no\.?|num(?:ber)?|#|id))*\s*(?:is\s+)?[:#-]?\s*[A-Z]{1,2}\d{6,8}\b/gi;


function unquote(raw) {
  return (raw.startsWith('"') && raw.endsWith('"')) || (raw.startsWith("'") && raw.endsWith("'")) ? raw.slice(1, -1) : raw;
}

// A secret-store reference ("op://Vault/Item/field", "HermesSecrets/EDGE_HUB_KEY": a path ending in an UPPER_SNAKE
// name) says where a secret lives; it is not the secret.
const CORE_STORE_REF_RE = /^(?:op:\/\/.+|[A-Za-z][\w.-]*(?:\/[A-Za-z][\w.-]*)*\/[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)$/;
function isSecretValue(val, minLen) {
  return val.length >= minLen && !CORE_PLACEHOLDER_RE.test(val) && !CORE_REFERENCE_VALUE_RE.test(val) && !CORE_STORE_REF_RE.test(val);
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

/** Spans of core (non-patient) content: { reason: [[start, end], ...] }. Patient names and numbers are handled by the tiers. */
export function findCoreSpans(text) {
  const out = {};
  if (typeof text !== 'string' || !text) return out;
  const add = (reason, spans) => { if (spans.length) (out[reason] ??= []).push(...spans); };
  add(CORE_REASONS.secret, [
    ...matchAllSpans(CORE_PEM_RE, text),
    ...matchAllSpans(CORE_PROVIDER_TOKEN_RE, text),
    ...matchAllSpans(CORE_JWT_RE, text),
    ...matchAllSpans(CORE_BEARER_RE, text, m => isSecretValue(m[1], 16)),
    ...coreUrlPasswordMatches(text).filter(m => isSecretValue(m[1], 3)).map(m => [m.index, m.index + m[0].length]),
    ...coreAssignMatches(text).filter(m => !CORE_NOT_SECRET_NAME_RE.test(m[1]) && isSecretValue(unquote(m[2]), 8)).map(m => [m.index, m.index + m[0].length]),
    ...matchAllSpans(CORE_CLI_SECRET_RE, text, m => { const v = unquote(m[1]); return !v.startsWith('-') && isSecretValue(v, 6); }),
  ]);
  add(CORE_REASONS.card, matchAllSpans(CORE_CARD_RE, text, m => luhnOk(m[0].replace(/\D/g, ''))));
  add(CORE_REASONS.bank, [...matchAllSpans(CORE_BSB_RE, text), ...matchAllSpans(CORE_ACCOUNT_RE, text), ...matchAllSpans(CORE_IBAN_RE, text)]);
  add(CORE_REASONS.tfn, matchAllSpans(CORE_TFN_RE, text));
  add(CORE_REASONS.medicare, matchAllSpans(CORE_MEDICARE_RE, text));
  add(CORE_REASONS.passport, matchAllSpans(CORE_PASSPORT_RE, text));
  return out;
}

// Object keys whose string value is itself a secret ({ password: "..." }, { api_key: "..." }).
const SECRET_KEY_RE = /^(?:[A-Za-z0-9]+[_-])*(?:password|passwd|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|private[_-]?key|bearer)$/i;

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
  // d (DOB-adjacent): paperclipDobNameSpans below.
];
// d (DOB-adjacent). a capitalised word directly before DOB. This is an exact, linear-time rewrite of the regex
// /\b${PP_CAP_WORD}(?:\s*[,(]\s*|\s+)(?:DOB|D\.O\.B\.?)(?![A-Za-z])/g, whose word part rescanned a long run of
// [a-zA-Z'’-] from every capital in it ("Aa-" x 66667 took about 27 s). The word's characters never include
// whitespace, ',' or '(', so every start in a run of them ends at the same place: the run's end. The start check
// (head) and the part after the word (tail) are the same regex pieces as before. Each run is checked once.
// test-patient-filter-url-dob-linear.mjs checks it against the original regex.
const PAPERCLIP_DOB_HEAD_RE = new RegExp(`\\b${PP_NOT_ID}[A-Z](?=[a-zA-Z'’-])`, 'g');
const PAPERCLIP_DOB_RUN_RE = /[a-zA-Z'’-]*/y;
const PAPERCLIP_DOB_TAIL_RE = new RegExp(`(?:\\s*[,(]\\s*|\\s+)(?:${ci('DOB')}|D\\.O\\.B\\.?)(?![A-Za-z])`, 'y');

/** Same spans, in the same order, as findSpans(original DOB-adjacent regex, text). */
export function paperclipDobNameSpans(text) {
  const out = [];
  if (typeof text !== 'string' || !text) return out;
  PAPERCLIP_DOB_HEAD_RE.lastIndex = 0;
  let head;
  while ((head = PAPERCLIP_DOB_HEAD_RE.exec(text)) !== null) {
    PAPERCLIP_DOB_RUN_RE.lastIndex = head.index + 1;
    PAPERCLIP_DOB_RUN_RE.exec(text);
    const wordEnd = PAPERCLIP_DOB_RUN_RE.lastIndex;
    PAPERCLIP_DOB_TAIL_RE.lastIndex = wordEnd;
    if (PAPERCLIP_DOB_TAIL_RE.exec(text)) {
      out.push([head.index, PAPERCLIP_DOB_TAIL_RE.lastIndex]);
      PAPERCLIP_DOB_HEAD_RE.lastIndex = PAPERCLIP_DOB_TAIL_RE.lastIndex;
    } else {
      PAPERCLIP_DOB_HEAD_RE.lastIndex = wordEnd;
    }
  }
  return out;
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
    if (PAPERCLIP_ZERO_WIDTH_RE.test(ch)) {
      changed = true;
      continue;
    }
    if (
      ch === '_' ||
      (ch === '-' && !uuidHyphens.has(i) && /[A-Za-z]/.test(text[i - 1] || '') && /[A-Za-z]/.test(text[i + 1] || ''))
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

function paperclipNameSpans(text) {
  const spans = [];
  for (const rx of PAPERCLIP_NAME_PATTERNS) spans.push(...findSpans(rx, text));
  spans.push(...paperclipDobNameSpans(text));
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
  if (normalizedTier === PAPERCLIP_WRITE_TIER || (normalizedTier === 'store_send' && !legacyStoreSend)) {
    // A bare identifier is allowed; an identifier with digits near a likely person name is not. This also covers
    // everything the read tier blocks, so it never allows what the read tier would refuse.
    const prox = [];
    for (const view of paperclipViews(text)) {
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
      prox.push(...mapViewSpans([
        ...findProximitySpans(umrnSpans, readNames, c.proximityChars),
        ...findProximitySpans(broadUmrns, paperclipNameSpans(vt), PAPERCLIP_PROXIMITY_CHARS),
        ...findProximitySpans(umrnSpans, paperclipLowerLabelSpans(vt), PAPERCLIP_PROXIMITY_CHARS),
        ...labelledUmrnAfterNameSpans(vt, c.labelledUmrnRe ? findSpans(c.labelledUmrnRe, vt) : []),
      ], view.map, text.length));
    }
    if (prox.length) {
      reasons.push(PAPERCLIP_REASON);
      spans.push(...prox);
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
        spans.push(...umrnSpans);
      } else {
        const nameSpans = findSpans(c.patientNameRe, text);
        // Owner's rule (10 Dec 2026): a UMRN/MRN next to a likely patient name is masked, labelled or not. The
        // labelled-name pattern misses a plain "Jane Citizen A1234567" mail subject, so the Paperclip tier's broad
        // name detection is used too (same 200-char window), over its normalised views. A bare letter+7-digit id
        // counts only with an upper-case start (lower-case hex such as a short git commit id is not a UMRN); a
        // labelled UMRN/MRN/URN counts in any case. A bare UMRN with no likely name nearby still shows.
        const prox = [...findProximitySpans(umrnSpans, nameSpans, c.proximityChars)];
        for (const view of paperclipViews(text)) {
          const vt = view.text;
          const viewUmrns = [
            ...findSpans(c.umrnRe, vt).filter(([st]) => /[A-Z]/.test(vt[st])),
            ...(c.labelledUmrnRe ? findSpans(c.labelledUmrnRe, vt) : []),
          ];
          if (!viewUmrns.length) continue;
          prox.push(...mapViewSpans(findProximitySpans(viewUmrns, readWideNameSpans(vt), PAPERCLIP_PROXIMITY_CHARS), view.map, text.length));
        }
        if (prox.length) {
          reasons.push('read_umrn_and_name');
          spans.push(...prox);
        }
      }
    }
  }

  if (coreTier) {
    for (const [reason, found] of Object.entries(findCoreSpans(text))) {
      reasons.push(reason);
      spans.push(...found);
    }
  }

  if (legacyStoreSend) {
    for (const pat of c.patterns) {
      if (pat.keywordRe && !pat.keywordRe.test(text)) continue;
      const found = findSpans(pat.re, text);
      if (found.length) {
        reasons.push(pat.id);
        spans.push(...found);
      }
    }
    for (const rule of c.cooccurrenceRules) {
      const aSpans = findSpans(rule.aRe, text);
      if (!aSpans.length) continue;
      const bSpans = findSpans(rule.bRe, text);
      const prox = findProximitySpans(aSpans, bSpans, rule.proximityChars);
      if (prox.length) {
        reasons.push(rule.id);
        spans.push(...prox);
      }
    }
  }

  const uniqueReasons = [...new Set(reasons)];
  return {
    blocked: uniqueReasons.length > 0,
    tier: normalizedTier,
    reasons: uniqueReasons,
    spans,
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
  for (const [start, end] of mergeSpans(spans)) {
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
    out = mapStrings(out, (s, key) => (IDENTIFIER_KEY_RE.test(key) && /\d{5,}/.test(s)) || (NAME_KEY_RE.test(key) && s.trim())
      ? replacement
      : maskIdentifiers(s, c, replacement));
    res = checkObjectPatientData(out, { tier, spec: resolvedSpec });
  }
  return { value: res.blocked ? value : out, changed: !res.blocked, blocked: res.blocked, reasons: first.reasons };
}
