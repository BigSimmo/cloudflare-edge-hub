import type { Env, TriageResult } from "./types";
import { matchesClinicalPolicy, redactSecrets } from "./security";

const TRIAGE_MODEL = "@cf/ibm-granite/granite-4.0-h-micro";
const TRIAGE_TIMEOUT_MS = 4000;
const VALID_URGENCIES = new Set<TriageResult["urgency"]>(["low", "normal", "high", "critical"]);

const URGENCY_ORDER: ReadonlyArray<TriageResult["urgency"]> = ["low", "normal", "high", "critical"];

/** The AI may raise an urgency, never take it below the floor. */
export function raiseToFloor(urgency: TriageResult["urgency"], floor: TriageResult["urgency"]): TriageResult["urgency"] {
  return URGENCY_ORDER.indexOf(urgency) >= URGENCY_ORDER.indexOf(floor) ? urgency : floor;
}

/** Urgency by fixed words only, with no AI and nothing kept from the text. */
export function urgencyByWords(combined: string): TriageResult["urgency"] {
  let urgency: TriageResult["urgency"] = "normal";
  if (/\b(critical|fatal|outage|down|breach|502|503|504)\b/i.test(combined)) {
    urgency = "critical";
  } else if (/\b(error|fail|failed|failure|crash|urgent|alert|exception|timeout|security|cve-)\b/i.test(combined)) {
    urgency = "high";
  } else if (/\b(info|notice|resolved|succeeded)\b/i.test(combined)) {
    urgency = "low";
  }
  return urgency;
}

function deterministicTriage(input: { title: string; text: string }): TriageResult {
  const urgency = urgencyByWords(`${input.title}\n${input.text}`);
  const cleanLine = redactSecrets(input.title || input.text || "Non-clinical ops event")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 180);
  return { urgency, summary: cleanLine, model: "deterministic-fallback" };
}

export function extractAiText(raw: unknown): string {
  if (!raw || typeof raw !== "object") return "";
  const obj = raw as {
    response?: unknown;
    text?: unknown;
    choices?: Array<{ message?: { content?: unknown }; text?: unknown }>;
  };
  if (typeof obj.response === "string") return obj.response.trim();
  if (typeof obj.text === "string") return obj.text.trim();
  const choice = Array.isArray(obj.choices) ? obj.choices[0] : undefined;
  if (choice && typeof choice === "object") {
    if (typeof choice.message?.content === "string") return choice.message.content.trim();
    if (typeof choice.text === "string") return choice.text.trim();
  }
  return "";
}

function parseJsonSnippet(text: string): Record<string, unknown> | null {
  const start = text.indexOf("{");
  const end = text.lastIndexOf("}");
  if (start < 0 || end <= start) return null;
  try {
    const parsed: unknown = JSON.parse(text.slice(start, end + 1));
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
  } catch {
    // Fall back when model returns prose instead of JSON.
  }
  return null;
}

/**
 * Generates a fast, bounded, non-clinical urgency + 1-line summary via Workers AI with deterministic fallback.
 */
export async function summarizeNonClinicalTriage(
  env: Env,
  input: { source: string; title: string; text: string },
): Promise<TriageResult> {
  const combined = `${input.title}\n${input.text}`;
  if (matchesClinicalPolicy(combined)) {
    throw new Error("Blocked by WA Health / clinical privacy policy");
  }

  const fallback = deterministicTriage(input);
  if (!env.AI || typeof env.AI.run !== "function") {
    return fallback;
  }

  const safePromptText = redactSecrets(
    `Source: ${input.source}\nTitle: ${input.title}\nDetail: ${input.text}`,
  ).slice(0, 1400);

  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const aiPromise = env.AI.run(TRIAGE_MODEL, {
      messages: [
        {
          role: "system",
          content:
            "You triage non-clinical DevOps/ops notifications. Reply ONLY with compact JSON: {\"urgency\":\"low|normal|high|critical\",\"summary\":\"one concise line under 160 chars\"}.",
        },
        { role: "user", content: safePromptText },
      ],
      max_tokens: 120,
      temperature: 0.1,
    });
    const timeoutPromise = new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error("Workers AI triage timeout")), TRIAGE_TIMEOUT_MS);
    });

    const raw = await Promise.race([aiPromise, timeoutPromise]);
    const text = extractAiText(raw);
    const parsed = parseJsonSnippet(text);

    const rawUrgency = typeof parsed?.urgency === "string" ? parsed.urgency.trim().toLowerCase() : "";
    const urgency = VALID_URGENCIES.has(rawUrgency as TriageResult["urgency"])
      ? (rawUrgency as TriageResult["urgency"])
      : fallback.urgency;

    const rawSummary =
      typeof parsed?.summary === "string" && parsed.summary.trim()
        ? parsed.summary.trim()
        : text.replace(/\s+/g, " ").trim();
    const safeSummary = redactSecrets(rawSummary).slice(0, 180);

    if (!safeSummary || matchesClinicalPolicy(safeSummary)) {
      return fallback;
    }

    return { urgency, summary: safeSummary, model: TRIAGE_MODEL };
  } catch {
    return fallback;
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}
