import { LEDGER_FETCH_TIMEOUT_MS, readLedgerToken } from "./hubLedger";
import type { Env } from "./types";

export const CATALOGUE_URL = "https://api.github.com/repos/BigSimmo/system-ledger/contents/views/catalogue-status.json?ref=catalogue-status";
const FRESH_MS = 2 * 60 * 60 * 1000;
const MAX_STATUS_BYTES = 4096;
const FIELDS = ["edition", "runAt", "stage", "exitCode", "agents", "suggestions", "sourceErrors", "coverageLoss", "mode"];
const STAGES = new Set(["startup", "scan", "check", "publish", "report", "exit", "unknown"]);

export interface CatalogueData {
  edition: string | null;
  runAt: string | null;
  stage: string;
  exitCode: number | null;
  agents: number | null;
  suggestions: number | null;
  sourceErrors: number;
  coverageLoss: boolean;
  mode: "report" | "publish";
}

type CatalogueReason = "fresh" | "missing" | "unavailable" | "invalid" | "stale" | "incomplete" | "failed" | "coverage_loss" | "source_errors";
interface CatalogueView {
  status: "green" | "amber" | "red";
  reason: CatalogueReason;
  data: CatalogueData | null;
}

const integer = (value: unknown, low: number, high: number): value is number =>
  typeof value === "number" && Number.isInteger(value) && value >= low && value <= high;
const count = (value: unknown): value is number => integer(value, 0, 1_000_000);
const waiting = (reason: CatalogueReason): CatalogueView => ({ status: "amber", reason, data: null });

export function parseCatalogue(raw: unknown): CatalogueData | null {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return null;
  const row = raw as Record<string, unknown>;
  if (Object.keys(row).length !== FIELDS.length || !FIELDS.every(key => Object.hasOwn(row, key))) return null;
  const { edition, runAt, stage, exitCode, agents, suggestions, sourceErrors, coverageLoss, mode } = row;
  if (edition !== null && (typeof edition !== "string" || !/^[a-f0-9]{16}$/.test(edition))) return null;
  if (typeof stage !== "string" || !STAGES.has(stage)) return null;
  if (exitCode !== null && !integer(exitCode, -0x80000000, 0xffffffff)) return null;
  if ((agents !== null && !count(agents)) || (suggestions !== null && !count(suggestions)) || !count(sourceErrors)) return null;
  if (typeof coverageLoss !== "boolean" || (mode !== "report" && mode !== "publish")) return null;
  let runIso = null;
  if (runAt !== null) {
    if (typeof runAt !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|\+00:00)$/.test(runAt)) return null;
    const parsed = new Date(runAt);
    if (!Number.isFinite(+parsed)) return null;
    runIso = parsed.toISOString();
    if (runIso.slice(0, 19) !== runAt.slice(0, 19)) return null;
  }
  return { edition, runAt: runIso, stage, exitCode, agents, suggestions, sourceErrors, coverageLoss, mode };
}

function classify(data: CatalogueData, nowMs: number): CatalogueView {
  const age = data.runAt === null ? null : nowMs - Date.parse(data.runAt);
  if (age !== null && age < 0) return waiting("invalid");
  if (data.exitCode !== null && data.exitCode !== 0) return { status: "red", reason: "failed", data };
  if (data.coverageLoss) return { status: "red", reason: "coverage_loss", data };
  if (data.sourceErrors > 0) return { status: "red", reason: "source_errors", data };
  if (age === null) return { status: "amber", reason: "incomplete", data };
  if (age >= FRESH_MS) return { status: "amber", reason: "stale", data };
  if (data.exitCode === 0 && data.edition !== null && data.stage === data.mode &&
      data.agents !== null && data.agents > 0 && data.suggestions !== null) {
    return { status: "green", reason: "fresh", data };
  }
  return { status: "amber", reason: "incomplete", data };
}

async function cappedJson(response: Response): Promise<unknown> {
  const reader = response.body?.getReader();
  if (!reader) return null;
  const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });
  let size = 0;
  let text = "";
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return JSON.parse(text + decoder.decode());
      size += value.byteLength;
      if (size > MAX_STATUS_BYTES) return null;
      text += decoder.decode(value, { stream: true });
    }
  } finally {
    await reader.cancel().catch(() => {});
  }
}

export async function loadCatalogue(env: Env, nowMs = Date.now()): Promise<CatalogueView> {
  try {
    const token = await readLedgerToken(env);
    if (!token) return waiting("unavailable");
    const response = await fetch(CATALOGUE_URL, {
      method: "GET",
      redirect: "error",
      headers: {
        accept: "application/vnd.github.raw",
        authorization: "Bearer " + token,
        "user-agent": "josh-edge-hub",
        "x-github-api-version": "2022-11-28",
      },
      signal: AbortSignal.timeout(LEDGER_FETCH_TIMEOUT_MS),
    });
    if (response.status === 404) return waiting("missing");
    if (!response.ok) return waiting("unavailable");
    const data = await cappedJson(response).then(parseCatalogue).catch(() => null);
    return data ? classify(data, nowMs) : waiting("invalid");
  } catch {
    return waiting("unavailable");
  }
}
