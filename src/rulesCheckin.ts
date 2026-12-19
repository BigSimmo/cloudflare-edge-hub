export const RULES_SOURCE_ID = "ai-rules";
const REPORT_PREFIX = RULES_SOURCE_ID + "/";
const REPORT_MAX_HOSTS = 200;
const HOST = /^[a-z0-9][a-z0-9._-]{0,63}(?![\s\S])/i;
const SHA256 = /^[a-f0-9]{64}(?![\s\S])/i;
const COMMIT = /^[a-f0-9]{40}(?![\s\S])/i;
const TIMESTAMP = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z$/;
const HEALTHY = new Set(["installed", "unchanged"]);
const STATUSES = new Set([...HEALTHY, "refused", "fetch-failed", "held", "undone", "rolled-back", "waiting-canary"]);
const FINGERPRINT_FIELDS = ["source", "manifest_sha256", "commit", "reported_utc", "hold"];
const REPORT_FIELDS = new Set(["agent", "kind", "host", "status", ...FINGERPRINT_FIELDS]);

interface RulesFingerprint {
  host: string;
  source: "session" | "file";
  manifest_sha256: string;
  commit: string;
  reported_utc: string;
  status: string;
  hold: boolean;
}

export function isRulesFingerprint(body: Record<string, unknown>): boolean {
  return FINGERPRINT_FIELDS.some((field) => Object.hasOwn(body, field));
}

export function validateRulesFingerprint(body: Record<string, unknown>) {
  const { agent, kind, host, source, manifest_sha256, commit, reported_utc, status, hold } = body;
  if (agent !== RULES_SOURCE_ID || kind !== "source" || Object.keys(body).some((key) => !REPORT_FIELDS.has(key))) return null;
  if (typeof host !== "string" || !HOST.test(host) || (source !== "session" && source !== "file")) return null;
  if (typeof manifest_sha256 !== "string" || !SHA256.test(manifest_sha256) || typeof commit !== "string" || !COMMIT.test(commit)) return null;
  if (typeof status !== "string" || !STATUSES.has(status) || typeof hold !== "boolean" || typeof reported_utc !== "string") return null;
  const stamp = TIMESTAMP.exec(reported_utc);
  if (!stamp || stamp[0] !== reported_utc) return null;
  const date = new Date(stamp[1] + "Z");
  if (!Number.isFinite(date.getTime()) || date.toISOString() !== stamp[1] + ".000Z" || stamp[1].startsWith("0000")) return null;
  const report: RulesFingerprint = {
    host, source, manifest_sha256: manifest_sha256.toLowerCase(), commit: commit.toLowerCase(), reported_utc, status, hold,
  };
  return { report, order: stamp[1] + "." + (stamp[2] ?? "").padEnd(9, "0") + "Z" };
}

export async function storeRulesFingerprint(db: D1Database, report: RulesFingerprint, order: string): Promise<boolean> {
  const healthy = HEALTHY.has(report.status) && !report.hold;
  const key = REPORT_PREFIX + report.host;
  // A reserved key keeps the host row separate from the existing ai-rules source
  // heartbeat. Version orders sender timestamps and rules_json holds the report.
  const result = await db.prepare(
    `INSERT INTO agent_checkins (agent, kind, host, version, rules_version, status, interval_min, rules_json, first_seen_at, last_seen_at)
     SELECT ?, 'source', ?, ?, ?, ?, 30, ?, ?, ?
     WHERE EXISTS (SELECT 1 FROM agent_checkins WHERE agent = ?)
        OR (SELECT COUNT(*) FROM agent_checkins WHERE agent GLOB ?) < ?
     ON CONFLICT(agent) DO UPDATE SET
       version = excluded.version, rules_version = excluded.rules_version, status = excluded.status,
       rules_json = excluded.rules_json, last_seen_at = excluded.last_seen_at,
       first_seen_at = CASE
         WHEN agent_checkins.rules_version = excluded.rules_version
          AND agent_checkins.status = 'ok' AND excluded.status = 'ok' THEN agent_checkins.first_seen_at
         ELSE excluded.first_seen_at END
     WHERE excluded.version > agent_checkins.version`,
  ).bind(key, report.host, order, report.manifest_sha256, healthy ? "ok" : "fail", JSON.stringify(report),
    report.reported_utc, report.reported_utc, key, REPORT_PREFIX + "*", REPORT_MAX_HOSTS).run();
  // A late retry is accepted without replacing the newest report.
  return result.meta.changes > 0 || (await db.prepare("SELECT agent FROM agent_checkins WHERE agent = ?").bind(key).first()) !== null;
}

export async function listRulesFingerprints(db: D1Database): Promise<RulesFingerprint[]> {
  const rows = await db.prepare("SELECT rules_json FROM agent_checkins WHERE agent GLOB ? ORDER BY host")
    .bind(REPORT_PREFIX + "*").all<{ rules_json: string }>();
  return rows.results.map((row) => JSON.parse(row.rules_json) as RulesFingerprint);
}

export async function readCanaryReceipt(db: D1Database, host: string) {
  const row = await db.prepare("SELECT rules_json, first_seen_at FROM agent_checkins WHERE agent = ?")
    .bind(REPORT_PREFIX + host).first<{ rules_json: string; first_seen_at: string }>();
  if (!row) return null;
  const { status, manifest_sha256, hold } = JSON.parse(row.rules_json) as RulesFingerprint;
  return { status, manifest_sha256, installed_utc: row.first_seen_at, hold };
}

export async function fetchExpectedRulesManifest(): Promise<string | null> {
  // The combined status endpoint omits the creator. The list supplies it in the same request.
  const response = await fetch("https://api.github.com/repos/BigSimmo/ai-rules/commits/main/statuses?per_page=100", {
    headers: { Accept: "application/vnd.github+json", "User-Agent": "josh-edge-hub" },
    redirect: "error",
    signal: AbortSignal.timeout(5000),
  });
  if (!response.ok) return null;
  const statuses = await response.json() as Array<{
    context: string; state: string; creator?: { login: string }; description?: string;
  }>;
  const latest = statuses.find((status) => status.context === "cloud-rules/manifest");
  if (latest?.state !== "success" || latest.creator?.login !== "github-actions[bot]") return null;
  const sha = /^manifest ([a-f0-9]{64})$/i.exec(latest.description ?? "")?.[1];
  return sha?.toLowerCase() ?? null;
}
